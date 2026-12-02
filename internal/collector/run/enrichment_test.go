package run

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scalytics/kafSIEM/internal/collector/config"
	"github.com/scalytics/kafSIEM/internal/collector/fetch"
	"github.com/scalytics/kafSIEM/internal/collector/model"
	"github.com/scalytics/kafSIEM/internal/collector/normalize"
	"github.com/scalytics/kafSIEM/internal/collector/parse"
	"github.com/scalytics/kafSIEM/internal/sourcedb"
)

func TestZoneBriefSummaryCachesHistoryAndRefreshesAnalysis(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if len(request.Messages) != 2 || !strings.Contains(request.Messages[1].Content, "Country ID: 365") {
			t.Error("missing grounded country context")
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": "Factual analysis based on supplied evidence."}}}})
	}))
	defer server.Close()
	cfg := config.Default()
	cfg.VettingAPIKey = "test-key"
	cfg.VettingBaseURL = server.URL
	cfg.LLMModelDiscoveryEnabled = false
	db, err := sourcedb.Open(filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	runner := New(io.Discard, io.Discard)
	row := map[string]any{"title": "Russia and Ukraine", "country_id": "365", "gwno_loc": "365", "side_a": "Russia", "side_b": "Ukraine", "start_date": "2014-01-01", "type_of_conflict": "interstate"}
	conflicts := []parse.UCDPConflict{{ConflictID: "1", SideA: "Russia", SideB: "Ukraine", GWNoLoc: "365"}, {ConflictID: "1", SideA: "Russia", SideB: "Ukraine", GWNoLoc: "365"}}
	first, err := runner.ensureZoneBriefLLMSummary(t.Context(), cfg, db, row, 2026, map[string]int{"365": 500}, map[string]int{"365": 20}, []string{"Recent operational headline"}, conflicts)
	if err != nil || first.HistoricalSummary == "" || first.CurrentAnalysis == "" || calls != 2 {
		t.Fatalf("summary generation: %+v calls=%d err=%v", first, calls, err)
	}
	second, err := runner.ensureZoneBriefLLMSummary(t.Context(), cfg, db, row, 2026, nil, nil, nil, nil)
	if err != nil || calls != 2 || second.CurrentAnalysis != first.CurrentAnalysis {
		t.Fatalf("cache miss: %+v calls=%d err=%v", second, calls, err)
	}
	first.AnalysisUpdatedAt = time.Now().Add(-8 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if err := db.UpsertZoneBriefLLM(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.ensureZoneBriefLLMSummary(t.Context(), cfg, db, row, 2026, nil, nil, nil, nil); err != nil || calls != 3 {
		t.Fatalf("analysis refresh should preserve history: calls=%d err=%v", calls, err)
	}
}

func TestCurrentConflictMergePreservesKnownGeography(t *testing.T) {
	previous := []map[string]any{{"conflict_id": "1", "overlay_country_codes": []string{"UA"}, "lens_ids": []string{"ukraine"}}, {"title": "no identifier"}}
	current := []map[string]any{{"conflict_id": "1", "title": "Updated conflict"}, {"conflict_id": "2", "overlay_country_codes": []string{"DE"}}}
	got := mergeCurrentConflictsWithPrevious(current, previous)
	if len(got) != 2 || len(anyStringSlice(got[0]["overlay_country_codes"])) != 1 || anyStringSlice(got[0]["lens_ids"])[0] != "ukraine" || got[0]["title"] != "Updated conflict" {
		t.Fatalf("conflict continuity: %+v", got)
	}
	ids := mapConflictToLensIDs(parse.UCDPConflict{GWNoLoc: "369, "})
	found := false
	for _, id := range ids {
		if id == "ukraine" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Ukraine conflict missing from lens: %v", ids)
	}
	if len(mapConflictToLensIDs(parse.UCDPConflict{})) != 0 {
		t.Fatal("unlocated conflict mapped to lens")
	}
	path := filepath.Join(t.TempDir(), "stats.json")
	for _, tc := range []struct {
		history, analysis, updated string
		want                       bool
	}{
		{"", "", "", true}, {"History", "Analysis", time.Now().UTC().Format(time.RFC3339), false},
		{"History", "Analysis", time.Now().Add(-8 * 24 * time.Hour).UTC().Format(time.RFC3339), true},
		{"History", "Analysis", "invalid", true},
	} {
		data, _ := json.Marshal([]map[string]string{{"historical_summary": tc.history, "current_analysis": tc.analysis, "analysis_updated_at": tc.updated}})
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if got := conflictStatsNeedsLLMRefresh(path); got != tc.want {
			t.Fatalf("summary staleness: %+v got %v", tc, got)
		}
	}
}

func TestBattleDeathsAggregatesPagesByCountryAndYear(t *testing.T) {
	cfg := config.Default()
	runner := New(io.Discard, io.Discard)
	runner.clientFactory = func(c config.Config) *fetch.Client {
		return fetch.NewWithHTTPClient(c, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := `{"TotalPages":2,"Result":[{"year":2025,"bd_best":30,"gwno_battle":"365"},{"year":2026,"bd_best":"10","gwno_loc":"365,200"}]}`
			if r.URL.Query().Get("page") == "1" {
				body = `{"Result":[{"year":2026,"bd_best":5,"gwno_battle":"365"}]}`
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	}
	year, all, latest, err := runner.fetchUCDPBattleDeathsTotalsByCountry(t.Context(), cfg, nil, "26.1")
	if err != nil || year != 2026 || all["365"] != 45 || latest["365"] != 15 || latest["200"] != 10 {
		t.Fatalf("death totals: %d %v %v %v", year, all, latest, err)
	}
}

func TestACLEDIngestionAuthenticatesAndRejectsProviderErrors(t *testing.T) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	for _, mode := range []string{"success", "auth-failure", "missing-token", "data-failure", "invalid-json"} {
		t.Run(mode, func(t *testing.T) {
			http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				status := 200
				body := `{"access_token":"token"}`
				if strings.Contains(r.URL.Path, "token") {
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					if r.Form.Get("username") != "user" || r.Form.Get("password") != "password" {
						t.Error("missing OAuth credentials")
					}
					if mode == "auth-failure" {
						status = 401
					}
					if mode == "missing-token" {
						body = `{}`
					}
				} else {
					if r.Header.Get("Authorization") != "Bearer token" {
						t.Error("missing access token")
					}
					body = `{"count":1,"data":[{"event_id_cnty":"A1","event_date":"2026-12-01","event_type":"Battles","sub_event_type":"Armed clash","actor1":"Actor A","actor2":"Actor B","country":"Ukraine","location":"Kyiv","latitude":"50.45","longitude":"30.52","fatalities":"2","notes":"Armed clash reported"}]}`
					if mode == "data-failure" {
						status = 503
					}
					if mode == "invalid-json" {
						body = "{"
					}
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			cfg := config.Default()
			cfg.ACLEDUsername = "user"
			cfg.ACLEDPassword = "password"
			cfg.MaxAgeDays = 10000
			runner := New(io.Discard, io.Discard)
			runner.nowFn = func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }
			source := model.RegistrySource{Type: "acled-json", Category: "conflict_monitoring", FeedURL: "https://acleddata.com/api/acled/read", MaxItems: 1, Source: model.SourceMetadata{SourceID: "acled", AuthorityName: "ACLED"}}
			alerts, err := runner.fetchACLED(t.Context(), nil, normalize.Context{Config: cfg, Now: runner.now()}, source)
			items, briefErr := runner.fetchACLEDItemsForBriefings(t.Context(), cfg)
			if mode == "success" {
				if err != nil || briefErr != nil || len(alerts) != 1 || len(items) != 1 {
					t.Fatalf("ACLED output: %d %d %v %v", len(alerts), len(items), err, briefErr)
				}
			} else if err == nil || briefErr == nil {
				t.Fatalf("provider failure lost: %v %v", err, briefErr)
			}
		})
	}
}

func TestMilitaryLayerRefreshMergesExistingFeatures(t *testing.T) {
	cfg := config.Default()
	cfg.MilitaryBasesEnabled = true
	cfg.MilitaryBasesURL = "https://agency.test/bases"
	cfg.MilitaryBasesOutputPath = filepath.Join(t.TempDir(), "bases.geojson")
	cfg.MilitaryBasesRefreshHours = 1
	initial := `{"type":"FeatureCollection","features":[{"type":"Feature","id":"old","properties":{"name":"Old base"},"geometry":{"type":"Point","coordinates":[1,2]}}]}`
	if err := os.WriteFile(cfg.MilitaryBasesOutputPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(cfg.MilitaryBasesOutputPath, old, old); err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := fetch.NewWithHTTPClient(cfg, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		body := strings.ReplaceAll(initial, "old", "new")
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	runner := New(io.Discard, io.Discard)
	if err := runner.refreshMilitaryBasesLayer(t.Context(), cfg, client); err != nil {
		t.Fatal(err)
	}
	features, err := geoJSONFeaturesFromFile(cfg.MilitaryBasesOutputPath)
	if err != nil || len(features) < 2 {
		t.Fatalf("merge lost features: %d %v", len(features), err)
	}
	if err := runner.refreshMilitaryBasesLayer(t.Context(), cfg, client); err != nil || calls != 1 {
		t.Fatalf("fresh layer refetched: calls=%d err=%v", calls, err)
	}
}

func TestDynamicTerrorZonesIncludeEvidenceAndLensOverlay(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	alerts := []model.Alert{}
	for i := range 4 {
		alerts = append(alerts, terrorTestAlert(fmt.Sprint("event-", i), "NG", "high", now.Add(-time.Duration(i)*24*time.Hour)))
	}
	statePath := writeTerrorTestState(t, alerts)
	boundaries := filepath.Join(t.TempDir(), "boundaries.json")
	body := `{"type":"FeatureCollection","features":[{"type":"Feature","properties":{"ISO_A2":"NG","NAME":"Nigeria"},"geometry":{"type":"Polygon","coordinates":[[[1,1],[2,1],[2,2],[1,1]]]}}]}`
	if err := os.WriteFile(boundaries, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	rows := []map[string]any{{"overlay_country_codes": []string{"NG"}, "lens_ids": []string{"nigeria"}}}
	assessment := terrorAssessment{CountryCode: "NG", Summary: "Grounded summary", RiskLevel: "high", Confidence: 0.8, EvidenceIDs: []string{"event-0"}}
	collection, overlays, err := buildDynamicTerrorZonesFromAlerts(boundaries, statePath, rows, now, []terrorAssessment{assessment})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(collection)
	if !strings.Contains(string(encoded), "Grounded summary") || !strings.Contains(string(encoded), `"events_365d":4`) {
		t.Fatalf("missing grounded country evidence: %s", encoded)
	}
	if overlays["nigeria"] == nil {
		t.Fatal("missing conflict lens overlay")
	}
}
