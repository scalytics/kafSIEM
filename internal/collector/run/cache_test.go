package run

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scalytics/kafSIEM/internal/collector/config"
	"github.com/scalytics/kafSIEM/internal/collector/fetch"
	"github.com/scalytics/kafSIEM/internal/collector/model"
	"github.com/scalytics/kafSIEM/internal/collector/state"
	"github.com/scalytics/kafSIEM/internal/sourcedb"
)

func TestUCDPDatasetsReuseUnchangedHeadsAndSurviveOutages(t *testing.T) {
	cfg := config.Default()
	runner := New(io.Discard, io.Discard)
	db, err := sourcedb.Open(filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	offline := false
	calls := 0
	runner.clientFactory = func(c config.Config) *fetch.Client {
		return fetch.NewWithHTTPClient(c, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if offline {
				return nil, errors.New("provider offline")
			}
			body := `{"TotalPages":1,"Result":[{"conflict_id":"1","year":2026,"gwno_loc":"365","side_a":"Russia","side_b":"Ukraine","location":"Ukraine","type_of_conflict":2}]}`
			if strings.Contains(r.URL.Path, "battledeaths") {
				body = `{"TotalPages":1,"Result":[{"year":2026,"bd_best":10,"gwno_battle":"365"}]}`
			}
			if strings.Contains(r.URL.Path, "gedevents") {
				body = `{"TotalPages":2,"Result":[{"id":1,"date_start":"2026-12-01","date_end":"2026-12-01","country":"Ukraine","country_id":365,"latitude":50.45,"longitude":30.52,"deaths_a":1,"best":2,"type_of_violence":1}]}`
				if r.URL.Query().Get("page") == "1" {
					body = `{"Result":[{"id":2,"date_start":"2026-12-01","country":"Ukraine","country_id":365,"latitude":50.45,"longitude":30.52,"best":1,"type_of_violence":1}]}`
				}
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	}
	for i := range 3 {
		offline = i == 2
		before := calls
		conflicts, err := runner.fetchUCDPConflictsCached(t.Context(), cfg, nil, "26.1", db)
		if err != nil || len(conflicts) != 1 {
			t.Fatalf("conflict cache cycle %d: %+v %v", i, conflicts, err)
		}
		year, cumulative, latest, err := runner.fetchUCDPBattleDeathsTotalsByCountryCached(t.Context(), cfg, nil, "26.1", db)
		if err != nil || year != 2026 || cumulative["365"] != 10 || latest["365"] != 10 {
			t.Fatalf("death cache cycle %d: %d %v %v %v", i, year, cumulative, latest, err)
		}
		events, err := runner.fetchUCDPRecentEventsForCountryCached(t.Context(), cfg, nil, "26.1", "365", db)
		if err != nil || len(events) != 2 {
			t.Fatalf("event cache cycle %d: %d %v", i, len(events), err)
		}
		if i > 0 && calls-before != 3 {
			t.Fatalf("cached datasets should only probe head pages; got %d requests", calls-before)
		}
	}
}

func TestWorkerStagesAlertsAndSkipsDeadSources(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.RegistryPath = filepath.Join(dir, "sources.db")
	cfg.RegistrySeedPath = ""
	cfg.CollectorRole = "api"
	cfg.MilitaryBasesEnabled = false
	cfg.UCDPAccessToken = ""
	cfg.FetchWorkers = 0
	cfg.FetchTimeoutFastMS = 0
	cfg.OutputPath = filepath.Join(dir, "alerts.json")
	cfg.FilteredOutputPath = filepath.Join(dir, "filtered.json")
	cfg.StateOutputPath = filepath.Join(dir, "state.json")
	cfg.SourceHealthOutputPath = filepath.Join(dir, "health.json")
	cfg.NoiseMetricsOutputPath = filepath.Join(dir, "noise.json")
	cfg.ReplacementQueuePath = filepath.Join(dir, "dead.json")
	cfg.CursorsPath = filepath.Join(dir, "cursors.json")
	cfg.ZoneBriefingsOutputPath = filepath.Join(dir, "briefings.json")
	db, err := sourcedb.Open(cfg.RegistryPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sources := []model.RegistrySource{}
	for _, id := range []string{"live", "dead"} {
		sources = append(sources, model.RegistrySource{Type: "netapi-ip-csv", Category: "cyber_advisory", FeedURL: "https://agency.test/" + id, MaxItems: 1, Source: model.SourceMetadata{SourceID: id, AuthorityName: id, CountryCode: "DE"}})
	}
	if err := db.UpsertRegistrySources(t.Context(), sources); err != nil {
		t.Fatal(err)
	}
	dlq := state.ReadDLQ(cfg.ReplacementQueuePath)
	dlq.Add(model.SourceReplacementCandidate{SourceID: "dead", FeedURL: "https://agency.test/dead"})
	if err := dlq.Write(cfg.ReplacementQueuePath); err != nil {
		t.Fatal(err)
	}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`<a href="/api/gedevents/26.1">GED</a>`))}, nil
	})
	runner := New(io.Discard, io.Discard)
	runner.nowFn = func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }
	runner.clientFactory = func(c config.Config) *fetch.Client {
		return fetch.NewWithHTTPClient(c, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/dead" {
				t.Error("dead-lettered source was fetched")
			}
			body := "ip,first_seen,last_seen,category,top_threat,threats,country\n203.0.113.10,2026-12-01T00:00:00Z,2026-12-01T12:00:00Z,A,mirai-loader,malware-host,DE\n"
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
	}
	if err := runner.runOnce(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	alerts, roles, err := db.LoadStagedAlerts(t.Context(), []string{"api"})
	if err != nil || len(roles) != 1 {
		t.Fatalf("worker did not stage: %v %v", roles, err)
	}
	found := false
	for _, a := range alerts {
		if a.SourceID == "live" {
			found = true
		}
		if a.SourceID == "dead" {
			t.Fatal("dead source staged an alert")
		}
	}
	if !found {
		t.Fatal("live NetAPI alert not staged")
	}
	if _, err := os.Stat(cfg.OutputPath); !os.IsNotExist(err) {
		t.Fatal("worker should stage without publishing merged outputs")
	}
}

func TestRegistrySeedSyncRetiresOldFeedsAndTracksChanges(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.RegistryPath = filepath.Join(dir, "sources.db")
	cfg.RegistrySeedPath = filepath.Join(dir, "registry.json")
	seed := `[{"type":"netapi-ip-csv","category":"cyber_advisory","feed_url":"https://netapi.test/feed","source":{"source_id":"netapi","authority_name":"NetAPI"}}]`
	if err := os.WriteFile(cfg.RegistrySeedPath, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	runner := New(io.Discard, io.Discard)
	for range 2 {
		if err := runner.syncRegistrySeed(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sourcedb.Open(cfg.RegistryPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count, err := db.CountSources(t.Context())
	if err != nil || count != 1 {
		t.Fatalf("seed imported twice: %d %v", count, err)
	}
	sync, ok, err := db.GetRegistrySyncState(t.Context(), "seed:"+cfg.RegistrySeedPath)
	if err != nil || !ok || sync.SourceCount != 1 || sync.LastHash == "" {
		t.Fatalf("missing seed checkpoint: %+v %v", sync, err)
	}
	seed = strings.Replace(seed, `"category":"cyber_advisory"`, `"category":"cyber_advisory","promotion_status":"rejected","rejection_reason":"retired"`, 1)
	if err := os.WriteFile(cfg.RegistrySeedPath, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runner.syncRegistrySeed(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	active, err := db.LoadActiveSources(t.Context())
	if err != nil || len(active) != 0 {
		t.Fatalf("retired seed stays active: %v %v", active, err)
	}
}

func TestDedicatedAPIRolesSelectRegistrySourceTypes(t *testing.T) {
	sources := []model.RegistrySource{{Type: "ucdp-json"}, {Type: "acled-json"}, {Type: "gdelt-json"}, {Type: "rss"}, {Type: "html-list"}}
	for role, want := range map[string]string{"api-ucdp": "ucdp-json", "api-acled": "acled-json", "api-gdelt": "gdelt-json"} {
		cfg := config.Default()
		cfg.CollectorRole = role
		got := filterSourcesForRole(cfg, sources)
		if len(got) != 1 || got[0].Type != want {
			t.Fatalf("%s selected %+v, want %s", role, got, want)
		}
	}
	for _, role := range []string{"all", "fast", "browser", "api", "custom"} {
		cfg := config.Default()
		cfg.CollectorRole = role
		got := filterSourcesForRole(cfg, sources)
		if len(got) == 0 {
			t.Fatalf("%s unexpectedly selects no sources", role)
		}
	}
}

func TestHTMLCadenceUsesSuccessfulWatermark(t *testing.T) {
	cfg := config.Default()
	cfg.HTMLScrapeIntervalHours = 6
	runner := New(io.Discard, io.Discard)
	db, err := sourcedb.Open(filepath.Join(t.TempDir(), "sources.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	source := model.RegistrySource{Type: "html-list", Category: "cyber_advisory", FeedURL: "https://agency.test/news", Source: model.SourceMetadata{SourceID: "agency", AuthorityName: "Agency"}}
	if err := db.UpsertRegistrySources(t.Context(), []model.RegistrySource{source}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.RecordSourceRun(t.Context(), sourcedb.SourceRunInput{SourceID: "agency", Status: "ok", RunStartedAt: now.Format(time.RFC3339), RunFinishedAt: now.Format(time.RFC3339), HTTPStatus: 200, FetchedCount: 1}); err != nil {
		t.Fatal(err)
	}
	status := 200
	client := fetch.NewWithHTTPClient(cfg, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
	})})
	if skip, code, reason := runner.shouldSkipHTMLScrape(t.Context(), cfg, client, db, source, now); !skip || code != 200 || reason == "" {
		t.Fatalf("fresh scrape not skipped: %v %d %s", skip, code, reason)
	}
	if skip, _, _ := runner.shouldSkipHTMLScrape(t.Context(), cfg, client, db, source, now.Add(7*time.Hour)); skip {
		t.Fatal("expired cadence skipped")
	}
	status = 500
	if skip, _, _ := runner.shouldSkipHTMLScrape(t.Context(), cfg, client, db, source, now); skip {
		t.Fatal("failed HEAD probe skipped")
	}
}
