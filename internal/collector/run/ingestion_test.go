package run

import (
	"context"
	"encoding/json"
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
	"github.com/scalytics/kafSIEM/internal/collector/normalize"
	"github.com/scalytics/kafSIEM/internal/collector/state"
	"github.com/scalytics/kafSIEM/internal/sourcedb"
)

type ingestionFetcher func(context.Context, string, bool, string) ([]byte, error)

func (f ingestionFetcher) Text(ctx context.Context, u string, redirect bool, accept string) ([]byte, error) {
	return f(ctx, u, redirect, accept)
}

func TestSourceIngestionProducesAlertsAndReportsFailures(t *testing.T) {
	cases := []struct{ kind, category, body string }{
		{"usgs-geojson", "public_safety", `{"features":[{"id":"earthquake-1","properties":{"mag":6.2,"title":"Earthquake in Taiwan","time":1796126400000,"url":"https://agency.test/earthquake","type":"earthquake","alert":"yellow","tsunami":1},"geometry":{"coordinates":[121.75,24.15,15]}}]}`},
		{"eonet-json", "public_safety", `{"events":[{"id":"wildfire-1","title":"Wildfire in California","link":"https://agency.test/fire","categories":[{"id":"wildfires","title":"Wildfires"}],"geometry":[{"date":"2026-12-01T12:00:00Z","type":"Point","coordinates":[-118.5,34]}]}]}`},
		{"feodo-json", "cyber_advisory", `[{"ip_address":"203.0.113.10","port":443,"status":"online","country":"DE","first_seen":"2026-12-01","last_online":"2026-12-01","malware":"Dridex"}]`},
		{"netapi-ip-csv", "cyber_advisory", "ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors\n203.0.113.10,2026-12-01T00:00:00Z,2026-12-01T12:00:00Z,A,mirai-loader,mirai-loader|malware-host,DE,123,Example,1\n"},
		{"nvd-json", "cyber_advisory", `{"vulnerabilities":[{"cve":{"id":"CVE-2026-1234","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-01T12:00:00.000","descriptions":[{"lang":"en","value":"Critical remote code execution in edge routers"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]}}}]}`},
		{"epss-csv", "cyber_advisory", "cve,epss,percentile\nCVE-2026-1234,0.91,0.99\n"},
		{"urlhaus-csv", "cyber_advisory", "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n123,2026-12-01 10:00:00,https://evil.test/mal.zip,online,2026-12-01 10:00:00,malware_download,elf,https://urlhaus.abuse.ch/url/123/,abuse\n"},
		{"fbi-wanted-json", "wanted_suspect", `{"total":1,"items":[{"uid":"wanted-1","title":"JOHN DOE","description":"Wanted for fraud","url":"https://agency.test/wanted/1","publication":"2026-12-01T00:00:00","modified":"2026-12-01T12:00:00","nationality":"American","place_of_birth":"New York"}]}`},
		{"interpol-red-json", "wanted_suspect", `{"_embedded":{"notices":[{"entity_id":"2026/123","forename":"Jane","name":"Doe","nationalities":["FR"],"issuing_entity":"Interpol","place_of_birth":"Paris"}]}}`},
		{"interpol-yellow-json", "missing_person", `{"_embedded":{"notices":[{"entity_id":"2026/123","forename":"Jane","name":"Doe","countries_likely_to_be_visited":["FR"]}]}}`},
		{"gdelt-json", "conflict_monitoring", `{"articles":[{"url":"https://agency.test/conflict/1","title":"Military strike in Ukraine","seendate":"20261201T120000Z","domain":"agency.test","sourcecountry":"United Kingdom"}]}`},
		{"html-list", "cyber_advisory", `<html><a href="/advisory/1">Critical vulnerability advisory for edge routers</a></html>`},
		{"telegram", "conflict_monitoring", `<html><div class="tgme_widget_message_wrap" data-post="alerts/1"><div class="tgme_widget_message_text">Missile strike reported in Kharkiv region</div><time datetime="2026-12-01T12:00:00Z"></time></div></html>`},
		{"un-sanctions-xml", "terrorism_tip", `<CONSOLIDATED_LIST><ENTITIES><ENTITY><DATAID>1</DATAID><FIRST_NAME>Islamic State</FIRST_NAME><UN_LIST_TYPE>ISIL</UN_LIST_TYPE><LISTED_ON>2026-12-01</LISTED_ON><COMMENTS1>Listed terrorist entity</COMMENTS1></ENTITY></ENTITIES></CONSOLIDATED_LIST>`},
		{"ofac-sdn-xml", "terrorism_tip", `<sdnList><sdnEntry><uid>1</uid><lastName>Islamic State</lastName><sdnType>Entity</sdnType><programList><program>SDGT</program></programList><remarks>Terrorist organization</remarks></sdnEntry></sdnList>`},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			cfg := config.Default()
			cfg.MaxAgeDays = 180
			cfg.StopWords = nil
			cfg.AlertLLMEnabled = false
			cfg.TranslateEnabled = false
			cfg.ACLEDUsername = ""
			cfg.ACLEDPassword = ""
			nctx := normalize.Context{Config: cfg, Now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
			source := model.RegistrySource{Type: tc.kind, Category: tc.category, FeedURL: "https://agency.test/feed?format=json", MaxItems: 1, Source: model.SourceMetadata{SourceID: "test-" + tc.kind, AuthorityName: "National CERT", CountryCode: "FR", Country: "France", AuthorityType: "cert"}}
			runner := New(io.Discard, io.Discard)
			fetcher := ingestionFetcher(func(_ context.Context, u string, _ bool, accept string) ([]byte, error) {
				if accept == "" {
					t.Error("feed request missing Accept header")
				}
				if tc.kind == "nvd-json" && !strings.Contains(u, "lastModStartDate=") {
					t.Error("NVD request lacks date bounds")
				}
				return []byte(tc.body), nil
			})
			alerts, err := runner.fetchSource(t.Context(), fetcher, nil, nctx, source, nil, state.Cursors{})
			if err != nil || len(alerts) != 1 {
				t.Fatalf("ingestion: %d alerts, %v", len(alerts), err)
			}
			if alerts[0].AlertID == "" || alerts[0].Title == "" || alerts[0].CanonicalURL == "" || alerts[0].SourceID != source.Source.SourceID {
				t.Fatalf("missing alert identity: %+v", alerts[0])
			}
			broken := ingestionFetcher(func(context.Context, string, bool, string) ([]byte, error) {
				return nil, errors.New("upstream unavailable")
			})
			_, err = runner.fetchSource(t.Context(), broken, nil, nctx, source, nil, state.Cursors{})
			if tc.kind != "gdelt-json" && err == nil {
				t.Fatal("upstream failure was swallowed")
			}
		})
	}
}

func TestGDELTQueriesDeduplicateAndContinueAfterBadResponses(t *testing.T) {
	runner := New(io.Discard, io.Discard)
	cfg := config.Default()
	cfg.StopWords = nil
	nctx := normalize.Context{Config: cfg, Now: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	source := model.RegistrySource{Type: "gdelt-json", Category: "conflict_monitoring", FeedURLs: []string{"bad", "malformed", "one", "two"}, MaxItems: 1, Source: model.SourceMetadata{SourceID: "gdelt", AuthorityName: "GDELT"}}
	valid := `{"articles":[{"url":"https://agency.test/1","title":"Missile strike in Ukraine","seendate":"20261201T120000Z","sourcecountry":"Germany"},{"url":"https://agency.test/2","title":"Naval forces deployment","seendate":"20261201T110000Z"}]}`
	items, err := runner.fetchGDELT(t.Context(), mapFetcher{"malformed": []byte("{"), "one": []byte(valid), "two": []byte(valid)}, nctx, source)
	if err != nil || len(items) != 1 || items[0].CanonicalURL != "https://agency.test/1" {
		t.Fatalf("query merge: %+v %v", items, err)
	}
}

func TestOpenSanctionsStreamingAndWatermark(t *testing.T) {
	cfg := config.Default()
	runner := New(io.Discard, io.Discard)
	index := `{"last_change":"2026-12-01","resources":[{"name":"entities.ftm.json","url":"https://agency.test/entities"}]}`
	client := fetch.NewWithHTTPClient(cfg, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := index
		if r.URL.Path == "/entities" {
			body = `{"id":"sanction-1","caption":"Islamic State","schema":"Organization","datasets":["un_sc_sanctions"],"properties":{"name":["Islamic State"],"topics":["sanction"],"country":["sy"],"program":["SDGT"]}}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	source := model.RegistrySource{Type: "opensanctions-json", FeedURL: "https://agency.test/index", MaxItems: 2, Source: model.SourceMetadata{SourceID: "sanctions", AuthorityName: "Sanctions"}}
	items, modified, err := runner.fetchOpenSanctions(t.Context(), client, normalize.Context{Config: cfg, Now: time.Now()}, source)
	if err != nil || len(items) != 1 || modified != "2026-12-01" {
		t.Fatalf("streaming sanctions: %d %q %v", len(items), modified, err)
	}
	wm := &sourcedb.SourceWatermark{LastStatus: "ok", LastModified: modified}
	skipped, entry := runner.skipOpenSanctionsIfCurrent(t.Context(), client, source, wm, time.Now())
	if !skipped || entry.ErrorClass != "not_modified" {
		t.Fatalf("unchanged dataset should be skipped: %+v", entry)
	}
	wm.LastModified = "older"
	if skipped, _ := runner.skipOpenSanctionsIfCurrent(t.Context(), client, source, wm, time.Now()); skipped {
		t.Fatal("changed dataset skipped")
	}
}

func TestMergeRoleComposesStagedAlertsWithoutFetching(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.RegistryPath = filepath.Join(dir, "sources.db")
	cfg.OutputPath = filepath.Join(dir, "alerts.json")
	cfg.FilteredOutputPath = filepath.Join(dir, "filtered.json")
	cfg.StateOutputPath = filepath.Join(dir, "state.json")
	cfg.SourceHealthOutputPath = filepath.Join(dir, "health.json")
	cfg.NoiseMetricsOutputPath = filepath.Join(dir, "noise.json")
	cfg.ReplacementQueuePath = filepath.Join(dir, "dead.json")
	cfg.CandidateQueuePath = filepath.Join(dir, "candidates.json")
	db, err := sourcedb.Open(cfg.RegistryPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	a := model.Alert{AlertID: "a", SourceID: "netapi", Title: "Mirai malware host targets routers", Triage: &model.Triage{RelevanceScore: 0.99}, CanonicalURL: "https://agency.test/1", Status: "active", Severity: "high", Category: "cyber_advisory", FirstSeen: now, LastSeen: now, Source: model.SourceMetadata{SourceID: "netapi", AuthorityName: "NetAPI"}}
	if err := db.SaveStagedAlerts(t.Context(), "cyber", []model.Alert{a}); err != nil {
		t.Fatal(err)
	}
	runner := New(io.Discard, io.Discard)
	if err := runner.runMergeOnly(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	var alerts []model.Alert
	if err := json.Unmarshal(data, &alerts); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].AlertID != "a" {
		t.Fatalf("unexpected merged alerts: %+v", alerts)
	}
	if err := db.SaveStagedAlerts(t.Context(), "cyber", nil); err != nil {
		t.Fatal(err)
	}
	if err := runner.runMergeOnly(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	cfg.RegistryPath = "registry.json"
	if err := runner.runMergeOnly(t.Context(), cfg, nil); err == nil {
		t.Fatal("merge role accepted non-SQLite registry")
	}
}
