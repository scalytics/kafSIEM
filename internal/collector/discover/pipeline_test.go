package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/scalytics/kafSIEM/internal/collector/registry"
	"github.com/scalytics/kafSIEM/internal/sourcedb"
)

type discoveryTransport func(*http.Request) (*http.Response, error)

func (f discoveryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func discoveryClient(cfg config.Config, handler discoveryTransport) *fetch.Client {
	return fetch.NewWithHTTPClient(cfg, &http.Client{Transport: handler})
}

func discoveryResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestStructuredProvidersDeduplicateAndHandleFailures(t *testing.T) {
	cfg := config.Default()
	cfg.WikidataCachePath = ""
	body := `{"results":{"bindings":[{"website":{"value":"https://police.gov.fr/"},"countryCode":{"value":"fr"}},{"website":{"value":"https://police.gov.fr/news"},"countryCode":{"value":"FR"}},{"website":{"value":"https://security.gov.de/"},"countryCode":{"value":"DE"}},{"website":{"value":""}},{"website":{"value":"http://[invalid"}}]}}`
	for _, mode := range []string{"success", "invalid", "failure", "empty", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			client := discoveryClient(cfg, func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("Api-User-Agent") != cfg.WikimediaUserAgent {
					t.Error("missing Wikimedia identification")
				}
				switch mode {
				case "invalid":
					return discoveryResponse("{"), nil
				case "failure":
					return nil, errors.New("provider unavailable")
				case "empty":
					return discoveryResponse(`{"results":{"bindings":[]}}`), nil
				default:
					return discoveryResponse(body), nil
				}
			})
			ctx := t.Context()
			if mode == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			police, pe := FetchPoliceAgencies(ctx, cfg, client)
			government, ge := FetchGovernmentOrgs(ctx, cfg, client)
			humanitarian, he := FetchHumanitarianOrgs(ctx, cfg, client)
			if mode == "failure" || mode == "invalid" {
				if pe == nil || ge == nil || he == nil {
					t.Fatal("provider errors must be reported")
				}
				return
			}
			if pe != nil || ge != nil || he != nil {
				t.Fatalf("unexpected errors: %v %v %v", pe, ge, he)
			}
			want := 0
			if mode == "success" {
				want = 2
			}
			if len(police) != want || len(government) != want || len(humanitarian) != want {
				t.Fatalf("deduplication: %d %d %d, want %d", len(police), len(government), len(humanitarian), want)
			}
			if want > 0 && (police[0].CountryCode != "FR" || government[0].Website != "https://police.gov.fr" || humanitarian[1].CountryCode != "DE") {
				t.Fatal("provider metadata or ordering lost")
			}
		})
	}
}

func TestFIRSTTeamsPaginationAndWebsiteFallback(t *testing.T) {
	cfg := config.Default()
	cfg.WikidataCachePath = ""
	calls := 0
	client := discoveryClient(cfg, func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Query().Get("offset") == "0" {
			rows := make([]map[string]any, 100)
			for i := range rows {
				rows[i] = map[string]any{"short_name": fmt.Sprintf("CERT-%d", i), "country": "France", "website": []string{"", "https://cert.fr/"}}
			}
			data, _ := json.Marshal(map[string]any{"total": 102, "data": rows})
			return discoveryResponse(string(data)), nil
		}
		if r.URL.Query().Get("offset") != "100" {
			t.Error("wrong page offset")
		}
		return discoveryResponse(`{"total":102,"data":[{"host":"cert.de","country":"Germany"},{"website":"http://[bad"}]}`), nil
	})
	teams, err := FetchFIRSTTeams(t.Context(), cfg, client)
	if err != nil || len(teams) != 101 || calls != 2 {
		t.Fatalf("pagination: teams=%d calls=%d err=%v", len(teams), calls, err)
	}
	if teams[100].Website != "https://cert.de" || teams[100].ShortName == "" {
		t.Fatalf("missing host fallback: %+v", teams[100])
	}
	for _, body := range []string{"{", `{"data":[{"website":42}]}`} {
		client = discoveryClient(cfg, func(*http.Request) (*http.Response, error) { return discoveryResponse(body), nil })
		if _, err := FetchFIRSTTeams(t.Context(), cfg, client); err == nil {
			t.Fatal("malformed provider result accepted")
		}
	}
	client = discoveryClient(cfg, func(*http.Request) (*http.Response, error) { return nil, errors.New("provider failed") })
	if _, err := FetchFIRSTTeams(t.Context(), cfg, client); err == nil {
		t.Fatal("provider error lost")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := FetchFIRSTTeams(ctx, cfg, client); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestDiscoveryHTTPRetriesAndCacheExpiry(t *testing.T) {
	cfg := config.Default()
	cfg.WikidataCachePath = t.TempDir()
	cfg.WikidataCacheTTLHours = 1
	calls := 0
	client := discoveryClient(cfg, func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("timeout")
		}
		return discoveryResponse("cached payload"), nil
	})
	endpoint := "https://query.wikidata.org/example"
	for range 2 {
		body, err := fetchWikidataTextWithCache(t.Context(), cfg, client, endpoint, "application/json")
		if err != nil || string(body) != "cached payload" {
			t.Fatalf("cache fetch: %q %v", body, err)
		}
	}
	if calls != 2 {
		t.Fatalf("cache should avoid another fetch, got %d calls", calls)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(wikidataCacheFile(cfg, endpoint), old, old); err != nil {
		t.Fatal(err)
	}
	if _, ok := readWikidataCache(cfg, endpoint); ok {
		t.Fatal("expired cache was used")
	}
	body, err := fetchTextWithRetry(t.Context(), client, "https://example.test", "text/plain")
	if err != nil || string(body) != "cached payload" {
		t.Fatalf("plain fetch: %q %v", body, err)
	}
	client = discoveryClient(cfg, func(*http.Request) (*http.Response, error) { return nil, errors.New("permanent failure") })
	if _, err := fetchTextWithRetry(t.Context(), client, "https://example.test", ""); err == nil {
		t.Fatal("permanent failure lost")
	}
}

func TestAutonomousDiscoveryUsesStructuredProvidersAndSearchFallback(t *testing.T) {
	cfg := config.Default()
	cfg.CandidateQueuePath = filepath.Join(t.TempDir(), "candidates.json")
	cfg.WikidataCachePath = t.TempDir()
	cfg.SovereignSeedPath = ""
	cfg.DDGSearchEnabled = false
	cfg.SearchDiscoveryEnabled = true
	cfg.DiscoverSocialEnabled = true
	cfg.SearchDiscoveryMaxTargets = 1
	client := discoveryClient(cfg, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.first.org" {
			return discoveryResponse(`{"data":[{"short_name":"National CERT","website":"https://cert.gov.fr","country":"France"}]}`), nil
		}
		return discoveryResponse(`{"results":{"bindings":[{"website":{"value":"https://police.gov.fr"},"countryCode":{"value":"FR"}}]}}`), nil
	})
	dead := []model.SourceReplacementCandidate{{FeedURL: "https://dead.gov.fr/feed", AuthorityName: "France CERT", CountryCode: "FR", Category: "cyber_advisory", AuthorityType: "cert"}}
	search := stubSearchCompleter{content: `{"urls":[{"url":"https://cert.gov.fr/rss","reason":"official rss"}]}`}
	got, err := generateAutonomousCandidates(t.Context(), cfg, client, nil, search, dead, nil, io.Discard)
	if err != nil || len(got) == 0 {
		t.Fatalf("autonomous discovery: %d %v", len(got), err)
	}
	if due, _, err := shouldRunStructuredDiscovery(cfg, time.Now()); err != nil || due {
		t.Fatalf("successful discovery must update cadence: due=%v %v", due, err)
	}
	found := false
	for _, c := range got {
		if c.AuthorityName == "National CERT" {
			found = true
		}
	}
	if !found {
		t.Fatal("FIRST source not seeded")
	}
}

func TestRunDiscoversAndPromotesQueuedFeedLocally(t *testing.T) {
	for _, scenario := range []struct{ approved, html bool }{{true, false}, {false, false}, {true, true}, {false, true}} {
		approved := scenario.approved
		t.Run(fmt.Sprintf("approved=%v/html=%v", approved, scenario.html), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/feed":
					if scenario.html {
						http.NotFound(w, r)
						return
					}
					io.WriteString(w, `<rss><channel><item><title>Critical threat advisory</title><link>https://agency.test/advisory/1</link><description>Operational bulletin</description></item></channel></rss>`)
				case "/chat/completions":
					verdict := fmt.Sprintf(`{"approve":%v,"promotion_status":"active","category":"cyber_advisory","level":"national","source_quality":0.95,"operational_relevance":0.95,"reason":"reviewed"}`, approved)
					json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": verdict}}}})
				default:
					if scenario.html && r.URL.Path == "/" {
						io.WriteString(w, `<html><a href="/advisories/1">Critical security advisory for edge routers</a></html>`)
						return
					}
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			cfg := config.Default()
			cfg.RegistryPath = filepath.Join(dir, "registry.db")
			cfg.CandidateQueuePath = filepath.Join(dir, "queue.json")
			cfg.ReplacementQueuePath = filepath.Join(dir, "dead.json")
			cfg.DiscoverOutputPath = filepath.Join(dir, "report.json")
			cfg.SovereignSeedPath = ""
			cfg.DDGSearchEnabled = false
			cfg.SearchDiscoveryEnabled = false
			cfg.VettingEnabled = true
			cfg.VettingBaseURL = server.URL
			cfg.FetchWorkers = 2
			cfg.WikidataCachePath = t.TempDir()
			db, err := sourcedb.Open(cfg.RegistryPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Init(t.Context()); err != nil {
				t.Fatal(err)
			}
			db.Close()
			candidate := model.SourceCandidate{URL: server.URL, BaseURL: server.URL, AuthorityName: "National CERT", AuthorityType: "cert", Category: "cyber_advisory", CountryCode: "FR", Country: "France"}
			if err := writeCandidateQueue(cfg.CandidateQueuePath, []model.SourceCandidate{candidate}); err != nil {
				t.Fatal(err)
			}
			if err := markStructuredDiscoveryRun(cfg, time.Now()); err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			if err := Run(t.Context(), cfg, io.Discard, &log); err != nil {
				t.Fatalf("discovery: %v\n%s", err, log.String())
			}
			sources, err := registry.Load(cfg.RegistryPath)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if approved {
				want = 1
			}
			if len(sources) != want {
				t.Fatalf("promotion: got %d want %d\n%s", len(sources), want, log.String())
			}
			if len(loadCandidateQueue(cfg.CandidateQueuePath)) != 0 {
				t.Fatal("processed candidate should leave queue")
			}
			if !strings.Contains(log.String(), "1 new candidates") {
				t.Fatalf("feed not discovered: %s", log.String())
			}
		})
	}
}
