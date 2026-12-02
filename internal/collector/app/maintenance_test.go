package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/scalytics/kafSIEM/internal/sourcedb"
)

func TestSourceDatabaseMaintenanceCommands(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sources.db")
	registry := filepath.Join(dir, "registry.json")
	export := filepath.Join(dir, "export.json")
	seed := `[{"type":"rss","category":"cyber_advisory","feed_url":"https://agency.test/rss","source":{"source_id":"agency","authority_name":"Agency","country_code":"FR"}}]`
	if err := os.WriteFile(registry, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--source-db-init"},
		{"--source-db-import-registry", "--registry", registry},
		{"--source-db-merge-registry", "--curated-seed", registry},
		{"--source-db-export-registry", "--registry", export},
	} {
		args = append(args, "--source-db", dbPath, "--packs", "../../../packs")
		if err := Run(t.Context(), args, io.Discard, io.Discard); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	db, err := sourcedb.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count, err := db.CountSources(t.Context())
	if err != nil || count != 1 {
		t.Fatalf("maintenance duplicated source: %d %v", count, err)
	}
	if _, err := os.Stat(export); err != nil {
		t.Fatal(err)
	}
}

func TestAppProbesModelsBeforeDatabaseMaintenance(t *testing.T) {
	for _, status := range []int{200, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != "/models" {
					t.Errorf("unexpected model URL: %s", r.URL)
				}
				w.WriteHeader(status)
				io.WriteString(w, `{"data":[{"id":"test-model"}]}`)
			}))
			defer server.Close()
			err := Run(t.Context(), []string{"--source-db-init", "--source-db", filepath.Join(t.TempDir(), "sources.db"), "--packs", "../../../packs", "--llm-model-discovery", "--source-vetting-base-url", server.URL, "--source-vetting-api-key", "test-key", "--source-vetting-model", "test-model"}, io.Discard, io.Discard)
			if err != nil || calls != 1 {
				t.Fatalf("model inventory must not block maintenance: calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestAppStartsLocalAPIAndResetsNarrativesBeforeMerge(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sources.db")
	db, err := sourcedb.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	db.Close()
	agentPath := filepath.Join(dir, "agentops.db")
	if err := os.WriteFile(agentPath, []byte("old runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTOPS_OUTPUT_PATH", agentPath)
	t.Setenv("RESET_ZONE_BRIEF_LLM", "true")
	t.Setenv("AGENTOPS_ENABLED", "false")
	err = Run(t.Context(), []string{"--registry", dbPath, "--collector-role", "merge", "--reset-agentops", "--api", "--api-addr", "127.0.0.1:0", "--packs", "../../../packs", "--registry-seed", ""}, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(agentPath); !os.IsNotExist(err) {
		t.Fatal("AgentOps runtime was not reset")
	}
}

func TestClearConflictNarrativesPreservesMetrics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	if err := clearConflictStatsNarratives(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`[{"title":"Ukraine","deaths":100,"historical_summary":"Old history","currentAnalysis":"Old analysis"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := clearConflictStatsNarratives(path); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatal(err)
	}
	if rows[0]["deaths"] != float64(100) || rows[0]["title"] != "Ukraine" || rows[0]["historical_summary"] != "" || rows[0]["currentAnalysis"] != "" {
		t.Fatalf("reset changed metrics: %s", body)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := clearConflictStatsNarratives(path); err == nil {
		t.Fatal("invalid stats accepted")
	}
}
