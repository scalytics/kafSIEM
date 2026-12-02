// Copyright 2024 ff, Scalytics, Inc. - https://www.scalytics.io
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/model"
	"github.com/scalytics/kafSIEM/internal/sourcedb"
)

func TestBundledRegistriesReplaceURLhausWithNetAPI(t *testing.T) {
	for _, name := range []string{"source_registry.json", "curated_agencies.seed.json"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "registry", name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var bundled []model.RegistrySource
			if err := json.Unmarshal(data, &bundled); err != nil {
				t.Fatal(err)
			}
			// Simulate an upgrade from a database with the old feed active.
			db, err := sourcedb.Open(filepath.Join(t.TempDir(), "sources.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			found := false
			for _, source := range bundled {
				if source.Source.SourceID != "urlhaus-recent" {
					continue
				}
				found = true
				if source.PromotionStatus != "rejected" || source.RejectionReason == "" {
					t.Fatal("URLhaus needs a rejection tombstone for existing databases")
				}
				source.PromotionStatus = "active"
				source.RejectionReason = ""
				if err := db.UpsertRegistrySources(t.Context(), []model.RegistrySource{source}); err != nil {
					t.Fatal(err)
				}
			}
			if !found {
				t.Fatal("missing URLhaus retirement entry")
			}
			if err := db.MergeRegistry(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			active, err := db.LoadActiveSources(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			assertNetAPIReplacement(t, active)
			active, err = Load(path)
			if err != nil {
				t.Fatal(err)
			}
			assertNetAPIReplacement(t, active)
		})
	}
}

func assertNetAPIReplacement(t *testing.T, sources []model.RegistrySource) {
	t.Helper()
	found := false
	for _, source := range sources {
		if source.Source.SourceID == "urlhaus-recent" {
			t.Fatal("retired URLhaus feed is still active")
		}
		if source.Source.SourceID == "netapi-honeypot-malware" {
			found = true
			if source.Type != "netapi-ip-csv" {
				t.Fatalf("unexpected NetAPI type: %s", source.Type)
			}
		}
	}
	if !found {
		t.Fatal("NetAPI replacement is not active")
	}
}

func TestLoadRegistryDeduplicatesAndNormalizes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	content := `[
	  {"type":"rss","feed_url":"https://one.example/feed","category":"cyber_advisory","source":{"source_id":"dup","authority_name":"One","country":"France","country_code":"fr","region":"Europe","authority_type":"cert","base_url":"https://one.example"}},
	  {"type":"rss","feed_url":"https://two.example/feed","category":"cyber_advisory","source":{"source_id":"dup","authority_name":"Two"}},
	  {"type":"html-list","feed_url":"https://three.example/list","category":"wanted_suspect","source":{"source_id":"three","authority_name":"Three"}}
	]`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 2 {
		t.Fatalf("expected 2 sources, got %d", len(sources))
	}
	if sources[0].Source.SourceID != "dup" {
		t.Fatalf("unexpected source ordering %#v", sources)
	}
	if sources[0].Source.CountryCode != "FR" {
		t.Fatalf("expected normalized country code, got %q", sources[0].Source.CountryCode)
	}
}

func TestLoadRegistryFromSQLite(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "registry.json")
	dbPath := filepath.Join(dir, "sources.db")
	content := `[
	  {"type":"rss","feed_url":"https://one.example/feed","category":"cyber_advisory","source":{"source_id":"one-feed","authority_name":"Agency One","country":"France","country_code":"fr","region":"Europe","authority_type":"cert","base_url":"https://one.example"}}
	]`
	if err := os.WriteFile(jsonPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := sourcedb.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.ImportRegistry(t.Context(), jsonPath); err != nil {
		t.Fatal(err)
	}

	sources, err := Load(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 {
		t.Fatalf("expected 1 source from sqlite registry, got %d", len(sources))
	}
	if sources[0].Source.CountryCode != "FR" {
		t.Fatalf("expected normalized country code, got %q", sources[0].Source.CountryCode)
	}
}

func TestLoadRegistrySkipsKnownDeadFeedURLs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	content := `[
	  {"type":"rss","feed_url":"https://www.actionfraud.police.uk/rss","category":"fraud_alert","source":{"source_id":"action-fraud-uk","authority_name":"Action Fraud UK"}},
	  {"type":"rss","feed_url":"https://example.test/live","category":"cyber_advisory","source":{"source_id":"live-source","authority_name":"Live Source"}}
	]`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 {
		t.Fatalf("expected 1 source after dead URL filtering, got %d", len(sources))
	}
	if sources[0].Source.SourceID != "live-source" {
		t.Fatalf("unexpected source after dead URL filtering: %q", sources[0].Source.SourceID)
	}
}

func TestLoadRegistryCanonicalizesLegacyCategories(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	content := `[
	  {"type":"rss","feed_url":"https://one.example/feed","category":"public_appeal","source":{"source_id":"one","authority_name":"One"}},
	  {"type":"rss","feed_url":"https://two.example/feed","category":"intelligence_report","source":{"source_id":"two","authority_name":"Two"}},
	  {"type":"rss","feed_url":"https://three.example/feed","category":"humanitarian_security","source":{"source_id":"three","authority_name":"Three"}}
	]`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 3 {
		t.Fatalf("expected 3 sources, got %d", len(sources))
	}
	byID := map[string]string{}
	for _, src := range sources {
		byID[src.Source.SourceID] = src.Category
	}
	if byID["one"] != "public_safety" {
		t.Fatalf("expected public_appeal -> public_safety, got %q", byID["one"])
	}
	if byID["two"] != "informational" {
		t.Fatalf("expected intelligence_report -> informational, got %q", byID["two"])
	}
	if byID["three"] != "conflict_monitoring" {
		t.Fatalf("expected humanitarian_security -> conflict_monitoring, got %q", byID["three"])
	}
}
