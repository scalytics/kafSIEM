package sourcedb

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/model"
)

func TestStagedAlertsReplaceOnlyTheirRoleAndRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "sources.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := model.Alert{AlertID: "a", SourceID: "source", Title: "Malware host", Status: "active", Category: "cyber_advisory", Severity: "high", LastSeen: "2026-12-01T12:00:00Z", Source: model.SourceMetadata{SourceID: "source", AuthorityName: "CERT"}, Reporting: model.ReportingMetadata{Label: "Report", URL: "https://cert.test/report"}, Triage: &model.Triage{RelevanceScore: 80}}
	if err := db.SaveStagedAlerts(t.Context(), " CYBER ", []model.Alert{a}); err != nil {
		t.Fatal(err)
	}
	b := a
	b.AlertID = "b"
	b.Title = "Earthquake"
	b.Category = "public_safety"
	if err := db.SaveStagedAlerts(t.Context(), "hazard", []model.Alert{b}); err != nil {
		t.Fatal(err)
	}
	alerts, roles, err := db.LoadStagedAlerts(t.Context(), []string{"CYBER", " "})
	if err != nil || len(alerts) != 1 || len(roles) != 1 || roles[0] != "cyber" {
		t.Fatalf("filtered staging: %v %v %v", alerts, roles, err)
	}
	if alerts[0].Reporting.URL != a.Reporting.URL || alerts[0].Triage == nil || alerts[0].Triage.RelevanceScore != 80 || alerts[0].Source.AuthorityName != "CERT" {
		t.Fatalf("staging lost metadata: %+v", alerts[0])
	}
	if err := db.SaveStagedAlerts(t.Context(), "cyber", nil); err != nil {
		t.Fatal(err)
	}
	alerts, roles, err = db.LoadStagedAlerts(t.Context(), nil)
	if err != nil || len(alerts) != 1 || alerts[0].AlertID != "b" || len(roles) != 1 || roles[0] != "hazard" {
		t.Fatalf("replacing cyber affected hazard: %v %v %v", alerts, roles, err)
	}
	alerts, roles, err = db.LoadStagedAlerts(t.Context(), []string{"missing"})
	if err != nil || len(alerts) != 0 || len(roles) != 0 {
		t.Fatalf("unknown role should be empty: %v %v %v", alerts, roles, err)
	}
	if err := db.SaveStagedAlerts(t.Context(), " ", nil); err == nil {
		t.Fatal("empty role accepted")
	}
}

func TestStagingRejectsCorruptMetadata(t *testing.T) {
	for _, column := range []string{"source_json", "reporting_json", "triage_json"} {
		t.Run(column, func(t *testing.T) {
			db, err := Open(filepath.Join(t.TempDir(), "sources.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.SaveStagedAlerts(t.Context(), "cyber", []model.Alert{{AlertID: "a", SourceID: "source"}}); err != nil {
				t.Fatal(err)
			}
			if _, err := db.sql.ExecContext(t.Context(), "UPDATE staged_alerts SET "+column+" = '{'"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := db.LoadStagedAlerts(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "decode staged alert") {
				t.Fatalf("corruption not reported: %v", err)
			}
		})
	}
}

func TestGeoNamesImportReplacementAndCountryPreference(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "sources.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if db.HasCities(t.Context()) {
		t.Fatal("new database has cities")
	}
	path := filepath.Join(t.TempDir(), "cities.txt")
	row := func(id int, name, ascii, cc string, pop int) string {
		return fmt.Sprintf("%d\t%s\t%s\t\t48.0\t2.0\tP\tPPL\t%s\t\t\t\t\t\t%d\n", id, name, ascii, cc, pop)
	}
	content := "invalid short row\n" + row(1, "Paris", "Paris", "FR", 2000000) + row(2, "Paris", "Paris", "US", 20000) + row(3, "München", "Munchen", "DE", 1000000) + row(4, "", "", "FR", 1)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := db.ImportGeoNames(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if !db.HasCities(t.Context()) {
		t.Fatal("cities not imported")
	}
	for _, tc := range []struct{ name, cc, want string }{{" paris ", "us", "US"}, {"Paris", "", "FR"}, {"Munchen", "DE", "DE"}, {"Paris", "XX", "FR"}} {
		city, ok := db.LookupCity(t.Context(), tc.name, tc.cc)
		if !ok || city.CountryCode != tc.want {
			t.Fatalf("lookup %+v: %+v %v", tc, city, ok)
		}
	}
	cities, err := db.LookupCities(t.Context(), "Paris")
	if err != nil || len(cities) != 2 || cities[0].Population != 2000000 {
		t.Fatalf("city ordering: %v %v", cities, err)
	}
	if _, ok := db.LookupCity(t.Context(), "", ""); ok {
		t.Fatal("empty city matched")
	}
	if err := os.WriteFile(path, []byte(row(5, "Berlin", "Berlin", "DE", 3000000)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := db.ImportGeoNames(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LookupCity(t.Context(), "Paris", ""); ok {
		t.Fatal("old import was not replaced")
	}
	if err := db.ImportGeoNames(t.Context(), path+"missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}
