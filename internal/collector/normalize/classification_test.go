package normalize

import (
	"context"
	"testing"
	"time"

	"github.com/scalytics/kafSIEM/internal/collector/config"
	"github.com/scalytics/kafSIEM/internal/collector/model"
	"github.com/scalytics/kafSIEM/internal/collector/parse"
)

func TestSubcategoriesDistinguishOperationalEvents(t *testing.T) {
	for _, tc := range []struct{ category, text, want string }{
		{"cyber_advisory", "Ransomware extortion", "ransomware"}, {"cyber_advisory", "Phishing campaign", "phishing"}, {"cyber_advisory", "Data leak", "data_breach"},
		{"conflict_monitoring", "Artillery shelling", "ground_clash"}, {"conflict_monitoring", "Peace talks", "ceasefire"}, {"conflict_monitoring", "Force deployment", "conflict_event"},
		{"maritime_security", "Vessel capsized", "vessel_incident"}, {"maritime_security", "Port closed", "port_disruption"}, {"maritime_security", "Naval deployment", "maritime_event"},
		{"logistics_incident", "Terminal disruption", "port_disruption"}, {"logistics_incident", "Train derailment", "rail_disruption"}, {"logistics_incident", "Airport closure", "aviation_disruption"}, {"logistics_incident", "Warehouse disruption", "supply_chain_disruption"},
		{"environmental_disaster", "Lava eruption", "volcanic_activity"}, {"environmental_disaster", "Flooding", "flood"}, {"environmental_disaster", "Forest fire", "wildfire"}, {"environmental_disaster", "Hurricane warning", "storm"}, {"environmental_disaster", "Landslide", "natural_hazard"},
		{"health_emergency", "Epidemic spreading", "outbreak"}, {"health_emergency", "Hospital warning", "public_health"},
		{"fraud_alert", "Money laundering operation", "money_laundering"}, {"fraud_alert", "Trafficking cartel", "organized_crime"}, {"fraud_alert", "Financial scam", "fraud_scam"},
		{"terrorism_tip", "Material support funding", "terror_financing"}, {"terrorism_tip", "Terror attack", "terror_activity"},
		{"travel_warning", "Reconsider travel", "advisory_level_3"}, {"travel_warning", "Exercise increased caution", "advisory_level_2"}, {"travel_warning", "Travel update", "travel_advisory"},
		{"public_safety", "Suspects detained", "law_enforcement_action"}, {"public_safety", "Official bulletin", "public_safety_bulletin"}, {"legislative", "Sanctions designation", "sanctions_policy"},
		{"informational", "New legislation", "policy_update"}, {"informational", "Agency meeting", "context_update"}, {"unknown", "Bulletin", ""}, {"cyber_advisory", "", ""},
	} {
		if got := inferSubcategory(tc.category, tc.text); got != tc.want {
			t.Errorf("%s %q: %s, want %s", tc.category, tc.text, got, tc.want)
		}
	}
}

type testGeoLLM struct{ calls int }

func (g *testGeoLLM) GeoLocate(context.Context, string) (float64, float64, bool) {
	g.calls++
	return 12, 34, true
}

func TestGeocoderKeepsPersonQueriesOutOfLLMFallback(t *testing.T) {
	g := NewGeocoder(nil, nil)
	llm := &testGeoLLM{}
	g.SetLLM(llm)
	if result := g.ResolveWithoutLLM(t.Context(), "Unresolvable location", "INT"); result.Source != "" || llm.calls != 0 {
		t.Fatalf("person location invoked LLM: %+v", result)
	}
	if result := g.Resolve(t.Context(), "Unresolvable location", "INT"); result.Source != "llm" || result.Lat != 12 || result.Lng != 34 || llm.calls != 1 {
		t.Fatalf("LLM fallback not restored: %+v", result)
	}
	if result := g.Resolve(t.Context(), "Incident at 50.45, 30.52 in Ukraine", "INT"); result.Source != "coordinates" || result.CountryCode != "UA" {
		t.Fatalf("explicit coordinates lost: %+v", result)
	}
	if result := g.Resolve(t.Context(), "Piracy in Gulf of Aden", "INT"); result.Source != "maritime-region" {
		t.Fatalf("maritime location lost: %+v", result)
	}
}

func TestSanctionsAndPiracyAlertsKeepTypedEvidence(t *testing.T) {
	ctx := Context{Config: config.Default(), Now: time.Now()}
	meta := model.RegistrySource{Type: "imb-piracy-html", Source: model.SourceMetadata{SourceID: "imb", AuthorityName: "IMB"}}
	for _, summary := range []string{"Vessel boarded by pirates", "Crew kidnapped during hijacking"} {
		alert := IMBPiracyAlert(ctx, meta, parse.FeedItem{Title: "Piracy incident", Link: "https://agency.test/incident", Summary: summary})
		want := "high"
		if summary == "Crew kidnapped during hijacking" {
			want = "critical"
		}
		if alert.Category != "maritime_security" || alert.Severity != want {
			t.Fatalf("piracy classification: %+v", alert)
		}
	}
	sanction := model.Alert{SourceID: "un-sanctions", Title: "Islamic State listed", Category: "terrorism_tip"}
	terror := model.Alert{SourceID: "police", Title: "Islamic State attack", Category: "terrorism_tip"}
	if actor := matchSanctionedEntityPair(sanction, terror); actor == "" {
		t.Fatal("sanctioned actor not linked")
	}
	if actor := matchSanctionedEntityPair(terror, sanction); actor == "" {
		t.Fatal("sanction link depends on ordering")
	}
	terror.Category = "public_safety"
	if actor := matchSanctionedEntityPair(sanction, terror); actor != "" {
		t.Fatal("non-terrorism alert acquired actor link")
	}
}
