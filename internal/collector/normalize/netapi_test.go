// Copyright 2024 ff, Scalytics, Inc. - https://www.scalytics.io
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"testing"
	"time"

	"github.com/scalytics/kafSIEM/internal/collector/config"
	"github.com/scalytics/kafSIEM/internal/collector/model"
	"github.com/scalytics/kafSIEM/internal/collector/parse"
)

func netapiTestMeta() model.RegistrySource {
	return model.RegistrySource{
		Type:      "netapi-ip-csv",
		Category:  "cyber_advisory",
		RegionTag: "INT",
		Lat:       50.0,
		Lng:       10.0,
		Source: model.SourceMetadata{
			SourceID:      "netapi-honeypot-malware",
			AuthorityName: "NetAPI Honeypot Malware Hosts",
			Country:       "International",
			CountryCode:   "INT",
			Region:        "International",
			AuthorityType: "private_sector",
			BaseURL:       "https://netapi.com",
		},
	}
}

func TestNetAPIIPAlertPinsToCountryAndKeepsSource(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	item := parse.NetAPIIPItem{
		FeedItem: parse.FeedItem{
			Title:     "NetAPI mirai-loader host: 1.156.169.110",
			Link:      "https://netapi.com/lookup-ip/1.156.169.110/",
			Published: "2026-11-30T09:04:17Z",
			Summary:   "mirai-loader at 1.156.169.110 (AS1221 ASN-TELSTRA - Telstra Limited, AU) seen by NetAPI honeypot sensors",
			Tags:      []string{"netapi", "honeypot", "mirai-loader"},
		},
		IPAddress: "1.156.169.110",
		TopThreat: "mirai-loader",
		Country:   "AU",
	}
	alert := NetAPIIPAlert(Context{Config: config.Default(), Now: now}, netapiTestMeta(), item)
	if alert == nil {
		t.Fatal("expected alert")
	}
	if alert.Category != "cyber_advisory" || alert.Severity != "high" {
		t.Fatalf("expected cyber_advisory/high, got %s/%s", alert.Category, alert.Severity)
	}
	if alert.EventCountryCode != "AU" || alert.EventGeoSource != "capital" {
		t.Fatalf("expected a pin in AU, got %q / %q", alert.EventCountryCode, alert.EventGeoSource)
	}
	if alert.Source.CountryCode != "INT" {
		t.Fatalf("source metadata must stay NetAPI's, got %q", alert.Source.CountryCode)
	}
	if alert.CanonicalURL != item.Link {
		t.Fatalf("unexpected link %q", alert.CanonicalURL)
	}

	// Each address has its own link, so each gets its own alert ID.
	other := item
	other.IPAddress = "1.10.132.122"
	other.Link = "https://netapi.com/lookup-ip/1.10.132.122/"
	if second := NetAPIIPAlert(Context{Config: config.Default(), Now: now}, netapiTestMeta(), other); second == nil || second.AlertID == alert.AlertID {
		t.Fatal("expected a distinct alert ID per address")
	}
}

func TestNetAPIIPAlertDropsStaleEntries(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	item := parse.NetAPIIPItem{
		FeedItem: parse.FeedItem{
			Title:     "NetAPI malware-host host: 5.6.7.8",
			Link:      "https://netapi.com/lookup-ip/5.6.7.8/",
			Published: "2025-01-01T00:00:00Z",
		},
		IPAddress: "5.6.7.8",
	}
	if alert := NetAPIIPAlert(Context{Config: config.Default(), Now: now}, netapiTestMeta(), item); alert != nil {
		t.Fatal("expected nil for an entry older than MaxAgeDays")
	}
}

func TestExtractMalwareIOCsNetAPI(t *testing.T) {
	iocs := extractMalwareIOCs(model.Alert{
		SourceID: "netapi-honeypot-malware",
		Title:    "NetAPI mirai-loader host: 1.156.169.110",
		Category: "cyber_advisory",
	})
	if !containsString(iocs, "1.156.169.110") || !containsString(iocs, "mirai") {
		t.Fatalf("expected ip and family tokens, got %#v", iocs)
	}

	generic := extractMalwareIOCs(model.Alert{
		SourceID: "netapi-honeypot-malware",
		Title:    "NetAPI malware-download host: 5.6.7.8",
		Category: "cyber_advisory",
	})
	if containsString(generic, "malware-download") || containsString(generic, "malware_download") {
		t.Fatalf("technique names must not become family tokens, got %#v", generic)
	}
}

func TestApplyIncidentLinksSharedMalwareNetAPIAndAdvisory(t *testing.T) {
	alerts := []model.Alert{
		{
			AlertID:   "netapi-1",
			SourceID:  "netapi-honeypot-malware",
			Title:     "NetAPI malware-host host: 203.0.113.50",
			Category:  "cyber_advisory",
			Severity:  "high",
			FirstSeen: "2026-11-30T10:00:00Z",
			LastSeen:  "2026-11-30T10:00:00Z",
		},
		{
			AlertID:   "cert-1",
			SourceID:  "cert-a",
			Title:     "Botnet loader served from 203.0.113.50 targets home routers",
			Category:  "cyber_advisory",
			Severity:  "high",
			FirstSeen: "2026-11-30T14:00:00Z",
			LastSeen:  "2026-11-30T14:00:00Z",
		},
	}

	_, summaries := ApplyIncidentLinks(alerts)
	if len(summaries) != 1 {
		t.Fatalf("expected one malware incident, got %d", len(summaries))
	}
	if !containsString(summaries[0].LinkReasons, "shared_malware:203.0.113.50") {
		t.Fatalf("expected shared malware IP reason, got %#v", summaries[0].LinkReasons)
	}
}

func TestApplyIncidentLinksSharedMalwareNetAPIFamilyOnly(t *testing.T) {
	cases := []struct {
		family        string
		netapiTitle   string
		advisoryTitle string
	}{
		{"mirai", "NetAPI mirai-loader host: 203.0.113.50", "New Mirai variant spreads through default Telnet passwords on home routers"},
		{"mozi", "NetAPI mozi-botnet host: 198.51.100.7", "Mozi botnet resurfaces on unpatched IoT gateways"},
	}
	for _, tc := range cases {
		// The advisory names the botnet but no address of the feed.
		alerts := []model.Alert{
			{
				AlertID:   "netapi-1",
				SourceID:  "netapi-honeypot-malware",
				Title:     tc.netapiTitle,
				Category:  "cyber_advisory",
				Severity:  "high",
				FirstSeen: "2026-11-30T10:00:00Z",
				LastSeen:  "2026-11-30T10:00:00Z",
			},
			{
				AlertID:   "cert-1",
				SourceID:  "cert-a",
				Title:     tc.advisoryTitle,
				Category:  "cyber_advisory",
				Severity:  "high",
				FirstSeen: "2026-11-30T14:00:00Z",
				LastSeen:  "2026-11-30T14:00:00Z",
			},
		}

		_, summaries := ApplyIncidentLinks(alerts)
		if len(summaries) != 1 {
			t.Fatalf("%s: expected one malware incident, got %d", tc.family, len(summaries))
		}
		if !containsString(summaries[0].LinkReasons, "shared_malware:"+tc.family) {
			t.Fatalf("%s: expected shared malware family reason, got %#v", tc.family, summaries[0].LinkReasons)
		}
		if !containsString(summaries[0].LinkReasons, "anchor:malware:"+tc.family) {
			t.Fatalf("%s: expected malware anchor for the family, got %#v", tc.family, summaries[0].LinkReasons)
		}
	}
}

func TestMoziFamilyDoesNotMatchMozilla(t *testing.T) {
	alerts := []model.Alert{
		{
			AlertID:   "netapi-1",
			SourceID:  "netapi-honeypot-malware",
			Title:     "NetAPI mozi-botnet host: 198.51.100.7",
			Category:  "cyber_advisory",
			Severity:  "high",
			FirstSeen: "2026-11-30T10:00:00Z",
			LastSeen:  "2026-11-30T10:00:00Z",
		},
		{
			AlertID:   "cert-1",
			SourceID:  "cert-a",
			Title:     "Mozilla releases security updates for Firefox and Thunderbird",
			Category:  "cyber_advisory",
			Severity:  "high",
			FirstSeen: "2026-11-30T14:00:00Z",
			LastSeen:  "2026-11-30T14:00:00Z",
		},
	}
	if iocs := extractMalwareIOCs(alerts[1]); containsString(iocs, "mozi") {
		t.Fatalf("mozilla must not give the mozi family token, got %#v", iocs)
	}
	if _, summaries := ApplyIncidentLinks(alerts); len(summaries) != 0 {
		t.Fatalf("expected no incident, got %#v", summaries)
	}
}

func TestNetAPISecondaryBotnetThreatsGiveFamilyTokens(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	body := []byte(`ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors
5.6.7.8,2026-11-30T09:00:00Z,2026-11-30T10:00:00Z,A,malware-download,malware-download|mozi-botnet,,,,1
5.6.7.9,2026-11-30T09:00:00Z,2026-11-30T09:30:00Z,A,web-rce-download,mirai-loader|ssh-bruteforce|web-rce-download,,,,1
5.6.7.10,2026-11-30T09:00:00Z,2026-11-30T09:10:00Z,A,mirai-loader,malware-download|mirai-loader|mozi-botnet,,,,1
`)
	items, err := parse.ParseNetAPIIPCSV(body, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"5.6.7.8":  {"mozi"},
		"5.6.7.9":  {"mirai"},
		"5.6.7.10": {"mirai", "mozi"},
	}
	if len(items) != len(want) {
		t.Fatalf("expected %d items, got %d", len(want), len(items))
	}
	for _, item := range items {
		alert := NetAPIIPAlert(Context{Config: config.Default(), Now: now}, netapiTestMeta(), item)
		if alert == nil {
			t.Fatalf("expected alert for %s", item.IPAddress)
		}
		iocs := extractMalwareIOCs(*alert)
		if !containsString(iocs, item.IPAddress) {
			t.Fatalf("%s: expected the ip token, got %#v", item.IPAddress, iocs)
		}
		for _, family := range want[item.IPAddress] {
			if !containsString(iocs, family) {
				t.Fatalf("%s: expected family token %q, got %#v", item.IPAddress, family, iocs)
			}
		}
	}
}
