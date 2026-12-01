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
