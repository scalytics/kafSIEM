// Copyright 2024 ff, Scalytics, Inc. - https://www.scalytics.io
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"
	"testing"
)

const netapiSample = `ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors
1.10.132.122,2026-11-30T17:05:08Z,2026-11-30T17:05:10Z,A,mozi-botnet,mozi-botnet,TH,23969,"TOT-NET - TOT Public Company Limited",1
1.156.169.110,2026-11-30T09:02:17Z,2026-11-30T09:04:17Z,A,mirai-loader,malware-download|mirai-loader|telnet-bruteforce,AU,1221,"ASN-TELSTRA - Telstra Limited",1
2001:db8::1,2026-11-30T10:00:00Z,2026-11-30T10:00:00Z,A,malware-host,malware-host,DE,3320,"DTAG",1
not-an-ip,2026-11-30T10:00:00Z,2026-11-30T10:00:00Z,A,malware-host,malware-host,DE,3320,"DTAG",1
5.6.7.8,2026-11-29T01:00:00Z,2026-12-01T08:00:00Z,A,malware-download,malware-download|ssh-bruteforce,,,,2
`

func TestParseNetAPIIPCSV(t *testing.T) {
	items, err := ParseNetAPIIPCSV([]byte(netapiSample), 10)
	if err != nil {
		t.Fatal(err)
	}
	// IPv6 and invalid rows are skipped.
	if len(items) != 3 {
		t.Fatalf("expected 3 items, got %d", len(items))
	}
	// Newest last_seen first.
	if items[0].IPAddress != "5.6.7.8" || items[1].IPAddress != "1.10.132.122" || items[2].IPAddress != "1.156.169.110" {
		t.Fatalf("unexpected order: %s, %s, %s", items[0].IPAddress, items[1].IPAddress, items[2].IPAddress)
	}

	mirai := items[2]
	if mirai.Title != "NetAPI mirai-loader host: 1.156.169.110" {
		t.Errorf("unexpected title %q", mirai.Title)
	}
	if mirai.Link != "https://netapi.com/lookup-ip/1.156.169.110/" {
		t.Errorf("unexpected link %q", mirai.Link)
	}
	if mirai.Published != "2026-11-30T09:04:17Z" {
		t.Errorf("expected Published=last_seen, got %q", mirai.Published)
	}
	if mirai.Country != "AU" || mirai.ASNumber != 1221 || mirai.Category != "A" {
		t.Errorf("unexpected metadata: %+v", mirai)
	}
	if len(mirai.Threats) != 3 || mirai.Tags[2] != "mirai-loader" {
		t.Errorf("unexpected threats/tags: %v / %v", mirai.Threats, mirai.Tags)
	}
	if !strings.Contains(mirai.Summary, "AS1221 ASN-TELSTRA - Telstra Limited, AU") {
		t.Errorf("unexpected summary %q", mirai.Summary)
	}

	// A row without network or country still gets a clean summary.
	if strings.Contains(items[0].Summary, "(") {
		t.Errorf("unexpected origin in summary %q", items[0].Summary)
	}
}

func TestParseNetAPIIPCSVLimitKeepsNewest(t *testing.T) {
	items, err := ParseNetAPIIPCSV([]byte(netapiSample), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].IPAddress != "5.6.7.8" {
		t.Fatalf("expected only the newest row, got %#v", items)
	}
}

func TestParseNetAPIIPCSVColumnsByName(t *testing.T) {
	body := []byte("\ufefflast_seen,ip,top_threat\n2026-11-30T10:00:00Z,9.9.9.1,mozi-botnet\n")
	items, err := ParseNetAPIIPCSV(body, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].IPAddress != "9.9.9.1" || items[0].TopThreat != "mozi-botnet" {
		t.Fatalf("unexpected parse: %#v", items)
	}
}

func TestParseNetAPIIPCSVNoIPColumn(t *testing.T) {
	if _, err := ParseNetAPIIPCSV([]byte("<html>error</html>\n"), 5); err == nil {
		t.Fatal("expected an error for a body without an ip column")
	}
}

func TestParseNetAPIIPCSVTitleKeepsBotnetThreats(t *testing.T) {
	body := []byte(`ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors
5.6.7.8,2026-11-30T09:00:00Z,2026-11-30T10:00:00Z,A,malware-download,malware-download|mozi-botnet|ssh-bruteforce,,,,1
5.6.7.10,2026-11-30T09:00:00Z,2026-11-30T09:10:00Z,A,mirai-loader,malware-download|mirai-loader|mozi-botnet,,,,1
`)
	items, err := ParseNetAPIIPCSV(body, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}
	// Threats that name a botnet family follow the top threat, the others stay out of the title.
	if items[0].Title != "NetAPI malware-download, mozi-botnet host: 5.6.7.8" {
		t.Errorf("unexpected title %q", items[0].Title)
	}
	if items[1].Title != "NetAPI mirai-loader, mozi-botnet host: 5.6.7.10" {
		t.Errorf("unexpected title %q", items[1].Title)
	}
}

func TestNetAPIThreatFamily(t *testing.T) {
	cases := map[string]string{
		"mirai-loader":     "mirai",
		" Mozi-Botnet ":    "mozi",
		"malware-download": "",
		"malware-host":     "",
		"":                 "",
	}
	for threat, want := range cases {
		if got := NetAPIThreatFamily(threat); got != want {
			t.Errorf("NetAPIThreatFamily(%q) = %q, want %q", threat, got, want)
		}
	}
}
