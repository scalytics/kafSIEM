// Copyright 2024 ff, Scalytics, Inc. - https://www.scalytics.io
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
)

// NetAPIIPItem is one address of the NetAPI honeypot IP list (CSV export of
// https://netapi.com/compromised-ips/). Every address attacked NetAPI's own
// sensors within the last 48 hours.
type NetAPIIPItem struct {
	FeedItem
	IPAddress string
	Category  string   // A = malware, B = brute force, C = web exploits, D = form spam
	TopThreat string   // e.g. "mirai-loader", "malware-download"
	Threats   []string // every attack type seen from the address
	Country   string   // 2-letter code
	ASNumber  int
	ASName    string
	FirstSeen string
	LastSeen  string
}

// NetAPIThreatFamily maps the NetAPI attack types that name a botnet family to
// that family; the other types (malware-download, malware-host, router
// exploits ...) describe the technique and name no family.
func NetAPIThreatFamily(threat string) string {
	switch strings.ToLower(strings.TrimSpace(threat)) {
	case "mirai-loader":
		return "mirai"
	case "mozi-botnet":
		return "mozi"
	default:
		return ""
	}
}

// ParseNetAPIIPCSV parses the NetAPI IP list in CSV format
// (ip,first_seen,last_seen,category,top_threat,threats,country,asn,as_name,sensors).
// Columns are taken by header name, rows without a valid IPv4 address are
// skipped, and the result is sorted by last_seen, newest first, so that the
// per-source limit keeps the most recent attackers.
func ParseNetAPIIPCSV(body []byte, limit int) ([]NetAPIIPItem, error) {
	if limit <= 0 {
		limit = 40
	}
	reader := csv.NewReader(strings.NewReader(string(body)))
	reader.FieldsPerRecord = -1

	var col map[string]int
	var rows []NetAPIIPItem
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(record) == 0 || strings.HasPrefix(strings.TrimSpace(record[0]), "#") {
			continue
		}
		if col == nil {
			col = make(map[string]int, len(record))
			for i, name := range record {
				col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))] = i
			}
			if _, ok := col["ip"]; !ok {
				return nil, fmt.Errorf("netapi csv: no ip column in header")
			}
			continue
		}
		field := func(name string) string {
			if i, ok := col[name]; ok && i < len(record) {
				return strings.TrimSpace(record[i])
			}
			return ""
		}
		ip := field("ip")
		if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
			continue
		}
		topThreat := strings.ToLower(field("top_threat"))
		if topThreat == "" {
			topThreat = "attack"
		}
		var threats []string
		for _, t := range strings.Split(field("threats"), "|") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				threats = append(threats, t)
			}
		}
		asn, _ := strconv.Atoi(field("asn"))
		asName := field("as_name")
		country := strings.ToUpper(field("country"))
		firstSeen := field("first_seen")
		lastSeen := field("last_seen")
		published := lastSeen
		if published == "" {
			published = firstSeen
		}

		var where []string
		if asn > 0 {
			where = append(where, strings.TrimSpace(fmt.Sprintf("AS%d %s", asn, asName)))
		}
		if country != "" {
			where = append(where, country)
		}
		origin := ""
		if len(where) > 0 {
			origin = " (" + strings.Join(where, ", ") + ")"
		}
		summary := fmt.Sprintf("%s at %s%s seen by NetAPI honeypot sensors, first seen %s, last seen %s",
			topThreat, ip, origin, firstSeen, lastSeen)
		if len(threats) > 0 {
			summary += ", attack types: " + strings.Join(threats, ", ")
		}

		// The title names the top threat and every other attack type that
		// names a botnet family, so that IOC extraction sees all families.
		titleThreats := []string{topThreat}
		tags := []string{"netapi", "honeypot", topThreat}
		for _, t := range threats {
			if t != topThreat {
				tags = append(tags, t)
				if NetAPIThreatFamily(t) != "" {
					titleThreats = append(titleThreats, t)
				}
			}
		}

		rows = append(rows, NetAPIIPItem{
			FeedItem: FeedItem{
				Title:     fmt.Sprintf("NetAPI %s host: %s", strings.Join(titleThreats, ", "), ip),
				Link:      "https://netapi.com/lookup-ip/" + ip + "/",
				Published: published,
				Summary:   summary,
				Tags:      tags,
			},
			IPAddress: ip,
			Category:  strings.ToUpper(field("category")),
			TopThreat: topThreat,
			Threats:   threats,
			Country:   country,
			ASNumber:  asn,
			ASName:    asName,
			FirstSeen: firstSeen,
			LastSeen:  lastSeen,
		})
	}
	// ISO 8601 UTC timestamps sort as strings.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Published > rows[j].Published })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}
