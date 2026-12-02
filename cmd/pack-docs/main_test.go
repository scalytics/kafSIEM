package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scalytics/kafSIEM/internal/packs"
)

func TestBundledPackDocumentationMatchesGenerator(t *testing.T) {
	root := filepath.Join("..", "..")
	registry, err := packs.LoadDir(filepath.Join(root, "packs"))
	if err != nil {
		t.Fatal(err)
	}
	if len(registry.Packs) != 2 {
		t.Fatalf("expected two bundled packs, got %d", len(registry.Packs))
	}
	for _, pack := range registry.Packs {
		want, err := os.ReadFile(filepath.Join(root, "docs", "packs", pack.Name+".md"))
		if err != nil {
			t.Fatal(err)
		}
		if got := renderPack(pack); !bytes.Equal(got, want) {
			t.Errorf("%s documentation is stale; run make pack-docs", pack.Name)
		}
	}
}

func TestEmptyPackAndMarkdownEscaping(t *testing.T) {
	got := string(renderPack(packs.Pack{Name: "custom", Version: "1.0"}))
	if !strings.Contains(got, "# Custom Pack") || strings.Count(got, "_None._") != 7 {
		t.Fatalf("missing empty sections: %s", got)
	}
	if packTitle("scada") != "SCADA" || packTitle("drones") != "Drones" {
		t.Fatal("unexpected pack titles")
	}
	var out bytes.Buffer
	writeQueries(&out, []packs.QueryTemplate{{ID: "q", Title: "Query", Description: "Description", SQL: "SELECT 1", Params: []packs.QueryParam{{Name: "id", Type: "string", Required: true, Label: "Entity | ID"}}}})
	if !strings.Contains(out.String(), "Entity \\| ID") || !strings.Contains(out.String(), "SELECT 1") {
		t.Fatalf("query documentation: %s", out.String())
	}
}
