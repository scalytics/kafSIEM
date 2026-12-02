package sourcedb

import (
	"path/filepath"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/model"
)

func TestUnavailableDatabaseReturnsErrorsWithoutLosingFailures(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	operations := map[string]func() error{
		"import":         func() error { return db.ImportRegistry(t.Context(), "missing.json") },
		"replace":        func() error { return db.ReplaceRegistry(t.Context(), "missing.json") },
		"merge":          func() error { return db.MergeRegistry(t.Context(), "missing.json") },
		"upsert sources": func() error { return db.UpsertRegistrySources(t.Context(), nil) },
		"active sources": func() error { _, err := db.LoadActiveSources(t.Context()); return err },
		"load alerts":    func() error { _, err := db.LoadAlerts(t.Context()); return err },
		"save alerts":    func() error { return db.SaveAlerts(t.Context(), []model.Alert{{AlertID: "a"}}) },
		"save staged":    func() error { return db.SaveStagedAlerts(t.Context(), "cyber", nil) },
		"load staged":    func() error { _, _, err := db.LoadStagedAlerts(t.Context(), nil); return err },
		"candidates": func() error {
			return db.UpsertSourceCandidates(t.Context(), []CandidateInput{{DiscoveredURL: "https://agency.test"}})
		},
		"source run":    func() error { return db.RecordSourceRun(t.Context(), SourceRunInput{SourceID: "source", Status: "ok"}) },
		"watermark":     func() error { _, _, err := db.GetSourceWatermark(t.Context(), "source"); return err },
		"watermarks":    func() error { _, err := db.GetAllWatermarks(t.Context()); return err },
		"sync state":    func() error { _, _, err := db.GetRegistrySyncState(t.Context(), "seed"); return err },
		"save sync":     func() error { return db.UpsertRegistrySyncState(t.Context(), RegistrySyncState{SyncKey: "seed"}) },
		"count":         func() error { _, err := db.CountSources(t.Context()); return err },
		"corpus scores": func() error { _, err := db.CorpusScores(t.Context()); return err },
		"search":        func() error { _, err := db.SearchAlerts(t.Context(), "malware", "", "", "", 10); return err },
		"deactivate":    func() error { return db.DeactivateSources(t.Context(), map[string]string{"source": "retired"}) },
		"feedback": func() error {
			return db.SaveNoiseFeedback(t.Context(), NoiseFeedbackInput{AlertID: "a", SourceID: "source", Verdict: "confirm"})
		},
		"feedback stats":     func() error { _, err := db.NoiseFeedbackStats(t.Context()); return err },
		"feedback precision": func() error { _, err := db.NoiseFeedbackPrecisionBySource(t.Context()); return err },
		"export":             func() error { return db.ExportRegistry(t.Context(), filepath.Join(t.TempDir(), "export.json")) },
		"incidents":          func() error { return db.SaveOSINTIncidents(t.Context(), nil) },
		"list incidents":     func() error { _, err := db.ListOSINTIncidents(t.Context(), 10); return err },
		"get incident":       func() error { _, _, err := db.GetOSINTIncident(t.Context(), "a"); return err },
	}
	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			if err := operation(); err == nil {
				t.Fatal("database failure was swallowed")
			}
		})
	}
}
