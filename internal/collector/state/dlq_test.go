package state

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/scalytics/kafSIEM/internal/collector/model"
)

func TestDLQPersistsRetryCadenceAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dead.json")
	queue := ReadDLQ(path)
	now := time.Now().UTC()
	if queue.DueForRetry("missing", now) || queue.ShouldSkip("missing", now) {
		t.Fatal("unknown source suppressed")
	}
	queue.Add(model.SourceReplacementCandidate{SourceID: "dead", FeedURL: "https://agency.test/dead"})
	queue.UpdateAttempt("dead", now.Add(-DLQRetryInterval-time.Hour))
	queue.UpdateAttempt("missing", now)
	if !queue.DueForRetry("dead", now) || queue.ShouldSkip("dead", now) {
		t.Fatal("old source did not become eligible for retry")
	}
	queue.UpdateAttempt("dead", now)
	if queue.DueForRetry("dead", now) || !queue.ShouldSkip("dead", now) {
		t.Fatal("failed retry did not reset cadence")
	}
	if err := queue.Write(path); err != nil {
		t.Fatal(err)
	}
	queue = ReadDLQ(path)
	if queue.Len() != 1 || !queue.Has("dead") {
		t.Fatal("dead source was not persisted")
	}
	queue.Remove("dead")
	if queue.Len() != 0 || queue.Has("dead") {
		t.Fatal("recovered source stays dead")
	}
}
