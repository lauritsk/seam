package report

// Goal: a scheduled scan alerts only on failures that are new since the baseline.
// Method: compare two small finding lists that cover each kind of change.

import (
	"slices"
	"testing"

	"github.com/lauritsk/seam/internal/check"
)

func TestChanges(t *testing.T) {
	baseline := []check.Finding{
		{Key: "still-failing", Result: check.ResultFail},
		{Key: "fixed", Result: check.ResultFail},
		{Key: "now-unknown", Result: check.ResultFail},
		{Key: "newly-failing", Result: check.ResultPass},
	}
	current := []check.Finding{
		{Key: "still-failing", Result: check.ResultFail},
		{Key: "fixed", Result: check.ResultPass},
		{Key: "now-unknown", Result: check.ResultUnknown},
		{Key: "newly-failing", Result: check.ResultFail},
		{Key: "new-check", Result: check.ResultFail},
	}
	added, removed := Changes(baseline, current)
	if want := []string{"newly-failing", "new-check"}; !slices.Equal(added, want) {
		t.Errorf("added: got %v, want %v", added, want)
	}
	if want := []string{"fixed", "now-unknown"}; !slices.Equal(removed, want) {
		t.Errorf("removed: got %v, want %v", removed, want)
	}
}
