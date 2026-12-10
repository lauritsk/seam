// Package report writes the results of a scan as JSON, as SARIF, or as an HTML page.
//
// The JSON output holds everything: the findings, the full graph, and the raw evidence.
// The SARIF output holds only the failures. SARIF is a standard JSON format for the results
// of analysis tools, and GitHub code scanning reads it. The HTML page is for people to read. It loads nothing from the network, so it
// can be archived or shared as a single file.
package report

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"time"

	"github.com/lauritsk/seam/internal/check"
	"github.com/lauritsk/seam/internal/graph"
)

// Scan is the complete result of one run of seam.
type Scan struct {
	Targets []string `json:"targets"`
	// StartedAt is when the scan began, in UTC.
	StartedAt time.Time `json:"started_at"`
	// Findings is sorted most urgent first, as returned by check.Run.
	Findings []check.Finding `json:"findings"`
	// Graph holds every node, edge, and piece of evidence the scan collected.
	Graph graph.Snapshot `json:"graph"`
}

// WriteJSON writes scan to w as indented JSON.
func WriteJSON(w io.Writer, scan Scan) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(scan)
}

// WriteHTML writes scan to w as a self-contained HTML page.
func WriteHTML(w io.Writer, scan Scan) error {
	return page.Execute(w, scan)
}

// Changes compares the failures of two scans by finding key. added lists the keys that fail
// in current but did not fail in baseline. removed lists the keys that failed in baseline
// but do not fail in current, either because the problem was fixed or because seam could
// not check it this time.
func Changes(baseline []check.Finding, current []check.Finding) (added, removed []string) {
	before, after := failingKeys(baseline), failingKeys(current)
	for _, finding := range current {
		if after[finding.Key] && !before[finding.Key] {
			added = append(added, finding.Key)
		}
	}
	for _, finding := range baseline {
		if before[finding.Key] && !after[finding.Key] {
			removed = append(removed, finding.Key)
		}
	}
	return added, removed
}

func failingKeys(findings []check.Finding) map[string]bool {
	keys := map[string]bool{}
	for _, finding := range findings {
		if finding.Result == check.ResultFail {
			keys[finding.Key] = true
		}
	}
	return keys
}

// Counts returns how many findings have each result.
func Counts(findings []check.Finding) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.Result]++
	}
	return counts
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{"counts": Counts}).
	Parse(pageTemplate))

//go:embed report.gohtml
var pageTemplate string
