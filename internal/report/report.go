// Package report writes the results of a scan as JSON or as an HTML page.
//
// The JSON output holds everything: the findings, the full graph, and the raw evidence.
// The HTML page is for people to read. It loads nothing from the network, so it can be
// archived or shared as a single file.
package report

import (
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

const pageTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>seam report: {{range $i, $t := .Targets}}{{if $i}}, {{end}}{{$t}}{{end}}</title>
<style>
  :root { color-scheme: light dark; --muted: #6b7280; --line: #d1d5db; }
  body { font: 15px/1.5 system-ui, sans-serif; max-width: 960px; margin: 2rem auto;
         padding: 0 1rem; }
  h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
  .meta, .muted { color: var(--muted); }
  .finding { border: 1px solid var(--line); border-radius: 8px; padding: 0.75rem 1rem;
             margin: 0.75rem 0; }
  .badge { display: inline-block; padding: 0 0.5rem; border-radius: 4px;
           font-size: 0.8rem; font-weight: 600; text-transform: uppercase; }
  .fail { background: #fee2e2; color: #991b1b; }
  .unknown { background: #fef3c7; color: #92400e; }
  .pass { background: #dcfce7; color: #166534; }
  table { border-collapse: collapse; width: 100%; font-size: 0.85rem; }
  td, th { border-bottom: 1px solid var(--line); padding: 0.25rem 0.5rem;
           text-align: left; vertical-align: top; }
  code { font-size: 0.85em; word-break: break-all; }
</style>
</head>
<body>
<h1>seam report</h1>
<p class="meta">Targets: {{range $i, $t := .Targets}}{{if $i}}, {{end}}{{$t}}{{end}}
 · started {{.StartedAt.Format "2006-01-02 15:04:05 MST"}}</p>
{{with counts .Findings}}<p>{{index . "fail"}} failed · {{index . "unknown"}} unknown ·
 {{index . "pass"}} passed</p>{{end}}

<h2>Findings</h2>
{{range .Findings}}{{if ne .Result "pass"}}
<div class="finding">
  <span class="badge {{.Result}}">{{.Result}}</span>
  {{if eq .Result "fail"}}<span class="badge">{{.Severity}}</span>{{end}}
  <strong>{{.Title}}</strong>
  <div class="muted"><code>{{.CheckID}}</code> v{{.CheckVersion}}
    {{if gt .Instances 1}} · {{.Instances}} matches{{end}}</div>
  {{if .Explanation}}<p>{{.Explanation}}</p>{{end}}
  {{if .Fixes}}<p><strong>Fix</strong></p><ul>{{range .Fixes}}<li>{{.}}</li>{{end}}</ul>{{end}}
  <details><summary class="muted">Evidence nodes</summary><ul>
    {{range $var, $id := .Bindings}}<li>{{$var}}: <code>{{$id}}</code></li>{{end}}
  </ul></details>
</div>
{{end}}{{end}}
{{with counts .Findings}}{{if not (or (index . "fail") (index . "unknown"))}}
<p class="muted">No problems found.</p>{{end}}
<details><summary class="muted">Passed checks ({{index . "pass"}})</summary><ul>
  {{range $.Findings}}{{if eq .Result "pass"}}<li><code>{{.Key}}</code></li>{{end}}{{end}}
</ul></details>{{end}}

<h2>Graph</h2>
<table>
<tr><th>Node</th><th>Facts</th></tr>
{{range .Graph.Nodes}}<tr><td><code>{{.ID}}</code></td><td>
  {{range .Facts}}<div><strong>{{.Name}}</strong> = {{.Value}}
    <span class="muted">({{.Kind}}, {{.Source}}{{if .Evidence}},
    evidence {{slice .Evidence 0 12}}{{end}})</span></div>{{end}}
</td></tr>{{end}}
</table>
<h3>Edges</h3>
<table>
{{range .Graph.Edges}}<tr><td><code>{{.From}}</code></td><td>{{.Type}}</td>
<td><code>{{.To}}</code></td></tr>{{end}}
</table>
</body>
</html>
`
