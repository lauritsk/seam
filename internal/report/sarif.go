package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"

	"github.com/lauritsk/seam/internal/check"
)

// sarifSeverities maps each check severity to a SARIF level and to the score that GitHub
// code scanning uses to rank security alerts. GitHub reads a score above 9.0 as critical,
// 7.0 to 8.9 as high, 4.0 to 6.9 as medium, and 0.1 to 3.9 as low.
var sarifSeverities = map[string]struct{ level, score string }{
	"critical": {"error", "9.5"},
	"high":     {"error", "7.0"},
	"medium":   {"warning", "5.0"},
	"low":      {"note", "3.0"},
	"info":     {"note", "1.0"},
}

// The types below hold the parts of a SARIF 2.1.0 document that seam writes. Their JSON
// tags carry the names the SARIF standard uses.

// sarifReport is a whole SARIF document.
type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

// sarifRun holds the results of one run of one tool.
type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

// sarifDriver names the tool and lists the rules its results refer to.
type sarifDriver struct {
	Name     string      `json:"name"`
	HomePage string      `json:"informationUri"`
	Rules    []sarifRule `json:"rules"`
}

// sarifRule describes one check.
type sarifRule struct {
	ID          string              `json:"id"`
	Title       sarifText           `json:"shortDescription"`
	Description sarifText           `json:"fullDescription"`
	Help        sarifText           `json:"help"`
	Defaults    sarifRuleDefaults   `json:"defaultConfiguration"`
	Properties  sarifRuleProperties `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRuleDefaults struct {
	Level string `json:"level"`
}

// sarifRuleProperties holds the extra rule properties that GitHub code scanning reads.
type sarifRuleProperties struct {
	Tags          []string `json:"tags"`
	SecurityScore string   `json:"security-severity"`
}

// sarifResult is one failed finding.
type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
	// Fingerprints identify the result across scans, so that a problem that keeps failing
	// stays one alert.
	Fingerprints map[string]string `json:"partialFingerprints"`
}

// sarifLocation says where a result is. File is required by GitHub code scanning, and
// Hostnames names what seam actually checked.
type sarifLocation struct {
	File      sarifFile       `json:"physicalLocation"`
	Hostnames []sarifHostname `json:"logicalLocations"`
}

type sarifFile struct {
	Path   sarifPath   `json:"artifactLocation"`
	Region sarifRegion `json:"region"`
}

type sarifPath struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifHostname struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// WriteSARIF writes the failures in scan to w as a SARIF 2.1.0 document. SARIF is a
// standard JSON format for the results of analysis tools, and GitHub code scanning reads
// it.
//
// Each check that failed becomes a rule, and each failed finding becomes a result whose
// message is the explanation followed by the fixes. Unknown and passing results are left
// out, because code scanning would show every unknown result as an alert. The text and
// JSON outputs still list them.
func WriteSARIF(w io.Writer, scan Scan) error {
	driver := sarifDriver{
		Name: "seam", HomePage: "https://github.com/lauritsk/seam", Rules: []sarifRule{},
	}
	results := []sarifResult{}
	ruleIndex := map[string]int{}
	for _, finding := range scan.Findings {
		if finding.Result != check.ResultFail {
			continue
		}
		severity := sarifSeverities[finding.Severity]
		index, seen := ruleIndex[finding.CheckID]
		if !seen {
			index = len(driver.Rules)
			ruleIndex[finding.CheckID] = index
			driver.Rules = append(driver.Rules, sarifRule{
				ID:          finding.CheckID,
				Title:       sarifText{Text: finding.Title},
				Description: sarifText{Text: finding.Title},
				Help: sarifText{Text: finding.Title + ". Each result explains the problem " +
					"for its hostnames and lists the steps that fix it."},
				Defaults: sarifRuleDefaults{Level: severity.level},
				Properties: sarifRuleProperties{
					Tags: []string{"security"}, SecurityScore: severity.score,
				},
			})
		}

		message := finding.Explanation
		if message == "" {
			message = finding.Title // Code scanning rejects an empty message.
		}
		for _, fix := range finding.Fixes {
			message += "\nFix: " + fix
		}
		var names []string
		for _, nodeID := range finding.Bindings {
			if name, isHostname := strings.CutPrefix(nodeID, "Hostname:"); isHostname {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		hostnames := []sarifHostname{}
		for _, name := range slices.Compact(names) {
			hostnames = append(hostnames, sarifHostname{
				Name: name, FullyQualifiedName: name, Kind: "resource",
			})
		}
		// GitHub reads only the primaryLocationLineHash fingerprint. Deriving it from the
		// finding key keeps each alert the same across scans.
		keyHash := sha256.Sum256([]byte(finding.Key))
		results = append(results, sarifResult{
			RuleID:    finding.CheckID,
			RuleIndex: index,
			Level:     severity.level,
			Message:   sarifText{Text: message},
			// Hostnames are not files, but code scanning needs a file on every result. So
			// each result points to the same placeholder file, which never changes.
			Locations: []sarifLocation{{
				File: sarifFile{
					Path:   sarifPath{URI: "seam"},
					Region: sarifRegion{StartLine: 1},
				},
				Hostnames: hostnames,
			}},
			Fingerprints: map[string]string{
				"primaryLocationLineHash": hex.EncodeToString(keyHash[:8]) + ":1",
			},
		})
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sarifReport{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	})
}
