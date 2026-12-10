package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/lauritsk/seam/internal/check"
)

// Goal: GitHub code scanning accepts seam's SARIF and shows one stable alert per failure,
// and unknown results never become alerts.
// Method: write one failing and one unknown finding, decode the output as plain JSON, and
// compare it with the expected document.
func TestWriteSARIF(t *testing.T) {
	scan := Scan{Findings: []check.Finding{
		{
			CheckID: "dns-cname-target-missing", Title: "Alias of a missing name",
			Severity: "high", Result: check.ResultFail,
			Key: "dns-cname-target-missing Hostname:www.example.com Hostname:gone.example.net",
			Bindings: map[string]string{
				"h": "Hostname:www.example.com", "target": "Hostname:gone.example.net",
			},
			Explanation: "www.example.com points to gone.example.net.",
			Fixes:       []string{"Remove the CNAME record.", "Claim the name again."},
		},
		{
			CheckID: "tls-legacy-version", Title: "Server offers only old TLS",
			Severity: "medium", Result: check.ResultUnknown,
			Key:         "tls-legacy-version Endpoint:192.0.2.1:443",
			Bindings:    map[string]string{"ep": "Endpoint:192.0.2.1:443"},
			Explanation: "Not evaluated: the handshake failed.",
		},
	}}
	var out bytes.Buffer
	if err := WriteSARIF(&out, scan); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(wantSARIF), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), wantSARIF)
	}
}

const wantSARIF = `{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {
      "name": "seam",
      "informationUri": "https://github.com/lauritsk/seam",
      "rules": [
        {
          "id": "dns-cname-target-missing",
          "shortDescription": {"text": "Alias of a missing name"},
          "fullDescription": {"text": "Alias of a missing name"},
          "help": {"text": "Alias of a missing name. Each result explains the problem for its hostnames and lists the steps that fix it."},
          "defaultConfiguration": {"level": "error"},
          "properties": {"tags": ["security"], "security-severity": "7.0"}
        }
      ]
    }},
    "results": [{
      "ruleId": "dns-cname-target-missing",
      "ruleIndex": 0,
      "level": "error",
      "message": {"text": "www.example.com points to gone.example.net.\nFix: Remove the CNAME record.\nFix: Claim the name again."},
      "locations": [{
        "physicalLocation": {
          "artifactLocation": {"uri": "seam"},
          "region": {"startLine": 1}
        },
        "logicalLocations": [
          {"name": "gone.example.net", "fullyQualifiedName": "gone.example.net", "kind": "resource"},
          {"name": "www.example.com", "fullyQualifiedName": "www.example.com", "kind": "resource"}
        ]
      }],
      "partialFingerprints": {"primaryLocationLineHash": "1d763773d2321220:1"}
    }]
  }]
}`
