package main

// Goal: the exit status is how cron and CI learn about problems, so it must follow the
// documented rules for --fail-on and --baseline, and bad input must fail before any
// network traffic.
// Method: a table of findings for the exit decision, invalid command lines for run, and a
// baseline file written to a temporary directory.

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lauritsk/seam/internal/check"
	"github.com/lauritsk/seam/internal/graph"
	"github.com/lauritsk/seam/internal/report"
)

// finding returns a finding with the given key, result, and severity, titled after its key.
func finding(key string, result string, severity string) check.Finding {
	return check.Finding{Key: key, Result: result, Severity: severity, Title: "title of " + key}
}

func TestHasNewFailure(t *testing.T) {
	findings := []check.Finding{
		finding("a example.com", check.ResultFail, "medium"),
		finding("b example.com", check.ResultFail, "low"),
		finding("c example.com", check.ResultUnknown, "critical"),
	}
	// Without a baseline every failure is new, which is what report.Changes returns.
	everyFailure, _ := report.Changes(nil, findings)
	tests := []struct {
		name   string
		added  []string
		failOn string
		want   bool
	}{
		{"any failure counts by default", everyFailure, "info", true},
		{"a medium failure meets --fail-on medium", everyFailure, "medium", true},
		{"nothing reaches --fail-on high", everyFailure, "high", false},
		{"only new failures count with a baseline", []string{"b example.com"}, "medium", false},
		{"no new failures", nil, "info", false},
	}
	for _, test := range tests {
		if got := hasNewFailure(findings, test.added, test.failOn); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

// Every one of these must be rejected before scanning, so none may touch the network.
// TestParseTargets and TestCheckOutputs cover bad hostnames and outputs.
func TestRunRejectsBadCommandLines(t *testing.T) {
	commandLines := map[string][]string{
		"no command":            {},
		"unknown command":       {"probe", "example.com"},
		"zero timeout":          {"scan", "--timeout", "0s", "example.com"},
		"timeout over a minute": {"scan", "--timeout", "2m", "example.com"},
		"unknown severity":      {"scan", "--fail-on", "severe", "example.com"},
		"missing checks dir":    {"scan", "--checks", "/does/not/exist", "example.com"},
		"unreadable baseline":   {"scan", "--baseline", "/", "example.com"},
	}
	for name, arguments := range commandLines {
		err := run(arguments)
		if err == nil || errors.Is(err, errChecksFailed) {
			t.Errorf("%s: got %v, want a usage error", name, err)
		}
	}
}

func TestParseFlagsReadsHostnamesFromStandardInput(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = writer.WriteString("www.example.com\n  api.example.com mail.example.com\n\nExample.ORG.\n")
	_ = writer.Close()
	stdin := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() { os.Stdin = stdin })

	_, targets, err := parseFlags([]string{"-"})
	want := []string{"www.example.com", "api.example.com", "mail.example.com", "example.org"}
	if err != nil || !slices.Equal(targets, want) {
		t.Errorf("got %q, %v, want %q", targets, err, want)
	}
}

func TestReadFindings(t *testing.T) {
	directory := t.TempDir()
	if got, err := readFindings(filepath.Join(directory, "first-run.json")); got != nil ||
		err != nil {
		t.Errorf("missing baseline: got %v, %v, want no findings and no error", got, err)
	}

	saved := report.Scan{Findings: []check.Finding{finding("a example.com", "fail", "low")}}
	path := filepath.Join(directory, "last.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.WriteJSON(file, saved); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	got, err := readFindings(path)
	if err != nil || len(got) != 1 || got[0].Key != "a example.com" {
		t.Errorf("saved baseline: got %v, %v", got, err)
	}
}

func TestSummary(t *testing.T) {
	failed := finding("a example.com", check.ResultFail, "high")
	failed.Explanation = "it is broken"
	failed.Fixes = []string{"fix it"}
	scan := report.Scan{
		Findings: []check.Finding{
			failed,
			finding("b example.com", check.ResultUnknown, "low"),
			finding("c example.com", check.ResultPass, "low"),
		},
		Graph: graph.Snapshot{Nodes: []*graph.Node{{
			ID: "Hostname:example.com", Facts: []graph.Fact{{Name: "tls_skipped"}},
		}}},
	}

	text := summary(scan, false, true, []string{"a example.com"}, []string{"z example.com"})
	for _, want := range []string{
		"FAIL high NEW title of a example.com", "it is broken", "fix: fix it",
		"UNKNOWN       title of b example.com", "NO LONGER FAILING z example.com",
		"IPv6 addresses skipped because this machine has no IPv6 route: 1",
		"Compared with the baseline: 1 new, 1 no longer failing",
		"1 failed, 1 unknown, 1 passed · 1 nodes, 0 edges",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("summary lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "PASS") {
		t.Errorf("summary lists a pass without --all:\n%s", text)
	}
	if text := summary(scan, true, false, nil, nil); !strings.Contains(text, "PASS") ||
		strings.Contains(text, "NEW") || strings.Contains(text, "baseline") {
		t.Errorf("with --all and no baseline:\n%s", text)
	}
}
