package main

// Goal: only plain, registrable hostnames reach the collectors, because the command line is
// where untrusted input enters seam.
// Method: a table of arguments, including shapes that loose DNS name checks accept.

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/lauritsk/seam/internal/graph"
)

func TestParseTargets(t *testing.T) {
	valid := map[string]string{
		"Example.COM.":          "example.com",
		"www.example.co.uk":     "www.example.co.uk",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
	}
	for argument, want := range valid {
		targets, err := parseTargets([]string{argument})
		if err != nil || targets[0] != want {
			t.Errorf("%q: got %v, %v, want %q", argument, targets, err, want)
		}
	}
	invalid := []string{
		"example.com other.com", "192.0.2.1", "2001:db8::1", "co.uk", "localhost",
		"_dmarc.example.com", "-bad.example.com", "a..example.com", "example.com/path",
	}
	for _, argument := range invalid {
		if _, err := parseTargets([]string{argument}); err == nil {
			t.Errorf("%q: expected an error", argument)
		}
	}
}

// Goal: bad --output values fail before the scan, not after it has run.
// Method: valid and invalid combinations of --output values.
func TestCheckOutputs(t *testing.T) {
	valid := [][]string{
		{"text"}, {"json"}, {"sarif"},
		{"text", "json=a.json", "sarif=a.sarif", "html=a.html"},
	}
	for _, outputs := range valid {
		if err := checkOutputs(outputs); err != nil {
			t.Errorf("%q: %v", outputs, err)
		}
	}
	invalid := [][]string{{"xml"}, {"text", "json"}}
	for _, outputs := range invalid {
		if err := checkOutputs(outputs); err == nil {
			t.Errorf("%q: expected an error", outputs)
		}
	}
}

// Goal: names from Certificate Transparency logs come from a third party, so only valid
// hostnames under the target's domain may become scan targets.
// Method: a list of the kinds of names that crt.sh returns.
func TestHostnamesUnder(t *testing.T) {
	names := []string{
		"*.example.com", "WWW.Example.com.", "mail.example.com", "user@example.com",
		"m.testexample.com", "example.org", "AS207960 Test Intermediate - example.com",
		"*.*.example.com",
	}
	got := hostnamesUnder("example.com", names)
	want := []string{"example.com", "www.example.com", "mail.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Goal: a resolver given without a port must still be reachable on port 53.
// Method: parse --resolver values with and without a port.
func TestParseFlags(t *testing.T) {
	resolvers := map[string]string{
		"1.1.1.1":         "1.1.1.1:53",
		"9.9.9.9:5353":    "9.9.9.9:5353",
		"2606:4700::1111": "[2606:4700::1111]:53",
	}
	for given, want := range resolvers {
		chosen, _, err := parseFlags([]string{"--resolver", given, "example.com"})
		if err != nil || chosen.resolver != want {
			t.Errorf("--resolver %s: got %q, %v, want %q", given, chosen.resolver, err, want)
		}
	}
}

// Goal: --ct must keep the hostnames given on the command line first, scan each discovered
// name once, search each registrable domain once, and never pass the target limit.
// Method: a fake Certificate Transparency lookup that returns far more names than fit,
// with repeats and names that are already targets.
func TestDiscoverTargets(t *testing.T) {
	var searched []string
	lookup := func(_ *graph.Graph, domain string, _ time.Duration) ([]string, error) {
		searched = append(searched, domain)
		names := []string{"www." + domain, "api." + domain, "API." + domain + "."}
		for index := range 2 * maxTargets {
			names = append(names, fmt.Sprintf("host-%03d.%s", index, domain))
		}
		return names, nil
	}
	given := []string{"www.example.com", "api.example.com", "example.org"}

	got := discoverTargets(graph.New(), slices.Clone(given), time.Second, lookup)

	if want := []string{"example.com", "example.org"}; !slices.Equal(searched, want) {
		t.Errorf("searched %q, want %q", searched, want)
	}
	if len(got) != maxTargets {
		t.Errorf("got %d targets, want the limit of %d", len(got), maxTargets)
	}
	if !slices.Equal(got[:len(given)], given) {
		t.Errorf("got %q first, want the given targets %q", got[:len(given)], given)
	}
	seen := map[string]bool{}
	for _, name := range got {
		if seen[name] {
			t.Errorf("%s is a target twice", name)
		}
		seen[name] = true
	}
	if found := got[len(given):]; !slices.IsSorted(found) {
		t.Errorf("the discovered names are not sorted: %q", found)
	}
}
