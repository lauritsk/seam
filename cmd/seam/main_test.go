package main

// Goal: only plain, registrable hostnames reach the collectors, because the command line is
// where untrusted input enters seam.
// Method: a table of arguments, including shapes that loose DNS name checks accept.

import (
	"slices"
	"testing"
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
