package main

// Goal: only plain, registrable hostnames reach the collectors, because the command line is
// where untrusted input enters seam.
// Method: a table of arguments, including shapes that loose DNS name checks accept.

import "testing"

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
	valid := [][]string{{"text"}, {"json"}, {"text", "json=a.json", "html=a.html"}}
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
