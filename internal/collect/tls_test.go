package collect

// Goal: SAN matching decides which CAA tag governs a certificate, so it must be exact.
// Method: table of certificate names against hostnames, including near misses.

import (
	"crypto/x509"
	"testing"
)

func TestSANMatch(t *testing.T) {
	certificate := &x509.Certificate{DNSNames: []string{"Example.com", "*.example.com"}}
	tests := map[string]string{
		"example.com":       "exact",
		"www.example.com":   "wildcard",
		"a.www.example.com": "none", // A wildcard covers exactly one label.
		"example.org":       "none",
		"badexample.com":    "none",
	}
	for hostname, want := range tests {
		if got := sanMatch(certificate, hostname); got != want {
			t.Errorf("%s: got %s, want %s", hostname, got, want)
		}
	}
}
