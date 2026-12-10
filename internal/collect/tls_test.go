package collect

// Goal: SAN matching decides which CAA tag governs a certificate, so it must be exact.
// Method: table of certificate names against hostnames, including near misses.

import (
	"crypto/x509"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/lauritsk/seam/internal/graph"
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

func TestCANodeUsesCCADB(t *testing.T) {
	// The Subject Key Identifier of HARICA's "GEANT TLS RSA 1" intermediate.
	keyID, err := base64.StdEncoding.DecodeString("hgFyP4ypcOIxBlMWzgFfW3nIPDs=")
	if err != nil {
		t.Fatal(err)
	}
	node := caNode(graph.New(), &x509.Certificate{AuthorityKeyId: keyID})
	identifiers, _ := node.Value("caa_identifiers")
	if node.Key != "harica" || !slices.Contains(identifiers.([]any), any("harica.gr")) {
		t.Errorf("got CA %q with identifiers %v", node.Key, identifiers)
	}
}
