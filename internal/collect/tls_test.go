package collect

// Goal: SAN matching decides which CAA tag governs a certificate, so it must be exact. A
// completed handshake must record what the server presents, and a failed handshake must
// be recorded as an error, never as silence.
// Method: a table of certificate names against hostnames, including near misses, and
// loopback servers that present an untrusted certificate or do not speak TLS at all.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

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

// startTLSServer starts an HTTPS server on loopback that presents certificate and answers
// with handler. It returns the server's port and stops the server when the test ends.
func startTLSServer(t *testing.T, certificate tls.Certificate, handler http.Handler) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return serverPort(t, server)
}

// serverPort returns the loopback port that server listens on.
func serverPort(t *testing.T, server *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// loopbackGraph returns a graph in which name resolves to 127.0.0.1, as [DNS] would record.
func loopbackGraph(name string) *graph.Graph {
	g := graph.New()
	g.AddEdge(g.AddNode("Hostname", name), "RESOLVES_TO", g.AddNode("IP", "127.0.0.1"))
	return g
}

// scanTLS connects to name at 127.0.0.1 on port. It checks that collectTLS records one
// endpoint, with the port in its key, and returns the graph and that endpoint.
func scanTLS(t *testing.T, name string, port string) (*graph.Graph, *graph.Node) {
	t.Helper()
	g := loopbackGraph(name)
	collectTLS(g, name, port, 5*time.Second)
	host := g.AddNode("Hostname", name)
	endpoints := g.EdgesOut(host.ID, "HAS_ENDPOINT")
	if len(endpoints) != 1 {
		t.Fatalf("got %d endpoints, want 1", len(endpoints))
	}
	endpoint := g.Node(endpoints[0].To)
	if want := "127.0.0.1|" + port + "|tcp|" + name; endpoint.Key != want {
		t.Errorf("got endpoint %q, want %q", endpoint.Key, want)
	}
	return g, endpoint
}

func TestTLSRecordsWhatTheServerPresents(t *testing.T) {
	certificate := selfSignedCertificate(t, "self.example.com")
	// The server also sends a second certificate, so the chain has a link to record. It
	// did not sign the leaf, but seam records the chain as sent and checks it separately.
	second := selfSignedCertificate(t, "second.example.com")
	certificate.Certificate = append(certificate.Certificate, second.Certificate[0])
	port := startTLSServer(t, certificate, http.NotFoundHandler())
	g, endpoint := scanTLS(t, "self.example.com", port)

	want := map[string]any{
		"tls_status": "ok", "san_match": "exact",
		"chain_valid": false, // No CA signed the certificate.
	}
	for name, value := range want {
		if got := factValue(t, g, endpoint.ID, name); got != value {
			t.Errorf("%s: got %v, want %v", name, got, value)
		}
	}
	for _, name := range []string{"tls_version", "tls_cipher", "chain_error"} {
		if _, found := endpoint.Value(name); !found {
			t.Errorf("the %s fact is missing", name)
		}
	}
	presents := g.EdgesOut(endpoint.ID, "PRESENTS")
	if len(presents) != 1 {
		t.Fatalf("got %d presented certificates, want 1", len(presents))
	}
	leaf := presents[0].To
	if len(g.EdgesOut(leaf, "CHAINS_TO")) != 1 || len(g.EdgesOut(leaf, "ISSUED_BY")) != 1 {
		t.Error("the leaf is not linked to the next certificate and its issuer")
	}
}

func TestTLSRecordsAFailedHandshake(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler()) // Plain HTTP, so no TLS handshake.
	t.Cleanup(server.Close)
	g, endpoint := scanTLS(t, "plain.example.com", serverPort(t, server))

	status, _ := factValue(t, g, endpoint.ID, "tls_status").(string)
	if !strings.HasPrefix(status, "error: ") {
		t.Errorf("tls_status: got %q, want an error", status)
	}
	if len(g.EdgesOut(endpoint.ID, "PRESENTS")) != 0 {
		t.Error("a failed handshake must not record a certificate")
	}
	if _, found := endpoint.Value("chain_valid"); found {
		t.Error("a failed handshake must not record chain_valid")
	}
}
