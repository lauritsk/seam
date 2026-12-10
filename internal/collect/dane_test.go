package collect

// Goal: a mail server's TLSA records decide whether senders that support DANE deliver mail
// to it, so seam must record them, count the ones mail senders use as RFC 7672 describes,
// match them against the certificates the server presents, and record a failed lookup as
// an error, never as silence.
// Method: an in-process resolver answers TLSA questions from a table, and a loopback SMTP
// server presents the certificate that the records must match.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lauritsk/seam/internal/graph"
)

func tlsaRecord(usage, selector, matching uint8, data []byte) *dns.TLSA {
	return &dns.TLSA{
		Usage: usage, Selector: selector, MatchingType: matching,
		Certificate: hex.EncodeToString(data),
	}
}

func sha256Of(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// RFC 7672 tells mail senders to ignore PKIX-TA(0) and PKIX-EE(1) records, and RFC 6698
// defines no other selectors or matching types.
func TestUsableTLSA(t *testing.T) {
	hash := sha256Of([]byte("key"))
	tests := []struct {
		name   string
		record *dns.TLSA
		want   bool
	}{
		{"DANE-EE", tlsaRecord(3, 1, 1, hash), true},
		{"DANE-TA", tlsaRecord(2, 0, 2, hash), true},
		{"PKIX-TA", tlsaRecord(0, 1, 1, hash), false},
		{"PKIX-EE", tlsaRecord(1, 1, 1, hash), false},
		{"unknown selector", tlsaRecord(3, 2, 1, hash), false},
		{"unknown matching type", tlsaRecord(3, 1, 3, hash), false},
	}
	for _, test := range tests {
		if got := usableTLSA(test.record); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

// lookupTLSA looks up the TLSA records of the mail server name from a fake resolver that
// serves z. It returns the graph, the mail server, and the usable records.
func lookupTLSA(t *testing.T, z zone, name string) (*graph.Graph, *graph.Node, []*dns.TLSA) {
	t.Helper()
	client := &DNSClient{Server: startResolver(t, z), Timeout: 2 * time.Second}
	g := graph.New()
	server := g.AddNode("Hostname", name)
	return g, server, collectTLSA(g, client, server)
}

func TestTLSALookup(t *testing.T) {
	owner := "_25._tcp.dane.example.com."
	hash := hex.EncodeToString(sha256Of([]byte("key")))
	records := []string{
		fmt.Sprintf("%s 60 IN TLSA 3 1 1 %s", owner, hash),
		fmt.Sprintf("%s 60 IN TLSA 1 1 1 %s", owner, hash),
	}
	z := zone{owner + " TLSA": {records: records, authenticated: true}}
	g, server, usable := lookupTLSA(t, z, "dane.example.com")

	if len(usable) != 1 || usable[0].Usage != 3 {
		t.Errorf("usable records: got %v, want the usage 3 record", usable)
	}
	if got := edgeTargets(g, server.ID, "HAS_DANE_POLICY"); len(got) != 1 {
		t.Errorf("got policies %v, want one", got)
	}
	policy := "Policy:dane|dane.example.com"
	want := map[string]any{
		"lookup_status": "ok", "usable_record_count": 1, "dnssec_authenticated": true,
	}
	for name, value := range want {
		if got := factValue(t, g, policy, name); got != value {
			t.Errorf("%s: got %v, want %v", name, got, value)
		}
	}
	if got := factValue(t, g, policy, "records").([]any); len(got) != 2 {
		t.Errorf("records: got %v, want both records", got)
	}
}

// A server without TLSA records does not use DANE, so it gets no Policy node, but the
// lookup itself is still recorded.
func TestTLSALookupWithoutRecords(t *testing.T) {
	g, server, usable := lookupTLSA(t, zone{}, "plain.example.com")

	if got := factValue(t, g, server.ID, "tlsa_status"); got != "NOERROR" {
		t.Errorf("tlsa_status: got %v, want NOERROR", got)
	}
	if got := edgeTargets(g, server.ID, "HAS_DANE_POLICY"); len(got) != 0 {
		t.Errorf("got policies %v, want none", got)
	}
	if len(usable) != 0 {
		t.Errorf("usable records: got %v, want none", usable)
	}
}

// Resolvers answer SERVFAIL when DNSSEC validation fails. The server may use DANE, so it
// gets a Policy node that records the error.
func TestTLSALookupFails(t *testing.T) {
	z := zone{"_25._tcp.broken.example.com. TLSA": {rcode: dns.RcodeServerFailure}}
	g, server, _ := lookupTLSA(t, z, "broken.example.com")

	status, _ := factValue(t, g, "Policy:dane|broken.example.com", "lookup_status").(string)
	if !strings.HasPrefix(status, "error: ") || !strings.Contains(status, "SERVFAIL") {
		t.Errorf("lookup_status: got %q, want a SERVFAIL error", status)
	}
	if got := factValue(t, g, server.ID, "tlsa_status"); got != status {
		t.Errorf("tlsa_status: got %v, want %q", got, status)
	}
	if _, found := g.Node("Policy:dane|broken.example.com").Value("records"); found {
		t.Error("a failed lookup must record no records")
	}
}

// certificateChain returns a leaf certificate for name and the CA certificate that signed
// it, leaf first.
func certificateChain(t *testing.T, name string) []*x509.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey,
		caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		DNSNames:  []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey,
		caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return []*x509.Certificate{leaf, ca}
}

// Goal: matching follows RFC 6698 and RFC 7671 for each usage, selector, and matching
// type that mail senders use.
// Method: records built from a generated chain, matched against that chain.
func TestDANEMatch(t *testing.T) {
	chain := certificateChain(t, "mx.example.com")
	leaf, ca := chain[0], chain[1]
	leafSHA512 := sha512.Sum512(leaf.Raw)
	tests := []struct {
		name   string
		record *dns.TLSA
		want   bool
	}{
		{"DANE-EE key hash", tlsaRecord(3, 1, 1, sha256Of(leaf.RawSubjectPublicKeyInfo)), true},
		{"DANE-EE full certificate", tlsaRecord(3, 0, 0, leaf.Raw), true},
		{"DANE-EE SHA-512", tlsaRecord(3, 0, 2, leafSHA512[:]), true},
		{"DANE-TA on the CA", tlsaRecord(2, 0, 1, sha256Of(ca.Raw)), true},
		{"DANE-TA key on the CA", tlsaRecord(2, 1, 1, sha256Of(ca.RawSubjectPublicKeyInfo)), true},
		{"DANE-EE must match the leaf", tlsaRecord(3, 1, 1,
			sha256Of(ca.RawSubjectPublicKeyInfo)), false},
		{"DANE-EE for another key", tlsaRecord(3, 1, 1, sha256Of([]byte("other"))), false},
		{"hash of the wrong selector", tlsaRecord(3, 0, 1,
			sha256Of(leaf.RawSubjectPublicKeyInfo)), false},
	}
	for _, test := range tests {
		if got := daneMatch([]*dns.TLSA{test.record}, chain); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

// scanDANE serves z from a fake resolver and certificate from a fake SMTP server, then looks
// up the TLSA records of the mail server name and connects to it as the only mail server
// of example.com. It returns the graph and the server's endpoint.
func scanDANE(
	t *testing.T, certificate tls.Certificate, z zone, name string,
) (*graph.Graph, *graph.Node) {
	t.Helper()
	port := startSMTPServer(t, &certificate)
	g, server, usable := lookupTLSA(t, z, name)
	host := g.AddNode("Hostname", "example.com")
	g.AddEdge(host, "MX", server)
	g.AddEdge(server, "RESOLVES_TO", g.AddNode("IP", "127.0.0.1"))
	collectMailServers(g, host, port, 5*time.Second, map[string][]*dns.TLSA{name: usable})
	endpoints := g.EdgesOut(server.ID, "HAS_MAIL_ENDPOINT")
	if len(endpoints) != 1 {
		t.Fatalf("got %d endpoints, want 1", len(endpoints))
	}
	return g, g.Node(endpoints[0].To)
}

// keyRecord returns a "3 1 1" TLSA record at owner, in zone file format, for the public key
// of certificate.
func keyRecord(t *testing.T, owner string, certificate tls.Certificate) string {
	t.Helper()
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s 60 IN TLSA 3 1 1 %s", owner,
		hex.EncodeToString(sha256Of(parsed.RawSubjectPublicKeyInfo)))
}

func TestMailServerDANEMatches(t *testing.T) {
	certificate := selfSignedCertificate(t, "dane.example.com")
	owner := "_25._tcp.dane.example.com."
	z := zone{owner + " TLSA": {records: []string{keyRecord(t, owner, certificate)}}}
	g, endpoint := scanDANE(t, certificate, z, "dane.example.com")

	if got := factValue(t, g, endpoint.ID, "dane_match"); got != true {
		t.Errorf("dane_match: got %v, want true", got)
	}
}

// The record is for another certificate's key, as after a certificate renewal that
// changed the key without updating DNS.
func TestMailServerDANEMismatch(t *testing.T) {
	owner := "_25._tcp.stale.example.com."
	old := selfSignedCertificate(t, "stale.example.com")
	z := zone{owner + " TLSA": {records: []string{keyRecord(t, owner, old)}}}
	current := selfSignedCertificate(t, "stale.example.com")
	g, endpoint := scanDANE(t, current, z, "stale.example.com")

	if got := factValue(t, g, endpoint.ID, "dane_match"); got != false {
		t.Errorf("dane_match: got %v, want false", got)
	}
}
