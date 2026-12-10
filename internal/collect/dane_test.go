package collect

// Goal: a mail server's TLSA records decide whether senders that support DANE deliver mail
// to it, so seam must record them, count the ones mail senders use as RFC 7672 describes,
// and record a failed lookup as an error, never as silence.
// Method: an in-process resolver answers TLSA questions from a table, and each test
// inspects the facts that the lookup records.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
