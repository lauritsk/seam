package collect

// Goal: DNS answers become the facts that checks read, so each kind of answer, including
// failures, must turn into the right nodes, edges, and facts.
// Method: an in-process resolver on loopback answers from a table, and each test inspects
// the graph that DNS builds from those answers.

import (
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lauritsk/seam/internal/graph"
)

// zone maps "name type" (such as "www.example.com. A") to the answer the fake resolver
// gives. A missing entry is answered with NOERROR and no records.
type zone map[string]answer

// answer is how the fake resolver responds to one question.
type answer struct {
	// rcode is the response code, such as dns.RcodeNameError. The zero value means success.
	rcode int
	// records holds the answer records in zone file format, such as
	// "example.com. 60 IN A 192.0.2.1".
	records []string
	// truncateUDP marks the answer as truncated over UDP and leaves the records out, so the
	// client has to ask again over TCP to get them.
	truncateUDP bool
	// authenticated sets the Authenticated Data (AD) flag, as a validating resolver does
	// when the records passed DNSSEC validation.
	authenticated bool
}

// startResolver serves z on a loopback UDP and TCP port and returns its address.
func startResolver(t *testing.T, z zone) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := packetConn.LocalAddr().String()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		question := request.Question[0]
		entry := z[question.Name+" "+dns.TypeToString[question.Qtype]]
		response := new(dns.Msg)
		response.SetRcode(request, entry.rcode)
		response.AuthenticatedData = entry.authenticated
		_, overUDP := w.RemoteAddr().(*net.UDPAddr)
		if entry.truncateUDP && overUDP {
			response.Truncated = true
		} else {
			for _, text := range entry.records {
				record, err := dns.NewRR(text)
				if err != nil {
					t.Errorf("bad record %q: %v", text, err)
					return
				}
				response.Answer = append(response.Answer, record)
			}
		}
		_ = w.WriteMsg(response)
	})
	udp := &dns.Server{PacketConn: packetConn, Handler: handler}
	tcp := &dns.Server{Listener: listener, Handler: handler}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return address
}

// scanDNS runs DNS for hostname against a fake resolver that serves z, and returns the
// graph it builds.
func scanDNS(t *testing.T, z zone, hostname string) *graph.Graph {
	t.Helper()
	g := graph.New()
	DNS(g, &DNSClient{Server: startResolver(t, z), Timeout: 2 * time.Second}, hostname)
	return g
}

// edgeTargets returns the sorted keys of the nodes that edges of edgeType lead to from the
// node with the given ID.
func edgeTargets(g *graph.Graph, nodeID string, edgeType string) []string {
	var keys []string
	for _, edge := range g.EdgesOut(nodeID, edgeType) {
		keys = append(keys, g.Node(edge.To).Key)
	}
	slices.Sort(keys)
	return keys
}

// factValue returns the newest value of the named fact on the node with the given ID, and
// fails the test if the node has no such fact.
func factValue(t *testing.T, g *graph.Graph, nodeID string, fact string) any {
	t.Helper()
	got, present := g.Node(nodeID).Value(fact)
	if !present {
		t.Fatalf("%s has no %s fact", nodeID, fact)
	}
	return got
}

func TestDNSRecordsAddresses(t *testing.T) {
	g := scanDNS(t, zone{
		"example.com. A":    {records: []string{"example.com. 60 IN A 192.0.2.1"}},
		"example.com. AAAA": {records: []string{"example.com. 60 IN AAAA 2001:db8::1"}},
	}, "example.com")

	got := edgeTargets(g, "Hostname:example.com", "RESOLVES_TO")
	if want := []string{"192.0.2.1", "2001:db8::1"}; !slices.Equal(got, want) {
		t.Errorf("addresses: got %v, want %v", got, want)
	}
	for _, fact := range []string{"dns_a_status", "dns_aaaa_status"} {
		if got := factValue(t, g, "Hostname:example.com", fact); got != "NOERROR" {
			t.Errorf("%s: got %v", fact, got)
		}
	}
}

// The resolver answers a CNAME chain in one response, and its response code describes only
// the last name. Every earlier name owns a record in the answer, so it exists.
func TestDNSCNAMEChainToMissingName(t *testing.T) {
	chain := []string{
		"www.example.com. 60 IN CNAME a.example.net.",
		"a.example.net. 60 IN CNAME gone.example.org.",
	}
	g := scanDNS(t, zone{
		"www.example.com. A":    {rcode: dns.RcodeNameError, records: chain},
		"www.example.com. AAAA": {rcode: dns.RcodeNameError, records: chain},
	}, "www.example.com")

	if got := edgeTargets(g, "Hostname:www.example.com", "ALIAS_OF"); !slices.Equal(got,
		[]string{"a.example.net"}) {
		t.Errorf("first alias: got %v", got)
	}
	if got := edgeTargets(g, "Hostname:a.example.net", "ALIAS_OF"); !slices.Equal(got,
		[]string{"gone.example.org"}) {
		t.Errorf("second alias: got %v", got)
	}
	if got := factValue(t, g, "Hostname:a.example.net", "name_exists"); got != true {
		t.Errorf("a.example.net exists: got %v, want true", got)
	}
	if got := factValue(t, g, "Hostname:gone.example.org", "name_exists"); got != false {
		t.Errorf("gone.example.org exists: got %v, want false", got)
	}
	if got := factValue(t, g, "Hostname:www.example.com", "dns_a_status"); got != "NXDOMAIN" {
		t.Errorf("dns_a_status: got %v", got)
	}
}

func TestDNSCNAMEChainToAddress(t *testing.T) {
	chain := []string{
		"www.example.com. 60 IN CNAME cdn.example.net.",
		"cdn.example.net. 60 IN A 192.0.2.7",
	}
	g := scanDNS(t, zone{"www.example.com. A": {records: chain}}, "www.example.com")

	if got := factValue(t, g, "Hostname:cdn.example.net", "name_exists"); got != true {
		t.Errorf("cdn.example.net exists: got %v, want true", got)
	}
}

// A server failure (SERVFAIL) says nothing about whether the target exists. No name_exists
// fact may be recorded, so a check that needs one reports unknown.
func TestDNSServerFailureRecordsNoExistence(t *testing.T) {
	chain := []string{"www.example.com. 60 IN CNAME a.example.net."}
	g := scanDNS(t, zone{
		"www.example.com. A": {rcode: dns.RcodeServerFailure, records: chain},
	}, "www.example.com")

	if got := factValue(t, g, "Hostname:www.example.com", "dns_a_status"); got != "SERVFAIL" {
		t.Errorf("dns_a_status: got %v", got)
	}
	if _, present := g.Node("Hostname:a.example.net").Value("name_exists"); present {
		t.Error("name_exists recorded after SERVFAIL")
	}
}

func TestDNSRetriesTruncatedAnswersOverTCP(t *testing.T) {
	g := scanDNS(t, zone{
		"example.com. A": {truncateUDP: true, records: []string{"example.com. 60 IN A 192.0.2.9"}},
	}, "example.com")

	if got := edgeTargets(g, "Hostname:example.com", "RESOLVES_TO"); !slices.Equal(got,
		[]string{"192.0.2.9"}) {
		t.Errorf("addresses: got %v", got)
	}
}

// A resolver that never answers must leave an error fact, not silence, so that checks say
// why they could not decide.
func TestDNSRecordsTimeouts(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packetConn.Close() })
	g := graph.New()
	client := &DNSClient{Server: packetConn.LocalAddr().String(), Timeout: 50 * time.Millisecond}
	DNS(g, client, "example.com")

	for _, fact := range []string{"dns_a_status", "dns_aaaa_status", "caa_status"} {
		got, _ := factValue(t, g, "Hostname:example.com", fact).(string)
		if !strings.HasPrefix(got, "error: ") {
			t.Errorf("%s: got %q, want an error", fact, got)
		}
	}
	if _, present := g.Node("Hostname:example.com").Value("caa_records"); present {
		t.Error("caa_records recorded without an answer")
	}
}

// CAA lookups climb from the hostname to its registrable domain and stop before the public
// suffix, recording the records found at each level, including none.
func TestDNSWalksCAAUpToTheRegistrableDomain(t *testing.T) {
	g := scanDNS(t, zone{
		"a.b.example.co.uk. CAA": {rcode: dns.RcodeNameError},
		"example.co.uk. CAA": {records: []string{
			`example.co.uk. 60 IN CAA 0 issue "letsencrypt.org"`,
			`example.co.uk. 60 IN CAA 128 Iodef "mailto:security@example.co.uk"`,
		}},
	}, "a.b.example.co.uk")

	for _, step := range [][2]string{
		{"a.b.example.co.uk", "b.example.co.uk"}, {"b.example.co.uk", "example.co.uk"},
	} {
		if got := edgeTargets(g, "Hostname:"+step[0], "CHILD_OF"); !slices.Equal(got, step[1:]) {
			t.Errorf("parent of %s: got %v, want %s", step[0], got, step[1])
		}
	}
	if got := edgeTargets(g, "Hostname:example.co.uk", "CHILD_OF"); len(got) != 0 {
		t.Errorf("the walk went past the registrable domain to %v", got)
	}
	for _, name := range []string{"a.b.example.co.uk", "b.example.co.uk"} {
		if got := factValue(t, g, "Hostname:"+name, "caa_records").([]any); len(got) != 0 {
			t.Errorf("%s: got records %v, want none", name, got)
		}
	}
	records := factValue(t, g, "Hostname:example.co.uk", "caa_records").([]any)
	want := []any{
		map[string]any{"flag": 0, "tag": "issue", "value": "letsencrypt.org"},
		map[string]any{"flag": 128, "tag": "iodef", "value": "mailto:security@example.co.uk"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Errorf("got %v, want %v", records, want)
	}
	if got := factValue(t, g, "Hostname:a.b.example.co.uk", "caa_status"); got != "NXDOMAIN" {
		t.Errorf("caa_status: got %v", got)
	}
}
