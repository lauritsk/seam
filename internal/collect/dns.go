// Package collect gathers facts about a hostname from the network and records them in a
// graph.
//
// [DNS] reads the hostname's addresses, any CNAME chain that leads to them, and the CAA
// records that say which certificate authorities (CAs) may issue certificates for it. [TLS]
// connects to each address, records the certificate chain the server presents, and names
// the CA that issued it using data from the Common CA Database (CCADB). [HTTP] records
// whether the site redirects plain HTTP to HTTPS and tells browsers to keep using HTTPS.
// For a hostname that points to a known hosting service, it also records whether the
// service still has a site for that hostname. [Mail] records the hostname's mail servers
// and the SPF, DMARC, and MTA-STS policies that protect its mail. It also connects to each
// mail server and records whether it accepts encrypted connections and which certificate
// it presents. A mail server can publish TLSA records in DNS that name the certificate it
// should present, which is how DANE protects mail. Mail records those records too, and
// whether the certificate matches them.
//
// When a lookup or connection fails, the failure is recorded as a fact instead of being
// dropped. "We tried and it failed" is different from "we never tried", and checks depend
// on telling the two apart.
package collect

import (
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"github.com/lauritsk/seam/internal/assert"
	"github.com/lauritsk/seam/internal/graph"
)

const (
	maxDNSLabels   = 127
	ednsBufferSize = 1232
	maxCNAMEChain  = 16
	dnsSource      = "dns"
)

// DNSClient sends DNS queries to one resolver.
//
// Every query sets the Authenticated Data (AD) flag. That asks a resolver that checks
// DNSSEC signatures to say in its answer whether the records passed the check (RFC 6840,
// section 5.7). seam reads the answer's flag to tell whether a mail server's TLSA records
// are signed, because sending servers ignore TLSA records that are not. The flag needs no
// signatures in the answer, so seam does not ask for them, and answers stay small.
type DNSClient struct {
	// Server is the resolver's address as host:port, such as "1.1.1.1:53".
	Server  string
	Timeout time.Duration
}

// DNS records the hostname's IPv4 and IPv6 addresses, any CNAME chain that leads to them,
// whether each name in that chain exists, and the CAA records of the hostname and each of
// its parent domains. The hostname must already be normalized with [NormalizeName].
func DNS(g *graph.Graph, client *DNSClient, hostname string) {
	collectAddresses(g, client, hostname)
	collectCAA(g, client, hostname)
}

func collectAddresses(g *graph.Graph, client *DNSClient, hostname string) {
	host := g.AddNode("Hostname", hostname)
	for _, queryType := range []uint16{dns.TypeA, dns.TypeAAAA} {
		factName := "dns_" + strings.ToLower(dns.TypeToString[queryType]) + "_status"
		response, evidence, err := client.query(g, hostname, queryType)
		if err != nil {
			host.AddFact(dnsFact(factName, "error: "+err.Error(), graph.FactObserved, ""))
			continue
		}
		rcode := dns.RcodeToString[response.Rcode]
		host.AddFact(dnsFact(factName, rcode, graph.FactObserved, evidence))
		recordAnswers(g, response, evidence)
	}
}

func recordAnswers(g *graph.Graph, response *dns.Msg, evidence string) {
	owners := map[string]bool{}
	targets := map[string]*graph.Node{}
	for _, answer := range response.Answer {
		owner := g.AddNode("Hostname", NormalizeName(answer.Header().Name))
		owners[owner.Key] = true
		switch record := answer.(type) {
		case *dns.CNAME:
			target := g.AddNode("Hostname", NormalizeName(record.Target))
			g.AddEdge(owner, "ALIAS_OF", target)
			targets[target.Key] = target
		case *dns.A:
			g.AddEdge(owner, "RESOLVES_TO", g.AddNode("IP", record.A.String()))
		case *dns.AAAA:
			g.AddEdge(owner, "RESOLVES_TO", g.AddNode("IP", record.AAAA.String()))
		}
	}
	if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
		return
	}
	// The response code describes the last name in the CNAME chain. Every other name in
	// the chain owns a record in the answer, so it exists.
	for key, target := range targets {
		exists := owners[key] || response.Rcode == dns.RcodeSuccess
		target.AddFact(dnsFact("name_exists", exists, graph.FactObserved, evidence))
	}
}

func collectCAA(g *graph.Graph, client *DNSClient, hostname string) {
	name := hostname
	for range maxDNSLabels {
		node := g.AddNode("Hostname", name)
		response, evidence, err := client.query(g, name, dns.TypeCAA)
		if err != nil {
			node.AddFact(dnsFact("caa_status", "error: "+err.Error(), graph.FactObserved, ""))
		} else {
			rcode := dns.RcodeToString[response.Rcode]
			node.AddFact(dnsFact("caa_status", rcode, graph.FactObserved, evidence))
			// A name that does not exist has no records, so the search goes on to its parent.
			if response.Rcode == dns.RcodeSuccess || response.Rcode == dns.RcodeNameError {
				records := caaRecords(response.Answer)
				node.AddFact(dnsFact("caa_records", records, graph.FactDeclared, evidence))
			}
		}
		_, parent, hasParent := strings.Cut(name, ".")
		if !hasParent || IsPublicSuffix(parent) {
			return
		}
		g.AddEdge(node, "CHILD_OF", g.AddNode("Hostname", parent))
		name = parent
	}
	assert.True(false, "a dns name cannot have more labels than the protocol allows")
}

func caaRecords(answers []dns.RR) []any {
	records := []any{}
	for _, answer := range answers {
		record, isCAA := answer.(*dns.CAA)
		if !isCAA {
			continue
		}
		records = append(records, map[string]any{
			"flag":  int(record.Flag),
			"tag":   strings.ToLower(record.Tag),
			"value": record.Value,
		})
	}
	return records
}

// query sends one question to the resolver, as [DNSClient] describes, and returns the
// answer with the ID of the blob that stores it as evidence.
func (c *DNSClient) query(g *graph.Graph, name string, queryType uint16) (*dns.Msg, string, error) {
	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(name), queryType)
	message.RecursionDesired = true
	message.AuthenticatedData = true
	message.SetEdns0(ednsBufferSize, false)

	client := &dns.Client{Net: "udp", Timeout: c.Timeout}
	response, _, err := client.Exchange(message, c.Server)
	if err != nil {
		return nil, "", err
	}
	if response.Truncated {
		client.Net = "tcp"
		response, _, err = client.Exchange(message, c.Server)
		if err != nil {
			return nil, "", err
		}
	}
	wire, err := response.Pack()
	if err != nil {
		return nil, "", fmt.Errorf("pack response for evidence: %w", err)
	}
	return response, g.PutBlob(wire), nil
}

func dnsFact(name string, value any, kind graph.FactKind, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: kind, Source: dnsSource,
		Tier: graph.TierPassive, Evidence: evidence,
	}
}

// NormalizeName lowercases a DNS name and removes any trailing dot, so that "Example.COM."
// and "example.com" refer to the same node.
func NormalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// IsPublicSuffix reports whether name is a public suffix, such as "com" or "co.uk", under
// which anyone can register a domain. A single-label name that is not on the public suffix
// list, such as "localhost", also counts as one.
func IsPublicSuffix(name string) bool {
	suffix, _ := publicsuffix.PublicSuffix(name)
	return suffix == name
}
