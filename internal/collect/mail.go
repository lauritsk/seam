package collect

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"github.com/lauritsk/seam/internal/assert"
	"github.com/lauritsk/seam/internal/graph"
)

const (
	mtaSTSSource  = "mta-sts"
	maxPolicySize = 64 << 10
)

// Mail records how the hostname receives mail and how it protects it: its mail servers
// (MX records), its SPF records, its DMARC policy, and its MTA-STS policy. It also connects
// to each mail server to see whether it accepts encrypted connections.
//
// SPF lists the servers allowed to send mail as the hostname. Unlike DMARC, it has no
// fallback to a parent domain, so Mail reads only the hostname's own records.
//
// DMARC tells receiving servers what to do with mail that falsely claims to come from the
// hostname. If the hostname has no DMARC record, Mail uses its parent domain's record, as
// receiving servers do.
//
// MTA-STS tells sending servers to deliver mail to the hostname only over TLS, and only to
// the mail servers its policy lists. A DNS record announces the policy, and the policy
// itself is a file served over HTTPS. When the record is present, Mail fetches the file
// and records which of the hostname's mail servers the policy leaves out.
//
// Mail servers accept mail on port 25 as plain text, and STARTTLS is the command a sending
// server uses to switch the connection to TLS. Mail connects to each mail server, up to 8
// servers and 4 addresses for each, and sends STARTTLS. It sends no mail. Each connection
// becomes an Endpoint node, linked from the mail server's Hostname node by a
// HAS_MAIL_ENDPOINT edge. The endpoint records these facts:
//
//   - smtp_status is "ok", or "error: ..." when the connection failed, for example because
//     the network blocks port 25.
//   - starttls says whether the server offers STARTTLS.
//   - When it does, the endpoint has the same TLS facts and certificate chain that [TLS]
//     records for a web server, checked against the mail server's name.
//   - dane_match says whether the certificate chain matches one of the mail server's
//     usable TLSA records, described below. It is present only when the server has
//     usable records and the TLS handshake completed.
//
// A TLSA record is a DNS record that names the certificate, or the public key, that a
// server presents. DANE is the standard that uses TLSA records to protect mail: a mail
// domain publishes them for its mail servers, and sending servers that support DANE
// deliver mail only over TLS, and only to a server whose certificate matches. The records
// count only when the DNS zone is signed with DNSSEC, so that an attacker cannot forge
// them. Mail looks up each mail server's TLSA records at _25._tcp.<server> before it
// connects, and records the outcome as tlsa_status on the server: the DNS response code,
// such as "NOERROR", or "error: ..." when the lookup gave no definite answer.
//
// When the server has TLSA records, or the lookup failed, Mail links the server's
// Hostname node by a HAS_DANE_POLICY edge to a Policy node with these facts:
//
//   - lookup_status is "ok", or the same "error: ..." as tlsa_status.
//   - records lists every record, each with its usage, selector, matching_type, and data,
//     as RFC 6698 defines them. usage says what the record must match, selector says
//     whether it covers the whole certificate or only its public key, and matching_type
//     says whether data is that content itself or its SHA-256 or SHA-512 hash.
//   - usable_record_count is how many of the records a sending mail server uses. RFC 7672
//     tells senders to use only usage 2 and 3 records, so seam ignores usage 0 and 1.
//   - dnssec_authenticated says whether the resolver reported that the answer passed
//     DNSSEC validation. seam does not validate DNSSEC itself. It trusts the resolver's
//     Authenticated Data (AD) flag, which a resolver that does not validate never sets.
//
// A server without TLSA records gets no Policy node, so checks about DANE skip it. A
// server whose lookup failed gets one, so those checks report an unknown result instead
// of skipping a server that may use DANE. Mail does not look up TLSA records for websites
// at _443._tcp, because browsers do not use DANE.
//
// Mail reads the mail servers' addresses through client, the same way [DNS] does.
func Mail(g *graph.Graph, client *DNSClient, hostname string, timeout time.Duration) {
	host := g.AddNode("Hostname", hostname)
	mxKnown := collectMX(g, client, host)
	tlsa := map[string][]*dns.TLSA{}
	for _, server := range mailServers(g, host) {
		// A mail server that is also a scan target already has its addresses.
		if _, resolved := server.Value("dns_a_status"); !resolved {
			collectAddresses(g, client, server.Key)
		}
		tlsa[server.Key] = collectTLSA(g, client, server)
	}
	collectMailServers(g, host, smtpPort, timeout, tlsa)
	spf, evidence, known := txtRecords(g, client, host, hostname, "v=spf1", "spf_status")
	if known {
		host.AddFact(dnsFact("spf_records", spf, graph.FactDeclared, evidence))
	}
	collectDMARC(g, client, host)
	announcements, _, known := txtRecords(g, client, host, "_mta-sts."+hostname, "v=STSv1",
		"mta_sts_status")
	if known && len(announcements) > 0 {
		collectMTASTSPolicy(g, host, mxKnown, timeout)
	}
}

// collectMX links the host to its mail servers and reports whether the lookup gave a
// definite answer.
func collectMX(g *graph.Graph, client *DNSClient, host *graph.Node) bool {
	response, evidence, err := client.query(g, host.Key, dns.TypeMX)
	if err != nil {
		host.AddFact(dnsFact("mx_status", "error: "+err.Error(), graph.FactObserved, ""))
		return false
	}
	host.AddFact(dnsFact("mx_status", dns.RcodeToString[response.Rcode], graph.FactObserved,
		evidence))
	for _, answer := range response.Answer {
		record, isMX := answer.(*dns.MX)
		// A null MX record, ".", says the host accepts no mail (RFC 7505).
		if isMX && NormalizeName(record.Mx) != "" {
			g.AddEdge(host, "MX", g.AddNode("Hostname", NormalizeName(record.Mx)))
		}
	}
	return response.Rcode == dns.RcodeSuccess || response.Rcode == dns.RcodeNameError
}

// collectDMARC records the DMARC records that apply to the host as dmarc_records. When there
// is exactly one, it also records the policy that record sets for the host as dmarc_policy.
// Receivers ignore DMARC when a domain has more than one record, so then there is no policy.
func collectDMARC(g *graph.Graph, client *DNSClient, host *graph.Node) {
	records, evidence, known := txtRecords(g, client, host, "_dmarc."+host.Key, "v=DMARC1",
		"dmarc_status")
	policyTag := "p"
	organization, err := publicsuffix.EffectiveTLDPlusOne(host.Key)
	if known && len(records) == 0 && err == nil && organization != host.Key {
		// Receivers fall back to the organization's policy (RFC 7489, section 6.6.3), and
		// its sp tag, when present, sets the policy for subdomains.
		records, evidence, known = txtRecords(g, client, host, "_dmarc."+organization,
			"v=DMARC1", "dmarc_status")
		policyTag = "sp"
	}
	if !known {
		return
	}
	host.AddFact(dnsFact("dmarc_records", records, graph.FactDeclared, evidence))
	if len(records) == 1 {
		policy := dmarcPolicy(records[0].(string), policyTag)
		host.AddFact(dnsFact("dmarc_policy", policy, graph.FactDerived, evidence))
	}
}

// dmarcPolicy returns the value of tag, "p" or "sp", in a DMARC record, in lower case. A
// record without an sp tag applies its p tag to subdomains too, so a missing sp falls back
// to p. A record without a p tag gives "".
func dmarcPolicy(record, tag string) string {
	assert.True(tag == "p" || tag == "sp", "a DMARC policy tag is p or sp")
	tags := map[string]string{}
	for _, field := range strings.Split(record, ";") {
		key, value, _ := strings.Cut(field, "=")
		tags[strings.TrimSpace(key)] = strings.ToLower(strings.TrimSpace(value))
	}
	if policy, found := tags[tag]; found {
		return policy
	}
	return tags["p"]
}

// txtRecords returns the TXT records at name that start with version, records the lookup's
// status on host as statusFact, and reports whether the lookup gave a definite answer.
func txtRecords(
	g *graph.Graph, client *DNSClient, host *graph.Node, name, version, statusFact string,
) ([]any, string, bool) {
	response, evidence, err := client.query(g, name, dns.TypeTXT)
	if err != nil {
		host.AddFact(dnsFact(statusFact, "error: "+err.Error(), graph.FactObserved, ""))
		return nil, "", false
	}
	host.AddFact(dnsFact(statusFact, dns.RcodeToString[response.Rcode], graph.FactObserved,
		evidence))
	if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
		return nil, evidence, false
	}
	records := []any{}
	for _, answer := range response.Answer {
		if record, isTXT := answer.(*dns.TXT); isTXT {
			text := strings.Join(record.Txt, "")
			if strings.HasPrefix(text, version) {
				records = append(records, text)
			}
		}
	}
	return records, evidence, true
}

func collectMTASTSPolicy(g *graph.Graph, host *graph.Node, mxKnown bool, timeout time.Duration) {
	policy := g.AddNode("Policy", "mta-sts|"+host.Key)
	g.AddEdge(host, "HAS_MTA_STS_POLICY", policy)
	policy.AddFact(mtaSTSFact("policy_type", "mta-sts", graph.FactDeclared, ""))
	body, err := fetchMTASTSPolicy(host.Key, timeout)
	if err != nil {
		policy.AddFact(mtaSTSFact("fetch_status", "error: "+err.Error(), graph.FactObserved, ""))
		return
	}
	evidence := g.PutBlob(body)
	fields, err := parseMTASTSPolicy(body)
	if err != nil {
		status := "error: invalid policy: " + err.Error()
		policy.AddFact(mtaSTSFact("fetch_status", status, graph.FactObserved, evidence))
		return
	}
	policy.AddFact(mtaSTSFact("fetch_status", "ok", graph.FactObserved, evidence))
	policy.AddFact(mtaSTSFact("mode", fields["mode"][0], graph.FactDeclared, evidence))
	patterns := []any{}
	for _, pattern := range fields["mx"] {
		patterns = append(patterns, NormalizeName(pattern))
	}
	policy.AddFact(mtaSTSFact("mx_patterns", patterns, graph.FactDeclared, evidence))
	if !mxKnown {
		return
	}
	unlisted := []any{}
	for _, edge := range g.EdgesOut(host.ID, "MX") {
		if name := g.Node(edge.To).Key; !mxListed(name, fields["mx"]) {
			unlisted = append(unlisted, name)
		}
	}
	policy.AddFact(mtaSTSFact("unlisted_mx", unlisted, graph.FactDerived, evidence))
}

func fetchMTASTSPolicy(hostname string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{
		Timeout: timeout,
		// Senders must not follow redirects when they fetch a policy (RFC 8461, 3.3).
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get("https://mta-sts." + hostname + "/.well-known/mta-sts.txt")
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPolicySize))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, errors.New("the policy file is empty")
	}
	return body, nil
}

// parseMTASTSPolicy reads the "key: value" lines of an MTA-STS policy. Keys such as "mx" can
// repeat, so each key maps to every value it was given.
func parseMTASTSPolicy(body []byte) (map[string][]string, error) {
	fields := map[string][]string{}
	for _, line := range strings.Split(string(body), "\n") {
		key, value, found := strings.Cut(line, ":")
		if found {
			key = strings.TrimSpace(key)
			fields[key] = append(fields[key], strings.TrimSpace(value))
		}
	}
	if !slices.Equal(fields["version"], []string{"STSv1"}) {
		return nil, fmt.Errorf("version must be STSv1, got %q", fields["version"])
	}
	mode := fields["mode"]
	if len(mode) != 1 || !slices.Contains([]string{"enforce", "testing", "none"}, mode[0]) {
		return nil, fmt.Errorf("mode must be enforce, testing, or none, got %q", mode)
	}
	return fields, nil
}

// mxListed reports whether an MTA-STS policy with the given mx patterns allows the mail
// server name. Like a certificate name, "*.example.com" covers exactly one label.
func mxListed(name string, patterns []string) bool {
	_, parent, _ := strings.Cut(name, ".")
	for _, pattern := range patterns {
		pattern = NormalizeName(pattern)
		if pattern == name || pattern == "*."+parent {
			return true
		}
	}
	return false
}

func mtaSTSFact(name string, value any, kind graph.FactKind, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: kind, Source: mtaSTSSource,
		Tier: graph.TierStandard, Evidence: evidence,
	}
}
