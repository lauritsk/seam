package collect

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"strings"

	"github.com/miekg/dns"

	"github.com/lauritsk/seam/internal/graph"
)

const (
	daneSource = "dane"
	// maxTLSARecords limits how many TLSA records seam records and matches for one mail
	// server. A mail server usually publishes one or two.
	maxTLSARecords = 32
)

// Values of the three fields of a TLSA record, from RFC 6698. The names follow RFC 7218.
// The usage says what the record must match: DANE-TA (trust anchor) records match a CA
// certificate in the server's chain, and DANE-EE (end entity) records match the server's
// own certificate. The selector says whether the record covers the whole certificate or
// only its public key. The matching type says whether the record holds that content
// itself or its hash.
const (
	usageDANETrustAnchor = 2
	usageDANEEndEntity   = 3
	selectorCertificate  = 0
	selectorPublicKey    = 1
	matchingExact        = 0
	matchingSHA256       = 1
	matchingSHA512       = 2
)

// collectTLSA looks up the TLSA records of a mail server at _25._tcp.<server>, records
// them as [Mail] describes, and returns the records that sending mail servers use.
func collectTLSA(g *graph.Graph, client *DNSClient, server *graph.Node) []*dns.TLSA {
	name := "_" + smtpPort + "._tcp." + server.Key
	response, evidence, err := client.query(g, name, dns.TypeTLSA)
	status := ""
	if err != nil {
		status = "error: " + err.Error()
	} else if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
		// Resolvers answer SERVFAIL when DNSSEC validation fails, so the server may well
		// use DANE.
		status = "error: the resolver answered " + dns.RcodeToString[response.Rcode]
	}
	if status != "" {
		server.AddFact(dnsFact("tlsa_status", status, graph.FactObserved, evidence))
		policy := danePolicy(g, server)
		policy.AddFact(daneFact("lookup_status", status, graph.FactObserved, evidence))
		return nil
	}
	rcode := dns.RcodeToString[response.Rcode]
	server.AddFact(dnsFact("tlsa_status", rcode, graph.FactObserved, evidence))
	records := []any{}
	var usable []*dns.TLSA
	for _, answer := range response.Answer {
		record, isTLSA := answer.(*dns.TLSA)
		if !isTLSA || len(records) == maxTLSARecords {
			continue
		}
		records = append(records, map[string]any{
			"usage":         int(record.Usage),
			"selector":      int(record.Selector),
			"matching_type": int(record.MatchingType),
			"data":          strings.ToLower(record.Certificate),
		})
		if usableTLSA(record) {
			usable = append(usable, record)
		}
	}
	if len(records) == 0 {
		return nil
	}
	policy := danePolicy(g, server)
	policy.AddFact(daneFact("lookup_status", "ok", graph.FactObserved, evidence))
	policy.AddFact(daneFact("records", records, graph.FactDeclared, evidence))
	count := len(usable)
	policy.AddFact(daneFact("usable_record_count", count, graph.FactDerived, evidence))
	authenticated := response.AuthenticatedData
	policy.AddFact(daneFact("dnssec_authenticated", authenticated, graph.FactObserved,
		evidence))
	return usable
}

// danePolicy links the mail server to its DANE Policy node and returns the node.
func danePolicy(g *graph.Graph, server *graph.Node) *graph.Node {
	policy := g.AddNode("Policy", "dane|"+server.Key)
	g.AddEdge(server, "HAS_DANE_POLICY", policy)
	policy.AddFact(daneFact("policy_type", "dane", graph.FactDeclared, ""))
	return policy
}

// usableTLSA reports whether a sending mail server uses the record. RFC 7672, section
// 3.1.3, tells senders to use only DANE-TA (2) and DANE-EE (3) records. The other two
// usages, PKIX-TA (0) and PKIX-EE (1), also require a certificate from a CA that the
// sender trusts, and mail has no agreed list of trusted CAs. Records with a selector or
// matching type that RFC 6698 does not define are unusable too.
func usableTLSA(record *dns.TLSA) bool {
	usage := record.Usage == usageDANETrustAnchor || record.Usage == usageDANEEndEntity
	selector := record.Selector == selectorCertificate || record.Selector == selectorPublicKey
	matching := record.MatchingType == matchingExact || record.MatchingType == matchingSHA256 ||
		record.MatchingType == matchingSHA512
	return usage && selector && matching
}

func daneFact(name string, value any, kind graph.FactKind, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: kind, Source: daneSource,
		Tier: graph.TierPassive, Evidence: evidence,
	}
}

// daneMatch reports whether any of the usable records matches the certificate chain a mail
// server presented, with the server's own certificate first. A DANE-EE record must match
// that first certificate. A DANE-TA record may match any certificate in the chain, as
// RFC 7671, section 5.2, allows. seam sees only the certificates the server sent, so a
// DANE-TA record for a CA certificate that the server leaves out of its chain does not
// match.
func daneMatch(records []*dns.TLSA, chain []*x509.Certificate) bool {
	for _, record := range records {
		candidates := chain
		if record.Usage == usageDANEEndEntity {
			candidates = chain[:1]
		}
		for _, certificate := range candidates {
			if tlsaMatches(record, certificate) {
				return true
			}
		}
	}
	return false
}

// tlsaMatches reports whether the record matches one certificate, using the record's
// selector and matching type.
func tlsaMatches(record *dns.TLSA, certificate *x509.Certificate) bool {
	selected := certificate.Raw
	if record.Selector == selectorPublicKey {
		selected = certificate.RawSubjectPublicKeyInfo
	}
	switch record.MatchingType {
	case matchingSHA256:
		sum := sha256.Sum256(selected)
		selected = sum[:]
	case matchingSHA512:
		sum := sha512.Sum512(selected)
		selected = sum[:]
	}
	want, err := hex.DecodeString(record.Certificate)
	return err == nil && bytes.Equal(selected, want)
}
