// Package derive computes new facts from facts already in the graph, without any network
// traffic. Doing this work once, here, keeps checks short and consistent with each other.
//
// Call these after every collector has run:
//
//   - [EffectiveCAA] links each scan target to the CAA policy that applies to it.
//   - [LeafCA] records on each endpoint which CA issued the certificate it presents.
package derive

import (
	"strings"

	"github.com/lauritsk/seam/internal/assert"
	"github.com/lauritsk/seam/internal/graph"
)

const (
	caaSource    = "derive-caa"
	maxDNSLabels = 127
)

// EffectiveCAA works out which CAA policy applies to each scan target and links the target
// to a Policy node with a GOVERNED_BY edge. A scan target is a Hostname node with a
// "scan_target" fact.
//
// Following RFC 8659, the policy comes from the closest domain that has CAA records,
// searching from the hostname up through its parent domains. If no domain has any records,
// any CA may issue certificates, and no policy is linked. If a lookup failed along the way,
// the policy is linked but marked incomplete, because the missing records might have
// applied.
//
// The Policy node has these facts:
//
//   - complete: false if a lookup failed, true otherwise.
//   - found_at: the domain whose records apply.
//   - issue_list and issue_restricted: the CA domains allowed to issue ordinary
//     certificates, and whether the policy restricts issuance at all.
//   - wild_list and wild_restricted: the same, for wildcard certificates.
//   - missing_at: for an incomplete policy, the domain whose lookup failed.
func EffectiveCAA(g *graph.Graph) {
	for _, host := range g.NodesOfType("Hostname") {
		if _, isTarget := host.Value("scan_target"); isTarget {
			deriveHostCAA(g, host)
		}
	}
}

func deriveHostCAA(g *graph.Graph, host *graph.Node) {
	current := host
	for range maxDNSLabels {
		value, queried := current.Value("caa_records")
		if !queried {
			policy := policyNode(g, host)
			policy.AddFact(caaFact("complete", false))
			policy.AddFact(caaFact("missing_at", current.Key))
			return
		}
		records := value.([]any)
		if len(records) > 0 {
			recordPolicy(g, host, current, records)
			return
		}
		parents := g.EdgesOut(current.ID, "CHILD_OF")
		if len(parents) == 0 {
			return
		}
		assert.True(len(parents) == 1, "a name must have exactly one parent")
		current = g.Node(parents[0].To)
	}
	assert.True(false, "a dns name cannot have more labels than the protocol allows")
}

// shortcut: a record with an unknown tag and the critical flag forbids all issuance, but
// it is ignored here. Handle it once a check needs it.
func recordPolicy(g *graph.Graph, host *graph.Node, foundAt *graph.Node, records []any) {
	issueList, issueRestricted := caaIssuers(records, "issue")
	wildList, wildRestricted := caaIssuers(records, "issuewild")
	if !wildRestricted {
		// Without issuewild records, issue records also govern wildcards (RFC 8659, 4.3).
		wildList, wildRestricted = issueList, issueRestricted
	}
	policy := policyNode(g, host)
	policy.AddFact(caaFact("complete", true))
	policy.AddFact(caaFact("found_at", foundAt.Key))
	policy.AddFact(caaFact("issue_list", issueList))
	policy.AddFact(caaFact("issue_restricted", issueRestricted))
	policy.AddFact(caaFact("wild_list", wildList))
	policy.AddFact(caaFact("wild_restricted", wildRestricted))
}

func policyNode(g *graph.Graph, host *graph.Node) *graph.Node {
	policy := g.AddNode("Policy", "caa|"+host.Key)
	assert.True(len(policy.Facts) == 0, "a host's effective policy must be derived once")
	policy.AddFact(caaFact("policy_type", "caa"))
	g.AddEdge(host, "GOVERNED_BY", policy)
	return policy
}

func caaIssuers(records []any, tag string) ([]any, bool) {
	issuers := []any{}
	restricted := false
	for _, entry := range records {
		record := entry.(map[string]any)
		if record["tag"] != tag {
			continue
		}
		restricted = true
		domain, _, _ := strings.Cut(record["value"].(string), ";")
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain != "" {
			issuers = append(issuers, domain)
		}
	}
	return issuers, restricted
}

func caaFact(name string, value any) graph.Fact {
	return graph.Fact{Name: name, Value: value, Kind: graph.FactDerived, Source: caaSource}
}
