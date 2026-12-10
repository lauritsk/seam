package derive

// Goal: the deriver applies RFC 8659 tree climbing and issuewild fallback correctly.
// Method: build a two-label name tree by hand, derive, and read the policy facts back.

import (
	"reflect"
	"testing"

	"github.com/lauritsk/seam/internal/graph"
)

func TestEffectiveCAA(t *testing.T) {
	tests := []struct {
		name          string
		hostRecords   any
		parentRecords any
		want          map[string]any // nil means no policy edge
	}{
		{
			name:        "climbs to parent and falls back to issue for wildcards",
			hostRecords: []any{},
			parentRecords: []any{
				caaRecord("issue", "letsencrypt.org; accounturi=x"),
				caaRecord("iodef", "mailto:a@example.com"),
			},
			want: map[string]any{
				"found_at": "example.com", "complete": true,
				"issue_list": []any{"letsencrypt.org"}, "issue_restricted": true,
				"wild_list": []any{"letsencrypt.org"}, "wild_restricted": true,
			},
		},
		{
			name:          "closest label wins and issuewild semicolon forbids wildcards",
			hostRecords:   []any{caaRecord("issue", "pki.goog"), caaRecord("issuewild", ";")},
			parentRecords: []any{caaRecord("issue", "letsencrypt.org")},
			want: map[string]any{
				"found_at": "www.example.com", "complete": true,
				"issue_list": []any{"pki.goog"}, "issue_restricted": true,
				"wild_list": []any{}, "wild_restricted": true,
			},
		},
		{
			name:        "failed lookup on the path makes the policy incomplete",
			hostRecords: []any{},
			want:        map[string]any{"complete": false, "missing_at": "example.com"},
		},
		{
			name:          "no records anywhere means no policy",
			hostRecords:   []any{},
			parentRecords: []any{},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			g, host := buildTree(test.hostRecords, test.parentRecords)
			EffectiveCAA(g)
			got := policyFacts(t, g, host)
			if test.want == nil {
				if got != nil {
					t.Fatalf("expected no policy, got %v", got)
				}
				return
			}
			for name, want := range test.want {
				if !reflect.DeepEqual(got[name], want) {
					t.Errorf("%s: got %#v, want %#v", name, got[name], want)
				}
			}
		})
	}
}

func caaRecord(tag string, value string) any {
	return map[string]any{"flag": 0, "tag": tag, "value": value}
}

func buildTree(hostRecords any, parentRecords any) (*graph.Graph, *graph.Node) {
	g := graph.New()
	host := g.AddNode("Hostname", "www.example.com")
	parent := g.AddNode("Hostname", "example.com")
	host.AddFact(graph.Fact{
		Name: "scan_target", Value: true, Kind: graph.FactDeclared, Source: "test",
	})
	for node, records := range map[*graph.Node]any{host: hostRecords, parent: parentRecords} {
		if records != nil {
			node.AddFact(graph.Fact{
				Name: "caa_records", Value: records, Kind: graph.FactDeclared, Source: "test",
			})
		}
	}
	g.AddEdge(host, "CHILD_OF", parent)
	return g, host
}

func policyFacts(t *testing.T, g *graph.Graph, host *graph.Node) map[string]any {
	t.Helper()
	edges := g.EdgesOut(host.ID, "GOVERNED_BY")
	if len(edges) == 0 {
		return nil
	}
	return g.Node(edges[0].To).Attributes()
}
