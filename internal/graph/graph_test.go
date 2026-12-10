package graph

// Goal: merging the graphs of targets scanned in parallel loses nothing and repeats nothing.
// Method: merge two graphs that share a parent domain, then inspect the shared node.

import "testing"

func TestMerge(t *testing.T) {
	shared := Fact{Name: "caa_records", Value: []any{"letsencrypt.org"}, Kind: FactDeclared,
		Source: "dns"}
	first, second := New(), New()
	for _, part := range []*Graph{first, second} {
		part.AddNode("Hostname", "example.com").AddFact(shared)
	}
	first.AddEdge(first.AddNode("Hostname", "a.example.com"), "CHILD_OF",
		first.Node("Hostname:example.com"))
	second.AddEdge(second.AddNode("Hostname", "b.example.com"), "CHILD_OF",
		second.Node("Hostname:example.com"))
	second.Node("Hostname:example.com").AddFact(Fact{
		Name: "caa_status", Value: "NOERROR", Kind: FactObserved, Source: "dns",
	})

	merged := New()
	merged.Merge(first)
	merged.Merge(second)
	if facts := merged.Node("Hostname:example.com").Facts; len(facts) != 2 {
		t.Errorf("got %d facts on the shared node, want 2: %v", len(facts), facts)
	}
	if edges := merged.EdgesIn("Hostname:example.com", "CHILD_OF"); len(edges) != 2 {
		t.Errorf("got %d CHILD_OF edges, want 2", len(edges))
	}
}
