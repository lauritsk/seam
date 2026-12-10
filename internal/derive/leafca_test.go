package derive

// Goal: an endpoint learns the CA of the leaf it presents, and one without a leaf does not.
// Method: build two endpoints by hand, one with a leaf and one without, derive, and read
// the leaf_ca fact back.

import (
	"testing"

	"github.com/lauritsk/seam/internal/graph"
)

func TestLeafCA(t *testing.T) {
	g := graph.New()
	issuer := g.AddNode("CA", "internet security research group")
	issuer.AddFact(graph.Fact{
		Name: "display_name", Value: "Internet Security Research Group",
		Kind: graph.FactDeclared, Source: "test",
	})
	presenting := g.AddNode("Endpoint", "192.0.2.1|443|tcp|example.com")
	leaf := g.AddNode("Certificate", "aa")
	g.AddEdge(presenting, "PRESENTS", leaf)
	g.AddEdge(leaf, "ISSUED_BY", issuer)
	failed := g.AddNode("Endpoint", "192.0.2.2|443|tcp|example.com")

	LeafCA(g)

	if got, _ := presenting.Value("leaf_ca"); got != "Internet Security Research Group" {
		t.Errorf("got leaf_ca %#v", got)
	}
	if got, present := failed.Value("leaf_ca"); present {
		t.Errorf("an endpoint without a leaf got leaf_ca %#v", got)
	}
}
