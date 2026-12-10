package derive

import "github.com/lauritsk/seam/internal/graph"

// LeafCA records which CA issued the certificate that each endpoint presents. It adds a
// "leaf_ca" fact to every Endpoint node that presents a certificate, holding the display
// name of the CA, such as "Internet Security Research Group".
//
// The CA is already in the graph, two edges away from the endpoint. Having it on the
// endpoint itself lets a check compare the CAs of two endpoints. It also lets a check list
// the fact under requires, so an endpoint without a certificate gives an unknown result
// instead of being skipped.
//
// An endpoint whose TLS handshake failed presents no certificate and gets no leaf_ca fact.
// Its tls_status fact says what went wrong.
func LeafCA(g *graph.Graph) {
	for _, endpoint := range g.NodesOfType("Endpoint") {
		for _, presents := range g.EdgesOut(endpoint.ID, "PRESENTS") {
			issuer := g.Node(g.EdgesOut(presents.To, "ISSUED_BY")[0].To)
			name, _ := issuer.Value("display_name")
			endpoint.AddFact(graph.Fact{
				Name: "leaf_ca", Value: name, Kind: graph.FactDerived, Source: "derive-leaf-ca",
			})
		}
	}
}
