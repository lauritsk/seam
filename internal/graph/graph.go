// Package graph stores everything a scan learns about a domain.
//
// A graph is made of nodes, edges, and facts:
//
//   - A [Node] is an entity such as a hostname, an IP address, or a certificate. Its ID comes
//     from its type and key, so the same entity always maps to the same node.
//   - An [Edge] is a typed, directed relationship between two nodes, such as
//     "Hostname:example.com RESOLVES_TO IP:192.0.2.1".
//   - A [Fact] is one piece of information about a node, together with where it came from.
//
// Facts are only ever added, never changed or removed. When two sources disagree, both
// facts stay in the graph, because those disagreements are often what a check looks for.
package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/lauritsk/seam/internal/assert"
)

// FactKind says how seam learned a fact.
type FactKind string

const (
	// FactDeclared is a claim the domain publishes, such as a DNS record or a field in
	// its certificate.
	FactDeclared FactKind = "declared"
	// FactObserved is the result of trying something, such as a TLS handshake.
	FactObserved FactKind = "observed"
	// FactDerived is computed from other facts, without any network traffic.
	FactDerived FactKind = "derived"
)

// Tier describes how much a collector interacts with the scanned domain.
type Tier string

const (
	// TierPassive collectors never contact the domain's own servers. DNS lookups made
	// through a resolver are passive.
	TierPassive Tier = "passive"
	// TierStandard collectors connect to the domain's servers the way an ordinary client
	// would, for example to complete a TLS handshake.
	TierStandard Tier = "standard"
)

const maxNodes = 1 << 20

// Fact is one piece of information about a node.
type Fact struct {
	// Name identifies the fact, such as "tls_version". Checks refer to facts by name.
	Name string `json:"name"`
	// Value is a string, bool, or number, or a list or map of those.
	Value any      `json:"value"`
	Kind  FactKind `json:"kind"`
	// Source names the collector or deriver that produced the fact.
	Source string `json:"source"`
	// Tier is the collection tier. It is empty for facts that needed no network access.
	Tier Tier `json:"tier,omitempty"`
	// Time is when the fact was recorded. AddFact sets it if it is zero.
	Time time.Time `json:"time"`
	// Evidence is the SHA-256 hash of the raw bytes the fact came from, such as a DNS
	// response or a certificate. The bytes themselves are kept in the graph's blobs.
	Evidence string `json:"evidence,omitempty"`
}

// Node is an entity in the graph.
type Node struct {
	// ID is Type and Key joined by a colon, such as "Hostname:example.com".
	ID string `json:"id"`
	// Type is the kind of entity, such as "Hostname", "IP", or "Certificate".
	Type string `json:"type"`
	// Key identifies the entity within its type, such as a hostname or the SHA-256
	// fingerprint of a certificate.
	Key string `json:"key"`
	// Facts lists every fact recorded about the node, oldest first.
	Facts []Fact `json:"facts"`
}

// Edge is a directed relationship from one node to another.
type Edge struct {
	// ID is the source node ID, the edge type, and the target node ID, separated by spaces.
	ID string `json:"id"`
	// Type names the relationship, such as "RESOLVES_TO" or "ISSUED_BY".
	Type string `json:"type"`
	From string `json:"from"`
	To   string `json:"to"`
}

// Graph holds the nodes, edges, and raw evidence of one scan. Create one with [New].
// A Graph is not safe for concurrent use.
type Graph struct {
	nodes    map[string]*Node
	edges    map[string]*Edge
	edgesOut map[string][]*Edge
	edgesIn  map[string][]*Edge
	blobs    map[string][]byte
}

// Snapshot is a copy of a graph's contents in a stable order, ready to be encoded as JSON.
// The stable order means two snapshots of the same domain can be compared line by line.
type Snapshot struct {
	// Nodes is sorted by ID.
	Nodes []*Node `json:"nodes"`
	// Edges is sorted by ID.
	Edges []*Edge `json:"edges"`
	// Blobs maps each evidence hash to the raw bytes it was computed from.
	Blobs map[string][]byte `json:"blobs"`
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		nodes:    map[string]*Node{},
		edges:    map[string]*Edge{},
		edgesOut: map[string][]*Edge{},
		edgesIn:  map[string][]*Edge{},
		blobs:    map[string][]byte{},
	}
}

// AddNode returns the node with the given type and key, creating it if it does not exist
// yet. Calling AddNode again with the same type and key returns the same node.
func (g *Graph) AddNode(nodeType string, key string) *Node {
	assert.True(nodeType != "", "node type must not be empty")
	assert.True(key != "", "node key must not be empty")

	id := nodeType + ":" + key
	node, exists := g.nodes[id]
	if exists {
		assert.True(node.Type == nodeType, "node id must map to one type")
		return node
	}
	assert.True(len(g.nodes) < maxNodes, "node count must stay under the limit")
	node = &Node{ID: id, Type: nodeType, Key: key}
	g.nodes[id] = node
	return node
}

// Node returns the node with the given ID. It panics if there is no such node, because
// callers only pass IDs they have read from the graph itself.
func (g *Graph) Node(id string) *Node {
	node, exists := g.nodes[id]
	assert.True(exists, "node must exist: "+id)
	return node
}

// AddEdge adds a relationship of the given type from one node to another. Both nodes must
// already belong to g. Adding an edge that already exists has no effect.
func (g *Graph) AddEdge(from *Node, edgeType string, to *Node) {
	assert.True(edgeType != "", "edge type must not be empty")
	assert.True(g.nodes[from.ID] == from, "edge source must belong to this graph")
	assert.True(g.nodes[to.ID] == to, "edge target must belong to this graph")

	id := from.ID + " " + edgeType + " " + to.ID
	if _, exists := g.edges[id]; exists {
		return
	}
	edge := &Edge{ID: id, Type: edgeType, From: from.ID, To: to.ID}
	g.edges[id] = edge
	g.edgesOut[from.ID] = append(g.edgesOut[from.ID], edge)
	g.edgesIn[to.ID] = append(g.edgesIn[to.ID], edge)
}

// EdgesOut returns the edges of the given type that start at the node with the given ID.
func (g *Graph) EdgesOut(nodeID string, edgeType string) []*Edge {
	return edgesOfType(g.edgesOut[nodeID], edgeType)
}

// EdgesIn returns the edges of the given type that end at the node with the given ID.
func (g *Graph) EdgesIn(nodeID string, edgeType string) []*Edge {
	return edgesOfType(g.edgesIn[nodeID], edgeType)
}

func edgesOfType(edges []*Edge, edgeType string) []*Edge {
	var matching []*Edge
	for _, edge := range edges {
		if edge.Type == edgeType {
			matching = append(matching, edge)
		}
	}
	return matching
}

// NodesOfType returns every node of the given type, sorted by ID.
func (g *Graph) NodesOfType(nodeType string) []*Node {
	var matching []*Node
	for _, node := range g.nodes {
		if node.Type == nodeType {
			matching = append(matching, node)
		}
	}
	sort.Slice(matching, func(i, j int) bool { return matching[i].ID < matching[j].ID })
	return matching
}

// PutBlob stores raw evidence and returns its SHA-256 hash, which facts use to refer to it.
// Storing the same bytes twice keeps a single copy.
func (g *Graph) PutBlob(data []byte) string {
	assert.True(len(data) > 0, "evidence must not be empty")
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	g.blobs[hash] = data
	return hash
}

// Snapshot returns the graph's contents in a stable order.
func (g *Graph) Snapshot() Snapshot {
	snapshot := Snapshot{Blobs: g.blobs}
	for _, node := range g.nodes {
		snapshot.Nodes = append(snapshot.Nodes, node)
	}
	for _, edge := range g.edges {
		snapshot.Edges = append(snapshot.Edges, edge)
	}
	sort.Slice(snapshot.Nodes, func(i, j int) bool {
		return snapshot.Nodes[i].ID < snapshot.Nodes[j].ID
	})
	sort.Slice(snapshot.Edges, func(i, j int) bool {
		return snapshot.Edges[i].ID < snapshot.Edges[j].ID
	})
	return snapshot
}

// Merge adds the nodes, edges, facts, and evidence of other to g. A node keeps a fact from
// other only if it does not already have one with the same name, value, kind, and source,
// so merging two scans that looked up the same parent domain does not repeat its facts.
func (g *Graph) Merge(other *Graph) {
	for _, source := range other.nodes {
		node := g.AddNode(source.Type, source.Key)
		for _, fact := range source.Facts {
			duplicate := slices.ContainsFunc(node.Facts, func(existing Fact) bool {
				return existing.Name == fact.Name && existing.Kind == fact.Kind &&
					existing.Source == fact.Source && reflect.DeepEqual(existing.Value, fact.Value)
			})
			if !duplicate {
				node.Facts = append(node.Facts, fact)
			}
		}
	}
	for _, edge := range other.edges {
		g.AddEdge(g.nodes[edge.From], edge.Type, g.nodes[edge.To])
	}
	maps.Copy(g.blobs, other.blobs)
}

// AddFact appends a fact to the node. The fact must have a Name, a Kind, and a Source.
// If its Time is zero, AddFact sets it to the current time.
func (n *Node) AddFact(fact Fact) {
	assert.True(fact.Name != "", "fact name must not be empty")
	assert.True(fact.Kind != "", "fact kind must not be empty")
	assert.True(fact.Source != "", "fact source must not be empty")
	if fact.Time.IsZero() {
		fact.Time = time.Now().UTC()
	}
	n.Facts = append(n.Facts, fact)
}

// Value returns the value of the newest fact with the given name, and reports whether the
// node has such a fact. Older facts with the same name stay in Facts.
func (n *Node) Value(name string) (any, bool) {
	for i := len(n.Facts) - 1; i >= 0; i-- {
		if n.Facts[i].Name == name {
			return n.Facts[i].Value, true
		}
	}
	return nil, false
}

// Attributes returns the node as a map for checks to read. The map holds the newest value
// of every fact, plus the node's "id", "type", and "key".
func (n *Node) Attributes() map[string]any {
	attributes := map[string]any{}
	for _, fact := range n.Facts {
		attributes[fact.Name] = fact.Value
	}
	assert.True(attributes["id"] == nil, "facts must not shadow the node id")
	assert.True(attributes["key"] == nil, "facts must not shadow the node key")
	attributes["id"] = n.ID
	attributes["type"] = n.Type
	attributes["key"] = n.Key
	return attributes
}
