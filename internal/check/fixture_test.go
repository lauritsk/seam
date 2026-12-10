package check

// Goal: every built-in check proves its pass, fail and unknown behavior on small graphs.
// Method: each checks/<id>/fixtures/*.yaml builds a graph, runs only that check, and
// compares the sorted results with the fixture's expect list.

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/lauritsk/seam/internal/graph"
)

const checksDirectory = "../../checks"

type fixtureNode struct {
	Var   string         `yaml:"var"`
	Type  string         `yaml:"type"`
	Key   string         `yaml:"key"`
	Facts map[string]any `yaml:"facts"`
}

type fixture struct {
	Nodes  []fixtureNode `yaml:"nodes"`
	Edges  [][3]string   `yaml:"edges"`
	Expect []string      `yaml:"expect"`
}

func TestCheckFixtures(t *testing.T) {
	checks, err := Load(os.DirFS(checksDirectory))
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) == 0 {
		t.Fatal("no checks loaded")
	}
	for _, current := range checks {
		t.Run(current.ID, func(t *testing.T) {
			pattern := filepath.Join(checksDirectory, current.ID, "fixtures", "*.yaml")
			paths, err := filepath.Glob(pattern)
			if err != nil {
				t.Fatal(err)
			}
			covered := map[string]bool{}
			for _, fixturePath := range paths {
				for _, result := range runFixture(t, current, fixturePath) {
					covered[result] = true
				}
			}
			for _, result := range []string{ResultPass, ResultFail, ResultUnknown} {
				if !covered[result] {
					t.Errorf("no fixture produces a %q result", result)
				}
			}
		})
	}
}

func TestParseRejectsInvalidChecks(t *testing.T) {
	valid := "id: x\nversion: 1\ntitle: t\nseverity: low\nwhen: 'true'\n" +
		"explain: e\nfinding_key: [h]\nmatch:\n  - { var: h, type: Hostname }\n"
	if _, err := Parse([]byte(valid)); err != nil {
		t.Fatalf("valid check rejected: %v", err)
	}
	invalid := map[string]string{
		"unknown field":  valid + "surprise: 1\n",
		"non-bool when":  strings.Replace(valid, "when: 'true'", "when: '1 + 1'", 1),
		"bad severity":   strings.Replace(valid, "severity: low", "severity: huge", 1),
		"unbound from":   valid + "  - { var: c, from: nope, edge: E }\n",
		"bad requires":   valid + "requires: [h]\n",
		"unbound key":    strings.Replace(valid, "finding_key: [h]", "finding_key: [z]", 1),
		"broken explain": strings.Replace(valid, "explain: e", "explain: '{{.h'", 1),
	}
	for name, text := range invalid {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestUnknownNamesCollectionError(t *testing.T) {
	text := "id: x\nversion: 1\ntitle: t\nseverity: low\nwhen: 'true'\nexplain: e\n" +
		"finding_key: [ep]\nrequires: [ep.san_match]\nmatch:\n  - { var: ep, type: Endpoint }\n"
	current, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	g := graph.New()
	g.AddNode("Endpoint", "a").AddFact(graph.Fact{
		Name: "tls_status", Value: "error: EOF", Kind: graph.FactObserved, Source: "test",
	})
	findings, err := Run(g, []*Check{current})
	if err != nil {
		t.Fatal(err)
	}
	want := "Not evaluated: missing ep.san_match because ep.tls_status failed: EOF"
	if findings[0].Explanation != want {
		t.Errorf("got %q, want %q", findings[0].Explanation, want)
	}
}

// Goal: a condition that reads a fact some matches lack, such as the certificate of a
// failed handshake, gives an unknown result that names the collector's error.
// Method: a condition that reads a missing fact on a node with an error status.
func TestUnknownFromConditionNamesCollectionError(t *testing.T) {
	text := "id: x\nversion: 1\ntitle: t\nseverity: low\nwhen: 'ep.san_match == \"none\"'\n" +
		"explain: e\nfinding_key: [ep]\nmatch:\n  - { var: ep, type: Endpoint }\n"
	current, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	g := graph.New()
	g.AddNode("Endpoint", "a").AddFact(graph.Fact{
		Name: "tls_status", Value: "error: EOF", Kind: graph.FactObserved, Source: "test",
	})
	findings, err := Run(g, []*Check{current})
	if err != nil {
		t.Fatal(err)
	}
	explanation := findings[0].Explanation
	if findings[0].Result != ResultUnknown ||
		!strings.HasSuffix(explanation, " because ep.tls_status failed: EOF") {
		t.Errorf("got %s: %q", findings[0].Result, explanation)
	}
}

func runFixture(t *testing.T, current *Check, fixturePath string) []string {
	t.Helper()
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var loaded fixture
	if err := decoder.Decode(&loaded); err != nil {
		t.Fatalf("%s: %v", fixturePath, err)
	}
	findings, err := Run(buildFixtureGraph(t, loaded), []*Check{current})
	if err != nil {
		t.Fatalf("%s: %v", fixturePath, err)
	}
	results := []string{}
	for _, finding := range findings {
		results = append(results, finding.Result)
		if finding.Result == ResultFail && len(finding.Fixes) != len(current.Fix) {
			t.Errorf("%s: a failing finding must render every fix", fixturePath)
		}
	}
	slices.Sort(results)
	expected := slices.Clone(loaded.Expect)
	slices.Sort(expected)
	if !slices.Equal(results, expected) {
		t.Errorf("%s: got %v, want %v (findings %+v)", fixturePath, results, expected, findings)
	}
	return results
}

func buildFixtureGraph(t *testing.T, loaded fixture) *graph.Graph {
	t.Helper()
	g := graph.New()
	nodes := map[string]*graph.Node{}
	for _, entry := range loaded.Nodes {
		node := g.AddNode(entry.Type, entry.Key)
		for name, value := range entry.Facts {
			node.AddFact(graph.Fact{
				Name: name, Value: value, Kind: graph.FactDeclared, Source: "fixture",
			})
		}
		nodes[entry.Var] = node
	}
	for _, edge := range loaded.Edges {
		from, to := nodes[edge[0]], nodes[edge[2]]
		if from == nil || to == nil {
			t.Fatalf("edge %v names an unknown var", edge)
		}
		g.AddEdge(from, edge[1], to)
	}
	return g
}
