// Package check loads seam's checks and runs them against a scan graph.
//
// A check is a YAML file, not code. It describes a pattern of connected nodes to look for,
// a condition that decides whether a match is a problem, and text that explains the
// problem and how to fix it. See [Definition] for the file format.
//
// Each match gets one of three results: [ResultPass], [ResultFail], or [ResultUnknown].
// When a fact the condition needs is missing, the result is unknown, never a quiet pass.
package check

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
	"text/template"

	"cel.dev/cel-go/cel"
	"go.yaml.in/yaml/v3"

	"github.com/lauritsk/seam/internal/graph"
)

const (
	// ResultFail means the condition found a problem.
	ResultFail = "fail"
	// ResultUnknown means the check could not decide, usually because a fact it needs is
	// missing.
	ResultUnknown = "unknown"
	// ResultPass means the condition found no problem.
	ResultPass = "pass"
)

const (
	maxChecks  = 1024
	maxSteps   = 16
	maxMatches = 100_000
	maxCELCost = 100_000
)

// Severities lists the severities a check can have, from least to most severe. Callers
// must not change it.
var Severities = []string{"info", "low", "medium", "high", "critical"}

var resultRank = map[string]int{ResultFail: 0, ResultUnknown: 1, ResultPass: 2}

// Step is one entry in a check's match pattern. Each step binds a variable to a node.
//
// The first step names a node Type, and every node of that type is a candidate. Each later
// step starts at the node bound to From and follows edges of type Edge to a neighbor,
// which must have the given Type if one is set.
type Step struct {
	// Var is the name the condition and templates use for the bound node.
	Var string `yaml:"var"`
	// Type limits the step to nodes of this type. The first step must set it.
	Type string `yaml:"type"`
	// From names the variable this step starts from. The first step must leave it empty.
	From string `yaml:"from"`
	// Edge is the type of edge to follow.
	Edge string `yaml:"edge"`
	// Direction is "out" (the default) to follow edges that start at the From node, or
	// "in" to follow edges that end there.
	Direction string `yaml:"direction"`
}

// Definition is the YAML form of a check. Unknown fields are rejected, so a typo cannot
// silently switch off part of a check.
type Definition struct {
	// ID identifies the check. It must match the name of the directory the check is in.
	ID string `yaml:"id"`
	// Version starts at 1 and goes up whenever the check's logic changes.
	Version int `yaml:"version"`
	// Title summarizes the problem the check finds, in one line.
	Title string `yaml:"title"`
	// Match is the pattern of connected nodes to look for. See [Step].
	Match []Step `yaml:"match"`
	// Requires lists the facts the condition needs, each written as "var.fact". If any of
	// them is missing, the condition is not evaluated and the result is unknown. The
	// explanation then names any error a collector recorded on that node, such as a failed
	// TLS handshake.
	Requires []string `yaml:"requires"`
	// When is a condition in CEL, the Common Expression Language (https://cel.dev). It
	// returns true when the match is a problem. Each variable is a map of the bound
	// node's attributes, as returned by [graph.Node.Attributes].
	//
	// A condition may read a fact that only some nodes have, as long as it reads it only
	// when the fact matters. For example, `!ep.starttls || !ep.chain_valid` needs
	// chain_valid only when starttls is true. If the condition does read a missing fact,
	// the result is unknown, and the explanation names any error a collector recorded on
	// the matched nodes.
	When string `yaml:"when"`
	// Severity is "info", "low", "medium", "high", or "critical".
	Severity string `yaml:"severity"`
	// FindingKey lists the variables that identify a finding. Matches with the same key
	// are merged into one finding. For example, a certificate served from five addresses
	// is reported once, not five times.
	FindingKey []string `yaml:"finding_key"`
	// Explain is a Go text/template that describes a failing match. It can use any
	// variable, such as {{.h.key}}, and the join function to format a list:
	// {{join .caa.issue_list ", "}}.
	Explain string `yaml:"explain"`
	// Fix lists templates, written like Explain, that say how to fix the problem.
	Fix []string `yaml:"fix"`
}

// Check is a check that has been parsed and compiled and is ready to run. Create one with
// [Load] or [Parse].
type Check struct {
	Definition
	varIndex  map[string]int
	condition cel.Program
	explain   *template.Template
	fixes     []*template.Template
}

// Finding is the result of one check for one finding key.
type Finding struct {
	// CheckID, CheckVersion, Title, and Severity are copied from the check.
	CheckID      string `json:"check_id"`
	CheckVersion int    `json:"check_version"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	// Result is ResultFail, ResultUnknown, or ResultPass.
	Result string `json:"result"`
	// Key identifies the finding across scans. It is the check ID followed by the IDs of
	// the nodes named in the check's FindingKey.
	Key string `json:"key"`
	// Instances is how many matches of the check share this key. For example, a check
	// keyed on a hostname matches once for each of its mail servers or addresses.
	Instances int `json:"instances"`
	// Bindings maps each variable of the reported match to the ID of its node.
	Bindings map[string]string `json:"bindings"`
	// Explanation describes the problem when the result is a failure, or says why the
	// check could not decide when the result is unknown.
	Explanation string `json:"explanation,omitempty"`
	// Fixes lists the steps that resolve a failure.
	Fixes []string `json:"fixes,omitempty"`
	// Missing lists the required facts that were absent when the result is unknown.
	Missing []string `json:"missing,omitempty"`
}

// Load reads and compiles every check in files. Each check is a check.yaml file in its own
// directory, and the directory name must match the check's ID.
func Load(files fs.FS) ([]*Check, error) {
	paths, err := fs.Glob(files, "*/check.yaml")
	if err != nil {
		return nil, err
	}
	if len(paths) > maxChecks {
		return nil, fmt.Errorf("%d checks exceed the limit of %d", len(paths), maxChecks)
	}
	checks := make([]*Check, 0, len(paths))
	for _, filePath := range paths {
		data, err := fs.ReadFile(files, filePath)
		if err != nil {
			return nil, err
		}
		parsed, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filePath, err)
		}
		if path.Dir(filePath) != parsed.ID {
			return nil, fmt.Errorf("%s: directory must match id %q", filePath, parsed.ID)
		}
		checks = append(checks, parsed)
	}
	return checks, nil
}

// Parse reads one check from YAML, validates it, and compiles its condition and templates.
func Parse(data []byte) (*Check, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var definition Definition
	if err := decoder.Decode(&definition); err != nil {
		return nil, err
	}
	varIndex, err := validate(definition)
	if err != nil {
		return nil, err
	}
	return compile(definition, varIndex)
}

func validate(definition Definition) (map[string]int, error) {
	if definition.ID == "" || definition.Title == "" || definition.When == "" {
		return nil, fmt.Errorf("id, title and when are required")
	}
	if definition.Version < 1 {
		return nil, fmt.Errorf("version must be at least 1")
	}
	if !slices.Contains(Severities, definition.Severity) {
		return nil, fmt.Errorf("unknown severity %q", definition.Severity)
	}
	if len(definition.Match) == 0 || len(definition.Match) > maxSteps {
		return nil, fmt.Errorf("match needs 1 to %d steps", maxSteps)
	}
	varIndex := map[string]int{}
	for index, step := range definition.Match {
		if err := validateStep(step, index, varIndex); err != nil {
			return nil, fmt.Errorf("match step %d: %w", index, err)
		}
		varIndex[step.Var] = index
	}
	if len(definition.FindingKey) == 0 {
		return nil, fmt.Errorf("finding_key is required")
	}
	for _, name := range definition.FindingKey {
		if _, bound := varIndex[name]; !bound {
			return nil, fmt.Errorf("finding_key names unbound var %q", name)
		}
	}
	for _, required := range definition.Requires {
		name, fact, found := strings.Cut(required, ".")
		if _, bound := varIndex[name]; !found || fact == "" || !bound {
			return nil, fmt.Errorf("requires entry %q must be <bound var>.<fact>", required)
		}
	}
	return varIndex, nil
}

func validateStep(step Step, index int, varIndex map[string]int) error {
	if step.Var == "" {
		return fmt.Errorf("var is required")
	}
	if _, duplicate := varIndex[step.Var]; duplicate {
		return fmt.Errorf("var %q is bound twice", step.Var)
	}
	if index == 0 {
		if step.Type == "" || step.From != "" {
			return fmt.Errorf("the first step needs a type and no from")
		}
		return nil
	}
	if _, bound := varIndex[step.From]; !bound {
		return fmt.Errorf("from %q is not bound by an earlier step", step.From)
	}
	if step.Edge == "" {
		return fmt.Errorf("edge is required")
	}
	if step.Direction != "" && step.Direction != "out" && step.Direction != "in" {
		return fmt.Errorf("direction must be out or in")
	}
	return nil
}

func compile(definition Definition, varIndex map[string]int) (*Check, error) {
	options := make([]cel.EnvOption, 0, len(definition.Match))
	for _, step := range definition.Match {
		options = append(options, cel.Variable(step.Var, cel.DynType))
	}
	environment, err := cel.NewEnv(options...)
	if err != nil {
		return nil, err
	}
	ast, issues := environment.Compile(definition.When)
	if issues.Err() != nil {
		return nil, fmt.Errorf("when: %w", issues.Err())
	}
	if !ast.OutputType().IsExactType(cel.BoolType) {
		return nil, fmt.Errorf("when must be a boolean expression")
	}
	program, err := environment.Program(ast, cel.CostLimit(maxCELCost))
	if err != nil {
		return nil, err
	}
	explain, err := parseTemplate(definition.ID, definition.Explain)
	if err != nil {
		return nil, fmt.Errorf("explain: %w", err)
	}
	compiled := &Check{
		Definition: definition, varIndex: varIndex, condition: program, explain: explain,
	}
	for index, text := range definition.Fix {
		fix, err := parseTemplate(definition.ID, text)
		if err != nil {
			return nil, fmt.Errorf("fix %d: %w", index, err)
		}
		compiled.fixes = append(compiled.fixes, fix)
	}
	return compiled, nil
}

func parseTemplate(name string, text string) (*template.Template, error) {
	functions := template.FuncMap{"join": joinValues}
	return template.New(name).Option("missingkey=error").Funcs(functions).Parse(text)
}

// Run evaluates every check against g and returns the findings, most urgent first:
// failures, then unknowns, then passes, each ordered by severity. Matches that share a
// finding key become one finding, which keeps the most urgent result and counts the
// matches in Instances.
func Run(g *graph.Graph, checks []*Check) ([]Finding, error) {
	byKey := map[string]*Finding{}
	for _, current := range checks {
		matches, err := current.match(g)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", current.ID, err)
		}
		for _, match := range matches {
			finding := current.evaluate(match)
			existing, seen := byKey[finding.Key]
			if !seen {
				byKey[finding.Key] = &finding
				continue
			}
			finding.Instances = existing.Instances + 1
			if resultRank[finding.Result] < resultRank[existing.Result] {
				*existing = finding
			} else {
				existing.Instances = finding.Instances
			}
		}
	}
	findings := make([]Finding, 0, len(byKey))
	for _, finding := range byKey {
		findings = append(findings, *finding)
	}
	sort.Slice(findings, func(i, j int) bool { return findingLess(findings[i], findings[j]) })
	return findings, nil
}

func findingLess(left Finding, right Finding) bool {
	if resultRank[left.Result] != resultRank[right.Result] {
		return resultRank[left.Result] < resultRank[right.Result]
	}
	if left.Severity != right.Severity {
		return slices.Index(Severities, left.Severity) > slices.Index(Severities, right.Severity)
	}
	return left.Key < right.Key
}

func (c *Check) match(g *graph.Graph) ([][]*graph.Node, error) {
	var matches [][]*graph.Node
	stack := [][]*graph.Node{{}}
	for len(stack) > 0 {
		if len(stack)+len(matches) > maxMatches {
			return nil, fmt.Errorf("more than %d partial matches", maxMatches)
		}
		partial := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if len(partial) == len(c.Match) {
			matches = append(matches, partial)
			continue
		}
		for _, candidate := range c.candidates(g, partial) {
			next := make([]*graph.Node, len(partial), len(c.Match))
			copy(next, partial)
			stack = append(stack, append(next, candidate))
		}
	}
	return matches, nil
}

func (c *Check) candidates(g *graph.Graph, partial []*graph.Node) []*graph.Node {
	step := c.Match[len(partial)]
	if step.From == "" {
		return g.NodesOfType(step.Type)
	}
	from := partial[c.varIndex[step.From]]
	edges := g.EdgesOut(from.ID, step.Edge)
	if step.Direction == "in" {
		edges = g.EdgesIn(from.ID, step.Edge)
	}
	var nodes []*graph.Node
	for _, edge := range edges {
		node := g.Node(edge.To)
		if step.Direction == "in" {
			node = g.Node(edge.From)
		}
		if step.Type == "" || node.Type == step.Type {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

func (c *Check) evaluate(match []*graph.Node) Finding {
	finding := Finding{
		CheckID: c.ID, CheckVersion: c.Version, Title: c.Title, Severity: c.Severity,
		Instances: 1, Bindings: map[string]string{}, Key: c.findingKey(match),
	}
	variables := map[string]any{}
	for index, step := range c.Match {
		variables[step.Var] = match[index].Attributes()
		finding.Bindings[step.Var] = match[index].ID
	}
	missing, reasons := c.missingFacts(match)
	if len(missing) > 0 {
		finding.Result = ResultUnknown
		finding.Missing = missing
		finding.Explanation = "Not evaluated: missing " + strings.Join(missing, ", ")
		if len(reasons) > 0 {
			finding.Explanation += " because " + strings.Join(reasons, " and ")
		}
		return finding
	}
	output, _, err := c.condition.Eval(variables)
	if err != nil {
		// The condition usually fails because it read a fact that this match lacks. A
		// collector error, such as a failed handshake, usually explains why.
		finding.Result = ResultUnknown
		finding.Explanation = "Not evaluated: " + err.Error()
		var reasons []string
		for index, step := range c.Match {
			reasons = append(reasons, collectorErrors(step.Var, match[index])...)
		}
		if len(reasons) > 0 {
			finding.Explanation += " because " + strings.Join(reasons, " and ")
		}
		return finding
	}
	if !output.Value().(bool) {
		finding.Result = ResultPass
		return finding
	}
	finding.Result = ResultFail
	if err := c.render(&finding, variables); err != nil {
		finding.Result = ResultUnknown
		finding.Explanation = "Not evaluated: template error: " + err.Error()
	}
	return finding
}

func (c *Check) findingKey(match []*graph.Node) string {
	parts := []string{c.ID}
	for _, name := range c.FindingKey {
		parts = append(parts, match[c.varIndex[name]].ID)
	}
	return strings.Join(parts, " ")
}

// missingFacts also returns the errors that collectors recorded on the nodes lacking a fact,
// as "error: ..." values of facts named "*_status". They usually explain the gap.
func (c *Check) missingFacts(match []*graph.Node) ([]string, []string) {
	var missing, reasons []string
	explained := map[string]bool{}
	for _, required := range c.Requires {
		name, fact, _ := strings.Cut(required, ".")
		node := match[c.varIndex[name]]
		if _, present := node.Value(fact); present {
			continue
		}
		missing = append(missing, required)
		if explained[name] {
			continue
		}
		explained[name] = true
		reasons = append(reasons, collectorErrors(name, node)...)
	}
	return missing, reasons
}

// collectorErrors returns the errors that collectors recorded on node, the node bound to
// the check variable name. Collectors record an error as a fact named "*_status" with a
// value that starts with "error: ".
func collectorErrors(name string, node *graph.Node) []string {
	var reasons []string
	attributes := node.Attributes()
	for _, key := range slices.Sorted(maps.Keys(attributes)) {
		value, isText := attributes[key].(string)
		if strings.HasSuffix(key, "_status") && isText && strings.HasPrefix(value, "error: ") {
			reasons = append(reasons, fmt.Sprintf("%s.%s failed: %s", name, key,
				strings.TrimPrefix(value, "error: ")))
		}
	}
	return reasons
}

func (c *Check) render(finding *Finding, variables map[string]any) error {
	var text strings.Builder
	if err := c.explain.Execute(&text, variables); err != nil {
		return err
	}
	finding.Explanation = strings.Join(strings.Fields(text.String()), " ")
	for _, fix := range c.fixes {
		text.Reset()
		if err := fix.Execute(&text, variables); err != nil {
			return err
		}
		finding.Fixes = append(finding.Fixes, strings.Join(strings.Fields(text.String()), " "))
	}
	return nil
}

func joinValues(value any, separator string) (string, error) {
	items, isList := value.([]any)
	if !isList {
		return "", fmt.Errorf("join needs a list, got %T", value)
	}
	if len(items) == 0 {
		return "(none)", nil
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, fmt.Sprint(item))
	}
	return strings.Join(parts, separator), nil
}
