// Seam finds security problems that sit between a domain's DNS records, certificates, and
// TLS servers.
//
// It maps a domain into a graph of hostnames, addresses, certificates, and policies, then
// runs checks that compare what the domain declares with what its servers actually do.
// For example, it reports a certificate issued by a certificate authority that the
// domain's own CAA records do not allow.
//
// Usage:
//
//	seam scan [flags] hostname...
//
// The flags are:
//
//	-all
//		Also list the checks that passed. By default only failures and checks that
//		could not decide are listed.
//	-baseline file
//		Compare with an earlier scan saved with -json. New failures are marked, failures
//		that went away are listed, and only new failures change the exit status. A
//		missing file counts as a scan with no failures.
//	-checks directory
//		Also run the checks in this directory, each in its own <id>/check.yaml. The
//		check package documents the file format. A check may not reuse the ID of a
//		built-in check.
//	-resolver host:port
//		Query this DNS resolver. The default is the first resolver in
//		/etc/resolv.conf, or 1.1.1.1:53 if there is none.
//	-timeout duration
//		Time limit for each DNS query and TLS handshake. The default is 5s, and the
//		maximum is 1m.
//	-json file
//		Write the findings, the full graph, and the raw evidence as JSON.
//	-html file
//		Write a self-contained HTML report.
//
// Scanning sends ordinary DNS queries, completes one TLS handshake per address, requests the
// home page over HTTP and HTTPS, and fetches the MTA-STS policy file if the domain announces
// one: the same traffic a browser or a sending mail server would cause. seam scans up to 8
// hostnames at a time, with at most one TLS handshake to the same IP address at once.
//
// The exit status is 0 when no check failed, 1 when seam could not run, and 2 when at
// least one check failed. With -baseline, the status is 2 only when a check fails that did
// not fail in the baseline. Unknown results do not change the exit status.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/lauritsk/seam/checks"
	"github.com/lauritsk/seam/internal/check"
	"github.com/lauritsk/seam/internal/collect"
	"github.com/lauritsk/seam/internal/derive"
	"github.com/lauritsk/seam/internal/graph"
	"github.com/lauritsk/seam/internal/report"
)

const (
	maxTargets = 64
	// maxParallelTargets keeps a large scan from opening hundreds of connections at once.
	maxParallelTargets = 8
	resolverFallback   = "1.1.1.1:53"
	usage              = "usage: seam scan [-all] [-baseline file] [-checks directory] " +
		"[-resolver host:port] [-timeout 5s] [-json file] [-html file] hostname..."
)

// errChecksFailed reports that the scan completed and at least one check failed.
var errChecksFailed = errors.New("checks failed")

func main() {
	err := run(os.Args[1:])
	if errors.Is(err, errChecksFailed) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "seam:", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 0 || arguments[0] != "scan" {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	all := flags.Bool("all", false, "also list the checks that passed")
	checksDirectory := flags.String("checks", "",
		"also run the checks in `directory`, each in <id>/check.yaml")
	baselinePath := flags.String("baseline", "",
		"compare with an earlier scan saved with -json to `file`")
	resolver := flags.String("resolver", "",
		"query this DNS resolver, as `host:port` (default from /etc/resolv.conf)")
	timeout := flags.Duration("timeout", 5*time.Second,
		"time limit for each DNS query and TLS handshake, at most 1m")
	jsonPath := flags.String("json", "",
		"write the findings, graph, and evidence as JSON to `file`")
	htmlPath := flags.String("html", "", "write a self-contained HTML report to `file`")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	targets, err := parseTargets(flags.Args())
	if err != nil {
		return err
	}
	if *timeout <= 0 || *timeout > time.Minute {
		return errors.New("timeout must be greater than 0 and at most 1m")
	}
	if *resolver == "" {
		*resolver = systemResolver()
	}
	loaded, err := loadChecks(*checksDirectory)
	if err != nil {
		return err
	}
	var baseline []check.Finding
	if *baselinePath != "" {
		if baseline, err = readFindings(*baselinePath); err != nil {
			return err
		}
	}

	scan, err := scanTargets(targets, loaded, *resolver, *timeout)
	if err != nil {
		return err
	}
	added, removed := report.Changes(baseline, scan.Findings)
	printSummary(scan, *all, *baselinePath != "", added, removed)
	if err := writeFile(*jsonPath, scan, report.WriteJSON); err != nil {
		return err
	}
	if err := writeFile(*htmlPath, scan, report.WriteHTML); err != nil {
		return err
	}
	if len(added) > 0 {
		return errChecksFailed
	}
	return nil
}

func readFindings(path string) ([]check.Finding, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil // The first scheduled run has no baseline yet.
	}
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var saved report.Scan
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	return saved.Findings, nil
}

func parseTargets(arguments []string) ([]string, error) {
	if len(arguments) == 0 || len(arguments) > maxTargets {
		return nil, fmt.Errorf("give 1 to %d hostnames\n%s", maxTargets, usage)
	}
	targets := make([]string, 0, len(arguments))
	for _, argument := range arguments {
		name := collect.NormalizeName(argument)
		if net.ParseIP(name) != nil {
			return nil, fmt.Errorf("%q: give a hostname, not an IP address", argument)
		}
		if !validHostname(name) {
			return nil, fmt.Errorf("%q is not a valid hostname", argument)
		}
		if collect.IsPublicSuffix(name) {
			return nil, fmt.Errorf("%q is a public suffix, not a domain", argument)
		}
		targets = append(targets, name)
	}
	return targets, nil
}

// validHostname reports whether name is made only of letters, digits, hyphens, and dots, in
// labels of 1 to 63 characters that do not start or end with a hyphen. Internationalized
// names must be given in their "xn--" form.
func validHostname(name string) bool {
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			isLetter := character >= 'a' && character <= 'z'
			isDigit := character >= '0' && character <= '9'
			if !isLetter && !isDigit && character != '-' {
				return false
			}
		}
	}
	return true
}

func systemResolver() string {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(config.Servers) == 0 {
		fmt.Fprintf(os.Stderr, "seam: no system resolver found, using %s\n", resolverFallback)
		return resolverFallback
	}
	return net.JoinHostPort(config.Servers[0], config.Port)
}

// loadChecks returns the built-in checks plus any checks in directory. A check in directory
// may not reuse the ID of a built-in check, so it cannot quietly replace one.
func loadChecks(directory string) ([]*check.Check, error) {
	loaded, err := check.Load(checks.Files)
	if err != nil {
		return nil, fmt.Errorf("built-in checks: %w", err)
	}
	if directory == "" {
		return loaded, nil
	}
	extra, err := check.Load(os.DirFS(directory))
	if err != nil {
		return nil, fmt.Errorf("checks in %s: %w", directory, err)
	}
	if len(extra) == 0 {
		return nil, fmt.Errorf("no <id>/check.yaml files in %s", directory)
	}
	builtIn := map[string]bool{}
	for _, current := range loaded {
		builtIn[current.ID] = true
	}
	for _, current := range extra {
		if builtIn[current.ID] {
			return nil, fmt.Errorf("checks in %s: %q is a built-in check", directory, current.ID)
		}
	}
	return append(loaded, extra...), nil
}

// scanTargets collects each target into its own graph, in parallel, then merges the graphs
// and runs the checks over the result.
func scanTargets(
	targets []string, loaded []*check.Check, resolver string, timeout time.Duration,
) (report.Scan, error) {
	var err error
	scan := report.Scan{Targets: targets, StartedAt: time.Now().UTC()}
	client := &collect.DNSClient{Server: resolver, Timeout: timeout}
	graphs := make([]*graph.Graph, len(targets))
	slots := make(chan struct{}, maxParallelTargets)
	var wait sync.WaitGroup
	for index, target := range targets {
		wait.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			graphs[index] = scanTarget(client, target, timeout)
		})
	}
	wait.Wait()
	g := graph.New()
	for _, part := range graphs {
		g.Merge(part)
	}
	derive.EffectiveCAA(g)
	scan.Findings, err = check.Run(g, loaded)
	if err != nil {
		return report.Scan{}, err
	}
	scan.Graph = g.Snapshot()
	return scan, nil
}

// scanTarget runs every collector for one hostname and returns what they found.
func scanTarget(client *collect.DNSClient, target string, timeout time.Duration) *graph.Graph {
	g := graph.New()
	g.AddNode("Hostname", target).AddFact(graph.Fact{
		Name: "scan_target", Value: true, Kind: graph.FactDeclared, Source: "input",
	})
	collect.DNS(g, client, target)
	collect.TLS(g, target, timeout)
	collect.HTTP(g, target, timeout)
	collect.Mail(g, client, target, timeout)
	return g
}

func printSummary(scan report.Scan, all bool, compared bool, added, removed []string) {
	for _, finding := range scan.Findings {
		if finding.Result == check.ResultPass {
			if all {
				fmt.Printf("%-13s %s\n", "PASS", finding.Key)
			}
			continue
		}
		label := strings.ToUpper(finding.Result)
		if finding.Result == check.ResultFail {
			label += " " + finding.Severity
			if compared && slices.Contains(added, finding.Key) {
				label += " NEW"
			}
		}
		fmt.Printf("%-13s %s\n", label, finding.Title)
		fmt.Printf("              %s\n", finding.Key)
		if finding.Explanation != "" {
			fmt.Printf("              %s\n", finding.Explanation)
		}
		for _, fix := range finding.Fixes {
			fmt.Printf("              fix: %s\n", fix)
		}
	}
	skipped := 0
	for _, node := range scan.Graph.Nodes {
		for _, fact := range node.Facts {
			if fact.Name == "tls_skipped" {
				skipped++
			}
		}
	}
	if skipped > 0 {
		fmt.Printf("\nIPv6 addresses skipped because this machine has no IPv6 route: %d\n",
			skipped)
	}
	for _, key := range removed {
		fmt.Printf("%-13s %s\n", "NO LONGER FAILING", key)
	}
	counts := report.Counts(scan.Findings)
	if compared {
		fmt.Printf("\nCompared with the baseline: %d new, %d no longer failing\n",
			len(added), len(removed))
	}
	fmt.Printf("\n%d failed, %d unknown, %d passed · %d nodes, %d edges\n",
		counts[check.ResultFail], counts[check.ResultUnknown], counts[check.ResultPass],
		len(scan.Graph.Nodes), len(scan.Graph.Edges))
}

func writeFile(path string, scan report.Scan, write func(io.Writer, report.Scan) error) error {
	if path == "" {
		return nil
	}
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(file, scan); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
