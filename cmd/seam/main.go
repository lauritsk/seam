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
//	seam scan [flags] -
//	seam --version
//
// The scan command checks each hostname and reports what it found. Given - instead of
// hostnames, it reads them from standard input, separated by spaces or new lines, so
// another tool can pipe them in. The --version flag prints the version of seam.
//
// Flags may come before or after the hostnames. The flags are:
//
//	--all
//		Also list the checks that passed. By default only failures and checks that
//		could not decide are listed.
//	--baseline file
//		Compare with an earlier scan saved with -o json=file. New failures are marked,
//		failures that went away are listed, and only new failures change the exit status.
//		A missing file counts as a scan with no failures.
//	--checks directory
//		Also run the checks in this directory, each in its own <id>/check.yaml. The
//		check package documents the file format. A check may not reuse the ID of a
//		built-in check.
//	--ct
//		Also scan the subdomains of each hostname's domain that Certificate Transparency
//		logs list, up to 64 hostnames in all. These public logs record every certificate
//		that trusted certificate authorities issue. seam asks crt.sh, or Cert Spotter if
//		crt.sh does not answer, so those services learn which domains you scan.
//	--fail-on severity
//		Exit with status 1 only when a failed check has at least this severity: info,
//		low, medium, high, or critical. The default, info, counts every failure.
//	-o, --output format[=file]
//		Write the results in this format: text (the default), json, sarif, or html.
//		Without =file the output goes to standard output. Repeat the flag to write
//		several formats, at most one of them to standard output. The json format holds
//		the findings, the full graph, and the raw evidence. The sarif format holds the
//		failed checks in SARIF 2.1.0, a standard JSON format for the results of analysis
//		tools that GitHub code scanning reads. It leaves out unknown results, which code
//		scanning would show as alerts. The html format is a self-contained page.
//	--resolver host[:port]
//		Query this DNS resolver. The port defaults to 53. The default resolver is the
//		first one in /etc/resolv.conf, or 1.1.1.1:53 if there is none.
//	--timeout duration
//		Time limit for each DNS query, TLS handshake, web request, and conversation
//		with a mail server. The default is 5s, and the maximum is 1m.
//	-h, --help
//		Show this help.
//
// Scanning sends ordinary DNS queries, completes one TLS handshake per address, requests the
// home page over HTTP and HTTPS, and fetches the MTA-STS policy file if the domain announces
// one. It also connects to each of the domain's mail servers on port 25, up to 8 servers and
// 4 addresses for each, and sends STARTTLS, the command that switches a mail connection to
// TLS. It sends no mail. That is the same traffic a browser or a sending mail server would
// cause. Only --ct contacts a third party. seam scans up to 8 hostnames at a time, with at
// most one TLS handshake to the same IP address at once.
//
// Many networks block outgoing connections to port 25. On such a network, the checks that
// need the mail servers report an unknown result that names the error.
//
// The exit status is 0 when no check failed, 1 when at least one check failed, and 2 when
// seam could not run. With --baseline, the status is 1 only when a check fails that did not
// fail in the baseline. With --fail-on, only failures of at least that severity count, and
// with both flags, only new ones of at least that severity. Unknown results do not change the
// exit status.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/pflag"
	"golang.org/x/net/publicsuffix"

	"github.com/lauritsk/seam/checks"
	"github.com/lauritsk/seam/internal/assert"
	"github.com/lauritsk/seam/internal/check"
	"github.com/lauritsk/seam/internal/collect"
	"github.com/lauritsk/seam/internal/derive"
	"github.com/lauritsk/seam/internal/graph"
	"github.com/lauritsk/seam/internal/report"
)

const (
	maxTargets = 64
	// maxInput is the most seam reads from standard input. It is far more than 64
	// hostnames need, and keeps a mistaken pipe from filling memory.
	maxInput = 1 << 20
	// maxParallelTargets keeps a large scan from opening hundreds of connections at once.
	maxParallelTargets = 8
	resolverFallback   = "1.1.1.1:53"
	usage              = "usage: seam scan [flags] hostname...\n       seam scan [flags] -"
)

// version is the release version of seam, such as "0.1.0". Release builds set it with
// -ldflags "-X main.version=0.1.0". It is empty after a plain go build or go install, and
// seam then prints the module version that Go recorded in the binary.
var version string

// errChecksFailed reports that the scan completed and at least one check failed.
var errChecksFailed = errors.New("checks failed")

func main() {
	err := run(os.Args[1:])
	if errors.Is(err, errChecksFailed) {
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "seam:", err)
		os.Exit(2)
	}
}

func run(arguments []string) error {
	if len(arguments) > 0 && slices.Contains([]string{"-h", "--help", "help"}, arguments[0]) {
		fmt.Println(usage + "\nRun seam scan --help for the flags.")
		return nil
	}
	if len(arguments) > 0 && slices.Contains([]string{"--version", "version"}, arguments[0]) {
		if info, ok := debug.ReadBuildInfo(); ok && version == "" {
			version = strings.TrimPrefix(info.Main.Version, "v")
		}
		fmt.Println("seam", version)
		return nil
	}
	if len(arguments) == 0 || arguments[0] != "scan" {
		return errors.New(usage)
	}
	options, targets, err := parseFlags(arguments[1:])
	if errors.Is(err, pflag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if options.resolver == "" {
		options.resolver = systemResolver()
	}
	loaded, err := loadChecks(options.checksDirectory)
	if err != nil {
		return err
	}
	var baseline []check.Finding
	if options.baselinePath != "" {
		if baseline, err = readFindings(options.baselinePath); err != nil {
			return err
		}
	}

	scan, err := scanTargets(targets, loaded, options)
	if err != nil {
		return err
	}
	added, removed := report.Changes(baseline, scan.Findings)
	text := summary(scan, options.all, options.baselinePath != "", added, removed)
	if err := writeOutputs(options.outputs, scan, text); err != nil {
		return err
	}
	if hasNewFailure(scan.Findings, added, options.failOn) {
		return errChecksFailed
	}
	return nil
}

// hasNewFailure reports whether any finding whose key is in added has at least the severity
// failOn. If it does, seam exits with status 1. added holds the keys of the failures that
// are new since the baseline, or of every failure when there is no baseline.
func hasNewFailure(findings []check.Finding, added []string, failOn string) bool {
	threshold := slices.Index(check.Severities, failOn)
	for _, finding := range findings {
		if slices.Contains(added, finding.Key) &&
			slices.Index(check.Severities, finding.Severity) >= threshold {
			return true
		}
	}
	return false
}

type options struct {
	all             bool
	baselinePath    string
	checksDirectory string
	ct              bool
	failOn          string
	outputs         []string
	resolver        string
	timeout         time.Duration
}

// parseFlags parses the arguments that follow "seam scan" and returns the options and the
// hostnames to scan. It returns pflag.ErrHelp after printing the help for -h or --help.
func parseFlags(arguments []string) (options, []string, error) {
	var chosen options
	flags := pflag.NewFlagSet("scan", pflag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s\n\nFlags:\n%s", usage, flags.FlagUsages())
	}
	flags.BoolVar(&chosen.all, "all", false, "also list the checks that passed")
	flags.StringVar(&chosen.baselinePath, "baseline", "",
		"compare with an earlier scan saved with -o json=`file`")
	flags.StringVar(&chosen.checksDirectory, "checks", "",
		"also run the checks in `directory`, each in <id>/check.yaml")
	flags.BoolVar(&chosen.ct, "ct", false,
		"also scan subdomains found in Certificate Transparency logs, "+
			"from crt.sh or Cert Spotter")
	flags.StringVar(&chosen.failOn, "fail-on", "info",
		"exit with status 1 only for failures of at least this `severity`: "+
			strings.Join(check.Severities, ", "))
	flags.StringArrayVarP(&chosen.outputs, "output", "o", []string{"text"},
		"write `format[=file]`, one of text, json, sarif, or html; repeatable")
	flags.StringVar(&chosen.resolver, "resolver", "",
		"query the DNS resolver at `host[:port]` (default from /etc/resolv.conf)")
	flags.DurationVar(&chosen.timeout, "timeout", 5*time.Second,
		"time limit for each DNS query, TLS handshake, and web request, at most 1m")
	if err := flags.Parse(arguments); err != nil {
		return options{}, nil, err
	}
	names := flags.Args()
	if slices.Equal(names, []string{"-"}) {
		input, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput))
		if err != nil {
			return options{}, nil, fmt.Errorf("read hostnames from standard input: %w", err)
		}
		names = strings.Fields(string(input))
	}
	targets, err := parseTargets(names)
	if err != nil {
		return options{}, nil, err
	}
	if chosen.timeout <= 0 || chosen.timeout > time.Minute {
		return options{}, nil, errors.New("--timeout must be greater than 0 and at most 1m")
	}
	if !slices.Contains(check.Severities, chosen.failOn) {
		return options{}, nil, fmt.Errorf("--fail-on must be one of %s",
			strings.Join(check.Severities, ", "))
	}
	if _, _, err := net.SplitHostPort(chosen.resolver); chosen.resolver != "" && err != nil {
		chosen.resolver = net.JoinHostPort(chosen.resolver, "53")
	}
	return chosen, targets, checkOutputs(chosen.outputs)
}

// writeOutputs writes scan once for each --output value, which checkOutputs has already
// accepted. text is the finished text report, because it depends on the command-line
// options.
func writeOutputs(outputs []string, scan report.Scan, text string) error {
	writers := map[string]func(io.Writer, report.Scan) error{
		"text": func(w io.Writer, _ report.Scan) error {
			_, err := io.WriteString(w, text)
			return err
		},
		"json":  report.WriteJSON,
		"sarif": report.WriteSARIF,
		"html":  report.WriteHTML,
	}
	for _, output := range outputs {
		format, path, _ := strings.Cut(output, "=")
		if err := writeOutput(path, scan, writers[format]); err != nil {
			return err
		}
	}
	return nil
}

// checkOutputs reports an unknown --output format, or more than one output without a file.
func checkOutputs(outputs []string) error {
	toStdout := 0
	for _, output := range outputs {
		format, path, _ := strings.Cut(output, "=")
		if !slices.Contains([]string{"text", "json", "sarif", "html"}, format) {
			return fmt.Errorf("--output %q: the format must be text, json, sarif, or html",
				output)
		}
		if path == "" {
			toStdout++
		}
	}
	if toStdout > 1 {
		return errors.New("only one --output can go to standard output; " +
			"give the others a file, as format=file")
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
// and runs the checks over the result. With --ct, it first adds the subdomains that
// Certificate Transparency logs list to the targets.
func scanTargets(targets []string, loaded []*check.Check, chosen options) (report.Scan, error) {
	var err error
	g := graph.New()
	given := len(targets)
	if chosen.ct {
		targets = discoverTargets(g, targets, chosen.timeout, collect.CT)
	}
	scan := report.Scan{Targets: targets, StartedAt: time.Now().UTC()}
	client := &collect.DNSClient{Server: chosen.resolver, Timeout: chosen.timeout}
	graphs := make([]*graph.Graph, len(targets))
	slots := make(chan struct{}, maxParallelTargets)
	var wait sync.WaitGroup
	for index, target := range targets {
		wait.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			graphs[index] = scanTarget(client, target, chosen.timeout, index >= given)
		})
	}
	wait.Wait()
	for _, part := range graphs {
		g.Merge(part)
	}
	derive.EffectiveCAA(g)
	derive.LeafCA(g)
	scan.Findings, err = check.Run(g, loaded)
	if err != nil {
		return report.Scan{}, err
	}
	scan.Graph = g.Snapshot()
	return scan, nil
}

// scanTarget runs every collector for one hostname and returns what they found. A
// discovered target came from Certificate Transparency logs, not from the command line.
func scanTarget(
	client *collect.DNSClient, target string, timeout time.Duration, discovered bool,
) *graph.Graph {
	source := "input"
	if discovered {
		source = "ct"
	}
	g := graph.New()
	g.AddNode("Hostname", target).AddFact(graph.Fact{
		Name: "scan_target", Value: true, Kind: graph.FactDeclared, Source: source,
	})
	collect.DNS(g, client, target)
	collect.TLS(g, target, timeout)
	collect.HTTP(g, target, timeout)
	collect.Mail(g, client, target, timeout)
	return g
}

// discoverTargets returns targets followed by the subdomains that Certificate Transparency
// logs list under each target's registrable domain, sorted, up to maxTargets in all. The
// registrable domain is the one its owner registered, such as example.com for
// www.example.com.
//
// lookup searches the logs once for each registrable domain. It returns the names the logs
// list for the domain and records the outcome of the search in g. scanTargets passes
// [collect.CT]. Tests pass a fake that needs no network.
func discoverTargets(
	g *graph.Graph, targets []string, timeout time.Duration,
	lookup func(g *graph.Graph, domain string, timeout time.Duration) ([]string, error),
) []string {
	seen := map[string]bool{}
	for _, target := range targets {
		seen[target] = true
	}
	searched := map[string]bool{}
	var found []string
	for _, target := range targets {
		domain, err := publicsuffix.EffectiveTLDPlusOne(target)
		assert.True(err == nil, "parseTargets rejects names without a registrable domain")
		if searched[domain] {
			continue
		}
		searched[domain] = true
		names, err := lookup(g, domain, timeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "seam: no Certificate Transparency results for %s: %v\n",
				domain, err)
		}
		for _, name := range hostnamesUnder(domain, names) {
			if !seen[name] {
				seen[name] = true
				found = append(found, name)
			}
		}
	}
	slices.Sort(found)
	if room := maxTargets - len(targets); len(found) > room {
		fmt.Fprintf(os.Stderr, "seam: Certificate Transparency logs list %d more hostnames, "+
			"scanning the first %d\n", len(found), room)
		found = found[:room]
	}
	targets = append(targets, found...)
	assert.True(len(targets) <= maxTargets, "discovery must stay within the target limit")
	return targets
}

// hostnamesUnder returns the names that are valid hostnames equal to or under domain,
// lowercased and without a trailing dot. A wildcard such as "*.example.com" becomes
// "example.com". Names from Certificate Transparency logs come from a third party, so they
// get the same validation as hostnames on the command line.
func hostnamesUnder(domain string, names []string) []string {
	var valid []string
	for _, name := range names {
		name = strings.TrimPrefix(collect.NormalizeName(name), "*.")
		if strings.HasSuffix("."+name, "."+domain) && validHostname(name) {
			valid = append(valid, name)
		}
	}
	return valid
}

// summary returns the text report: one entry per finding, then the totals.
func summary(scan report.Scan, all bool, compared bool, added, removed []string) string {
	var out strings.Builder
	for _, finding := range scan.Findings {
		if finding.Result == check.ResultPass {
			if all {
				fmt.Fprintf(&out, "%-13s %s\n", "PASS", finding.Key)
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
		fmt.Fprintf(&out, "%-13s %s\n", label, finding.Title)
		fmt.Fprintf(&out, "              %s\n", finding.Key)
		if finding.Explanation != "" {
			fmt.Fprintf(&out, "              %s\n", finding.Explanation)
		}
		for _, fix := range finding.Fixes {
			fmt.Fprintf(&out, "              fix: %s\n", fix)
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
		fmt.Fprintf(&out, "\nIPv6 addresses skipped because this machine has no IPv6 route: %d\n",
			skipped)
	}
	for _, key := range removed {
		fmt.Fprintf(&out, "%-13s %s\n", "NO LONGER FAILING", key)
	}
	counts := report.Counts(scan.Findings)
	if compared {
		fmt.Fprintf(&out, "\nCompared with the baseline: %d new, %d no longer failing\n",
			len(added), len(removed))
	}
	fmt.Fprintf(&out, "\n%d failed, %d unknown, %d passed · %d nodes, %d edges\n",
		counts[check.ResultFail], counts[check.ResultUnknown], counts[check.ResultPass],
		len(scan.Graph.Nodes), len(scan.Graph.Edges))
	return out.String()
}

// writeOutput writes scan to the file at path, or to standard output if path is empty.
func writeOutput(path string, scan report.Scan, write func(io.Writer, report.Scan) error) error {
	if path == "" {
		return write(os.Stdout, scan)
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
