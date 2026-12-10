package collect

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/lauritsk/seam/internal/graph"
)

const httpSource = "http"

// HTTP requests the hostname's home page over plain HTTP and over HTTPS, without following
// redirects, and records the answers on a Website node linked to the hostname.
//
// It records whether plain HTTP serves the site instead of redirecting to HTTPS, and the
// Strict-Transport-Security (HSTS) header, which tells browsers to use HTTPS for every
// later visit. It connects to the addresses already in the graph, so it sees the same
// servers as [TLS]. Call [DNS] for the hostname first.
func HTTP(g *graph.Graph, hostname string, timeout time.Duration) {
	host := g.AddNode("Hostname", hostname)
	addresses := resolvedAddresses(g, host)
	if len(addresses) == 0 {
		return
	}
	site := g.AddNode("Website", hostname)
	g.AddEdge(host, "HAS_WEBSITE", site)
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:       dialFirst(addresses, timeout),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	response, evidence, err := get(g, client, "http://"+hostname+"/")
	if err != nil {
		site.AddFact(httpFact("http_status", "error: "+err.Error(), graph.FactObserved, ""))
		if errors.Is(err, syscall.ECONNREFUSED) {
			site.AddFact(httpFact("plain_http_content", false, graph.FactDerived, ""))
		}
	} else {
		site.AddFact(httpFact("http_status", response.Status, graph.FactObserved, evidence))
		// URL schemes are case-insensitive, so "HTTPS://" is an upgrade too.
		upgraded := response.StatusCode >= 300 && response.StatusCode < 400 &&
			strings.HasPrefix(strings.ToLower(response.Header.Get("Location")), "https://")
		site.AddFact(httpFact("plain_http_content", !upgraded, graph.FactDerived, evidence))
	}

	response, evidence, err = get(g, client, "https://"+hostname+"/")
	if err != nil {
		site.AddFact(httpFact("https_status", "error: "+err.Error(), graph.FactObserved, ""))
		return
	}
	site.AddFact(httpFact("https_status", response.Status, graph.FactObserved, evidence))
	hsts := response.Header.Get("Strict-Transport-Security")
	site.AddFact(httpFact("hsts", hsts, graph.FactDeclared, evidence))
}

// dialFirst returns a dial function for [http.Transport] that ignores the hostname being
// requested. It connects to the first of addresses that accepts a connection, on the port
// the request asks for.
func dialFirst(addresses []*graph.Node, timeout time.Duration) func(
	context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _ string, target string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		dialer := &net.Dialer{Timeout: timeout}
		var firstErr error // An unreachable IPv6 address must not hide why IPv4 failed.
		for _, address := range addresses {
			connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.Key, port))
			if err == nil {
				return connection, nil
			}
			if firstErr == nil || errors.Is(firstErr, syscall.ENETUNREACH) {
				firstErr = err
			}
		}
		return nil, firstErr
	}
}

// get requests rawURL and stores the status line and headers as evidence. The body is not
// read, because only the headers matter.
func get(g *graph.Graph, client *http.Client, rawURL string) (*http.Response, string, error) {
	response, err := client.Get(rawURL)
	var requestError *url.Error
	if errors.As(err, &requestError) {
		return nil, "", requestError.Err // The Website node already names the URL.
	}
	if err != nil {
		return nil, "", err
	}
	_ = response.Body.Close()
	head, err := httputil.DumpResponse(response, false)
	if err != nil {
		return nil, "", err
	}
	return response, g.PutBlob(head), nil
}

func httpFact(name string, value any, kind graph.FactKind, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: kind, Source: httpSource,
		Tier: graph.TierStandard, Evidence: evidence,
	}
}
