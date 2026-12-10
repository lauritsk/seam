package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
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
//
// Usually only the headers are read. When the hostname's CNAME chain leads to one of the
// hosting services seam knows, such as AWS S3, HTTP also reads the start of each page. It
// links the Website to the name at the service with a SERVED_BY edge, records the
// service's name on that name as hosting_service, and records on the Website whether the
// service answered with the page it shows for a name that nobody has claimed, as
// service_unclaimed. If neither request returns a page, service_unclaimed is left out.
func HTTP(g *graph.Graph, hostname string, timeout time.Duration) {
	collectWebsite(g, hostname, "http://"+hostname+"/", "https://"+hostname+"/", nil, timeout)
}

// collectWebsite does the work of [HTTP]. It requests httpURL over plain HTTP and httpsURL
// over HTTPS, and trusts the certificate authorities in roots for HTTPS. [HTTP] passes the
// hostname's home page on the default ports and a nil roots, which means the system's
// certificate authorities. Tests pass URLs with the ports of local servers, and roots
// that trust the servers' certificates.
func collectWebsite(g *graph.Graph, hostname string, httpURL string, httpsURL string,
	roots *x509.CertPool, timeout time.Duration) {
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
			TLSClientConfig:   &tls.Config{RootCAs: roots},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	target, service, hosted := hostingTarget(g, host)
	var bodyLimit int64
	var pages []servicePage
	if hosted {
		g.AddEdge(site, "SERVED_BY", target)
		target.AddFact(graph.Fact{
			Name: "hosting_service", Value: service.name, Kind: graph.FactDerived,
			Source: httpSource,
		})
		bodyLimit = maxServiceBodyBytes
	}

	response, body, evidence, err := get(g, client, httpURL, bodyLimit)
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
		pages = append(pages, servicePage{response.StatusCode, body, evidence})
	}

	response, body, evidence, err = get(g, client, httpsURL, bodyLimit)
	if err != nil {
		site.AddFact(httpFact("https_status", "error: "+err.Error(), graph.FactObserved, ""))
	} else {
		site.AddFact(httpFact("https_status", response.Status, graph.FactObserved, evidence))
		hsts := response.Header.Get("Strict-Transport-Security")
		site.AddFact(httpFact("hsts", hsts, graph.FactDeclared, evidence))
		pages = append(pages, servicePage{response.StatusCode, body, evidence})
	}
	if hosted {
		recordUnclaimed(site, service, pages)
	}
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

// get requests rawURL and returns the response, the first bodyLimit bytes of its body, and
// the evidence hash. The evidence holds the status line, the headers, and the body bytes
// that were read. With a bodyLimit of zero, the body is not read at all.
func get(g *graph.Graph, client *http.Client, rawURL string, bodyLimit int64) (
	*http.Response, []byte, string, error) {
	response, err := client.Get(rawURL)
	var requestError *url.Error
	if errors.As(err, &requestError) {
		return nil, nil, "", requestError.Err // The Website node already names the URL.
	}
	if err != nil {
		return nil, nil, "", err
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, bodyLimit))
	_ = response.Body.Close()
	if err != nil {
		return nil, nil, "", err
	}
	head, err := httputil.DumpResponse(response, false)
	if err != nil {
		return nil, nil, "", err
	}
	return response, body, g.PutBlob(append(head, body...)), nil
}

func httpFact(name string, value any, kind graph.FactKind, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: kind, Source: httpSource,
		Tier: graph.TierStandard, Evidence: evidence,
	}
}
