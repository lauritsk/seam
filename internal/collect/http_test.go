package collect

// Goal: the HTTP collector must reach the servers that DNS returned rather than whatever the
// local resolver says, keep the response headers as evidence, record whether plain HTTP
// serves the site or redirects to HTTPS, read the HSTS header, and record a refused
// connection as an error.
// Method: plain HTTP and HTTPS servers on loopback, and a loopback port that nothing
// listens on.

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lauritsk/seam/internal/graph"
)

// dialFirst must ignore the requested hostname, try the addresses in order, and keep the
// port the request asked for.
func TestDialFirstFallsBackToTheNextAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	g := graph.New()
	// On Linux, 127.0.0.2 is a loopback address. Nothing listens there, so it refuses.
	addresses := []*graph.Node{g.AddNode("IP", "127.0.0.2"), g.AddNode("IP", "127.0.0.1")}
	dial := dialFirst(addresses, time.Second)

	connection, err := dial(context.Background(), "tcp", "unresolvable.invalid:"+port)
	if err != nil {
		t.Fatalf("got %v, want a connection to the second address", err)
	}
	_ = connection.Close()

	_, err = dial(context.Background(), "tcp", "unresolvable.invalid:1")
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("got %v, want the refusal from the first address", err)
	}
}

func TestGetKeepsHeadersAsEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://example.com/")
		w.WriteHeader(http.StatusMovedPermanently)
		_, _ = w.Write([]byte("a body that is not kept"))
	}))
	t.Cleanup(server.Close)
	g := graph.New()

	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // Like HTTP, keep the redirect instead of following it.
	}

	response, body, evidence, err := get(g, client, server.URL+"/", 0)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusMovedPermanently {
		t.Errorf("status: got %d", response.StatusCode)
	}
	head := string(g.Snapshot().Blobs[evidence])
	if !strings.HasPrefix(head, "HTTP/1.1 301") || !strings.Contains(head, "Location: https://") {
		t.Errorf("evidence lacks the status line or headers: %q", head)
	}
	if len(body) != 0 || strings.Contains(head, "a body") {
		t.Errorf("evidence holds the body: %q", head)
	}

	server.Close()
	_, _, _, err = get(g, client, server.URL+"/", 0)
	if err == nil || strings.Contains(err.Error(), server.URL) {
		t.Errorf("got %v, want an error that does not repeat the URL", err)
	}
}

// closedPort returns a loopback port that nothing listens on, so connecting is refused.
func closedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close()
	return port
}

// scanWebsite requests name's home page from 127.0.0.1, over plain HTTP on httpPort and
// over HTTPS on httpsPort, trusting roots for HTTPS. It returns the graph and the Website
// node that collectWebsite records.
func scanWebsite(t *testing.T, name string, httpPort string, httpsPort string,
	roots *x509.CertPool) (*graph.Graph, *graph.Node) {
	t.Helper()
	g := loopbackGraph(name)
	httpURL := "http://" + net.JoinHostPort(name, httpPort) + "/"
	httpsURL := "https://" + net.JoinHostPort(name, httpsPort) + "/"
	collectWebsite(g, name, httpURL, httpsURL, roots, 5*time.Second)
	sites := g.NodesOfType("Website")
	if len(sites) != 1 || sites[0].Key != name {
		t.Fatalf("got websites %v, want %s", sites, name)
	}
	return g, sites[0]
}

func TestHTTPRecordsARedirectToHTTPS(t *testing.T) {
	const name = "secure.example.com"
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+name+"/", http.StatusMovedPermanently)
	}))
	t.Cleanup(plain.Close)
	// Trust the self-signed certificate, so that the HTTPS request succeeds.
	certificate := selfSignedCertificate(t, name)
	trusted, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	httpsPort := startTLSServer(t, certificate, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000")
			_, _ = w.Write([]byte("secure"))
		}))
	g, site := scanWebsite(t, name, serverPort(t, plain), httpsPort, roots)

	want := map[string]any{
		"http_status": "301 Moved Permanently", "plain_http_content": false,
		"https_status": "200 OK", "hsts": "max-age=63072000",
	}
	for fact, value := range want {
		if got := factValue(t, g, site.ID, fact); got != value {
			t.Errorf("%s: got %v, want %v", fact, got, value)
		}
	}
}

func TestHTTPRecordsPlainHTTPContent(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	t.Cleanup(plain.Close)
	g, site := scanWebsite(t, "plain.example.com", serverPort(t, plain), closedPort(t), nil)

	if got := factValue(t, g, site.ID, "http_status"); got != "200 OK" {
		t.Errorf("http_status: got %v, want 200 OK", got)
	}
	if got := factValue(t, g, site.ID, "plain_http_content"); got != true {
		t.Errorf("plain_http_content: got %v, want true", got)
	}
}

func TestHTTPRecordsARefusedConnection(t *testing.T) {
	g, site := scanWebsite(t, "refused.example.com", closedPort(t), closedPort(t), nil)

	for _, fact := range []string{"http_status", "https_status"} {
		status, _ := factValue(t, g, site.ID, fact).(string)
		if !strings.HasPrefix(status, "error: ") || !strings.Contains(status, "refused") {
			t.Errorf("%s: got %q, want a refused connection", fact, status)
		}
	}
	// Nothing answers over plain HTTP, so plain HTTP serves no content.
	if got := factValue(t, g, site.ID, "plain_http_content"); got != false {
		t.Errorf("plain_http_content: got %v, want false", got)
	}
}
