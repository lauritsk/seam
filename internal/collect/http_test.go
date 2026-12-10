package collect

// Goal: the HTTP collector must reach the servers that DNS returned rather than whatever the
// local resolver says, and keep the response headers as evidence.
// Method: loopback servers for dialing and fetching.

import (
	"context"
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
