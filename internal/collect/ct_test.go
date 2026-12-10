package collect

// Goal: --ct must still find subdomains when crt.sh is down, and say so when no service
// answers, because crt.sh is often slow or unavailable.
// Method: fake crt.sh and Cert Spotter services behind ctTransport, answering with
// canned bodies or failures.

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lauritsk/seam/internal/graph"
)

// fakeCT sends requests for crt.sh and Cert Spotter to handlers for the length of a test.
func fakeCT(t *testing.T, crtSh http.HandlerFunc, certSpotter http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "crt.sh" {
			crtSh(w, r)
		} else {
			certSpotter(w, r)
		}
	}))
	t.Cleanup(server.Close)
	ctTransport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		request = request.Clone(request.Context()) // Keeps Host, so the server can route.
		request.URL.Scheme, request.URL.Host = "http", server.Listener.Addr().String()
		return http.DefaultTransport.RoundTrip(request)
	})
	t.Cleanup(func() { ctTransport = nil })
}

// roundTripFunc lets an ordinary function serve as an [http.RoundTripper].
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// respond returns a handler that answers every request with body.
func respond(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

// unavailable answers every request with 503 Service Unavailable.
func unavailable(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "down", http.StatusServiceUnavailable)
}

// ctStatus returns the ct_status fact that CT recorded for example.com.
func ctStatus(t *testing.T, g *graph.Graph) graph.Fact {
	t.Helper()
	for _, fact := range g.Node("Hostname:example.com").Facts {
		if fact.Name == "ct_status" {
			return fact
		}
	}
	t.Fatal("no ct_status fact")
	return graph.Fact{}
}

func TestCTReadsCrtSh(t *testing.T) {
	var query string
	fakeCT(t, func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		// crt.sh puts every name of one certificate in one field, separated by new lines.
		_, _ = w.Write([]byte(`[{"name_value":"example.com\n*.example.com"},` +
			`{"name_value":"mail.example.com"}]`))
	}, unavailable)
	g := graph.New()

	names, err := CT(g, "example.com", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "*.example.com", "mail.example.com"}
	if !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
	if !strings.Contains(query, "q=example.com") || !strings.Contains(query, "exclude=expired") {
		t.Errorf("query: got %q", query)
	}
	if status := ctStatus(t, g); status.Value != "ok" || status.Source != "crt.sh" ||
		status.Evidence == "" {
		t.Errorf("ct_status: got %+v", status)
	}
}

func TestCTFallsBackToCertSpotter(t *testing.T) {
	fakeCT(t, unavailable, respond(`[{"dns_names":["example.com","www.example.com"]},`+
		`{"dns_names":["api.example.com"]}]`))
	g := graph.New()

	names, err := CT(g, "example.com", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "www.example.com", "api.example.com"}
	if !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
	if status := ctStatus(t, g); status.Value != "ok" || status.Source != "certspotter" {
		t.Errorf("ct_status: got %+v", status)
	}
}

func TestCTReportsWhenNoServiceAnswers(t *testing.T) {
	fakeCT(t, unavailable, respond("not json"))
	g := graph.New()

	names, err := CT(g, "example.com", time.Second)
	if err == nil || names != nil {
		t.Fatalf("got %q, %v, want an error", names, err)
	}
	for _, part := range []string{"crt.sh: HTTP 503", "Cert Spotter: invalid character"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not mention %q", err, part)
		}
	}
	status, _ := ctStatus(t, g).Value.(string)
	if !strings.HasPrefix(status, "error: ") {
		t.Errorf("ct_status: got %q", status)
	}
}
