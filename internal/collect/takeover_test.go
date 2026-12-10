package collect

// Goal: a hostname that points at a hosting service must be judged by that service's
// unclaimed page, and only such hostnames may have their page bodies read.
// Method: tables of DNS names, small graphs with CNAME chains, and a loopback server that
// answers with a long body.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lauritsk/seam/internal/graph"
)

func TestLookupHostingServiceMatchesWholeLabels(t *testing.T) {
	tests := map[string]string{
		"assets.s3.amazonaws.com": "AWS S3",
		"na-west1.surge.sh":       "Surge.sh",
		"evils3.amazonaws.com":    "",
	}
	for name, want := range tests {
		service, found := lookupHostingService(name)
		if found != (want != "") || service.name != want {
			t.Errorf("%s: got %q (found %v), want %q", name, service.name, found, want)
		}
	}
}

// The service can sit anywhere in the chain. S3, for example, answers a bucket name with a
// further CNAME to one of its own servers.
func TestHostingTargetFollowsTheChain(t *testing.T) {
	g := graph.New()
	host := g.AddNode("Hostname", "www.example.com")
	middle := g.AddNode("Hostname", "cdn.example.net")
	bucket := g.AddNode("Hostname", "assets.s3.amazonaws.com")
	g.AddEdge(host, "ALIAS_OF", middle)
	g.AddEdge(middle, "ALIAS_OF", bucket)
	g.AddEdge(bucket, "ALIAS_OF", g.AddNode("Hostname", "s3-1-w.amazonaws.com"))

	target, service, found := hostingTarget(g, host)
	if !found || target != bucket || service.name != "AWS S3" {
		t.Errorf("got %v %q %v, want the bucket name", target, service.name, found)
	}

	// A name that is itself on the service, with no CNAME, is the service's own name.
	if _, _, found := hostingTarget(g, g.AddNode("Hostname", "team.bitbucket.io")); found {
		t.Error("a name without a CNAME record must not count as hosted")
	}
}

func TestRecordUnclaimed(t *testing.T) {
	service, _ := lookupHostingService("assets.s3.amazonaws.com")
	unclaimed := servicePage{404, []byte("The specified bucket does not exist"), "unclaimed"}
	claimed := servicePage{200, []byte("<html>Welcome</html>"), "claimed"}
	redirect := servicePage{301, nil, "redirect"}
	tests := []struct {
		name         string
		pages        []servicePage
		want         any
		wantEvidence string
	}{
		{"unclaimed", []servicePage{claimed, unclaimed}, true, "unclaimed"},
		{"claimed", []servicePage{claimed}, false, "claimed"},
		{"only a redirect", []servicePage{redirect}, nil, ""},
	}
	for _, test := range tests {
		site := graph.New().AddNode("Website", "www.example.com")
		recordUnclaimed(site, service, test.pages)
		got, present := site.Value("service_unclaimed")
		if test.want == nil {
			if present {
				t.Errorf("%s: got %v, want no fact", test.name, got)
			}
			continue
		}
		if got != test.want || site.Facts[0].Evidence != test.wantEvidence {
			t.Errorf("%s: got %v from %q, want %v from %q", test.name, got,
				site.Facts[0].Evidence, test.want, test.wantEvidence)
		}
	}
}

func TestGetReadsABoundedBody(t *testing.T) {
	page := strings.Repeat("a", maxServiceBodyBytes) + "beyond the limit"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(server.Close)
	g := graph.New()

	_, body, evidence, err := get(g, server.Client(), server.URL+"/", maxServiceBodyBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != maxServiceBodyBytes || bytes.Contains(body, []byte("beyond")) {
		t.Errorf("got %d bytes, want the first %d", len(body), maxServiceBodyBytes)
	}
	if !bytes.HasSuffix(g.Snapshot().Blobs[evidence], body) {
		t.Error("evidence does not end with the body that was read")
	}
}
