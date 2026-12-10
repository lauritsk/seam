package collect

import (
	"bytes"
	"strings"

	"github.com/lauritsk/seam/internal/graph"
)

// maxServiceBodyBytes is how much of a page [HTTP] reads from a hosting service. The
// services in hostingServices put their "nobody has claimed this name" text near the top.
const maxServiceBodyBytes = 64 << 10

// hostingService describes a service that serves sites on its customers' own hostnames,
// which point to it with a CNAME record.
//
// When a customer deletes their site but keeps the CNAME record, anyone can sign up at the
// service, claim the same name, and serve their own content on the customer's hostname.
// This is called a subdomain takeover.
type hostingService struct {
	// name is the service's name as people know it, such as "AWS S3".
	name string
	// suffix is the DNS name the service's sites live under. A CNAME target belongs to the
	// service when it is this name or ends with a dot and this name.
	suffix string
	// unclaimedText appears in the service's page only when nobody has claimed the name
	// that was requested.
	unclaimedText string
}

// hostingServices lists the services that can-i-take-over-xyz marks as vulnerable and
// whose unclaimed page it recognizes by plain text that its own automated tests confirm.
// The entries come from
// https://github.com/EdOverflow/can-i-take-over-xyz/blob/5bd4e12837911c8475486f1da922c9b9c706e632/README.md
// and the comments link to the discussion of each one, where there is one.
//
// GitHub Pages and Heroku are not listed, because can-i-take-over-xyz marks them as edge
// cases rather than as vulnerable.
var hostingServices = []hostingService{
	// https://github.com/EdOverflow/can-i-take-over-xyz/issues/36
	{"AWS S3", "s3.amazonaws.com", "The specified bucket does not exist"},
	// https://github.com/EdOverflow/can-i-take-over-xyz/issues/97
	{"Bitbucket", "bitbucket.io", "Repository not found"},
	{"HatenaBlog", "hatenablog.com", "404 Blog is not found"},
	{"Help Scout", "helpscoutdocs.com", "No settings were found for this company:"},
	// https://github.com/EdOverflow/can-i-take-over-xyz/issues/198
	{"Surge.sh", "na-west1.surge.sh", "project not found"},
}

// lookupHostingService returns the hosting service that the DNS name belongs to, and
// reports whether there is one.
func lookupHostingService(name string) (hostingService, bool) {
	for _, service := range hostingServices {
		if name == service.suffix || strings.HasSuffix(name, "."+service.suffix) {
			return service, true
		}
	}
	return hostingService{}, false
}

// hostingTarget follows the host's CNAME chain and returns the first name in it that
// belongs to a hosting service, together with that service. The host's own name does not
// count, because only a CNAME record can be left behind pointing to a deleted site.
func hostingTarget(g *graph.Graph, host *graph.Node) (*graph.Node, hostingService, bool) {
	current := host
	for range maxCNAMEChain {
		aliases := g.EdgesOut(current.ID, "ALIAS_OF")
		if len(aliases) == 0 {
			return nil, hostingService{}, false
		}
		current = g.Node(aliases[0].To)
		if service, found := lookupHostingService(current.Key); found {
			return current, service, true
		}
	}
	return nil, hostingService{}, false
}

// servicePage is one response from a hosting service: its status code, the start of its
// body, and the evidence hash that holds both.
type servicePage struct {
	status   int
	body     []byte
	evidence string
}

// recordUnclaimed records the service_unclaimed fact on site. The fact is true when any of
// pages contains the service's unclaimed text, and false when none does.
//
// Redirects are skipped, because a redirect does not say whether the name is claimed. If
// only redirects are left, nothing is recorded, so checks report that they cannot decide.
func recordUnclaimed(site *graph.Node, service hostingService, pages []servicePage) {
	evidence := ""
	for _, page := range pages {
		if page.status >= 300 && page.status < 400 {
			continue
		}
		if bytes.Contains(page.body, []byte(service.unclaimedText)) {
			site.AddFact(httpFact("service_unclaimed", true, graph.FactObserved, page.evidence))
			return
		}
		evidence = page.evidence
	}
	if evidence != "" {
		site.AddFact(httpFact("service_unclaimed", false, graph.FactObserved, evidence))
	}
}
