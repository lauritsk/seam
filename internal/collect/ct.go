package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lauritsk/seam/internal/graph"
)

// maxCTResponse is the most seam reads of a Certificate Transparency search, so that a huge
// or endless response cannot use up memory.
const maxCTResponse = 16 << 20

// ctTransport is the transport that CT sends its requests through. It is nil, so CT uses
// http.DefaultTransport, unless a test replaces it to reach fake services.
var ctTransport http.RoundTripper

// CT returns the DNS names in unexpired certificates issued for domain and its subdomains.
// Certificate Transparency (CT) logs are public lists of every certificate that trusted
// certificate authorities issue, so they reveal hostnames that DNS alone does not.
//
// CT asks crt.sh first and Cert Spotter if crt.sh fails, because crt.sh is often slow or
// down. It records the outcome as ct_status on the domain's Hostname node, with the service
// that answered as the fact's source, and returns an error when neither answers. The names
// come from a third party and are not validated: they can be wildcards, other domains, or
// not hostnames at all.
func CT(g *graph.Graph, domain string, timeout time.Duration) ([]string, error) {
	host := g.AddNode("Hostname", domain)
	client := &http.Client{Timeout: timeout, Transport: ctTransport}

	var entries []struct {
		NameValue string `json:"name_value"`
	}
	body, crtShErr := fetchJSON(client,
		"https://crt.sh/?output=json&exclude=expired&q="+domain, &entries)
	if crtShErr == nil {
		names := []string{}
		for _, entry := range entries {
			names = append(names, strings.Split(entry.NameValue, "\n")...)
		}
		host.AddFact(ctFact("ct_status", "ok", "crt.sh", g.PutBlob(body)))
		return names, nil
	}

	// shortcut: reads only the first page of Cert Spotter results, page with the after
	// parameter if the fallback misses names for domains with many certificates.
	var issuances []struct {
		DNSNames []string `json:"dns_names"`
	}
	body, err := fetchJSON(client, "https://api.certspotter.com/v1/issuances?domain="+domain+
		"&include_subdomains=true&expand=dns_names", &issuances)
	if err != nil {
		err = fmt.Errorf("crt.sh: %v, Cert Spotter: %v", crtShErr, err)
		host.AddFact(ctFact("ct_status", "error: "+err.Error(), "ct", ""))
		return nil, err
	}
	names := []string{}
	for _, issuance := range issuances {
		names = append(names, issuance.DNSNames...)
	}
	host.AddFact(ctFact("ct_status", "ok", "certspotter", g.PutBlob(body)))
	return names, nil
}

// fetchJSON gets address and decodes its JSON body into value. It also returns the raw body,
// to keep as evidence.
func fetchJSON(client *http.Client, address string, value any) ([]byte, error) {
	response, err := client.Get(address)
	var requestError *url.Error
	if errors.As(err, &requestError) {
		return nil, requestError.Err // The status already names the service.
	}
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxCTResponse))
	if err != nil {
		return nil, err
	}
	return body, json.Unmarshal(body, value)
}

func ctFact(name string, value any, source, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: graph.FactObserved, Source: source,
		Tier: graph.TierPassive, Evidence: evidence,
	}
}
