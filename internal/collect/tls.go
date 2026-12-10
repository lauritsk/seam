package collect

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lauritsk/seam/internal/assert"
	"github.com/lauritsk/seam/internal/graph"
)

const (
	tlsSource           = "tls"
	tlsPort             = "443"
	maxAddressesPerHost = 16
)

// addressLocks holds a mutex for each IP address, so that scans running in parallel make
// at most one TLS handshake to the same server at a time.
var addressLocks sync.Map

// TLS connects to port 443 on every address the hostname resolves to and records what each
// server presents: the TLS version, the cipher suite, and the certificate chain. It sends
// the hostname as the server name (SNI), so each server returns the certificate a browser
// visiting that name would see.
//
// Each certificate's issuer is looked up in an embedded copy of the Common CA Database
// (CCADB), which lists the domains every trusted CA accepts in CAA records. An issuer that
// is not listed gets no such list, so checks that need it report an unknown result.
//
// If the machine running seam cannot reach IPv6 addresses at all, TLS skips the hostname's
// IPv6 addresses and records a "tls_skipped" fact on the hostname instead. Otherwise every
// site with both IPv4 and IPv6 addresses would get unknown results caused by the scanning
// machine rather than by the site.
//
// TLS reads the addresses from the graph, so call [DNS] for the hostname first.
func TLS(g *graph.Graph, hostname string, timeout time.Duration) {
	collectTLS(g, hostname, tlsPort, timeout)
}

// collectTLS does the work of [TLS]. It connects to each address on port, which [TLS] sets
// to 443, and records the port in each Endpoint node's key. Tests pass the port of a
// local server.
func collectTLS(g *graph.Graph, hostname string, port string, timeout time.Duration) {
	host := g.AddNode("Hostname", hostname)
	for _, address := range resolvedAddresses(g, host) {
		collectEndpoint(g, host, address, port, timeout)
	}
}

func resolvedAddresses(g *graph.Graph, host *graph.Node) []*graph.Node {
	current := host
	for range maxCNAMEChain {
		var addresses []*graph.Node
		for _, edge := range g.EdgesOut(current.ID, "RESOLVES_TO") {
			if len(addresses) < maxAddressesPerHost {
				addresses = append(addresses, g.Node(edge.To))
			}
		}
		if len(addresses) > 0 {
			return addresses
		}
		aliases := g.EdgesOut(current.ID, "ALIAS_OF")
		if len(aliases) == 0 {
			return nil
		}
		current = g.Node(aliases[0].To)
	}
	host.AddFact(tlsFact("tls_status", "error: cname chain too long", graph.FactObserved, ""))
	return nil
}

func collectEndpoint(
	g *graph.Graph, host *graph.Node, address *graph.Node, port string, timeout time.Duration,
) {
	lock, _ := addressLocks.LoadOrStore(address.Key, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	state, err := handshake(address.Key, port, host.Key, timeout)
	lock.(*sync.Mutex).Unlock()
	if errors.Is(err, syscall.ENETUNREACH) && strings.Contains(address.Key, ":") {
		skipped := address.Key + ": this machine has no IPv6 route"
		host.AddFact(tlsFact("tls_skipped", skipped, graph.FactObserved, ""))
		return
	}
	endpoint := g.AddNode("Endpoint", address.Key+"|"+port+"|tcp|"+host.Key)
	g.AddEdge(host, "HAS_ENDPOINT", endpoint)
	g.AddEdge(endpoint, "AT_IP", address)
	if err != nil {
		endpoint.AddFact(tlsFact("tls_status", "error: "+err.Error(), graph.FactObserved, ""))
		return
	}
	recordTLS(g, endpoint, state, host.Key)
}

// recordTLS records on endpoint what a server presented in a completed TLS handshake: the
// TLS version, the cipher suite, the certificate chain, and whether the certificate covers
// serverName and verifies.
func recordTLS(g *graph.Graph, endpoint *graph.Node, state tls.ConnectionState, serverName string) {
	certificates := state.PeerCertificates
	assert.True(len(certificates) > 0, "a completed handshake must carry a certificate")

	endpoint.AddFact(tlsFact("tls_status", "ok", graph.FactObserved, ""))
	version := tls.VersionName(state.Version)
	endpoint.AddFact(tlsFact("tls_version", version, graph.FactObserved, ""))
	cipher := tls.CipherSuiteName(state.CipherSuite)
	endpoint.AddFact(tlsFact("tls_cipher", cipher, graph.FactObserved, ""))
	match := sanMatch(certificates[0], serverName)
	endpoint.AddFact(tlsFact("san_match", match, graph.FactDerived, ""))
	verifyError := verifyChain(certificates, serverName)
	endpoint.AddFact(tlsFact("chain_valid", verifyError == "", graph.FactObserved, ""))
	if verifyError != "" {
		endpoint.AddFact(tlsFact("chain_error", verifyError, graph.FactObserved, ""))
	}
	recordChain(g, endpoint, certificates)
}

func handshake(
	address string, port string, serverName string, timeout time.Duration,
) (tls.ConnectionState, error) {
	dialer := &net.Dialer{Timeout: timeout}
	connection, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(address, port),
		inspectionConfig(serverName))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	state := connection.ConnectionState()
	_ = connection.Close()
	return state, nil
}

// inspectionConfig returns a TLS client configuration for recording what a server
// presents. seam inspects servers rather than trusting them, so it relaxes two settings
// that a normal client keeps strict:
//
//   - It skips certificate verification, so the handshake completes even when the
//     certificate is expired, untrusted, or for another name. verifyChain then checks the
//     chain itself and records the result as the chain_valid fact, which checks read.
//     With verification on, every bad certificate would look like a failed handshake.
//   - It accepts TLS 1.0 and 1.1, so seam can connect to servers that offer nothing newer
//     and report them. That is what the tls-legacy-version check looks for.
//
// Code scanning flags both settings. They are safe here because seam sends no secrets
// over these connections. It reads what the server presents and closes the connection.
func inspectionConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true,
	}
}

func sanMatch(certificate *x509.Certificate, hostname string) string {
	for _, name := range certificate.DNSNames {
		if NormalizeName(name) == hostname {
			return "exact"
		}
	}
	_, parent, _ := strings.Cut(hostname, ".")
	for _, name := range certificate.DNSNames {
		if NormalizeName(name) == "*."+parent {
			return "wildcard"
		}
	}
	return "none"
}

func verifyChain(certificates []*x509.Certificate, hostname string) string {
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates[1:] {
		intermediates.AddCert(certificate)
	}
	options := x509.VerifyOptions{DNSName: hostname, Intermediates: intermediates}
	if _, err := certificates[0].Verify(options); err != nil {
		return err.Error()
	}
	return ""
}

func recordChain(g *graph.Graph, endpoint *graph.Node, certificates []*x509.Certificate) {
	leaf := certificateNode(g, certificates[0])
	g.AddEdge(endpoint, "PRESENTS", leaf)
	previous := leaf
	for _, certificate := range certificates[1:] {
		current := certificateNode(g, certificate)
		g.AddEdge(previous, "CHAINS_TO", current)
		previous = current
	}
	g.AddEdge(leaf, "ISSUED_BY", caNode(g, certificates[0]))
	keySum := sha256.Sum256(certificates[0].RawSubjectPublicKeyInfo)
	g.AddEdge(leaf, "USES_KEY", g.AddNode("Key", hex.EncodeToString(keySum[:])))
	for _, name := range certificates[0].DNSNames {
		if !strings.HasPrefix(name, "*.") {
			g.AddEdge(leaf, "COVERS", g.AddNode("Hostname", NormalizeName(name)))
		}
	}
}

func certificateNode(g *graph.Graph, certificate *x509.Certificate) *graph.Node {
	sum := sha256.Sum256(certificate.Raw)
	node := g.AddNode("Certificate", hex.EncodeToString(sum[:]))
	if len(node.Facts) > 0 {
		return node
	}
	evidence := g.PutBlob(certificate.Raw)
	facts := map[string]any{
		"subject":              certificate.Subject.String(),
		"issuer":               certificate.Issuer.String(),
		"dns_names":            certificate.DNSNames,
		"not_before":           certificate.NotBefore.UTC().Format(time.RFC3339),
		"not_after":            certificate.NotAfter.UTC().Format(time.RFC3339),
		"signature_algorithm":  certificate.SignatureAlgorithm.String(),
		"public_key_algorithm": certificate.PublicKeyAlgorithm.String(),
		"is_ca":                certificate.IsCA,
	}
	for name, value := range facts {
		node.AddFact(tlsFact(name, value, graph.FactDeclared, evidence))
	}
	days := int(time.Until(certificate.NotAfter) / (24 * time.Hour))
	node.AddFact(tlsFact("expires_in_days", days, graph.FactDerived, ""))
	return node
}

func caNode(g *graph.Graph, leaf *x509.Certificate) *graph.Node {
	name, identifiers, known := lookupCA(leaf.AuthorityKeyId)
	if !known {
		name = leaf.Issuer.CommonName
		if len(leaf.Issuer.Organization) > 0 {
			name = leaf.Issuer.Organization[0]
		}
	}
	if name == "" {
		name = "unknown issuer"
	}
	node := g.AddNode("CA", strings.ToLower(name))
	if len(node.Facts) > 0 {
		return node
	}
	node.AddFact(tlsFact("display_name", name, graph.FactDeclared, ""))
	if known {
		node.AddFact(graph.Fact{
			Name: "caa_identifiers", Value: identifiers, Kind: graph.FactDerived, Source: "ccadb",
		})
	}
	return node
}

func tlsFact(name string, value any, kind graph.FactKind, evidence string) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: kind, Source: tlsSource,
		Tier: graph.TierStandard, Evidence: evidence,
	}
}
