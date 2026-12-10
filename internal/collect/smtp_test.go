package collect

// Goal: the mail server collector must record whether a server offers STARTTLS and what it
// presents after STARTTLS, and must record a blocked port 25 as an error, never as silence.
// Method: a fake SMTP server on loopback, with and without STARTTLS, and a closed port.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/lauritsk/seam/internal/graph"
)

// selfSignedCertificate returns a certificate for name that no CA has signed.
func selfSignedCertificate(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startSMTPServer serves one SMTP conversation on loopback and returns its port. With a
// certificate, the server offers STARTTLS and presents the certificate.
func startSMTPServer(t *testing.T, certificate *tls.Certificate) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		text := textproto.NewConn(connection)
		_ = text.PrintfLine("220 fake ESMTP")
		if line, err := text.ReadLine(); err != nil || !strings.HasPrefix(line, "EHLO ") {
			return
		}
		if certificate == nil {
			_ = text.PrintfLine("250-fake\r\n250 SIZE 1000")
			return
		}
		_ = text.PrintfLine("250-fake\r\n250-SIZE 1000\r\n250 STARTTLS")
		if line, err := text.ReadLine(); err != nil || line != "STARTTLS" {
			return
		}
		_ = text.PrintfLine("220 ready")
		secure := tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{*certificate}})
		_ = secure.Handshake()
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// scanMailServer records the mail server name, at 127.0.0.1, as the only mail server of
// example.com, connects to it on port, and returns its endpoint.
func scanMailServer(t *testing.T, name string, port string) (*graph.Graph, *graph.Node) {
	t.Helper()
	g := graph.New()
	host := g.AddNode("Hostname", "example.com")
	server := g.AddNode("Hostname", name)
	g.AddEdge(host, "MX", server)
	g.AddEdge(server, "RESOLVES_TO", g.AddNode("IP", "127.0.0.1"))
	collectMailServers(g, host, port, 5*time.Second)
	endpoints := g.EdgesOut(server.ID, "HAS_MAIL_ENDPOINT")
	if len(endpoints) != 1 {
		t.Fatalf("got %d endpoints, want 1", len(endpoints))
	}
	endpoint := g.Node(endpoints[0].To)
	if want := "127.0.0.1|" + port + "|tcp|" + name; endpoint.Key != want {
		t.Errorf("got endpoint %q, want %q", endpoint.Key, want)
	}
	return g, endpoint
}

func TestMailServerWithSTARTTLS(t *testing.T) {
	certificate := selfSignedCertificate(t, "starttls.example.com")
	port := startSMTPServer(t, &certificate)
	g, endpoint := scanMailServer(t, "starttls.example.com", port)

	want := map[string]any{
		"smtp_status": "ok", "starttls": true, "tls_status": "ok", "san_match": "exact",
		"chain_valid": false, // No CA signed the certificate.
	}
	for name, value := range want {
		if got := factValue(t, g, endpoint.ID, name); got != value {
			t.Errorf("%s: got %v, want %v", name, got, value)
		}
	}
	if _, found := endpoint.Value("tls_version"); !found {
		t.Error("the TLS version is missing")
	}
	if len(g.EdgesOut(endpoint.ID, "PRESENTS")) != 1 {
		t.Error("the endpoint does not record the certificate it presents")
	}
}

func TestMailServerWithoutSTARTTLS(t *testing.T) {
	port := startSMTPServer(t, nil)
	g, endpoint := scanMailServer(t, "plain.example.com", port)

	if got := factValue(t, g, endpoint.ID, "smtp_status"); got != "ok" {
		t.Errorf("smtp_status: got %v, want ok", got)
	}
	if got := factValue(t, g, endpoint.ID, "starttls"); got != false {
		t.Errorf("starttls: got %v, want false", got)
	}
	if _, found := endpoint.Value("tls_status"); found {
		t.Error("a server without STARTTLS must have no TLS facts")
	}
}

func TestMailServerRefusesConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close() // Nothing listens on the port now, so connecting is refused.
	g, endpoint := scanMailServer(t, "refused.example.com", port)

	status, _ := factValue(t, g, endpoint.ID, "smtp_status").(string)
	if !strings.HasPrefix(status, "error: ") || !strings.Contains(status, "refused") {
		t.Errorf("smtp_status: got %q, want a refused connection", status)
	}
	if _, found := endpoint.Value("starttls"); found {
		t.Error("a refused connection must not record whether STARTTLS is offered")
	}
}
