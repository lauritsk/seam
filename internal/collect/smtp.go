package collect

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/lauritsk/seam/internal/graph"
)

const (
	smtpSource = "smtp"
	smtpPort   = "25"
	// ehloName is the name seam gives in EHLO, the command that opens an SMTP session.
	// Go's net/smtp package uses the same default.
	ehloName = "localhost"
	// maxMailServers and maxMailServerAddresses limit how many connections Mail makes for
	// one hostname.
	maxMailServers         = 8
	maxMailServerAddresses = 4
	// maxSMTPReplyBytes limits how much a mail server can send before the TLS handshake.
	maxSMTPReplyBytes = 64 << 10
)

// smtpResult is what one conversation with a mail server found.
type smtpResult struct {
	// err is set when the conversation failed before the server said whether it offers
	// STARTTLS, for example because the connection timed out or was refused.
	err      error
	starttls bool
	// tlsErr is set when the server offers STARTTLS but the TLS handshake failed.
	tlsErr error
	state  tls.ConnectionState
}

// collectMailServers connects to each of the host's mail servers on port, sends STARTTLS,
// and records the result on an Endpoint node. It reads the servers' addresses from the
// graph, so look them up first. tlsa maps each server's name to its usable TLSA records.
// Each endpoint of the server records whether its certificates match one of them.
//
// Connections to different addresses run in parallel. Like [TLS], it makes at most one
// connection to the same address at a time.
func collectMailServers(
	g *graph.Graph, host *graph.Node, port string, timeout time.Duration,
	tlsa map[string][]*dns.TLSA,
) {
	type connection struct {
		server, address *graph.Node
		result          smtpResult
	}
	var connections []*connection
	for _, server := range mailServers(g, host) {
		addresses := resolvedAddresses(g, server)
		if len(addresses) > maxMailServerAddresses {
			addresses = addresses[:maxMailServerAddresses]
		}
		for _, address := range addresses {
			connections = append(connections, &connection{server: server, address: address})
		}
	}
	var wait sync.WaitGroup
	for _, current := range connections {
		wait.Go(func() {
			lock, _ := addressLocks.LoadOrStore(current.address.Key, &sync.Mutex{})
			lock.(*sync.Mutex).Lock()
			defer lock.(*sync.Mutex).Unlock()
			current.result = smtpHandshake(current.address.Key, port, current.server.Key,
				timeout)
		})
	}
	wait.Wait()
	for _, current := range connections {
		recordMailEndpoint(g, current.server, current.address, port, current.result,
			tlsa[current.server.Key])
	}
}

// mailServers returns the host's mail servers, up to maxMailServers.
func mailServers(g *graph.Graph, host *graph.Node) []*graph.Node {
	var servers []*graph.Node
	for _, edge := range g.EdgesOut(host.ID, "MX") {
		if len(servers) < maxMailServers {
			servers = append(servers, g.Node(edge.To))
		}
	}
	return servers
}

// recordMailEndpoint records the result of one connection to a mail server. When tlsa
// holds the server's usable TLSA records and the TLS handshake completed, it also records
// whether the server's certificates match one of them, as dane_match.
func recordMailEndpoint(
	g *graph.Graph, server *graph.Node, address *graph.Node, port string, result smtpResult,
	tlsa []*dns.TLSA,
) {
	if errors.Is(result.err, syscall.ENETUNREACH) && strings.Contains(address.Key, ":") {
		skipped := address.Key + ": this machine has no IPv6 route"
		server.AddFact(smtpFact("smtp_skipped", skipped))
		return
	}
	endpoint := g.AddNode("Endpoint", address.Key+"|"+port+"|tcp|"+server.Key)
	g.AddEdge(server, "HAS_MAIL_ENDPOINT", endpoint)
	g.AddEdge(endpoint, "AT_IP", address)
	if result.err != nil {
		endpoint.AddFact(smtpFact("smtp_status", "error: "+result.err.Error()))
		return
	}
	endpoint.AddFact(smtpFact("smtp_status", "ok"))
	endpoint.AddFact(smtpFact("starttls", result.starttls))
	if !result.starttls {
		return
	}
	if result.tlsErr != nil {
		status := "error: " + result.tlsErr.Error()
		endpoint.AddFact(tlsFact("tls_status", status, graph.FactObserved, ""))
		return
	}
	recordTLS(g, endpoint, result.state, server.Key)
	if len(tlsa) > 0 {
		match := daneMatch(tlsa, result.state.PeerCertificates)
		endpoint.AddFact(graph.Fact{
			Name: "dane_match", Value: match, Kind: graph.FactDerived, Source: daneSource,
			Tier: graph.TierStandard,
		})
	}
}

// smtpHandshake connects to the mail server at address, reads its greeting, and sends EHLO.
// If the server offers STARTTLS, smtpHandshake sends it and completes a TLS handshake with
// serverName as the server name. Connecting may take up to timeout, and the conversation
// after that has another timeout to finish.
func smtpHandshake(address string, port string, serverName string, timeout time.Duration) smtpResult {
	connection, err := net.DialTimeout("tcp", net.JoinHostPort(address, port), timeout)
	if err != nil {
		return smtpResult{err: err}
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	reader := textproto.NewReader(bufio.NewReader(io.LimitReader(connection,
		maxSMTPReplyBytes)))
	writer := textproto.NewWriter(bufio.NewWriter(connection))
	if _, _, err := reader.ReadResponse(220); err != nil {
		return smtpResult{err: fmt.Errorf("greeting: %w", err)}
	}
	// A failed write shows up as an error reading the reply.
	_ = writer.PrintfLine("EHLO %s", ehloName)
	_, extensions, err := reader.ReadResponse(250)
	if err != nil {
		return smtpResult{err: fmt.Errorf("EHLO: %w", err)}
	}
	// The first line of the reply is the server's name, and each later line names one
	// extension.
	starttls := false
	for _, line := range strings.Split(extensions, "\n")[1:] {
		fields := strings.Fields(line)
		starttls = starttls || len(fields) > 0 && strings.EqualFold(fields[0], "STARTTLS")
	}
	if !starttls {
		_ = writer.PrintfLine("QUIT")
		return smtpResult{starttls: false}
	}
	_ = writer.PrintfLine("STARTTLS")
	if _, _, err := reader.ReadResponse(220); err != nil {
		return smtpResult{starttls: true, tlsErr: fmt.Errorf("STARTTLS: %w", err)}
	}
	secure := tls.Client(connection, inspectionConfig(serverName))
	if err := secure.Handshake(); err != nil {
		return smtpResult{starttls: true, tlsErr: err}
	}
	_, _ = io.WriteString(secure, "QUIT\r\n")
	return smtpResult{starttls: true, state: secure.ConnectionState()}
}

func smtpFact(name string, value any) graph.Fact {
	return graph.Fact{
		Name: name, Value: value, Kind: graph.FactObserved, Source: smtpSource,
		Tier: graph.TierStandard,
	}
}
