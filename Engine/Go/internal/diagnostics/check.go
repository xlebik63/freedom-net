package diagnostics

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// Timeouts are deliberately per-stage so that one slow or dead IP cannot
// consume the whole diagnostic budget.
const (
	DialTimeout      = 5 * time.Second
	HandshakeTimeout = 5 * time.Second

	// maxParallel limits how many IP addresses are probed at once.
	maxParallel = 4
)

// Status values used by Result and AddressResult.
const (
	StatusOK      = "OK"
	StatusSkipped = "SKIPPED"
)

// AddressResult holds the outcome of probing a single IP address.
type AddressResult struct {
	IP      string
	Network string // "tcp4" or "tcp6"
	TCP     string // "OK" or "ERROR: <reason>"
	TCPTime time.Duration
	TLS     string // "OK", "SKIPPED" or "ERROR: <reason>"
	TLSTime time.Duration
}

// OK reports whether both TCP and TLS succeeded for this address.
func (a AddressResult) OK() bool {
	return a.TCP == StatusOK && a.TLS == StatusOK
}

// Result holds the outcome of a full DNS/TCP/TLS diagnosis for one host.
type Result struct {
	Host      string
	Port      string
	DNS       string // "OK" or "ERROR: <reason>"
	DNSTime   time.Duration
	Addresses []string
	Results   []AddressResult
}

// Reachable reports how many probed addresses completed every stage.
func (r Result) Reachable() int {
	n := 0
	for _, a := range r.Results {
		if a.OK() {
			n++
		}
	}
	return n
}

// newTLSConfig builds the client TLS configuration for host. It is a
// package variable so tests can inject a custom root CA; production
// behaviour is a normal, verifying TLS client that sends SNI for host.
var newTLSConfig = func(host string) *tls.Config {
	return &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
}

// Check resolves host once and then probes TCP and TLS against every
// returned address. The address list is never re-resolved between stages:
// TCP and TLS for a given entry always use the same IP.
func Check(ctx context.Context, host, port string) Result {
	r := Result{Host: host, Port: port}

	start := time.Now()
	addresses, err := net.DefaultResolver.LookupHost(ctx, host)
	r.DNSTime = time.Since(start)

	if err != nil {
		r.DNS = fmt.Sprintf("ERROR: %v", err)
		return r
	}

	if len(addresses) == 0 {
		r.DNS = "ERROR: no IP addresses found"
		return r
	}

	r.Addresses = addresses
	r.DNS = StatusOK

	results := make([]AddressResult, len(addresses))
	sem := make(chan struct{}, maxParallel)
	var wg sync.WaitGroup

	for i, ip := range addresses {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// Index-based write keeps output order identical to DNS order.
			results[i] = checkAddress(ctx, host, port, ip)
		}(i, ip)
	}

	wg.Wait()
	r.Results = results
	return r
}

// checkAddress probes a single IP: first a TCP dial to that exact IP, then
// a TLS handshake over the same connection with ServerName set to host.
func checkAddress(ctx context.Context, host, port, ip string) AddressResult {
	ar := AddressResult{
		IP:      ip,
		Network: networkFor(ip),
		TLS:     StatusSkipped,
	}

	address := net.JoinHostPort(ip, port)
	dialer := net.Dialer{Timeout: DialTimeout}

	dialCtx, cancelDial := context.WithTimeout(ctx, DialTimeout)
	defer cancelDial()

	start := time.Now()
	conn, err := dialer.DialContext(dialCtx, "tcp", address)
	ar.TCPTime = time.Since(start)
	if err != nil {
		ar.TCP = fmt.Sprintf("ERROR: %v", err)
		return ar
	}
	ar.TCP = StatusOK
	defer conn.Close()

	tlsConn := tls.Client(conn, newTLSConfig(host))
	defer tlsConn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		if err := tlsConn.SetDeadline(deadline); err != nil {
			ar.TLS = fmt.Sprintf("ERROR: %v", err)
			return ar
		}
	}

	hsCtx, cancelHS := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancelHS()

	start = time.Now()
	err = tlsConn.HandshakeContext(hsCtx)
	ar.TLSTime = time.Since(start)
	if err != nil {
		ar.TLS = fmt.Sprintf("ERROR: %v", err)
		return ar
	}
	ar.TLS = StatusOK

	return ar
}

// networkFor returns the dial network label for an IP literal.
func networkFor(ip string) string {
	if strings.Contains(ip, ":") {
		return "tcp6"
	}
	return "tcp4"
}
