package diagnostics

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// errTimeout is a synthetic error that is neither a route failure nor a
// refusal, used to prove classifyDialError keeps it as a generic error.
var errTimeout = timeoutError{}

type timeoutError struct{}

func (timeoutError) Error() string { return "i/o timeout" }

// --- TCP failure ------------------------------------------------------

func TestCheckAddress_TCPRefused(t *testing.T) {
	// Grab a port, then close it so nothing is listening.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res := checkAddress(ctx, "example.com", itoa(port), "127.0.0.1")

	if res.TCP == StatusOK {
		t.Fatalf("expected TCP failure, got OK")
	}
	if !strings.HasPrefix(res.TCP, "ERROR:") {
		t.Fatalf("TCP status should start with ERROR:, got %q", res.TCP)
	}
	if res.TLS != StatusSkipped {
		t.Fatalf("TLS should be SKIPPED after TCP failure, got %q", res.TLS)
	}
	if res.Network != "tcp4" {
		t.Fatalf("network = %q, want tcp4", res.Network)
	}
}

// --- TLS failure ------------------------------------------------------

func TestCheckAddress_TLSRejected(t *testing.T) {
	// Plain TCP server that closes immediately: TCP succeeds, TLS fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res := checkAddress(ctx, "example.com", itoa(ln.Addr().(*net.TCPAddr).Port), "127.0.0.1")

	if res.TCP != StatusOK {
		t.Fatalf("TCP = %q, want OK", res.TCP)
	}
	if res.TLS == StatusOK {
		t.Fatalf("expected TLS failure against plain TCP server")
	}
	if !strings.HasPrefix(res.TLS, "ERROR:") {
		t.Fatalf("TLS status should start with ERROR:, got %q", res.TLS)
	}
}

// --- full success path ------------------------------------------------

func TestCheckAddress_Success(t *testing.T) {
	cert := selfSignedCert(t, "example.com")

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	orig := newTLSConfig
	defer func() { newTLSConfig = orig }()
	newTLSConfig = func(host string) *tls.Config {
		return &tls.Config{
			ServerName: host,
			RootCAs:    certPool(t, cert),
			MinVersion: tls.VersionTLS12,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res := checkAddress(ctx, "example.com", itoa(ln.Addr().(*net.TCPAddr).Port), "127.0.0.1")

	if res.TCP != StatusOK {
		t.Fatalf("TCP = %q, want OK", res.TCP)
	}
	if res.TLS != StatusOK {
		t.Fatalf("TLS = %q, want OK", res.TLS)
	}
	if !res.OK() {
		t.Fatalf("OK() = false for a fully successful probe")
	}
	if res.TCPTime <= 0 || res.TLSTime <= 0 {
		t.Fatalf("durations should be > 0: tcp=%v tls=%v", res.TCPTime, res.TLSTime)
	}
}

// --- SNI / certificate binding ---------------------------------------

func TestCheckAddress_ServerNameMismatch(t *testing.T) {
	cert := selfSignedCert(t, "example.com")

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	orig := newTLSConfig
	defer func() { newTLSConfig = orig }()
	newTLSConfig = func(host string) *tls.Config {
		return &tls.Config{
			ServerName: host,
			RootCAs:    certPool(t, cert),
			MinVersion: tls.VersionTLS12,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Cert is for example.com; asking for another host must fail.
	res := checkAddress(ctx, "not-example.com", itoa(ln.Addr().(*net.TCPAddr).Port), "127.0.0.1")
	if res.TLS == StatusOK {
		t.Fatalf("expected certificate name mismatch to fail TLS")
	}
}

// --- DNS failure ------------------------------------------------------

func TestCheck_DNSFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res := Check(ctx, "freedom-net-test.invalid", "443")

	if res.DNS == StatusOK {
		t.Fatalf("DNS should fail for .invalid TLD")
	}
	if !strings.HasPrefix(res.DNS, "ERROR:") {
		t.Fatalf("DNS status should start with ERROR:, got %q", res.DNS)
	}
	if len(res.Results) != 0 {
		t.Fatalf("no addresses should be probed, got %d", len(res.Results))
	}
	if res.Reachable() != 0 {
		t.Fatalf("Reachable() = %d, want 0", res.Reachable())
	}
}

// --- ordering / aggregation -------------------------------------------

func TestResult_ReachableCountsOnlyFullSuccess(t *testing.T) {
	r := Result{Results: []AddressResult{
		{IP: "1.1.1.1", TCP: StatusOK, TLS: StatusOK},
		{IP: "2.2.2.2", TCP: StatusOK, TLS: StatusSkipped},
		{IP: "3.3.3.3", TCP: "ERROR: refused", TLS: StatusSkipped},
	}}
	if got := r.Reachable(); got != 1 {
		t.Fatalf("Reachable() = %d, want 1", got)
	}
}

func TestNetworkFor(t *testing.T) {
	if got := networkFor("8.8.8.8"); got != "tcp4" {
		t.Fatalf("networkFor(8.8.8.8) = %q", got)
	}
	if got := networkFor("2a06:98c1:3123:8000::1"); got != "tcp6" {
		t.Fatalf("networkFor(ipv6) = %q", got)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// selfSignedCert builds an in-memory TLS certificate valid for the given
// DNS name, usable as a local test server identity.
func selfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{dnsName},
		IPAddresses:           nil,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	return cert
}

// certPool returns a pool trusting the leaf certificate inside cert.
// It must be derived from the SAME certificate the test server uses,
// otherwise verification fails with "signed by unknown authority".
func certPool(t *testing.T, cert tls.Certificate) *x509.CertPool {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pool
}

// --- dial error classification ---------------------------------------

func TestClassifyDialError_NoRoute(t *testing.T) {
	// A missing route must be reported as NO-ROUTE, never as a generic
	// error: it says nothing about filtering, only about connectivity.
	err := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: os.NewSyscallError("connect", syscall.ENETUNREACH),
	}
	if got := classifyDialError(err); got != StatusNoRoute {
		t.Fatalf("classifyDialError(ENETUNREACH) = %q, want %q", got, StatusNoRoute)
	}
}

func TestClassifyDialError_HostUnreach(t *testing.T) {
	err := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH),
	}
	if got := classifyDialError(err); got != StatusNoRoute {
		t.Fatalf("classifyDialError(EHOSTUNREACH) = %q, want %q", got, StatusNoRoute)
	}
}

func TestClassifyDialError_Refused(t *testing.T) {
	err := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: os.NewSyscallError("connect", syscall.ECONNREFUSED),
	}
	got := classifyDialError(err)
	if got != "ERROR: connection refused" {
		t.Fatalf("classifyDialError(ECONNREFUSED) = %q", got)
	}
}

func TestClassifyDialError_TimeoutIsError(t *testing.T) {
	err := &net.OpError{Op: "dial", Net: "tcp", Err: errTimeout}
	got := classifyDialError(err)
	if got == StatusNoRoute {
		t.Fatalf("a timeout must not be classified as NO-ROUTE")
	}
	if !strings.HasPrefix(got, "ERROR:") {
		t.Fatalf("expected ERROR: prefix, got %q", got)
	}
}

// --- aggregation with NO-ROUTE ---------------------------------------

func TestResult_FilterSuspectIgnoresNoRoute(t *testing.T) {
	r := Result{Results: []AddressResult{
		{IP: "1.1.1.1", Network: "tcp4", TCP: StatusOK, TLS: StatusOK},
		{IP: "::1", Network: "tcp6", TCP: StatusNoRoute, TLS: StatusSkipped},
		{IP: "2.2.2.2", Network: "tcp4", TCP: "ERROR: connection refused", TLS: StatusSkipped},
	}}
	if got := r.FilterSuspect(); got != 1 {
		t.Fatalf("FilterSuspect() = %d, want 1 (NO-ROUTE must not count)", got)
	}
	if got := r.Reachable(); got != 1 {
		t.Fatalf("Reachable() = %d, want 1", got)
	}
}

func TestResult_CountByNetwork(t *testing.T) {
	r := Result{Results: []AddressResult{
		{IP: "1.1.1.1", Network: "tcp4", TCP: StatusOK, TLS: StatusOK},
		{IP: "2.2.2.2", Network: "tcp4", TCP: StatusNoRoute, TLS: StatusSkipped},
		{IP: "::1", Network: "tcp6", TCP: StatusNoRoute, TLS: StatusSkipped},
	}}
	if ok, total := r.CountByNetwork("tcp4"); ok != 1 || total != 2 {
		t.Fatalf("tcp4 = %d/%d, want 1/2", ok, total)
	}
	if ok, total := r.CountByNetwork("tcp6"); ok != 0 || total != 1 {
		t.Fatalf("tcp6 = %d/%d, want 0/1", ok, total)
	}
	if ok, total := r.CountByNetwork("tcp9"); ok != 0 || total != 0 {
		t.Fatalf("unknown network should be 0/0, got %d/%d", ok, total)
	}
}
