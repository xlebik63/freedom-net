package diagnostics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// dohStub starts a fake DoH endpoint that always answers with body.
func dohStub(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/dns-json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// --- queryDoH ---------------------------------------------------------

func TestQueryDoH_KeepsOnlyAddressRecords(t *testing.T) {
	// A CNAME (type 5) must not be mistaken for an address.
	srv := dohStub(t, `{"Status":0,"Answer":[
		{"type":5,"data":"alias.example."},
		{"type":1,"data":"203.0.113.7"}
	]}`, http.StatusOK)

	addrs, err := queryDoH(context.Background(), srv.URL, "example.com", "A")
	if err != nil {
		t.Fatalf("queryDoH: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "203.0.113.7" {
		t.Fatalf("addrs = %v, want [203.0.113.7]", addrs)
	}
}

func TestQueryDoH_SendsNameAndType(t *testing.T) {
	var gotName, gotType, gotAccept string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotName = r.URL.Query().Get("name")
		gotType = r.URL.Query().Get("type")
		gotAccept = r.Header.Get("accept")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[]}`))
	}))
	defer srv.Close()

	if _, err := queryDoH(context.Background(), srv.URL, "example.org", "AAAA"); err != nil {
		t.Fatalf("queryDoH: %v", err)
	}
	if gotName != "example.org" {
		t.Fatalf("name = %q", gotName)
	}
	if gotType != "AAAA" {
		t.Fatalf("type = %q", gotType)
	}
	if gotAccept != "application/dns-json" {
		t.Fatalf("accept = %q", gotAccept)
	}
}

func TestQueryDoH_HTTPError(t *testing.T) {
	srv := dohStub(t, "nope", http.StatusInternalServerError)

	if _, err := queryDoH(context.Background(), srv.URL, "example.com", "A"); err == nil {
		t.Fatalf("expected an error for HTTP 500")
	}
}

func TestQueryDoH_DNSStatusError(t *testing.T) {
	// Status 3 is NXDOMAIN: a valid HTTP response with no usable answer.
	srv := dohStub(t, `{"Status":3}`, http.StatusOK)

	_, err := queryDoH(context.Background(), srv.URL, "does-not-exist.invalid", "A")
	if err == nil {
		t.Fatalf("expected an error for NXDOMAIN")
	}
	if !strings.Contains(err.Error(), "dns status 3") {
		t.Fatalf("error = %v, want a dns status error", err)
	}
}

func TestLookupDoH_RecordsPerProviderFailure(t *testing.T) {
	good := dohStub(t, `{"Status":0,"Answer":[{"type":1,"data":"203.0.113.9"}]}`, http.StatusOK)
	bad := dohStub(t, "boom", http.StatusBadGateway)

	orig := DefaultDoHProviders
	defer func() { DefaultDoHProviders = orig }()
	DefaultDoHProviders = []DoHProvider{
		{Name: "good", URL: good.URL},
		{Name: "bad", URL: bad.URL},
	}

	results := LookupDoH(context.Background(), "example.com")
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].Error != "" {
		t.Fatalf("good provider errored: %s", results[0].Error)
	}
	if len(results[0].Addresses) == 0 {
		t.Fatalf("good provider returned no addresses")
	}
	if results[1].Error == "" {
		t.Fatalf("bad provider should have recorded an error")
	}
}

// --- Compare ----------------------------------------------------------

func systemResult(dns string, addrs []string, probes ...AddressResult) Result {
	return Result{DNS: dns, Addresses: addrs, Results: probes}
}

func TestCompare_ResolverFailsWhenDoHSucceeds(t *testing.T) {
	sys := systemResult("ERROR: no such host", nil)
	doh := []DoHResult{{Provider: "cloudflare", Addresses: []string{"203.0.113.1"}}}

	got := Compare(sys, doh)
	if got.Verdict != VerdictResolverFails {
		t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictResolverFails)
	}
	if len(got.Notes) == 0 {
		t.Fatalf("a strong verdict must carry an explanation")
	}
}

func TestCompare_NoAddressesWhenBothFail(t *testing.T) {
	sys := systemResult("ERROR: no such host", nil)
	doh := []DoHResult{{Provider: "cloudflare", Error: "dns status 3"}}

	if got := Compare(sys, doh); got.Verdict != VerdictNoAddresses {
		t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictNoAddresses)
	}
}

func TestCompare_TLSBlockedWhenEveryTCPOpened(t *testing.T) {
	// TCP opened, TLS never completed: the handshake-inspection signature.
	sys := systemResult("OK", []string{"203.0.113.1", "203.0.113.2"},
		AddressResult{IP: "203.0.113.1", Network: "tcp4", TCP: StatusOK, TLS: "ERROR: EOF"},
		AddressResult{IP: "203.0.113.2", Network: "tcp4", TCP: StatusOK, TLS: "ERROR: EOF"},
	)
	doh := []DoHResult{{Provider: "cloudflare", Addresses: []string{"203.0.113.1"}}}

	got := Compare(sys, doh)
	if got.Verdict != VerdictTLSBlocked {
		t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictTLSBlocked)
	}
}

func TestCompare_NotTLSBlockedWhenOnlySomeFail(t *testing.T) {
	// One address completed TLS, so the site works: not a block.
	sys := systemResult("OK", []string{"203.0.113.1", "203.0.113.2"},
		AddressResult{IP: "203.0.113.1", Network: "tcp4", TCP: StatusOK, TLS: StatusOK},
		AddressResult{IP: "203.0.113.2", Network: "tcp4", TCP: StatusOK, TLS: "ERROR: EOF"},
	)
	doh := []DoHResult{{Provider: "cloudflare", Addresses: []string{"203.0.113.1"}}}

	if got := Compare(sys, doh); got.Verdict == VerdictTLSBlocked {
		t.Fatalf("a partially working host must not be reported as TLS-BLOCKED")
	}
}

func TestCompare_DNSDiffersIsInformationalOnly(t *testing.T) {
	// Disjoint sets, both reachable: ordinary CDN behaviour. The verdict
	// must say "different", and the notes must say it is not tampering.
	sys := systemResult("OK", []string{"203.0.113.1"},
		AddressResult{IP: "203.0.113.1", Network: "tcp4", TCP: StatusOK, TLS: StatusOK},
	)
	doh := []DoHResult{{Provider: "google", Addresses: []string{"198.51.100.9"}}}

	got := Compare(sys, doh)
	if got.Verdict != VerdictDNSDiffers {
		t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictDNSDiffers)
	}

	joined := strings.ToLower(strings.Join(got.Notes, " "))
	if !strings.Contains(joined, "normal for cdn") {
		t.Fatalf("notes must explain that CDN answers legitimately differ, got %q", got.Notes)
	}
	if !strings.Contains(joined, "not, by itself, evidence") {
		t.Fatalf("notes must not present a difference as proof, got %q", got.Notes)
	}
}

func TestCompare_ConsistentWhenSetsOverlap(t *testing.T) {
	sys := systemResult("OK", []string{"203.0.113.1"},
		AddressResult{IP: "203.0.113.1", Network: "tcp4", TCP: StatusOK, TLS: StatusOK},
	)
	doh := []DoHResult{{Provider: "cloudflare", Addresses: []string{"203.0.113.1"}}}

	if got := Compare(sys, doh); got.Verdict != VerdictConsistent {
		t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictConsistent)
	}
}

func TestCompare_Unreachable(t *testing.T) {
	sys := systemResult("OK", []string{"203.0.113.1"},
		AddressResult{IP: "203.0.113.1", Network: "tcp4", TCP: "ERROR: connection refused", TLS: StatusSkipped},
	)
	doh := []DoHResult{{Provider: "cloudflare", Addresses: []string{"203.0.113.1"}}}

	if got := Compare(sys, doh); got.Verdict != VerdictUnreachable {
		t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictUnreachable)
	}
}

// --- helpers ----------------------------------------------------------

func TestDisjoint(t *testing.T) {
	if !disjoint([]string{"a", "b"}, []string{"c", "d"}) {
		t.Fatalf("expected disjoint sets")
	}
	if disjoint([]string{"a", "b"}, []string{"b", "c"}) {
		t.Fatalf("overlapping sets must not be reported as disjoint")
	}
	if disjoint([]string{}, []string{"a"}) != true {
		t.Fatalf("empty set is disjoint from everything")
	}
}

func TestUniqueStrings(t *testing.T) {
	got := uniqueStrings([]string{"b", "a", "b", "c", "a"})
	want := []string{"b", "a", "c"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v (order must be first-seen)", got, want)
		}
	}
}
