package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// DoHProvider describes a DNS-over-HTTPS endpoint that speaks the JSON API.
type DoHProvider struct {
	Name string
	URL  string
}

// DefaultDoHProviders are two independent public resolvers. Asking two
// instead of one means a single provider's hiccup cannot masquerade as
// interference.
var DefaultDoHProviders = []DoHProvider{
	{Name: "cloudflare", URL: "https://cloudflare-dns.com/dns-query"},
	{Name: "google", URL: "https://dns.google/resolve"},
}

// dohHTTPClient is a package variable so tests can point it at a stub.
var dohHTTPClient = &http.Client{Timeout: 6 * time.Second}

// DoHResult holds what one provider answered for one host.
type DoHResult struct {
	Provider  string   `json:"provider"`
	Addresses []string `json:"addresses,omitempty"`
	Error     string   `json:"error,omitempty"`
	Millis    float64  `json:"millis"`
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// LookupDoH asks every configured provider for the A and AAAA records of
// host. Failures are recorded per provider and never fatal: a diagnostics
// run must survive one endpoint being unreachable.
func LookupDoH(ctx context.Context, host string) []DoHResult {
	out := make([]DoHResult, 0, len(DefaultDoHProviders))
	for _, p := range DefaultDoHProviders {
		out = append(out, lookupOneDoH(ctx, p, host))
	}
	return out
}

func lookupOneDoH(ctx context.Context, p DoHProvider, host string) DoHResult {
	res := DoHResult{Provider: p.Name}

	start := time.Now()
	var all []string
	for _, qtype := range []string{"A", "AAAA"} {
		addrs, err := queryDoH(ctx, p.URL, host, qtype)
		if err != nil {
			res.Error = err.Error()
			res.Millis = millisSince(start)
			return res
		}
		all = append(all, addrs...)
	}

	res.Addresses = uniqueStrings(all)
	res.Millis = millisSince(start)
	if len(res.Addresses) == 0 {
		res.Error = "no addresses returned"
	}
	return res
}

// queryDoH performs one A or AAAA lookup against one JSON DoH endpoint.
func queryDoH(ctx context.Context, endpoint, host, qtype string) ([]string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}

	q := u.Query()
	q.Set("name", host)
	q.Set("type", qtype)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("accept", "application/dns-json")

	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}

	var dr dohResponse
	if err := json.NewDecoder(resp.Body).Decode(&dr); err != nil {
		return nil, err
	}
	if dr.Status != 0 {
		// 3 is NXDOMAIN, 2 is SERVFAIL; both mean "no usable answer".
		return nil, fmt.Errorf("dns status %d", dr.Status)
	}

	var addrs []string
	for _, a := range dr.Answer {
		if a.Type == 1 || a.Type == 28 {
			addrs = append(addrs, a.Data)
		}
	}
	return addrs, nil
}

// Verdict is the overall conclusion for one host.
type Verdict string

const (
	// VerdictConsistent means the system resolver and DoH agree, and every
	// probed address completed TLS.
	VerdictConsistent Verdict = "CONSISTENT"

	// VerdictDNSDiffers means the address sets are disjoint but both work.
	// This is ordinary CDN behaviour and is NOT evidence of tampering.
	VerdictDNSDiffers Verdict = "DNS-DIFFERS"

	// VerdictResolverFails means the system resolver produced nothing while
	// public DoH resolvers answered. This is a strong signal.
	VerdictResolverFails Verdict = "RESOLVER-FAILS"

	// VerdictTLSBlocked means TCP opened on every address but no TLS
	// handshake completed. The classic signature of handshake inspection.
	VerdictTLSBlocked Verdict = "TLS-BLOCKED"

	// VerdictUnreachable means no address completed TLS and the cause is not
	// the handshake pattern above.
	VerdictUnreachable Verdict = "UNREACHABLE"

	// VerdictNoAddresses means neither the system resolver nor DoH returned
	// anything.
	VerdictNoAddresses Verdict = "NO-ADDRESSES"
)

// Comparison is the conclusion plus the reasoning behind it.
type Comparison struct {
	Verdict Verdict  `json:"verdict"`
	Notes   []string `json:"notes,omitempty"`
}

// Compare turns raw observations into a verdict. It deliberately separates
// "different" from "wrong": CDN and anycast hosts legitimately answer with
// different address sets depending on where the resolver sits.
func Compare(system Result, doh []DoHResult) Comparison {
	var dohAddrs []string
	for _, d := range doh {
		dohAddrs = append(dohAddrs, d.Addresses...)
	}

	if system.DNS != StatusOK {
		if len(dohAddrs) > 0 {
			return Comparison{
				Verdict: VerdictResolverFails,
				Notes: []string{
					"the system resolver returned no usable answer, while public DoH resolvers did",
					"this is a strong signal of DNS-level interference, not a CDN difference",
				},
			}
		}
		return Comparison{
			Verdict: VerdictNoAddresses,
			Notes: []string{
				"neither the system resolver nor public DoH resolvers returned an address",
				"the name may not exist, or all outbound DNS may be blocked",
			},
		}
	}

	opened, tlsBroken := 0, 0
	for _, a := range system.Results {
		if a.TCP != StatusOK {
			continue
		}
		opened++
		if a.TLS != StatusOK {
			tlsBroken++
		}
	}

	if opened > 0 && tlsBroken == opened {
		return Comparison{
			Verdict: VerdictTLSBlocked,
			Notes: []string{
				"every TCP connection opened, but no TLS handshake completed",
				"control connections opened, so routing and reachability are fine",
				"a middlebox inspecting the handshake is the usual cause",
				"confirm against another host on the same address before concluding",
			},
		}
	}

	if system.Reachable() == 0 {
		return Comparison{
			Verdict: VerdictUnreachable,
			Notes: []string{
				"no address completed both TCP and TLS",
				"inspect the per-address results above for the failing stage",
			},
		}
	}

	if len(dohAddrs) > 0 && disjoint(system.Addresses, dohAddrs) {
		return Comparison{
			Verdict: VerdictDNSDiffers,
			Notes: []string{
				"the system resolver and public DoH resolvers returned disjoint address sets",
				"this is normal for CDN and anycast hosts: answers depend on resolver location",
				"a difference is not, by itself, evidence of tampering",
			},
		}
	}

	return Comparison{
		Verdict: VerdictConsistent,
		Notes: []string{
			"the system resolver and DoH agree, and every probed address completed TLS",
		},
	}
}

// disjoint reports whether two address lists share no element.
func disjoint(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, x := range a {
		set[x] = struct{}{}
	}
	for _, y := range b {
		if _, ok := set[y]; ok {
			return false
		}
	}
	return true
}

// uniqueStrings removes duplicates while keeping first-seen order.
func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// millisSince renders elapsed time as milliseconds for reports.
func millisSince(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000
}
