package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/xlebik63/freedom-net/Engine/Go/internal/diagnostics"
)

// hostReport is everything collected for one host in one run.
type hostReport struct {
	Host     string                  `json:"host"`
	Port     string                  `json:"port"`
	Attempts []diagnostics.Result    `json:"attempts"`
	DoH      []diagnostics.DoHResult `json:"doh,omitempty"`
	Verdict  string                  `json:"verdict"`
	Notes    []string                `json:"notes,omitempty"`
}

func main() {
	hosts := flag.String("host", "example.com", "comma-separated hosts to diagnose")
	port := flag.String("port", "443", "TCP port to check")
	timeout := flag.Duration("timeout", 30*time.Second, "overall timeout for all hosts")
	repeat := flag.Int("repeat", 1, "probes per host; use 2+ to compare cold and warm timings")
	useDoH := flag.Bool("doh", true, "compare the system resolver against public DoH resolvers")
	asJSON := flag.Bool("json", false, "print a JSON report instead of text")
	flag.Parse()

	if *repeat < 1 {
		*repeat = 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	reports := make([]hostReport, 0, 4)
	for _, h := range splitHosts(*hosts) {
		reports = append(reports, diagnose(ctx, h, *port, *repeat, *useDoH))
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			os.Exit(1)
		}
		return
	}

	renderText(reports)
}

// diagnose runs the full check for one host. The first attempt feeds the
// verdict; extra attempts exist to show how timings settle.
func diagnose(ctx context.Context, host, port string, repeat int, useDoH bool) hostReport {
	r := hostReport{Host: host, Port: port}

	for i := 0; i < repeat; i++ {
		r.Attempts = append(r.Attempts, diagnostics.Check(ctx, host, port))
	}

	var doh []diagnostics.DoHResult
	if useDoH {
		doh = diagnostics.LookupDoH(ctx, host)
		r.DoH = doh
	}

	cmp := diagnostics.Compare(r.Attempts[0], doh)
	r.Verdict = string(cmp.Verdict)
	r.Notes = cmp.Notes
	return r
}

// splitHosts parses the comma-separated host flag, dropping empty entries.
func splitHosts(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"example.com"}
	}
	return out
}

func renderText(reports []hostReport) {
	fmt.Println("================================")
	fmt.Println("       FREEDOM NET")
	fmt.Println("   NETWORK DIAGNOSTICS")
	fmt.Println("================================")

	for _, r := range reports {
		renderHost(r)
	}

	fmt.Println()
	fmt.Println("Diagnostics completed.")
}

func renderHost(r hostReport) {
	res := r.Attempts[0]

	fmt.Println()
	fmt.Printf("=== %s:%s ===\n", r.Host, r.Port)
	fmt.Printf("DNS:    %s %s\n", res.DNS, fmtDuration(res.DNSTime))

	if res.DNS == diagnostics.StatusOK {
		fmt.Printf("  system resolver: %s\n", strings.Join(res.Addresses, ", "))
	}

	for _, d := range r.DoH {
		if d.Error != "" {
			fmt.Printf("  %-10s DoH: unavailable (%s)\n", d.Provider, d.Error)
			continue
		}
		fmt.Printf("  %-10s DoH: %s\n", d.Provider, strings.Join(d.Addresses, ", "))
	}

	if len(res.Results) > 0 {
		fmt.Println()
		for i, ar := range res.Results {
			fmt.Printf("  [%d] %s (%s)\n", i+1, ar.IP, ar.Network)
			fmt.Printf("      TCP:  %-9s %s\n", ar.TCP, fmtDuration(ar.TCPTime))
			if ar.TLS == diagnostics.StatusSkipped {
				fmt.Printf("      TLS:  %-9s (not attempted)\n", ar.TLS)
			} else {
				fmt.Printf("      TLS:  %-9s %s\n", ar.TLS, fmtDuration(ar.TLSTime))
			}
		}

		fmt.Println()
		fmt.Printf("Reachable: %d of %d addresses completed TCP + TLS.\n", res.Reachable(), len(res.Results))
		for _, network := range []string{"tcp4", "tcp6"} {
			ok, total := res.CountByNetwork(network)
			if total == 0 {
				continue
			}
			fmt.Printf("  %s: %d of %d\n", network, ok, total)
		}
	}

	if len(r.Attempts) > 1 {
		fmt.Println()
		fmt.Println("Attempts (cold vs warm):")
		for i, a := range r.Attempts {
			fmt.Printf("  attempt %d: dns %s", i+1, fmtDuration(a.DNSTime))
			for _, ar := range a.Results {
				if ar.TCPTime > 0 {
					fmt.Printf("  %s tcp %s", ar.IP, fmtDuration(ar.TCPTime))
				}
			}
			fmt.Println()
		}
	}

	fmt.Println()
	fmt.Printf("Verdict: %s\n", r.Verdict)
	for _, n := range r.Notes {
		fmt.Printf("  - %s\n", n)
	}
}

// fmtDuration renders a duration for the report, or a dash when a stage
// was never attempted.
func fmtDuration(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	if d < time.Millisecond {
		return "(" + d.Round(time.Microsecond).String() + ")"
	}
	return "(" + d.Round(time.Millisecond).String() + ")"
}
