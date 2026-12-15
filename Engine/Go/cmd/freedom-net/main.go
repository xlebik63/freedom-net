package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/xlebik63/freedom-net/Engine/Go/internal/diagnostics"
)

func main() {
	host := flag.String("host", "example.com", "host to diagnose")
	port := flag.String("port", "443", "TCP port to check")
	timeout := flag.Duration("timeout", 15*time.Second, "overall diagnostic timeout")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	fmt.Println("================================")
	fmt.Println("       FREEDOM NET")
	fmt.Println("   NETWORK DIAGNOSTICS")
	fmt.Println("================================")
	fmt.Println()
	fmt.Printf("Target: %s:%s\n", *host, *port)

	res := diagnostics.Check(ctx, *host, *port)

	fmt.Printf("DNS:    %s %s\n", res.DNS, fmtDuration(res.DNSTime))
	if res.DNS != diagnostics.StatusOK {
		fmt.Println()
		fmt.Println("Diagnostics stopped: DNS resolution failed, no addresses to probe.")
		os.Exit(1)
	}

	fmt.Printf("IPs:    %d found\n", len(res.Addresses))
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
	reachable := res.Reachable()
	fmt.Printf("Reachable: %d of %d addresses completed TCP + TLS.\n", reachable, len(res.Results))

	for _, network := range []string{"tcp4", "tcp6"} {
		ok, total := res.CountByNetwork(network)
		if total == 0 {
			continue
		}
		fmt.Printf("  %s: %d of %d\n", network, ok, total)
	}

	if suspect := res.FilterSuspect(); suspect > 0 {
		fmt.Printf("\n%d address(es) failed TCP for a reason other than a missing route.\n", suspect)
		fmt.Println("Inspect per-IP results above: those are the cases worth investigating.")
	}

	fmt.Println()
	fmt.Println("Diagnostics completed.")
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
