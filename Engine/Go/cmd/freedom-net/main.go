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

	fmt.Printf("DNS:    %s (%s)\n", res.DNS, res.DNSTime.Round(time.Microsecond))
	if res.DNS != diagnostics.StatusOK {
		fmt.Println()
		fmt.Println("Diagnostics stopped: DNS resolution failed, no addresses to probe.")
		os.Exit(1)
	}

	fmt.Printf("IPs:    %d found\n", len(res.Addresses))
	fmt.Println()

	for i, ar := range res.Results {
		fmt.Printf("  [%d] %s (%s)\n", i+1, ar.IP, ar.Network)
		fmt.Printf("      TCP:  %-6s %s\n", ar.TCP, fmtDuration(ar.TCPTime))
		if ar.TLS == diagnostics.StatusSkipped {
			fmt.Printf("      TLS:  %-6s (not attempted)\n", ar.TLS)
		} else {
			fmt.Printf("      TLS:  %-6s %s\n", ar.TLS, fmtDuration(ar.TLSTime))
		}
	}

	fmt.Println()
	reachable := res.Reachable()
	fmt.Printf("Reachable: %d of %d addresses completed TCP + TLS.\n", reachable, len(res.Results))

	switch {
	case reachable == len(res.Results):
		fmt.Println("All resolved addresses are reachable. This does NOT prove DPI filtering is absent.")
	case reachable > 0:
		fmt.Println("Partial reachability: some addresses failed. Inspect per-IP results above.")
	default:
		fmt.Println("No address completed TCP + TLS. Check network, firewall or filtering.")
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
