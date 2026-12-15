# Freedom Net

Open-source adaptive network accessibility toolkit for macOS.

## What it does today

`Engine/Go` contains a network diagnostic that checks, for a given host:

1. DNS resolution — which addresses the resolver actually returns.
2. TCP connect — to every returned address, separately.
3. TLS handshake — over the same connection, with correct SNI and full
   certificate verification.

Each stage has its own timeout, so one dead address cannot stall the run.

## Build and run

    cd Engine/Go
    go build -o /tmp/fn ./cmd/freedom-net
    /tmp/fn -host example.com -port 443

## Reading the output

    [1] 8.47.69.1 (tcp4)
        TCP:  OK        (32ms)
        TLS:  OK        (92ms)

Statuses:

- `OK` — the stage completed.
- `SKIPPED` — TLS was not attempted, because TCP already failed.
- `NO-ROUTE` — the operating system reported no usable route to this
  address. This is a local connectivity fact, for example a network
  without IPv6. It is **not** evidence of filtering.
- `ERROR: …` — the stage failed for a reason worth investigating.

`FilterSuspect()` counts only the last kind, so a plain `NO-ROUTE` never
raises a false alarm.

## Tests

    cd Engine/Go
    go test ./...

## Platform

- macOS, Apple Silicon (ARM64)
- Go 1.27.5

## Architecture

- SwiftUI — native macOS interface (planned)
- Go — network engine and diagnostic modules
- Network Extension — system network integration (planned)

## Principles

- Free and open source
- Privacy first
- Modular architecture
- No mandatory external servers
- Transparent network diagnostics

## License

GNU General Public License v3.0. See LICENSE.
