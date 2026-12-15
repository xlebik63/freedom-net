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
