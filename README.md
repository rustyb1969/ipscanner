# Project Aegis: Sentinel Module

Sentinel is a portable, transparent network scanner written in Go for use by the Council.
The codebase is designed to run from removable media (including high-speed flash drives)
without machine-specific configuration.

## Core Rules

1. **Portability First**
   - Sentinel uses only relative paths.
   - Logs are written under `./data/logs/`.
   - No absolute paths are used in application logic.

2. **Go + Standard Library**
   - Implementation is in Go.
   - Only the Go standard library is used.

3. **Security and Transparency**
   - No telemetry, analytics, or phone-home behavior exists.
   - Every network interrogation attempt is logged locally to `./data/logs/sentinel.log`.

4. **Cross-Compilation**
   - `make build-linux` builds Linux binaries.
   - `make build-windows` builds Windows `.exe` binaries.

5. **Concurrency**
   - Goroutines and worker channels are used for scanning performance.

6. **Council Documentation**
   - Every function has a purpose comment for maintainability.

## Quick Start

```bash
go build ./cmd/sentinel
./sentinel -targets 127.0.0.1 -ports 22,80,443 -concurrency 32
```

## Target Syntax

Sentinel accepts mixed target expressions in a single `-targets` value:

- Hostnames or IPs: `example.org,127.0.0.1`
- IPv4 CIDR: `192.168.1.0/30`
- IPv4 range (full): `10.0.0.10-10.0.0.25`
- IPv4 range (shorthand end octet): `10.0.0.10-25`

Example:

```bash
./sentinel -targets "127.0.0.1,192.168.1.0/30,10.0.0.10-15" -ports 22,80
```

## Output Modes

Use `-output` to control scan result formatting:

- `text` (default): human-readable lines
- `json`: one JSON array
- `jsonl`: one JSON object per line

Example:

```bash
./sentinel -targets 127.0.0.1 -ports 22,80 -output json
```

## Scan Controls

Sentinel exposes control flags for safe, predictable operation:

- `-retries`: failed probe retry attempts (default `0`)
- `-per-host-interval`: minimum delay between probes for one host (default `0`, disabled)
- `-max-jobs`: maximum `targets x ports` jobs; `0` means unlimited

Example:

```bash
./sentinel \
  -targets "10.0.0.10-15" \
  -ports "22,80,443" \
  -retries 1 \
  -per-host-interval 50ms \
  -max-jobs 200
```

## Build Targets and Release Packaging

```bash
make build-linux
make build-windows
make release VERSION=1.0.0
```

`make release VERSION=<tag>` writes versioned artifacts under `./dist/v<tag>/`:

- `sentinel-v<tag>-linux-amd64`
- `sentinel-v<tag>-windows-amd64.exe`
- `SHA256SUMS`

## Testing

Run unit and integration tests:

```bash
go test ./...
```
