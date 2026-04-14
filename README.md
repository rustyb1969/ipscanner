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

## Build Targets

```bash
make build-linux
make build-windows
```
