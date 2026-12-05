# pqc-scanner

**pqc-scanner** is a lightweight, zero-dependency Go security scanner and Model Context Protocol (MCP) server that audits source code and configuration files for quantum-vulnerable cryptographic primitives and provides actionable migration guidance aligned with NIST Post-Quantum Cryptography (PQC) standards.

Built strictly with the Go standard library (`go build ./...`), it works both as a standalone CLI for developers/CI pipelines and as a stdio MCP server for AI coding agents such as Grok, Claude Desktop, Cursor, or any MCP-compatible client.

---

## Architecture

```text
pqc-scanner/
├── cmd/
│   ├── pqc-scan/          # Standalone CLI entrypoint (human-readable & JSON output)
│   └── pqc-mcp/           # MCP stdio server entrypoint (JSON-RPC 2.0)
├── pkg/
│   ├── scanner/
│   │   ├── report.go      # Report models, deterministic sorting, Text/JSON formatters
│   │   ├── rules.go       # NIST PQC detection rules & migration recommendations
│   │   └── scanner.go     # Directory walker, binary file probe, rule evaluator
│   └── mcp/
│       ├── protocol.go    # JSON-RPC 2.0 & MCP protocol structures
│       └── server.go      # Stdio transport loop (initialize, tools/list, tools/call)
└── testdata/              # Sample Go, Python, YAML, and PEM fixtures
```

---

## Build & Test

Requires Go 1.22+ (tested on Go 1.27). Zero external dependencies and no network access required.

```bash
# Build both CLI and MCP server binaries
go build ./...

# Run unit tests
go test -v ./...

# Install binaries into $GOBIN
go install ./cmd/pqc-scan ./cmd/pqc-mcp
```

---

## CLI Usage (`pqc-scan`)

Scan a repository directory or a single file:

```bash
# Human-readable audit report
go run ./cmd/pqc-scan ./testdata

# Structured JSON output
go run ./cmd/pqc-scan --format json ./testdata

# Filter by severity and fail CI when quantum-vulnerable primitives exist
go run ./cmd/pqc-scan --min-severity HIGH --fail-on-findings ./my-repo
```

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--path` | `.` (or 1st positional arg) | Target directory or file to scan |
| `--format` | `text` | Output format (`text` or `json`) |
| `--pretty` | `true` | Pretty-print JSON output when `--format=json` |
| `--min-severity` | `""` | Minimum severity threshold (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) |
| `--fail-on-findings` | `false` | Exit with code `2` if blocking findings are detected |
| `--timeout` | `2m` | Maximum scan duration |

### Example CLI Output (Text)

```text
========================================================================
PQC Migration Readiness Report
========================================================================
Target:         /workspace/pqc-scanner/testdata
Scanned At:     2026-12-05T14:45:30Z
Duration:       2 ms
Files Scanned:  4 (skipped: 0)
Total Findings: 24
Severity:       CRITICAL=7  HIGH=13  MEDIUM=4  LOW=0
PQC Status:     ACTION REQUIRED (Quantum-vulnerable primitives detected)

[1] [CRITICAL] Deprecated MD5 Hash Function (PQC-HASH-001)
    Location:       sample.go:7:3
    Primitive:      MD5 (hash)
    Snippet:        "crypto/md5"
    Risk:           MD5 is cryptographically broken against classical collision attacks and provides insufficient preimage resistance against Grover's algorithm.
    Migration:      Replace MD5 with SHA-256, SHA-384, or SHA3-256 (at least 256-bit output for post-quantum security margins).
    NIST Standard:  FIPS 180-4 (SHA-256) / FIPS 202 (SHA3-256)
------------------------------------------------------------------------
```

---

## MCP Server Integration (`pqc-mcp`)

`pqc-mcp` speaks Model Context Protocol (`2024-11-05`) over `stdin`/`stdout` using newline-delimited JSON-RPC 2.0 messages. All diagnostic logs go exclusively to `stderr`.

### Supported MCP Methods

* `initialize` — Advertises tools capability and server metadata.
* `notifications/initialized` — Lifecycle notification handling.
* `ping` — Health check.
* `tools/list` — Exposes the `scan_pqc_risks` tool.
* `tools/call` — Executes `scan_pqc_risks` and returns the full structured JSON Report so an AI agent can inspect exact file paths, line numbers, and NIST PQC recommendations to propose migration patches.

### `mcp.json` Configuration

Build the binary first:

```bash
go build -o /usr/local/bin/pqc-mcp ./cmd/pqc-mcp
```

Add `pqc-scanner` to your `mcp.json`:

```json
{
  "mcpServers": {
    "pqc-scanner": {
      "command": "/usr/local/bin/pqc-mcp",
      "args": []
    }
  }
}
```

Or run directly via `go run` during local development:

```json
{
  "mcpServers": {
    "pqc-scanner": {
      "command": "go",
      "args": ["run", "./cmd/pqc-mcp"],
      "cwd": "/absolute/path/to/pqc-scanner"
    }
  }
}
```

### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "scan_pqc_risks",
    "arguments": {
      "path": "/workspace/my-service",
      "min_severity": "HIGH"
    }
  }
}
```

---

## Detection Rules & NIST PQC Mapping

| Rule ID | Primitive | Severity | Recommended NIST PQC Target |
| :--- | :--- | :--- | :--- |
| `PQC-RSA-001` / `002` | RSA (code & PEM keys) | `HIGH` | ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204) |
| `PQC-RSA-003` | Static `TLS_RSA_WITH_*` / RSA-1024 | `CRITICAL` | X25519+ML-KEM-768 + ML-DSA-65 |
| `PQC-ECDSA-001` / `002` | ECDSA (P-256/P-384/P-521 & PEM) | `HIGH` | ML-DSA-65 (FIPS 204) |
| `PQC-EDDSA-001` | Ed25519 | `HIGH` | ML-DSA-65 (FIPS 204) |
| `PQC-KEX-001` | X25519 (without hybrid PQC) | `HIGH` | Hybrid X25519+ML-KEM-768 (FIPS 203) |
| `PQC-KEX-002` | Classical ECDH / ECDHE | `HIGH` | Hybrid X25519+ML-KEM-768 / ML-KEM-768 |
| `PQC-DSA-001` | DSA | `CRITICAL` | ML-DSA-65 (FIPS 204) |
| `PQC-DH-001` | Finite-field DH / DHE | `HIGH` | ML-KEM-768 / X25519+ML-KEM-768 |
| `PQC-HASH-001` / `002` | MD5 / SHA-1 | `CRITICAL` | SHA-256 / SHA3-256 (FIPS 180-4 / 202) |
| `PQC-CFG-001` | Classical TLS curves / TLS 1.0–1.1 | `MEDIUM` | TLS 1.3 with X25519+ML-KEM-768 |

---

## Limitations

`pqc-scanner` is a fast, first-pass static pattern audit tool—not a replacement for deep AST analysis, data-flow tracking, or dynamic cryptographic inventory.

1. **Line-by-line regex matching:** Detection operates per line using RE2 regular expressions. Multi-line expressions, aliased imports, reflection, dynamic algorithm strings loaded from external secret stores, or custom wrappers may produce false negatives.
2. **Comments and non-executable text:** Comments, documentation, or test mocks containing classical algorithm names may produce false positives unless excluded by hybrid keywords.
3. **No runtime or handshake inspection:** The scanner does not inspect live TLS handshakes, negotiated cipher suites, X.509 certificate chains in binary DER format, or OS-level FIPS/OpenSSL provider policies.
4. **Migration context requires engineering review:** Transitioning to ML-KEM-768, ML-DSA-65, or X25519+ML-KEM-768 depends on protocol compatibility, peer support, key/signature size budgets, and hybrid transition policies in your target runtime.