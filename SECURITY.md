# Security Policy

Security and deterministic verification are core to **Kytin Harness**. We take vulnerability reports seriously and appreciate responsible disclosure from the security community.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (latest) | :white_check_mark: |
| `< 0.1.0` | :x: |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):** Submit a private advisory directly at [https://github.com/johnGreetme/kytin-harness/security/advisories/new](https://github.com/johnGreetme/kytin-harness/security/advisories/new).
2. **Direct Contact:** Reach out to the **Kytin Ltd** security team via [https://kytinltd.com](https://kytinltd.com).

### What to Include

To help us reproduce and remediate the issue quickly, please include:

- A clear description of the vulnerability and affected component (for example: `WriteGate`, `ShellGuard`, `.resin` predicate evaluation, `KytinSecretVault`, `AirGapGuard`, `mcp-server`, `acp-agent`, or `vscode-extension`).
- Minimal reproduction steps, proof-of-concept patch manifest, or `.resin` snippet.
- Affected version (`kytin --version`), OS, and editor/runtime environment.
- Your assessment of potential impact (for example: workspace path traversal, symlink escape, shell command bypass, secret leakage, or receipt ledger forgery).

### Response Process

- We aim to acknowledge receipt of security reports within **72 hours**.
- Confirmed vulnerabilities are triaged, patched in a private branch, verified with regression tests, and released with credit to the reporter (unless anonymity is requested).

## Security Architecture Highlights

For reference when auditing `kytin-harness`, the repository enforces the following defense-in-depth invariants:

- **Pre-Disk WriteGate:** Candidate multi-file edits are canonicalized, SHA-256 hashed, confined via `realpath` (blocking `..`, symlink escapes, and `.git/` writes), checked against Three-Key proofs, `.resin` predicates, and LSP diagnostics before touching disk.
- **3-Tier `ShellGuard`:** All guarded commands execute with `spawn(cmd, args, { shell: false })`, strict `64 KB` output bounds, and signed single-use Tier-2 approval tokens.
- **Encrypted Local Secret Vault:** Optional BYOK API keys and the Ed25519 signing private key are encrypted at rest (`AES-256-GCM` + OS keychain / `scrypt`) and recursively scrubbed from logs, configs, and receipts.
- **Strict Zero-Egress Air-Gap Mode & Zero Telemetry:** `--air-gap` / `kytin.strictAirGapMode` deterministically blocks non-loopback / non-allowlisted-LAN outbound requests. The codebase contains zero telemetry endpoints.
- **Release Binary Integrity:** Native `kytin-certifier` downloads are verified against published `SHA256SUMS.txt` checksums before extraction or execution.
