# Kytin Harness

**Proof before disk.** Deterministic verification for AI coding agents—in any editor.

Kytin Harness is a 100% free, local-first verification and safety layer for AI coding assistants (GitHub Copilot, Cursor, Windsurf, Claude Code, Zed, JetBrains, and Neovim). Every AI-proposed edit is checked against your project rules and editor diagnostics **before** files on disk can be modified.

Full documentation: [https://kytinltd.com](https://kytinltd.com)

---

## Core Protections

- **Pre-Patch Verification (`.kytin/invariants.resin`):** Define plain-English rules and deterministic machine-checkable predicates (`forbid_pattern`, `require_pattern`, `forbid_import`, `expr`) that block unsafe edits before disk.
- **Atomic Multi-File Checkpoints & 1-Click Rollback:** Every verified multi-file edit creates a pre-apply snapshot in `.kytin/checkpoints/` with all-or-nothing reverse-order rollback.
- **Live Editor / LSP Error Lock:** Blocks candidate AI patches that introduce net new compiler or language-server errors before touching disk.
- **3-Tier Guarded Terminal:** Auto-runs safe read-only checks (`git status`, `npm test`), blocks destructive shell escapes, and pauses for explicit sign-off on workspace-mutating commands.
- **Tamper-Evident Ed25519 Signed Audit Ledger:** Appends a hash-chained cryptographic receipt (`GENESIS` -> `#1` -> `#2`) in `.kytin/receipts/` for every verified edit, verifiable offline via `kytin verify-ledger`.
- **Strict Zero-Egress Air-Gap Lock & 0% GPU VRAM Sleep:** Block all public internet traffic to keep verification and local models (`llama-server`, `vllm`) strictly inside your machine or private LAN, and unload local GPU weights down to **0% VRAM** when idle.
- **Universal Editor & Pull-Request Gate Support:** Native MCP Server (`kytin mcp`), ACP v1 Agent (`kytin acp`), and headless CI PR gate (`kytin ci-gate`).

---

## Setup

Platform-specific `.vsix` releases (`darwin-arm64`, `linux-x64`, `win32-x64`) bundle the compiled `kytin-certifier` binary automatically. If you install the universal package or build from source:

1. The **4-Step First-Install Onboarding Wizard** launches automatically on first install (reopenable anytime via `Kytin: Run Onboarding Wizard`).
2. In **Step 3 (Verification Engine Check)**, click **Install Verification Engine** for a 1-click SHA-256 verified install into `~/.kytin/runtime/bin/kytin-certifier` (or import a local tarball offline when **Strict Air-Gap Mode** is enabled).
3. In **Step 4**, click **Test Kytin on a Sample Rule Violation** to run a 10-second offline demo proving an unsafe edit is caught and blocked before disk.

### Quick Start

1. **Choose Your Approval Style:** Pick **Review Every Edit** (default) or **Auto-Apply Verified Edits** in the Onboarding Wizard or `Kytin: Open Settings`.
2. **Connect Your Editor AI:** Enable the built-in **Kytin Certified Gate** MCP provider (or click **Configure MCP in Workspace** to write `.mcp.json`).
3. **Lock a Project Rule:** Open `.kytin/invariants.resin` with full syntax highlighting and live 1-based line/column diagnostics.

---

## Privacy & Telemetry

- **Zero Telemetry:** Kytin Harness contains zero analytics, crash reporters, or background network pings.
- **Encrypted Local Vault:** Optional BYOK API keys (`Gemini`, `Claude`, `Grok`, or custom OpenAI-compatible endpoints) and your device Ed25519 receipt signing key are encrypted at rest via `AES-256-GCM` / OS keychain and stripped from all config files and logs.
- **Strict Air-Gap Mode:** Toggle `kytin.strictAirGapMode` to deterministically block all non-loopback / non-allowlisted-LAN outbound requests.
