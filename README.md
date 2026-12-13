# Kytin Harness

**Proof before disk.** Deterministic verification for AI coding agents—in any editor.

Kytin Harness is an open-source, local-first verification runtime, CLI, MCP server, ACP v1 agent, and VS Code / Cursor / Windsurf extension that enforces mathematical project invariants (`.kytin/invariants.resin`), live LSP error locks, 3-tier guarded terminal execution, atomic multi-file checkpoints, and Ed25519 hash-chained audit receipts before any AI edit touches disk.

## Monorepo Packages

- **`@kytin/core`** (`packages/core`): Headless verification runtime, 6-tier `kytin-certifier` sidecar supervisor, Three-Key `WriteGate`, `.resin` predicate engine, AES-256-GCM secret vault, Ed25519 receipt ledger, Strict Air-Gap Lock, 0% VRAM governance, and BDI orchestrator.
- **`@kytin/cli`** (`packages/cli`): Unified `kytin` CLI (`init`, `chat`, `demo`, `ci-gate`, `rules`, `worktree`, `rollback`, `verify-ledger`, `doctor`, `sleep`, `engine install`, `hooks`, `mcp`, `acp`).
- **`@kytin/mcp-server`** (`packages/mcp-server`): MCP `2026-07-28` server (`stdio` and `127.0.0.1` Streamable HTTP) with stateless Ed25519 `certificationHandle` tokens.
- **`@kytin/acp-agent`** (`packages/acp-agent`): ACP v1 JSON-RPC 2.0 agent for Zed, JetBrains, Cursor, and Neovim.
- **`kytin-harness`** (`packages/vscode-extension`): 100% free thin VS Code / Open VSX extension with 4-step Onboarding Wizard, real-time Tri-Lock Aperture Stage, unified Settings with `(i)` plain-English info popovers, `.resin` grammar & diagnostics, and live LSP pre-apply error lock.

## Quick Start

```bash
npm install
npm run build
npx kytin demo
```

See [docs/EDITOR_SETUP.md](./docs/EDITOR_SETUP.md) for copy-paste editor setup and [ARCHITECTURE.md](./ARCHITECTURE.md) for architectural boundaries.
