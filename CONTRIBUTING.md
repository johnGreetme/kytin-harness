# Contributing to Kytin Harness

Thank you for your interest in contributing to **Kytin Harness**! We welcome bug reports, `.resin` invariant examples, editor/protocol integrations, documentation improvements, and pull requests.

Please review our [Code of Conduct](./CODE_OF_CONDUCT.md) and [Architecture Guide](./ARCHITECTURE.md) before opening a pull request.

---

## Development Setup

### Prerequisites

- **Node.js** `>= 20.18.2` (Node 22 LTS recommended)
- **npm** `>= 10`
- **Git** (required for isolated Git worktree tests)

### Install, Build, and Verify

```bash
git clone https://github.com/johnGreetme/kytin-harness.git
cd kytin-harness
npm install
npm run typecheck        # Strict TypeScript checks across all 5 workspaces
npm test                 # Builds and runs the full offline unit + crypto + worktree suite
npm run verify:release   # Audits IP boundaries, zero telemetry, CSP, and VSIX packaging
```

You can also run the built-in 10-second offline walkthrough at any time:

```bash
npx kytin demo
```

---

## Monorepo Layout

| Workspace | Package | Responsibility |
| :--- | :--- | :--- |
| `packages/core` | `@kytin/core` | Headless verification runtime, `IKytinFs`, Three-Key `WriteGate`, `.resin` parser/evaluator, `ShellGuard`, `WorktreeMergeGate`, Ed25519 ledger, `AirGapGuard`, and VRAM monitor |
| `packages/cli` | `@kytin/cli` | Unified `kytin` CLI, interactive `Ask / Plan / Certify` REPL, `demo`, `doctor`, and `ci-gate` |
| `packages/mcp-server` | `@kytin/mcp-server` | Stateless `MCP 2026-07-28` server (`stdio` and `127.0.0.1` Streamable HTTP) |
| `packages/acp-agent` | `@kytin/acp-agent` | Native `ACP v1` JSON-RPC 2.0 stdio agent (Zed, JetBrains, Neovim) |
| `packages/vscode-extension` | `kytin-harness` | Thin VS Code / Open VSX extension, `.resin` grammar, live LSP lock, and Tri-Lock Aperture UI |

---

## Hard Architectural Invariants

Every pull request is checked automatically by `npm run verify:release` (`scripts/verify-release-readiness.mjs`). Contributions **must** preserve these boundaries:

1. **Zero Solver Artifacts:** Never commit `.py` or `.wasm` files anywhere in `kytin-harness`.
2. **Zero Telemetry & Zero Paywalls:** Never introduce analytics, crash reporting, remote tracking URLs, or licensing/paywall gates.
3. **Pure Headless Core (`packages/core`, `cli`, `mcp-server`, `acp-agent`):** Zero `vscode` / `vs/*` imports and zero browser-only `DOMException` references; route workspace I/O through `IKytinFs`.
4. **Strict Webview CSP (`packages/vscode-extension/src/`):** Zero `innerHTML` assignments—use safe DOM builders and CSP nonces exclusively.
5. **No Unguarded Shell Spawns:** Workspace shell execution must flow through `ShellGuard` / `GuardedShellExecutor` with `{ shell: false }`.

---

## Submitting a Pull Request

1. Fork the repository and create a descriptive branch from `main` (for example, `fix/resin-glob-escaping` or `feat/zed-acp-streaming`).
2. Keep changes focused and add or update unit tests covering your behavior under `packages/*/tests/`.
3. Run all three verification gates locally:
   ```bash
   npm run typecheck && npm test && npm run verify:release
   ```
4. Use clear, conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`).
5. Open a pull request against `main` using the PR template and describe how you tested the change.

## Questions or Ideas?

- Start a conversation in [GitHub Discussions](https://github.com/johnGreetme/kytin-harness/discussions) for architecture questions, `.resin` rule sharing, or editor setup help.
- File reproducible defects or scoped enhancements via [GitHub Issues](https://github.com/johnGreetme/kytin-harness/issues).
