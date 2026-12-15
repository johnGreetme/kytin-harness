# Changelog

All notable changes to the **Kytin Harness** extension are documented in this file.

## [0.2.0] - 2026-12-15

### Added

- **Mandatory `PreToolUse` Agent Hooks (`kytin hook-eval` & `kytin hooks install --agents`):** Low-overhead lazy fast-path evaluator simulating candidate post-edit buffers in memory before disk writes across **Google Antigravity** (`.agents/hooks.json`), **Claude Code** (`.claude/settings.local.json` / `.claude/settings.json`), and **Cursor** (`.cursor/hooks.json` with `failClosed: true`), plus 1-click **`Kytin: Enforce Pre-Write Agent Hooks`**.
- **Self-Tampering Governance-Path Lock:** Hard-blocks autonomous agent edits or shell redirections into `.kytin/invariants.resin`, `.kytin/receipts/**`, `.git/hooks/**`, and agent hook configs, paired with automatic `.kytin/.gitignore` management.
- **Real-Time Tri-Lock Sidebar Stream & Clickable Violation Cards:** Concurrent-safe, secret-scrubbed `.kytin/runtime/live-events.jsonl` ring with debounced `FileSystemWatcher` updates and 1-click **`Open File:Line`** jumps when external agents hit a rule violation.
- **Structural `.resin` Predicates, Policy Packs & `kytin rules infer`:** Single-pass extension-aware comment lexer (`ignore_comments: true` preserving line numbers, URLs, regexes, template literals, and JS/TS `#privateField`), `forbid_secret_literal`, `forbid_layer_import` (with `tsconfig.json` `baseUrl`/`paths` resolution), `max_lines`, built-in `@kytin/*` policy packs (`zero-secrets`, `ts-strict-safety`, `web-security`, `clean-layers`), and `kytin rules infer [--write]` compiling `CLAUDE.md` / `.cursorrules` / `GEMINI.md` into provenance-commented `.resin` rules.
- **1-Line Reusable GitHub Action (`action.yml`):** Zero-npm-dependency composite PR gate (`uses: johnGreetme/kytin-harness@v0.2.0`) verifying standalone SHA-256 artifacts, `.resin` rules, and Ed25519 receipt ledgers with `$GITHUB_STEP_SUMMARY` verdicts.

## [0.1.1] - 2026-12-15

### Fixed

- **CommonJS Extension Host Activation & Sidebar Loading:** Shimmed `import.meta.url` inside the CommonJS `dist/extension.cjs` bundle and hardened `loadVsCodeApi()`, `registerNativeMcpProviderIfSupported()`, and single-file/no-folder workspace fallbacks so the **Kytin Protection** sidebar, status bar pill, all 10 `kytin.*` commands, and 1-time First-Install Onboarding Wizard activate reliably across VS Code, Antigravity IDE, Cursor, Windsurf, and VSCodium.
- **Explicit Sidebar & Post-Startup Activation:** Added `onView:kytin.sidebarView` and `onStartupFinished` activation events alongside strict nonce + `webview.cspSource` Webview Content-Security-Policy headers.
- **Light & Dark Theme Icon Visibility:** Upgraded the unframed `256x256` Tri-Lock PNG mark (`media/icon-harness.png`) to Kytin's high-contrast Emerald / Teal / Cobalt palette so it renders crisply on both light/cream editor themes and dark gallery banners.
- **Bundled Native Engine Auto-Discovery for Standalone MCP:** Added sibling `../resources/kytin-certifier` discovery in `dist/kytin-cli.mjs` and `.mcp.json` generator so external MCP hosts automatically locate the bundled platform sidecar binary.

## [0.1.0] - 2026-12-04

### Added

- **Guided First-Install Onboarding:** Auto-launching 4-step **Welcome to Kytin** wizard covering Edit Approval & Terminal Policy, Editor MCP / Local & Encrypted BYOK AI Models, 6-tier Verification Engine discovery & 1-click SHA-256 verified install, and starter `.kytin/invariants.resin` setup with inline 10-second sample rule violation test.
- **Minimalist Front End & Unified Settings:** Quiet status bar pill, compact sidebar featuring the real-time **Tri-Lock Aperture Stage** (8 live engine states + mini receipt chain), 4 plain-English quick cards, contextual approval card, and full-width **Kytin Settings** tab with `(i)` plain-English info popovers on every setting.
- **Native MCP & `.resin` Support:** Native `kytin.mcpProvider` MCP Server Definition Provider (with `.mcp.json` workspace fallback), first-class `.resin` TextMate syntax highlighting (`forbid_pattern`, `require_pattern`, `forbid_import`, `expr`), and live 1-based line/column diagnostics.
- **Pre-Apply Verification & Rollback:** Three-Key WriteGate firewall, live VS Code LSP pre-apply error lock, atomic multi-file `.kytin/checkpoints/` snapshots, and 1-click reverse-order checkpoint rollback with CSP-locked Diff & Receipt Inspector.
- **Signed Audit Ledger & Air-Gap Lock:** Append-only Ed25519 hash-chained receipts in `.kytin/receipts/`, offline audit verification, Strict Zero-Egress Air-Gap Mode, and automatic **0% GPU VRAM** sleep.
- **Team & CI Integration:** 1-click non-destructive `.vscode/extensions.json` team recommendation, ACP v1 setup export (Zed, JetBrains, Cursor, Neovim), and GitHub Actions `kytin ci-gate` workflow export.
