# Changelog

All notable changes to the **Kytin Harness** extension are documented in this file.

## [0.3.1] - 2026-12-23

### Security & Architecture

- **Unified Self-Tampering Governance Guard (`governanceGuard.ts`):** Closed governance self-tampering paths across `WriteGateInterceptor` (`WriteGateGovernanceLockError`), `kytin_certify_patch`, `kytin_apply_certified_manifest`, `kytin_guarded_shell`, `kytin_rules_lock` (strictly non-destructive + explicit human MCP elicitation confirmation), and `PreToolUse` hooks while preserving zero `node:crypto` on the ~63 ms `kytin hook-eval` hot path.
- **Keychain & `vscode.SecretStorage` Master-Key Custody:** Replaced plaintext `~/.kytin/vault.master.key` custody with `IKytinMasterKeyStore` (`SecretStorageMasterKeyStore` in VS Code / Open VSX and stdin-only `OsKeychainMasterKeyStore` on macOS `/usr/bin/security -i`, Linux `secret-tool`, and Windows PowerShell DPAPI), fail-closed headless mode (`KYTIN_VAULT_MASTER_KEY`), and verified one-time migration + unlinking of legacy keyfiles.
- **Nuitka `--standalone` Sidecar Packaging (`engine-v0.3.3`):** Eliminated `--onefile` per-launch archive extraction overhead on macOS/Linux/Windows by bundling and discovering `--standalone` `kytin-certifier` directory bundles with nested `.dylib`/`.so`-first codesigning.
- **Fail-Closed Grounded `.resin` `expr` & Honest CBF Policy Controller Framing:** Removed `provider: 'mock'` natural-language-to-SMT autoformalization, restricted `.resin` `expr` and Z3 evaluation strictly to grounded typed variables (`RESIN_UNGROUNDED_EXPR`), and documented `G(pi)` accurately as a **CBF-constrained deterministic policy controller**.

## [0.3.0] - 2026-12-15

### Added

- **Zero-Crypto Shared Workspace Belief Ring & 3-Strike `COURAGE_PIVOT` Hooks:** `.kytin/runtime/shared-beliefs.jsonl` (`O_APPEND` + `128 KB` atomic rotation, zero `node:crypto` on the ~63 ms `hook-eval` hot path) and expiring 14-day `.kytin/runtime/ptsd-anchors.jsonl` memory (pruned automatically on TTL expiry, `.resin` rule edits/deletions via FNV-1a `ruleFingerprint`, or deleted files). External agents (Claude Code, Cursor, Google Antigravity) escalate from Strike 1 deterministic `deny` to Strike 2 coaching directive (`additionalContext` / `agent_message`) and Strike 3+ hard `COURAGE_PIVOT` impasse, with deadlock-free streak recovery on clean edits.
- **Directory-Level Runtime Self-Tampering Lock:** Protects `.kytin/runtime/**` against file writes, `rm -rf .kytin/runtime`, redirections, and autonomous `kytin bdi clear-pivot` invocations while permitting read-only `kytin bdi status`.
- **Hybrid Surgical `search`/`replace` Hunks & Provider-Native Structured Outputs:** `draft_patch` now supports CRLF-safe surgical `edits: [{ search, replace, replaceAll? }]` with ~15-line nearest-context mismatch feedback alongside full-file `content`; `ProposerRelay` enforces native schemas (`reasoning` ordered before `toolCall`) across Gemini (`responseSchema`), Claude (`tool_use` + extended-thinking `auto` fallback), and OpenAI/Grok/vLLM/llama-server (`json_schema` + HTTP `400` `json_object` fallback) with top-5 scoped `PTSDAnchor` hydration.
- **Cross-Harness BDI Steering (`kytin_bdi_status` & `kytin bdi`):** Added read-only `kytin_bdi_status` MCP tool, `kytin://workspace/bdi-status` resource, and `kytin bdi status` / `kytin bdi clear-pivot` CLI commands.
- **`kytin fix` & 1-Click Tri-Lock Sidebar `"Auto-Fix with Kytin BDI"`:** Added `COURAGE PIVOT • Nx Blocked` sidebar violation cards with provider-readiness guidance, automatic dirty-tree `CheckpointService` snapshots, 1-click **`Auto-Fix with Kytin BDI`** (`kytin.autoFixLastViolation`), and **`Clear Pivot`**.

## [0.2.1] - 2026-12-15

### Fixed

- **Bounded, Secret-Scrubbed Observation Excerpts for BDI Proposer:** `read_file`, `grep_search`, `list_dir`, `run_terminal` (tail-prioritized failing `stderr` + `stdout`), `read_diagnostics`, and `find_symbols` now attach bounded, `redactSecretValue`-scrubbed `contentExcerpt` payloads into `BeliefLedger.getRecentObservationDigests()` within a deterministic total character budget (`12,000` chars) and forward them in `ProposerRelay.buildUserPromptPayload()`. Older file excerpts are automatically evicted whenever a file's SHA-256 changes.
- **In-Loop BDI Self-Correction with Hard Pivot & Retry Caps:** Recoverable rejections (`PolicyToolDeniedError`, `ToolArgumentError`, `WriteGateResinPredicateError`, and `WriteGateDiagnosticLockError`) now feed exact rule/diagnostic/`file:line` feedback into `_rejectionFeedback`, transition to `SYMBOLIC_REVISE` / `FRICTION_WHY`, and continue inside `_runAutonomousLoop()` instead of faulting immediately. Repeated identical `(rule/error, file)` cores trigger `COURAGE_PIVOT` at `repeated_core_count >= 2`, a configurable `maxConsecutiveRejections = 3` guard halts stuck loops cleanly, and hard faults (abort, workspace escapes, governance-path tampering, Tier-3 forbidden shell commands, transport/sidecar crashes) continue to terminate immediately.
- **Fast-Fail Local `.resin` Hydration Before Z3:** `BdiOrchestrator.startDesire()` now hydrates local `.kytin/invariants.resin` and expanded `@kytin/*` policy packs directly into `BeliefLedger` (`Certified U`), and `ToolRegistry.draft_patch` runs local structural `.resin` evaluation before invoking `certifyJob` / Z3 so rule violations self-correct immediately without a solver round-trip.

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
