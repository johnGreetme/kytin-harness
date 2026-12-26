<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/hero-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/hero-banner-light.svg" />
  <img alt="Kytin Harness — Proof before disk. Deterministic verification for AI coding agents in any editor." src="./docs/assets/hero-banner-dark.svg" width="100%" />
</picture>

<br />

[![VS Code Marketplace](https://vsmarketplacebadges.dev/version-short/kytin.kytin-harness.svg?label=VS%20Code%20Marketplace&color=007ACC)](https://marketplace.visualstudio.com/items?itemName=kytin.kytin-harness)
[![Open VSX Registry](https://img.shields.io/open-vsx/v/kytin/kytin-harness?label=Open%20VSX%20%28Cursor%20%2F%20Windsurf%29&color=10B981)](https://open-vsx.org/extension/kytin/kytin-harness)
[![Latest Release](https://img.shields.io/github/v/release/johnGreetme/kytin-harness?label=Release&color=0EA5E9)](https://github.com/johnGreetme/kytin-harness/releases/latest)
[![CI](https://github.com/johnGreetme/kytin-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/johnGreetme/kytin-harness/actions/workflows/ci.yml)
[![Protocols](https://img.shields.io/badge/Protocols-MCP%202026--07--28%20%C2%B7%20ACP%20v1-6366F1)](#install-in-any-editor)
[![Zero Telemetry](https://img.shields.io/badge/Privacy-Zero%20Telemetry%20%C2%B7%20Air--Gap%20Ready-059669)](#air-gap-lock--0-vram-governance)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B.svg)](./LICENSE)

**Hard pre-write guardrails and cryptographic PR receipts for AI coding agents.**

[Why Kytin Harness](#why-kytin-harness) · [What You Get in 15 Seconds](#what-you-get-in-15-seconds) · [10-Second Offline Demo](#try-it-in-10-seconds-offline) · [Install in Any Editor](#install-in-any-editor) · [`.resin` Rules](#declarative-rules-with-teeth-kytininvariantsresin) · [How It Works](#how-proof-before-disk-works) · [CI PR Gate](#block-unverified-ai-code-in-pull-requests) · [Architecture](#monorepo--three-repository-architecture)

</div>

---

`CLAUDE.md`, `.cursorrules`, and `GEMINI.md` are **polite suggestions**. Five turns into a refactor, your coding agent still leaks an API key, breaks architectural boundaries, or runs a destructive shell command.

**Kytin Harness turns those suggestions into an unbypassable gate.** It intercepts native file writes, edits, and shell commands in **~63 ms** *before* bytes hit disk—completely offline, with zero telemetry, inside the tools you already use.

Works out of the box with **Claude Code**, **Cursor**, **Google Antigravity**, **VS Code / VSCodium**, **Zed**, and **GitHub Actions**. No new IDE required.

```bash
# 1. Convert existing rules from CLAUDE.md / .cursorrules / GEMINI.md
kytin rules infer --write

# 2. Lock pre-write hooks onto your local coding agents
kytin hooks install --agents all --scope local
```

---

## Why Kytin Harness?

Most AI guardrails fail for one of two reasons: they rely on the model remembering to behave, or they only catch mistakes after the code is already written and pushed.

| Approach | Enforcement Timing | Can the Agent Ignore It? | Cloud / Code Egress |
| :--- | :--- | :--- | :--- |
| `CLAUDE.md` / `.cursorrules` | Prompt-time hint | Yes — drifts as context fills up | Depends on agent |
| MCP-only guardrails | Opt-in tool call | Yes — agent calls native `Edit` / `Bash` instead | Local or cloud |
| Cloud AI PR reviewers | Post-hoc (after push) | Runs too late; probabilistic model grading model | Sends repo off-machine |
| **Kytin Harness (`v0.3.1`)** | **Pre-write (`PreToolUse`) + WriteGate + CI gate** | **No — deterministic block + unified self-tampering lock** | **Zero (100% local / air-gap)** |

---

## What You Get in 15 Seconds

- **Agents can't walk around it—or turn it off.** Kytin enforces one shared zero-crypto governance lock across native `PreToolUse` hooks (**Claude Code**, **Cursor** `failClosed: true`, **Google Antigravity**), `WriteGateInterceptor`, and MCP tools (`kytin_certify_patch`, `kytin_apply_certified_manifest`, `kytin_guarded_shell`, and human-confirmed non-destructive `kytin_rules_lock`). It simulates the post-edit file in memory before allowing the write, escalates repeated failures into a 3-strike **`COURAGE_PIVOT`** loop-breaker, and hard-blocks agents from editing `.kytin/invariants.resin`, `.kytin/checkpoints/**`, `.kytin/receipts/**`, `.kytin/runtime/**`, `.git/**`, or hook configs.
- **Smart structural rules without false alarms.** Ship built-in packs (`@kytin/zero-secrets`, `@kytin/ts-strict-safety`, `@kytin/web-security`, `@kytin/clean-layers`) to block hardcoded tokens, cross-layer imports (relative + `tsconfig.json` `paths`), and monolithic file dumps. An extension-aware lexer ignores comments cleanly without breaking URLs, template literals, or `#privateFields`.
- **Live visibility & 1-click BDI Auto-Fix when background agents trip a wire.** External CLI, MCP, and hook checks stream in real time to the VS Code / VSCodium sidebar—flashing the failing lock, surfacing **`COURAGE PIVOT`** streak cards, and giving you 1-click **Open File:Line** jumps and checkpointed **Auto-Fix with Kytin BDI**.
- **Verifiable proof on every Pull Request.** Every certified change appends to a local, plaintext Ed25519 hash-chained receipt ledger (with signing keys encrypted at rest via `AES-256-GCM` under `vscode.SecretStorage` or OS Keychain custody). Enforce it in GitHub Actions with one line—no repo cloning or cloud account required:
  ```yaml
  - uses: johnGreetme/kytin-harness@v0.3.1
    with:
      verify-ledger: true
  ```
- **Built for air-gapped and local-GPU teams.** Zero telemetry, optional Strict Air-Gap Lock (zero outbound egress), live GPU VRAM protection so local models don't OOM your builds, and a fully auditable TypeScript harness (zero bundled `.py` or `.wasm`).

---

## Try It in 10 Seconds (Offline)

No API keys. No cloud account. No network calls. Run the built-in offline proof walkthrough to watch Kytin intercept an unsafe AI patch before disk, apply a certified fix atomically, and verify the Ed25519 hash-chained receipt:

```bash
git clone https://github.com/johnGreetme/kytin-harness.git
cd kytin-harness
npm install && npm run build
npx kytin demo
```

```text
Kytin Harness v0.3.1 — Proof before disk.
Deterministic verification for AI coding agents—in any editor.

1. Locked Project Rule (.kytin/invariants.resin)
   Rule [no_overdraft]: forbid_pattern + require_pattern + expr("line_count <= 50 && is_empty == false")

2. Attempted Unsafe AI Overdraft Patch -> BLOCKED BEFORE DISK
   Caught: [no_overdraft] src/wallet.ts:2 — forbid_pattern (allowOverdraft = true) violated rule
           "Wallet balance must never allow overdrafts or bypass the insufficient-funds guard"
   Disk check: src/wallet.ts 100% untouched (verified)

3. Applied Certified Fix (rcpt_demo_certified_001)
   Pre-apply checkpoint saved: cp_rcpt_demo_certified_001

4. Verified Ed25519 Hash-Chained Receipt Offline
   Ledger valid=true, sequence=#1, key=a05aaa4a2383fa49… (62ms)
```

> [!TIP]
> Want `kytin` available globally across all repositories on your machine? Run `npm link -w @kytin/cli` from the monorepo root, then bootstrap any repo in two commands:
> ```bash
> kytin rules infer --write                  # Compile CLAUDE.md / .cursorrules / GEMINI.md into .resin
> kytin hooks install --agents all --scope local  # Enforce mandatory PreToolUse hooks locally
> ```

---

## Install in Any Editor

### 1. VS Code, Cursor, Antigravity, Windsurf & VSCodium (1-Click Extension)

Platform-specific packages (`darwin-arm64`, `linux-x64`, `win32-x64`) bundle the native `kytin-certifier` verification binary out of the box—including the **4-Step Onboarding Wizard**, **Tri-Lock Aperture Stage**, `.resin` syntax highlighting + 1-based line/column diagnostics, live LSP pre-apply error lock, and built-in MCP server provider.

- **VS Code:** Install from [**VS Code Marketplace**](https://marketplace.visualstudio.com/items?itemName=kytin.kytin-harness) or run:
  ```bash
  code --install-extension kytin.kytin-harness
  ```
- **Cursor / Antigravity / Windsurf / VSCodium:** Install from [**Open VSX Registry**](https://open-vsx.org/extension/kytin/kytin-harness) (or search **`Kytin Harness`** in the Extensions sidebar) or run:
  ```bash
  cursor --install-extension kytin.kytin-harness
  ```

### 2. Mandatory `PreToolUse` Agent Hooks (`kytin hooks install --agents all`)

MCP tools alone are voluntary—agents can skip them and call native `Edit`, `Write`, or `Bash` tools directly. `v0.2.0` closes that loop with **`kytin hook-eval`**, a low-overhead lazy `PreToolUse` interceptor that simulates post-edit buffers in memory before disk writes across **Google Antigravity** (`.agents/hooks.json`), **Claude Code** (`.claude/settings.local.json`), and **Cursor** (`.cursor/hooks.json` with `"failClosed": true`), backed by a **Self-Tampering Governance-Path Lock** protecting `.kytin/invariants.resin`, `.kytin/receipts/**`, `.git/hooks/**`, and hook configs:

```bash
# Enforce pre-write hooks locally (gitignored via .git/info/exclude so local paths never dirty git status)
kytin hooks install --agents all --scope local

# Or install portable team hooks into repository config files
kytin hooks install --agents all --scope project
```

*(Inside VS Code / Antigravity / Cursor, you can also run **`Kytin: Enforce Pre-Write Agent Hooks`** in 1 click from `⌘⇧P` or the Kytin Sidebar.)*

### 3. Claude Code, Antigravity Agent & Workspace MCP (`.mcp.json`)

Connect Kytin's 10 verification tools (`kytin_certify_patch`, `kytin_apply_certified_manifest`, `kytin_guarded_shell`, etc.) to **Claude Code**, **Google Antigravity** (`~/.gemini/config/mcp_config.json`), **Cursor**, or **VS Code Copilot** over local `stdio` (`MCP 2026-07-28` with stateless Ed25519 `certificationHandle` tokens):

```bash
# Claude Code CLI (after linking `kytin` globally via `npm link -w @kytin/cli`)
claude mcp add kytin-harness -- kytin mcp --transport stdio
```

Or check `.mcp.json` into your repository root so every teammate gets deterministic verification automatically:

```json
{
  "mcpServers": {
    "kytin-harness": {
      "command": "kytin",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

### 4. Zed, JetBrains & Neovim (Native ACP v1 Agent)

Kytin speaks **Agent Client Protocol v1 (`JSON-RPC 2.0` over `stdio`)** natively via `kytin acp`—zero editor plugins required.

<details>
<summary><strong>Zed (<code>~/.config/zed/settings.json</code>)</strong></summary>

```json
{
  "agent_servers": {
    "Kytin Harness": {
      "command": "kytin",
      "args": ["acp"],
      "env": {}
    }
  }
}
```

</details>

<details>
<summary><strong>JetBrains IDEs — IntelliJ, PyCharm, WebStorm, GoLand, RustRover (<code>~/.jetbrains/acp.json</code>)</strong></summary>

```json
{
  "agent_servers": {
    "kytin-harness": {
      "command": "kytin",
      "args": ["acp"]
    }
  }
}
```

</details>

<details>
<summary><strong>Neovim — CodeCompanion / Avante ACP Adapter</strong></summary>

```lua
require("codecompanion").setup({
  adapters = {
    acp = {
      kytin_harness = function()
        return {
          name = "kytin_harness",
          formatted_name = "Kytin Harness",
          type = "acp",
          commands = { default = { "kytin", "acp" } },
        }
      end,
    },
  },
  strategies = {
    chat = { adapter = "kytin_harness" },
  },
})
```

</details>

Full copy-paste configurations (including loopback Streamable HTTP `http://127.0.0.1:8911/mcp`) live in [**docs/EDITOR_SETUP.md**](./docs/EDITOR_SETUP.md).

---

## Declarative Rules With Teeth (`.kytin/invariants.resin`)

Bootstrap rules automatically from your existing `CLAUDE.md`, `.cursorrules`, `GEMINI.md`, or `AGENTS.md` via `kytin rules infer --write`, include curated `@kytin/*` policy packs (`@kytin/zero-secrets`, `@kytin/ts-strict-safety`, `@kytin/web-security`, `@kytin/clean-layers`), and combine human-readable intent (`rule`) with structural & comment-aware predicates (`forbid_secret_literal`, `forbid_layer_import` with `tsconfig.json` `paths` alias resolution, `max_lines`, `ignore_comments`, `forbid_pattern`, `require_pattern`, `forbid_import`, `expr`):

```hcl
// .kytin/invariants.resin
include "@kytin/zero-secrets"

invariant clean_domain_layer {
  scope: "src/domain/**/*.ts"
  severity: hard
  rule: "Domain modules must never import UI views or exceed 400 lines"
  ignore_comments: true
  forbid_layer_import: ["src/ui/**", "src/components/**"]
  max_lines: 400
}

invariant no_overdraft {
  scope: "src/ledger/**/*.ts"
  severity: hard
  rule: "Account balances must never drop below zero or bypass insufficient-funds checks"
  forbid_pattern: ["allowOverdraft\\s*=\\s*true", "skipBalanceCheck"]
  require_pattern: "assertSufficientFunds\\("
  expr: "line_count <= 200 && is_empty == false"
}

invariant pure_headless_core {
  scope: "packages/core/src/**/*.ts"
  severity: hard
  rule: "Headless runtime modules must never couple to VS Code APIs, eval, or node:vm"
  ignore_comments: true
  forbid_import: ["vscode", "node:vm"]
  forbid_pattern: ["\\beval\\s*\\(", "new\\s+Function\\s*\\(", "\\bDOMException\\b"]
}
```

- **1-Based Line & Column Diagnostics & Fail-Closed Grounded `expr`:** Invalid regexes, malformed boolean expressions, ungrounded `expr` variables (`RESIN_UNGROUNDED_EXPR` — `expr` strictly evaluates grounded typed file/domain metrics such as `line_count`, `char_count`, `is_empty`, and `file_path`), duplicate IDs, and supersession cycles fail closed immediately in your editor's Problems pane and via `kytin rules check`.
- **Zero-Bypass Enforcement:** Any `severity: hard` violation throws `WriteGateResinPredicateError` (pinpointing `invariantId`, file, line, and violated rule) **before** disk I/O begins.

### What Is Verified Deterministically vs. Formally (Technical Scope)

Kytin separates its verification guarantees into two explicit, non-overlapping mechanisms—never relying on natural-language-to-SMT guessing:

1. **Deterministic Structural & Execution Gates (`@kytin/core` + `WriteGate`):**
   - **`.resin` Structural Predicates:** Comment-aware `forbid_import`, `forbid_layer_import` (with `tsconfig.json` `paths` resolution), `forbid_secret_literal`, `forbid_pattern`, `require_pattern`, `max_lines`, and grounded `expr` bounds evaluated in memory over post-patch file contents.
   - **Live Compiler / LSP Diagnostic State-Lock:** Blocks patches that introduce net new compiler or language-server error diagnostics.
   - **Guarded Execution & Cryptographic Audit:** Isolated sandbox checks, 3-tier `ShellGuard` (`shell: false`) workspace test runs, atomic `.kytin/checkpoints/` snapshots, and append-only Ed25519 SHA-256 hash-chained receipts.
2. **Narrow Grounded Z3 Safety Envelopes & CBF Policy Controller (`kytin-certifier`):**
   - **Grounded Z3 SMT Safety Bounds:** Evaluates explicitly typed numeric, resource/VRAM, discrete-time Control Barrier Function (`V(s) = min_i m_i(s) >= 0`, `V(s') - V(s) >= -alpha_cbf * V(s)`), and declared finite state-machine invariants (`z3-solver`). Ungrounded expressions fail closed with `ResinParseError` rather than falling back to mock autoformalization.
   - **CBF-Constrained Deterministic Policy Controller (`G(π)`):** Ranks admissible next actions (`EPISTEMIC_PROBE`, `SYMBOLIC_REVISE`, `SANDBOX_COMMIT`, `COURAGE_PIVOT`, `DEFER_REM`) using deterministic rule-parametrized risk, observation-staleness ambiguity, and conflict-tension scores after Z3 CBF forward-invariance pruning (structurally inspired by Active Inference's probe/revise/pivot loop rather than an empirical POMDP with learned transition matrices).

---

## How "Proof Before Disk" Works

Every candidate AI edit travels through a deterministic 6-stage verification pipeline before touching your working tree:

```mermaid
flowchart LR
  A["AI Agent Proposal (MCP / ACP / CLI)"] --> B["Stage Canonical PatchManifest (SHA-256)"]
  B --> C{"1. Three-Key Engine Proof (Z3 + CBF + Empirical)"}
  C -- "UNSAT / Tension > 0" --> X["BLOCKED (0 Bytes Written)"]
  C -- "SAT + V(s) >= 0" --> D{"2. Pre-Apply .resin Predicate Lock"}
  D -- "Violation" --> X
  D -- "Pass" --> E{"3. Pre-Apply LSP Diagnostic Lock"}
  E -- "+New Errors" --> X
  E -- "+0 Errors" --> F["4. Snapshot Checkpoint & Atomic Write"]
  F --> G["5. Sign Ed25519 Hash-Chained Receipt"]
```

1. **Canonical `PatchManifest` Lock:** Multi-file operations (`create`, `modify`, `delete`, `rename`) are canonicalized and hashed (`computeManifestSha256`) inside strict `realpath` workspace confinement (`.git/` mutations and `..` / symlink escapes are hard-rejected).
2. **Three-Key `WriteGateReceipt` Proof (`kytin-certifier`):**
   - **Key 1 — Symbolic & Control Barrier Viability:** `solver_verdict === "SAT"`, `cbf_admissible === true`, and safety margin `viability_v >= 0`.
   - **Key 2 — Empirical Verification:** `empirical_verified === true` (`0` counterexamples).
   - **Key 3 — Zero Residual Tension:** `residual_tension === 0.0` and receipt unrevoked.
3. **Pre-Apply `.resin` Predicate Lock:** Evaluates active `.kytin/invariants.resin` predicates in memory against candidate file contents before mutating disk.
4. **Pre-Apply Compiler / LSP Diagnostic State-Lock:** Compares pre-patch vs. post-patch diagnostics via `IPreApplyDiagnosticChecker` and aborts if the patch introduces net new errors.
5. **All-or-Nothing Atomic Apply & 1-Click Checkpoints:** Captures exact pre-flight bytes into `.kytin/checkpoints/<receipt_id>.json`; any mid-apply I/O fault automatically rolls back all touched files in reverse order. Roll back any verified edit anytime with `kytin rollback`.
6. **Tamper-Evident Ed25519 Audit Ledger:** Signs and chains every applied manifest (`prevReceiptSha256` from `"GENESIS"` onward) into `.kytin/receipts/`. Even a **1-byte** edit to historical receipts or manifest hashes is caught offline by `kytin verify-ledger`.

---

## Production Security & Hardware Governance

### 3-Tier Guarded Shell (`ShellGuard`)
AI agents never receive an unguarded `/bin/sh -c` pipe. `GuardedShellExecutor` spawns processes exclusively with `spawn(cmd, args, { shell: false })`, enforces `64 KB` output bounds, blocks `--flag=/outside/path` and symlink escapes outside the workspace, and classifies every command:
- **Tier 1 (Autonomous):** Safe read-only & verification commands (`git status`, `git diff`, `npm test`, `tsc --noEmit`).
- **Tier 2 (Explicit Approval):** Workspace-mutating commands require explicit human sign-off (or a cryptographically signed single-use confirmation token over MCP) logged directly inside the Ed25519 receipt.
- **Tier 3 (Hard Forbidden):** Destructive escapes (`rm -rf /`, raw disk/privilege escalation, direct `.git/` corruption, or shell bypasses around `WriteGate`) are unconditionally blocked.

### 4-Lock Parallel Git Worktrees
Run multiple AI tasks concurrently without dirtying `main`. `kytin worktree launch <id>` provisions an isolated worktree under `.kytin/worktrees/<id>`, and `WorktreeMergeGate` refuses `--no-ff` merges until all **four locks** pass: (1) valid 3-Key receipt, (2) live worktree `PatchManifest` SHA-256 match, (3) non-destructive `git merge-tree` zero-conflict dry-run, and (4) pre-merge checkpoint + signed Ed25519 merge receipt.

### Air-Gap Lock & 0% VRAM Governance
- **Strict Zero-Egress Air-Gap Mode (`--air-gap` / `strictAirGapMode`):** Deterministically blocks every outbound non-loopback / non-allowlisted-LAN request (`AirGapEgressBlockedError`), keeping verification and local OpenAI-compatible inference (`llama-server`, `vllm`) 100% inside your machine or private enclave.
- **0% GPU VRAM Sleep (`kytin sleep`):** `KytinVramMonitor` probes NVIDIA (`nvidia-smi`) and Apple Silicon Unified Memory (`vm_stat` / `sysctl`), feeding real-time headroom into Control Barrier margins and automatically flushing WAL + unloading local model weights down to **0% VRAM** when headroom drops below `25%` before heavy builds.
- **Encrypted Local Secret Vault & Zero Telemetry:** Optional BYOK keys (`Gemini`, `Claude`, `Grok`, custom endpoints) and your Ed25519 private signing key are encrypted at rest (`AES-256-GCM`), with master-key custody backed by `vscode.SecretStorage` in the IDE or stdin-only OS Keychain tools (`security -i`, `secret-tool`, Windows DPAPI) in standalone CLI/MCP—failing closed in headless environments unless `KYTIN_VAULT_MASTER_KEY` is supplied. Secrets are recursively scrubbed from all configs, sessions, receipts, and logs. **Zero analytics, crash pings, or telemetry URLs exist anywhere in the codebase.**

---

## Block Unverified AI Code in Pull Requests

Drop 1-line deterministic `.resin` verification and Ed25519 receipt ledger auditing into any Pull Request workflow via [`action.yml`](./action.yml) (template at [`templates/github-actions/kytin-ci-gate.yml`](./templates/github-actions/kytin-ci-gate.yml)—downloads and SHA-256 verifies standalone release artifacts with zero npm registry dependency):

```yaml
name: Kytin Certified PR Gate
on: [pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: johnGreetme/kytin-harness@v0.3.1
        with:
          verify-ledger: true
```

---

## MCP Tools & CLI Reference

<details>
<summary><strong>11 Built-In MCP Verification & BDI Tools (<code>kytin mcp</code>)</strong></summary>

| MCP Tool | Purpose |
| :--- | :--- |
| `kytin_certify_patch` | Verifies a candidate `PatchManifest` or `unifiedDiff` against Z3 + CBF, `.resin` rules, and diagnostics *before* disk; issues a stateless Ed25519 `certificationHandle` |
| `kytin_apply_certified_manifest` | Atomically applies a certified manifest using its `certificationHandle`, records a rollback checkpoint, and appends an Ed25519 receipt |
| `kytin_rollback_checkpoint` | Reverts any applied checkpoint in reverse operation order |
| `kytin_rules_list` | Lists active `.kytin/invariants.resin` rules and sync status against `Certified U` |
| `kytin_rules_lock` | Non-destructively appends a new `severity: hard` invariant block into `.kytin/invariants.resin` after explicit out-of-loop human MCP elicitation confirmation (never overwrites or weakens existing rules) |
| `kytin_rules_sync` | Synchronizes workspace `.kytin/invariants.resin` rules with the active engine session |
| `kytin_guarded_shell` | Executes commands through the 3-tier `ShellGuard` (`shell: false`) with signed Tier-2 confirmation tokens and governance-path tampering protection |
| `kytin_worktree_manage` | Launches, inspects, dry-run checks, 4-lock merges, and cleans up isolated `.kytin/worktrees/<id>` branches |
| `kytin_verify_ledger` | Audits the full `.kytin/receipts/` Ed25519 signature & SHA-256 hash chain offline |
| `kytin_vram_sleep` | Flushes WAL and unloads local GPU inference memory down to `0%` VRAM |
| `kytin_bdi_status` | Read-only BDI supervisor snapshot: `Certified U` rules, shared `COURAGE_PIVOT` streaks, non-expired `PTSDAnchor` traps, and CBF-constrained deterministic policy controller `G(π)` next action |

</details>

<details>
<summary><strong>Unified <code>kytin</code> CLI Commands</strong></summary>

```text
kytin [chat]                       Interactive Ask / Plan / Certify verification REPL
kytin init                         4-step plain-English local setup wizard
kytin demo                         10-second offline walkthrough of "Proof before disk."
kytin ci-gate                      Headless pull-request verification & .resin gate
kytin mcp                          Start MCP server (--transport stdio|http --port 8911)
kytin acp                          Start ACP v1 stdio agent (Zed, JetBrains, Cursor, Neovim)
kytin rules check|sync|export      Validate, sync, or export .kytin/invariants.resin
kytin rules infer [--write]        Compile CLAUDE.md / .cursorrules / GEMINI.md into .resin
kytin rules add <pack>             Add @kytin/zero-secrets | ts-strict-safety | web-security | clean-layers
kytin hooks install|uninstall      Enforce PreToolUse agent hooks (--agents all --scope local|project)
kytin hook-eval                    Fast PreToolUse stdin/stdout evaluator (--agent antigravity|claude|cursor)
kytin bdi status|clear-pivot       Inspect shared belief streaks, PTSD traps & clear COURAGE_PIVOT locks
kytin fix                          Auto-fix latest blocked .resin violation with Kytin BDI (--worktree)
kytin worktree launch|list|merge   Manage isolated parallel Git worktrees + 4-lock merges
kytin rollback [receiptId]         1-click reverse-order rollback of a verified checkpoint
kytin verify-ledger                Offline Ed25519 signature & hash-chain audit verifier
kytin sleep                        Flush WAL and return local GPU memory to 0% VRAM
kytin doctor                       Inspect 6-tier engine discovery, VRAM, Air-Gap & ledger
kytin engine install               Install SHA-256 verified kytin-certifier native binary
```

</details>

---

## Monorepo & Three-Repository Architecture

Kytin separates its formal solver kernel, universal open-source harness, and standalone desktop IDE across three cleanly bounded layers (documented in full in [**ARCHITECTURE.md**](./ARCHITECTURE.md)):

1. **`kytin-certifier` (*"The Law"*):** Grounded Z3 safety-envelope & CBF policy-controller verification sidecar (explicitly typed numeric/VRAM/CBF bounds, CBF-constrained deterministic policy controller `G(π)`, isolated sandbox) shipped as a precompiled Nuitka `--standalone` native directory bundle for macOS Apple Silicon, Linux x64, and Windows x64 ([`engine-v0.3.3` bundles + `SHA256SUMS.txt`](https://github.com/johnGreetme/kytin-harness/releases/tag/engine-v0.3.3)) for fast startup without `--onefile` archive extraction delay.
2. **`kytin-harness` (*"The Universal Harness" — this repo*):** 100% free, MIT-licensed TypeScript / Node `20.18.2+` ESM monorepo:
   - [`packages/core`](./packages/core) (`@kytin/core`) — Zero-VS-Code headless verification runtime, `IKytinFs` abstraction, 6-tier sidecar supervisor, Three-Key `WriteGate`, `.resin` parser/evaluator, `ShellGuard`, `WorktreeMergeGate`, `KytinSecretVault`, Ed25519 `ReceiptLedgerSigner`, `AirGapGuard`, `KytinVramMonitor`, and BDI orchestrator.
   - [`packages/cli`](./packages/cli) (`@kytin/cli`) — Unified `kytin` CLI, interactive `Ask / Plan / Certify` REPL, `demo`, `doctor`, and `ci-gate`.
   - [`packages/mcp-server`](./packages/mcp-server) (`@kytin/mcp-server`) — Stateless `MCP 2026-07-28` server (`stdio` + `127.0.0.1` Streamable HTTP).
   - [`packages/acp-agent`](./packages/acp-agent) (`@kytin/acp-agent`) — Native `ACP v1` JSON-RPC 2.0 stdio agent.
   - [`packages/vscode-extension`](./packages/vscode-extension) (`kytin-harness`) — Thin VS Code / Open VSX extension with strict CSP nonces (`0` `innerHTML` calls), Onboarding Wizard, Tri-Lock Aperture Stage, `.resin` grammar, and live LSP error lock.
3. **`kytin-studio` (*"The Sovereign IDE"*):** Full standalone desktop IDE sharing `@kytin/core` via `IKytinFs`.

### Verify Everything From Source

```bash
npm install
npm run typecheck        # Strict TypeScript composite check across all 5 workspaces
npm test                 # Full offline unit + cryptographic + Git worktree suite
npm run verify:release   # Zero-telemetry, zero-.py/.wasm, CSP, & VSIX tree audit
```

---

## License

Released under the [**MIT License**](./LICENSE) — 100% free, zero paywalls, zero telemetry.  
Built by [**Kytin Ltd**](https://kytinltd.com). If **Proof before disk.** saves your codebase from an unverified AI edit, star the repo to help other engineers find it.
