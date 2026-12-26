# **Kytin Harness — Master Execution Prompts (Phases 1 to 4 \+ Nuitka Packaging)**

**Target Date:** December 4, 2026 (Launch FIRST — Before Kytin Studio)  
**Target Repository:** `johnGreetme/kytin-harness` (Node 20 / TypeScript npm-workspaces monorepo)  
Edition: 100% Free Open-Access Launch (Zero paywalls, zero licensing gates, zero telemetry)  
**Operating Rules:**

* Execute Phases 1 through 4 strictly in order. Each prompt starts with a Step 0 check to commit the previous phase cleanly on `main`.  
* Keep `../kytin-certifier` (frozen `v0.3.1+` wire contract; live `HealthResponse.version` reports `0.3.x`, e.g. `0.3.2`) and `../kytin-studio` 100% read-only during all `kytin-harness` phases (verify zero diff against their pre-existing `git status --porcelain` / `git diff` baseline snapshot rather than assuming an initially clean working tree).  
* Keep ALL OpenClaw-style Hands (interactive browser automation, multimodal image drop, cron/heartbeat automations, desktop computer use, paired remote nodes, macOS Xcode submission, and repo-native `.kytin/skills/`) strictly out of `kytin-harness`—they stay exclusive to `kytin-studio`.  
* Never ship raw `.py` or `.wasm` files in `kytin-harness`; compile `kytin-certifier` to a stripped native binary with Nuitka (Section 5 below) for public distribution.

# **Locked Brand Identity & Vector Mark**

**Product Name:** Kytin Harness (unframed Tri-Lock sibling to Kytin Studio)  
**Hero Slogan:** "Proof before disk."  
**Subheading:** "Deterministic verification for AI coding agents—in any editor."  
**Icon Mark:** The Three-Key Aperture (Tri-Lock) — three heavy mechanical jaws clamping around a tight equilateral negative-space triangle, directly encoding the Three-Key WriteGate (Symbolic SAT, Empirical Verified, Zero Tension). Unframed for Kytin Harness.  
**Colorways:** Kytin Obsidian (\#0D0F14 background / \#FFFFFF mark), Kytin White (\#FFFFFF background / \#151922 mark), and Kytin Solarized (\#FDF6E3 background / \#3B4252 mark).

**icon-harness.svg (Unframed Tri-Lock — currentColor):**

```xml
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">
  <g fill="currentColor">
    <path d="M51.3 76H109.1L90 109H38L35.1 104Z" />
    <path d="M51.3 76H109.1L90 109H38L35.1 104Z" transform="rotate(120 64 64)" />
    <path d="M51.3 76H109.1L90 109H38L35.1 104Z" transform="rotate(240 64 64)" />
  </g>
</svg>
```

# **Three-Repo Architecture & Execution Summary**

| Phase | Target Package(s) | Core Deliverables |
| :---- | :---- | :---- |
| **1** | `packages/core` (`@kytin/core`) | Pure Node 20/TS headless engine with `IKytinFs`, `v0.3.1` sidecar & 6-tier discovery, `BdiOrchestrator` (`Ask`/`Plan`/`Certify`), `BeliefLedger`, atomic multi-file `PatchManifest` WriteGate \+ checkpoints, 3-tier `ShellGuard`, `WorktreeSupervisor` \+ 4-lock Merge Gate, `.kytin/invariants.resin (with deterministic forbid_pattern/require_pattern/forbid_import/expr predicates)`, Ed25519 hash-chained receipts, pre-apply diagnostic lock, live GPU VRAM governance, Strict Zero-Egress Air-Gap Lock. Zero Hands. |
| **2** | `packages/cli` \+ `templates/` | `kytin` binary: 4-step `kytin init` wizard, Ask/Plan/Certify REPL, `kytin rules`, `kytin worktree`, `kytin rollback`, `kytin sleep`, `kytin doctor`, `kytin verify-ledger`, `kytin engine install` (SHA-256 verified binary installer \+ offline archive import), `kytin demo` (10-second offline rule-violation walkthrough), opt-in `kytin hooks install` (`.git/hooks/pre-push`), headless `kytin ci-gate` (driving `kytin-certifier v0.3.1` ephemerally with zero Python edits), and `templates/github-actions/kytin-ci-gate.yml`. |
| **3** | `packages/mcp-server` \+ `packages/acp-agent` | `kytin mcp` (stdio \+ loopback Streamable HTTP for VS Code, Cursor, Claude Code with stateless `certificationHandle`), Official MCP Registry `server.json`, workspace-root `.mcp.json` setup, `kytin acp` (ACP v1 JSON-RPC 2.0 agent with ACP Terminal Auth hook, Elicitation for `COURAGE_PIVOT`/Tier-2, `model_config`, and `session/close` \-\> 0% VRAM sleep for Zed, JetBrains, Cursor, Neovim), `registry/kytin-harness.json`, and `docs/EDITOR_SETUP.md`. |
| **4** | `packages/vscode-extension` \+ Release Gate | 100% Free thin `.vsix` extension with platform-specific bundling (`darwin-arm64`, `linux-x64`, `win32-x64`), dual publishing to VS Code Marketplace (OIDC Trusted Publishing) \+ Open VSX (`ovsx`), auto-launching 4-step plain-English Onboarding Wizard with 1-click Engine Install & Sample Rule Violation Demo, minimalist sidebar featuring the Live Tri-Lock Aperture Stage (60fps real-time SVG state animation, Diff \-\> Verify \-\> Disk rail, and clickable GitLens-style mini Ed25519 receipt chain) \+ quiet status bar, unified `Kytin Settings` tab with `(i)` info bubbles on every control in settings and in UI in layman terms plain English, native `vscode.lm.registerMcpServerDefinitionProvider` \+ workspace-root `.mcp.json` fallback, `.resin` grammar \+ squiggles, live LSP pre-apply bridge, Diff & Receipt Inspector, fresh-profile `v0.1.0` E2E audit, opt-in .vscode/extensions.json team recommender, Marketplace discovery metadata (categories, keywords, galleryBanner, .resin filename triggers), and complete Marketplace profile page (README.md Details, rich package.json Features/contributes & right-sidebar metadata, CHANGELOG.md, LICENSE, SUPPORT.md). |
| **5** | `kytin-certifier` (Packaging) | Nuitka native machine-code binary build (`--mode=standalone` \-\> `--mode=onefile`, `--lto=yes`, `--python-flag=no_docstrings`) \+ macOS Developer ID Hardened Runtime signing \+ App Store Connect API Key (`xcrun notarytool`) notarization \+ offline-stapled `.pkg`/`.dmg` for air-gapped Macs with SHA-256 checksum manifest so zero raw `.py` files ship publicly. |

# **Prompt 1 — Phase 1: Bootstrap `johnGreetme/kytin-harness` & Build `@kytin/core`**

*(Paste into Antigravity)*

```
Bootstrap a brand-new TypeScript / Node 20 npm-workspaces monorepo at `../kytin-harness` (repo: `johnGreetme/kytin-harness`) and implement **Phase 1 (`@kytin/core` — The Headless Sovereign Verification Runtime)** cleanly extracted and hardened from `../kytin-studio` without modifying either `../kytin-studio` or `../kytin-certifier`.

=====================================================================
PHASE 1 — HARD BOUNDARIES & ARCHITECTURAL INVARIANTS
=====================================================================
1. **Strict Sibling Read-Only Rule:** NEVER modify, create, or delete any file inside `../kytin-certifier` or `../kytin-studio` (capture their baseline `git status --porcelain` / `git diff` snapshot before starting and confirm zero delta afterward). Read `../kytin-studio` modules and `../kytin-certifier/src/kytin_certifier/api/schemas.py` READ-ONLY as reference to guarantee 1:1 `v0.3.1+` `ConfigDict(extra="forbid")` wire compatibility (accepting `0.3.x` such as `0.3.1` or `0.3.2` in live `HealthResponse.version` assertions).
2. **Zero Solver IP & Zero Hands Bloat:**
   - Bundle ZERO `.py` files and ZERO `.wasm` files in `kytin-harness`.
   - Do NOT include OpenClaw-style Hands in `kytin-harness` (NO interactive browser automation, NO multimodal image drop, NO cron/heartbeat scheduler, NO desktop computer use, NO paired remote nodes, NO Xcode submission, NO `.kytin/skills/`). Those stay exclusively in `kytin-studio`.
   - Do NOT include any paywalls, licensing gates, or billing code (100% free open-access release).
3. **Zero VS Code Coupling in `@kytin/core`:**
   - `packages/core` MUST compile and run purely on Node `20.18.2+` with ZERO `vs/*` imports and ZERO `DOMException` / browser-only globals (use plain `Error` with `err.name = 'AbortError'`).
   - Abstract all workspace file I/O behind a clean `IKytinFs` interface (`readFile`, `writeFile`, `deleteFile`, `renameFile`, `exists`, `readDir`, `stat`, `mkdir`, `realpath`) with a default `NodeKytinFs` implementation—so `kytin-studio` can later plug in VS Code `IFileService` and share `@kytin/core` with zero code drift.
4. **Zero Telemetry & Zero Secret Leaks:** Never include analytics/telemetry endpoints; store all BYOK API keys and the Ed25519 receipt signing key strictly inside `KytinSecretVault` (encrypted at rest) and recursively strip secrets from all config/session/receipt JSON and logs.

=====================================================================
1. MONOREPO SCAFFOLD
=====================================================================
Create `../kytin-harness` (initialize git repo on `main` if not yet initialized):
- Root `package.json` (`workspaces: ["packages/*"]`, Node `>=20.18.2`, scripts: `build`, `typecheck`, `test`, `verify:release`)
- Root `tsconfig.base.json` (strict TS, ESM `NodeNext`, `declaration: true`, `composite: true`)
- `packages/core/package.json` (`name: "@kytin/core"`, exports clean ESM entrypoints)
- `ARCHITECTURE.md` documenting the 3-repo split (`kytin-certifier` Law -> `kytin-harness` Harness -> `kytin-studio` Sovereign IDE)

=====================================================================
2. `@kytin/core` MODULES TO IMPLEMENT (`packages/core/src/`)
=====================================================================
Organize cleanly into focused submodules:

A. **Filesystem, Contracts & Glossary (`common/`):**
- `fs.ts`: `IKytinFs` interface + `NodeKytinFs` + `resolveWorkspacePath` (strict workspace confinement rejecting `..`, absolute escapes, symlink escapes, and `.git/` internal mutations).
- `types.ts`: Shared wire contracts for `kytin-certifier v0.3.1` (`CertifyJobRequest`, `EvaluatePolicyRequest`, `WriteGateReceipt`, `SleepRequest`), `PatchManifest` + `computeManifestSha256` + `renderManifestUnifiedDiff`, `ComposerMode = 'ask' | 'plan' | 'certify'`, `KytinModelEntry`, `SplitPolicyRoutingConfig`, and `KYTIN_PLAIN_GLOSSARY` (plain-English labels for `Locked Rules`, `Safety Margin`, `Checks Remaining`, `Needs Clarification`, `GPU Sleep`, etc.).
- `diffHunks.ts`: Pure per-hunk diff builder (`buildFileDiffHunks`, `buildManifestDiff`, `parseUnifiedDiffToHunks`).

B. **Certifier Engine Client & 6-Tier Sidecar Discovery (`certifier/`):**
- `sidecarSupervisor.ts`: 6-tier deterministic cross-platform binary resolver (`env` `KYTIN_CERTIFIER_BIN` > `custom` > `bundled` > `managed` `~/.kytin/runtime/bin/kytin-certifier` > `path` > `dev_sibling` `../kytin-certifier/.venv/bin/kytin-certifier`) with injectable fs/env/platform hooks, `getSidecarDiagnostics()`, managed loopback spawn (`127.0.0.1` ephemeral or configured port), clean `dispose()` reaping, and full `v0.3.x` HTTP/SSE client against exact workspace-scoped wire routes (`GET /health`, `POST /v1/workspaces/{workspace_id}/invariants/lock`, `GET /v1/workspaces/{workspace_id}/invariants`, `POST /v1/workspaces/{workspace_id}/policy/evaluate`, `POST /v1/workspaces/{workspace_id}/jobs/certify`, `GET /v1/workspaces/{workspace_id}/jobs/{job_id}/stream` SSE, `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/probe-answer`, `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/approve`, `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/cancel`, and global `POST /v1/sleep`, supporting `X-Kytin-Provider-Key` and `X-Kytin-Operator-Token` headers).

C. **Security, Secrets, Receipts & Air-Gap Lock (`security/`):**
- `secretVault.ts`: Encrypted-at-rest local vault (`node:crypto` AES-256-GCM with OS keychain hook or PBKDF2/scrypt local machine key fallback, injectable storage path for tests) storing BYOK keys (`gemini`, `claude`, `grok`, custom OpenAI-compatible) and the Ed25519 receipt signing private key.
- `routingConfigStore.ts`: Persistent non-secret JSON store (`~/.kytin/config.json`, injectable path) holding `defaultAutonomyMode`, `terminalApprovalPolicy`, `showTechnicalTelemetry`, `customModels`, `splitRouting`, `strictAirGapMode`, `airGapAllowedLanCidrs`, `customSidecarPath`, and `onboardingCompleted` — with recursive secret stripping.
- `airGapGuard.ts`: `assertOutboundUrlAllowed(url, config)` throwing `AirGapEgressBlockedError` for any non-loopback / non-allowlisted-LAN URL whenever `strictAirGapMode === true`.
- `shellGuard.ts` & `guardedShellExecutor.ts`: 3-tier shell classifier (`tier1_autonomous`, `tier2_approval`, `hard_forbidden`), `spawn(..., { shell: false })`, bounded timeout, `AbortSignal`, symlink & `--flag=path` worktree confinement, and 64 KB output capping.
- `receiptLedgerSigner.ts`: Real `node:crypto` Ed25519 keypair manager + append-only hash-chained receipt envelope (`ledgerSequence`, `prevReceiptSha256` starting at `"GENESIS"`, `manifestSha256`, `symbolicVerdict`, `vScore`, `gPiAction`, `empiricalVerified`, `residualTension`, `tier2Approvals[]`, `canonicalPayloadSha256`, `ed25519SignatureBase64`, `signerKeyFingerprint`), signed revocation tombstones (`revokeReceipt`), public key export (`.kytin/receipts/public-key.pem`), and standalone `verifyReceiptLedger(workspaceRoot, pubkeyPem?)`.

D. **WriteGate, Pre-Apply Diagnostic Lock & Checkpoints (`writegate/`):**
- `writeGateInterceptor.ts`: Atomic multi-file `applyCertifiedManifest` enforcing:
  1. Three-Key `WriteGateReceipt` verification (`SAT` + `cbf_admissible` + `v_score >= 0`, `empirical_verified`, `residual_tension === 0.0`, unrevoked)
  2. Deterministic `computeManifestSha256` tamper lock
  3. Workspace & `.git/` confinement

  4. **Hard Pre-Apply Diagnostic State-Lock & Pre-Apply `.resin` Predicate Lock:** Runs `IPreApplyDiagnosticChecker` hook (deterministically throws `WriteGateDiagnosticLockError` BEFORE mutating disk if candidate diff introduces net new error diagnostics) AND runs `evaluateResinPredicates` against active `.kytin/invariants.resin` rules BEFORE mutating disk, deterministically throwing `WriteGateResinPredicateError` (reporting `invariantId`, file, line, and rule) on any `severity: hard` predicate violation (`forbid_pattern`, `require_pattern`, `forbid_import`).
  5. Pre-flight byte snapshot + reverse-order all-or-nothing rollback on mid-apply failure
  6. Ed25519 receipt signing via `ReceiptLedgerSigner`
- `checkpointService.ts`: Pre-apply `.kytin/checkpoints/<receipt_id>.json` snapshots + 1-click reverse-order `rollbackCheckpoint`.

E. **Workspace Rules & Isolated Worktrees (`workspace/`):**

- `resinInvariants.ts`: Full `.kytin/invariants.resin` parser (with 1-based line/column diagnostics, duplicate ID & supersession cycle detection), expanding the grammar to support optional deterministic machine-checkable predicate fields inside any `invariant` block (100% backwards-compatible with plain-English `rule`-only blocks):
  - `forbid_pattern`: regex string or string array forbidden in scoped files (validated at parse time with 1-based line/column diagnostics).
  - `require_pattern`: regex string or string array required in scoped files.
  - `forbid_import`: forbidden module specifier(s) in `import`/`require`/`from ... import` statements within scoped files.
  - `expr`: deterministic symbolic/boolean expression (`==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`) validated at parse time and serialized cleanly within existing `v0.3.1` wire rule fields without violating `ConfigDict(extra="forbid")`;
  - Pure, zero-dependency `evaluateResinPredicates(invariants, candidateFiles)` honoring `scope` path/glob matching and skipping `[deprecated]` invariants; `validateResinAgainstCertifiedU` (`synced`, `pending_lock`, `remote_only`, `deprecated`, `conflict`), and deterministic format/upsert/deprecate helpers.
- `worktreeSupervisor.ts` & `worktreeMergeGate.ts`: Isolated `.kytin/worktrees/<workerId>` lifecycle (`spawn('git', ..., { shell: false })`, realpath confinement, ephemeral-index `inspectWorktreeChanges`, non-destructive `checkWorktreeMerge`, `--no-ff` `mergeWorktree`, `cleanupAll()`) + four-lock `WorktreeMergeGate` (3-Key receipt, manifest digest match, zero-conflict dry-run, pre-merge checkpoint + Ed25519 signed receipt).

F. **Hardware VRAM Governance (`hardware/`):**
- `vramMonitor.ts`: `KytinVramMonitor` probing NVIDIA `nvidia-smi` CSV (Linux/Windows) or macOS `vm_stat` / `sysctl hw.memsize` via `spawn(..., { shell: false })` with injectable `IVramProbe` and graceful fallback; feeds `vram_headroom_margin` into CBF `custom_margins` and triggers `enterSleep({ unload_local_vram: true, flush_wal: true })` before heavy builds when headroom `< 0.25`.

G. **BDI Brain, Proposer Relay & Persistent Sessions (`bdi/`):**
- `proposerRelay.ts`: `proposeAgentStep` + conversational `streamChatTurn` across `gemini`, `claude`, `grok`, `llama_server`, `vllm`, and `mock` — enforcing `assertOutboundUrlAllowed` (Air-Gap Lock), SSE streaming, and secret scrubbing.
- `bdiLedger.ts`, `sessionStore.ts`, `toolRegistry.ts`, `bdiOrchestrator.ts`: Full `Ask` (read-only) / `Plan` (invariant pre-check) / `Certify` (BDI + `COURAGE_PIVOT` + Tier-2 approval + Split Policy Routing `resolvePolicyRoute` + multi-job VRAM sleep safety) engine with versioned `.kytin/sessions/` persistence and cold-restart SHA-256 disk re-hashing.

=====================================================================
3. VERIFICATION GATES (STOP FOR REVIEW BEFORE COMMITTING)
=====================================================================
Write comprehensive offline unit tests in `packages/core/tests/` (using Node 20 built-in `node:test` + `node:assert/strict`) covering:
1. 6-tier sidecar discovery (macOS/Linux/Windows) & `v0.3.1` wire payload strictness.
2. Ed25519 receipt signing, hash-chaining, revocation tombstones, and 1-byte tamper detection.

3. Atomic multi-file `WriteGate`, mid-apply rollback, hard pre-apply diagnostic lock, hard `.resin` predicate lock (deterministically refusing disk writes on `forbid_pattern` / `forbid_import` / `require_pattern` violations), and 1-click checkpoint rollback.
4. 3-tier `ShellGuard` + `--flag=path` confinement & real temp Git repo `WorktreeSupervisor` + 4-lock `WorktreeMergeGate`.

5. `.kytin/invariants.resin` parser/diagnostics/sync, `.resin` predicate parsing (`forbid_pattern`, `require_pattern`, `forbid_import`, `expr`), invalid regex/`expr` line/column diagnostics, `[deprecated]` skipping, `KytinVramMonitor`, and `Strict Air-Gap Lock`.
6. `BdiOrchestrator` (`Ask`/`Plan`/`Certify`, `COURAGE_PIVOT`, Split Policy Routing, cold-restart session staleness) + opt-in live sidecar test (`KYTIN_LIVE_SIDECAR=1`) against `../kytin-certifier`.

Run:
1. `npm run typecheck` (0 errors)
2. `npm run build` (0 errors)
3. `npm test` (100% passing, 0 warnings)
4. `KYTIN_LIVE_SIDECAR=1 npm test` (100% passing against `0.3.x` live sidecar; confirm `../kytin-certifier` and `../kytin-studio` `git status --porcelain` & `git diff` match their pre-phase baseline 100% untouched)

STOP and report test results and file layout for my review before committing Phase 1.
```

# **Prompt 2 — Phase 2: `packages/cli` (`kytin` Binary & Headless `kytin ci-gate`)**

*(Paste into `johnGreetme/kytin-harness`)*

```
Execute Step 0 first to commit Phase 1 if uncommitted, then implement **Phase 2 (`packages/cli` — the `kytin` CLI, Interactive 4-Step Setup Wizard, Ask/Plan/Certify REPL, Standalone Ledger Verifier, and Headless `kytin ci-gate` PR Gate)** inside `../kytin-harness`.

=====================================================================
STEP 0: CONFIRM OR COMMIT PHASE 1
=====================================================================
1. Run `git status` in `../kytin-harness`. If Phase 1 files are uncommitted, verify zero `.py`/`.wasm` files exist and commit to `main` with message:
   `Phase 1: bootstrap kytin-harness monorepo and @kytin/core sovereign verification engine`
2. Confirm `../kytin-certifier` and `../kytin-studio` remain 100% untouched relative to their pre-phase baseline (`git status --porcelain` & `git diff`).

=====================================================================
PHASE 2 — `packages/cli` DELIVERABLES (`bin: { "kytin": "./dist/bin.js" }`)
=====================================================================
Build a fast, zero-bloat, human-readable CLI consuming `@kytin/core` (plain English by default via `KYTIN_PLAIN_GLOSSARY`, optional `--technical` flag for raw `V(s)` / `D(c)` / `G(pi)` numbers, `--json` flag on automation subcommands):

1. **`kytin init` (Interactive 4-Step Plain-English Setup Wizard):**
   - Step 1: Safety & Autonomy defaults (`Review Every Edit` vs `Auto-Apply Verified`, Terminal policy, Strict Air-Gap Mode).
   - Step 2: Connect AI Models (Local/LAN `llama-server` / `vllm` endpoint, encrypted BYOK keys via `KytinSecretVault`, custom models, optional Split Fast/Deep Routing).
   - Step 3: Verification Engine check (runs 6-tier sidecar discovery + optional custom binary path + live read-only `GET /health` + `POST /v1/workspaces/{workspace_id}/policy/evaluate`).
   - Step 4: Optional starter `.kytin/invariants.resin` scaffold + offer an opt-in prompt: `"Recommend Kytin Harness to teammates who open this repo? (.vscode/extensions.json)"` which non-destructively merges `"kytin.kytin-harness"` into `.vscode/extensions.json` (`recommendations[]`) while preserving any existing team recommendations.
   - Persists strictly to `KytinRoutingConfigStore` + `KytinSecretVault` (zero plaintext secrets).
- Display locked hero slogan `"Proof before disk."` and subheading `"Deterministic verification for AI coding agents—in any editor."` in CLI banner and `--help` output.

2. **`kytin` / `kytin chat` (Interactive Ask / Plan / Certify REPL):**
   - Supports `--mode ask|plan|certify`, `--model <id>`, `--air-gap`, `--resume <sessionId>`.
   - Streaming terminal output with inline slash commands (`/ask`, `/plan`, `/certify`, `/lock <rule>`, `/worktree <task>`, `/rollback`, `/sleep`, `/rules`, `/status`, `/exit`) and `@file:` / `@git` / `@invariants` grounding.
   - Clean interactive terminal prompts for **Tier-2 Shell Approval** (`[a] Approve Once / [d] Deny`), **`COURAGE_PIVOT`** (`Supply missing fact / Pivot / Defer`), and **Per-Hunk Colored Diff Review** (`Approve & Apply / Reject`).

3. **Workspace & Governance Subcommands:**
   - `kytin rules sync | export | check` (`.kytin/invariants.resin` <-> `Certified U` with line/column errors)
   - `kytin worktree launch <goal> | list | merge <workerId> | stop <workerId|--all>`
   - `kytin rollback [receiptId]` (1-click checkpoint rollback)
   - `kytin sleep` (calls `POST /v1/sleep` to return local GPU VRAM to 0%)
   - `kytin doctor` (6-tier sidecar diagnostics, GPU VRAM headroom, Air-Gap status, configured models, ledger status)
   - `kytin verify-ledger [--receipts-dir <dir>] [--pubkey <path>] [--json]` (offline Ed25519 + hash-chain audit verifier; exits `0` valid / `1` tampered)
   - `kytin engine install [--from-archive <path>]` (downloads the matching OS/arch compiled `kytin-certifier` binary from GitHub Releases, verifies SHA-256 against the release checksum manifest, and installs into `~/.kytin/runtime/bin/kytin-certifier`; strictly blocked when `strictAirGapMode === true` unless `--from-archive <local-tarball>` offline import is supplied)

   - `kytin demo` (10-second zero-network walkthrough in an isolated temp folder: locks a plain balance invariant with a deterministic `forbid_pattern` / `require_pattern` predicate, attempts an overdraft patch and proves Z3 + WriteGate block it deterministically before disk, applies the certified fix, and verifies the Ed25519 receipt)
   - `kytin hooks install | uninstall` (installs/removes a clean opt-in `.git/hooks/pre-push` script running `kytin ci-gate` and `kytin verify-ledger` locally before pushing)
   - `kytin recommend-extension [--workspace <dir>]` (non-destructively adds `"kytin.kytin-harness"` to `.vscode/extensions.json` `recommendations[]` so anyone cloning the repo receives a 1-click install prompt in VS Code, Cursor, Windsurf, and VSCodium).

4. **Headless CI/CD PR Gate (`kytin ci-gate`) — Zero Python Edits Required:**
   - Flags: `--workspace <dir>`, `--diff <file>` OR `--base-ref <git-ref>`, `--invariants <path>`, `--receipts-dir <path>`, `--require-signed-receipts`, `--pubkey <path>`, `--json-out <path>`, `--markdown-summary`.

   - Spawns `kytin-certifier v0.3.1` ephemerally on a random loopback port (always reaping it in `finally` even on `SIGINT`/`SIGTERM`), loads `.kytin/invariants.resin`, runs `evaluateResinPredicates` over every changed file in candidate PR diff alongside pre-patch `evaluatePolicy` + Z3 CBF + Anti-Shortcut (exiting `1` with exact `invariantId`, file path, and line annotations in the PR Markdown summary on any `severity: hard` predicate failure), optionally verifies the Ed25519 receipt chain, emits a crisp PR-ready Markdown summary + optional JSON artifact, and exits `0` (SAT + valid) or `1` (UNSAT / conflict / predicate failure / tampered ledger).
   - Add ready-to-drop **`templates/github-actions/kytin-ci-gate.yml`** (~15–20 lines) showing teams how to wire `kytin ci-gate` into pull requests.

5. **Verification:**
   - Add deterministic CLI tests in `packages/cli/tests/` covering `kytin verify-ledger` (valid & tampered), `kytin rules check`, `kytin doctor --json`, REPL slash commands + Tier-2/Pivot handling via mock engine, `kytin ci-gate` (both mock and live `KYTIN_LIVE_SIDECAR=1` against `../kytin-certifier`), and `kytin demo`, `kytin hooks install`, and `kytin engine install` (checksum match/mismatch + Air-Gap offline archive enforcement via mock fetch).
   - Run `npm run typecheck`, `npm run build`, `npm test`, and `KYTIN_LIVE_SIDECAR=1 npm test` (all 0 errors, accepting `0.3.x` live sidecar version, with `../kytin-certifier` and `../kytin-studio` untouched against baseline).

STOP and report results before committing Phase 2.
```

# **Prompt 3 — Phase 3: `packages/mcp-server` (`kytin mcp`) & `packages/acp-agent` (`kytin acp`)**

*(Paste into `johnGreetme/kytin-harness`)*

```
Execute Step 0 first to commit Phase 2 if uncommitted, then implement **Phase 3 (`packages/mcp-server` and `packages/acp-agent` — Universal Editor Protocol Adapters)** inside `../kytin-harness`.

=====================================================================
STEP 0: CONFIRM OR COMMIT PHASE 2
=====================================================================
1. Run `git status` in `../kytin-harness`. If Phase 2 files are uncommitted, verify zero `.py`/`.wasm` files exist and commit to `main` with message:
   `Phase 2: kytin CLI, 4-step setup wizard, Ask/Plan/Certify REPL, verify-ledger, and headless ci-gate`
2. Confirm `../kytin-certifier` and `../kytin-studio` remain 100% untouched relative to their pre-phase baseline (`git status --porcelain` & `git diff`).

=====================================================================
1. `packages/mcp-server` (`kytin mcp`) — MCP Server for VS Code, Cursor & Claude Code
=====================================================================
Expose Kytin's verification kernel and Three-Key WriteGate as a first-class MCP server (supporting `--transport stdio` default and `--transport http --port <n>` Streamable HTTP bound strictly to `127.0.0.1`, zero external network exposure, enforcing `Strict Air-Gap Lock` on all outbound calls):

- **MCP Tools:**
  - `kytin_certify_patch`: Accepts a `PatchManifest` (or unified diff) + workspace root; runs `.kytin/invariants.resin` + `v0.3.1` pre-patch G(pi) + Z3 CBF + pre-apply diagnostic check and returns structured verdict (`SAT`/`UNSAT`, `core_hash`, `v_score`, `manifest_sha256`, per-hunk diff, pending receipt ID) along with an explicit stateless `certificationHandle` (matching the stateless MCP `2026-07-28` specification).
  - `kytin_apply_certified_manifest`: Requires valid approved 3-Key `WriteGateReceipt` + matching `manifest_sha256` and explicit stateless `certificationHandle`; creates pre-apply checkpoint, applies atomically, appends Ed25519 signed receipt, and returns checkpoint & receipt IDs.
  - `kytin_rollback_checkpoint`: 1-click rollback of a previously applied checkpoint.
  - `kytin_rules_list` / `kytin_rules_lock` / `kytin_rules_sync`: Inspect, lock, and sync `.kytin/invariants.resin` <-> `Certified U`.
  - `kytin_guarded_shell`: Runs commands strictly through 3-tier `ShellGuard` (Tier-1 autonomous, `hard_forbidden` rejected, Tier-2 requests human approval via MCP elicitation/confirmation token—never silently executing Tier-2 mutations).
  - `kytin_worktree_manage`: Create, inspect, dry-run conflict check, and 4-lock WriteGate merge isolated git worktrees.
  - `kytin_verify_ledger`: Runs offline Ed25519 + hash-chain audit verification on `.kytin/receipts/`.
  - `kytin_vram_sleep`: Flushes WAL and returns local GPU VRAM to 0%.
- **MCP Resources:** Expose read-only `kytin://rules`, `kytin://ledger/status`, `kytin://hardware/vram`, and `kytin://session/latest`.
- Wire `kytin mcp` subcommand cleanly into `packages/cli` so users only ever need one binary (`kytin mcp`).
- Create `server.json` at repo root for the Official MCP Registry (`io.github.johngreetme/kytin-harness` / `com.kytinltd/kytin-harness`).

=====================================================================
2. `packages/acp-agent` (`kytin acp`) — ACP v1 Agent for Zed, JetBrains, Cursor & Neovim
=====================================================================
Implement an ACP v1 JSON-RPC 2.0 stdio agent server backed directly by `@kytin/core` (using `@agentclientprotocol/sdk` if clean and compatible with Node 20, or a strict spec-compliant zero-bloat JSON-RPC 2.0 ACP v1 engine verified against ACP v1 schemas):

- **Full ACP v1 Lifecycle:**
  - `initialize` (advertises ACP v1 protocol version, session resume/close, prompt streaming, and model/mode config options; includes an explicit **ACP Terminal Auth** hook inside `initialize` / auth negotiation pointing to `kytin init` / local readiness confirmation so `registry/kytin-harness.json` satisfies ACP Registry requirements without requiring a cloud account)
  - `session/new` & `session/load` (maps directly to `.kytin/sessions/<sessionId>.json` with cold-restart disk SHA-256 staleness re-hashing)
  - `session/set_config_option`: Exposes clean `mode` (`ask` | `plan` | `certify`) and `model` (populated from `KytinModelEntry` / Split Routing without leaking API keys)
  - `session/prompt`: Runs `BdiOrchestrator` streaming incremental `session/update` chunks (`agent_message_chunk`, `agent_thought_chunk`, `tool_call`, `tool_call_update`, `plan`)
  - **ACP Elicitation & Permission Mapping (Kytin's Signature UX):**
    - `Tier-2 Shell Approval` -> sends structured ACP permission/elicitation request showing exact parsed argv, cwd, and plain-English risk summary; executes ONLY on explicit approval.
    - `COURAGE_PIVOT` -> sends structured ACP elicitation asking the user to supply a missing fact, pivot strategy, or defer—never silently weakening tests.
    - `WriteGateReceipt` (when `Manual Gate` is active) -> sends structured per-hunk diff + 3-Key verification summary for explicit apply approval before writing disk.
  - `session/cancel`: Cancels in-flight LLM stream + calls `v0.3.x` `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/cancel`.
  - **`session/close` -> 0% VRAM Sleep:** Automatically calls `enterSleep({ unload_local_vram: true, flush_wal: true })` (respecting sibling active sessions) when the editor closes the chat tab.
- Wire `kytin acp` subcommand into `packages/cli`.
- Create **`registry/kytin-harness.json`** (ACP Registry manifest template) + `docs/EDITOR_SETUP.md` with copy-paste configs for Zed, JetBrains, Cursor, VS Code, Claude Code, and Neovim (standardizing workspace MCP config on workspace-root `.mcp.json` with top-level `"mcpServers"` key and global `~/.copilot/mcp-config.json`).

=====================================================================
3. VERIFICATION GATES
=====================================================================
Add deterministic tests in `packages/mcp-server/tests/` and `packages/acp-agent/tests/`:
1. MCP end-to-end tests over in-memory/stdio transport: `kytin_certify_patch` -> `kytin_apply_certified_manifest` (proving uncertified/tampered apply fails deterministically) -> `kytin_verify_ledger` -> `kytin_rollback_checkpoint`; `kytin_guarded_shell` rejecting `hard_forbidden` and gating Tier-2.
2. ACP v1 end-to-end JSON-RPC tests: `initialize` -> `session/new` -> `session/set_config_option` (`ask`/`plan`/`certify`) -> `session/prompt` streaming -> `COURAGE_PIVOT` & Tier-2 elicitation round-trip -> `session/cancel` -> `session/close` triggering 0% VRAM sleep.
3. Live `KYTIN_LIVE_SIDECAR=1 npm test` exercising both `kytin mcp` and `kytin acp` against live `../kytin-certifier` (`0.3.x`).
4. Confirm `npm run typecheck`, `npm run build`, and `npm test` pass with 0 errors (`../kytin-certifier` and `../kytin-studio` untouched against baseline).

STOP and report results before committing Phase 3.
```

# **Prompt 4 — Phase 4: Free Thin `packages/vscode-extension` (`.vsix`), 4-Step Onboarding, Settings-First `(i)` UI & `v0.1.0` Release Gate**

*(Paste into `johnGreetme/kytin-harness`)*

```
Execute Step 0 first to commit Phase 3 if uncommitted, then implement **Phase 4 (`packages/vscode-extension` — 100% Free Thin VS Code / Cursor / Windsurf `.vsix` Extension with Auto-Launching 4-Step Onboarding Wizard, Settings-First Plain-English UI with `(i)` Info Bubbles, Native MCP Registration, and `v0.1.0` Release Hardening)** inside `../kytin-harness`.

=====================================================================
STEP 0: CONFIRM OR COMMIT PHASE 3
=====================================================================
1. Run `git status` in `../kytin-harness`. If Phase 3 files are uncommitted, verify zero `.py`/`.wasm` files exist and commit to `main` with message:
   `Phase 3: kytin MCP server, ACP v1 agent with elicitation/VRAM sleep, and editor setup manifests`
2. Confirm `../kytin-certifier` and `../kytin-studio` remain 100% untouched relative to their pre-phase baseline (`git status --porcelain` & `git diff`).

=====================================================================
PHASE 4 — HARD DESIGN, IP & SECURITY INVARIANTS
=====================================================================
1. **100% Free & Zero Licensing Friction:** Do NOT include paywalls, trial nags, license-key gates, or billing prompts anywhere in the extension or harness.
2. **Thin-Glue IP Boundary:** Bundle ZERO `.py` files, ZERO `.wasm` files, ZERO Z3/CBF/G(pi) solver logic, and ZERO telemetry URLs in `packages/vscode-extension`. The extension communicates strictly through `@kytin/core` / `kytin mcp` and the external compiled `kytin-certifier` binary.
3. **Strict CSP & Zero `innerHTML`:** Every Webview (Onboarding Wizard, Kytin Settings, Sidebar Panel, Diff & Receipt Inspector) MUST enforce a strict `Content-Security-Policy` with per-load cryptographic `nonce`, build all DOM strictly via `document.createElement` + `textContent` (ZERO `innerHTML`, ZERO inline event handlers), and style exclusively via live VS Code CSS variables (`--vscode-editor-background`, `--vscode-sideBar-background`, `--vscode-editorWidget-background`, `--vscode-input-background`, `--vscode-foreground`, `--vscode-descriptionForeground`, `--vscode-widget-border`, `--vscode-button-background`) so it looks native on Dark, Light, and Solarized themes automatically.
4. **Plain English First + Reusable `(i)` Info Bubbles:** Create a shared Webview helper `createInfoBubble(doc, { label, plainText, technicalNote? })` rendering a clean `16px` circular `(i)` button that toggles a rounded plain-English explanation popover (with optional muted `Under the hood:` line). Hide raw `V(s)`, `D(c)`, and `G(pi)` notation on the front end by default unless the user opts into `Show Technical Telemetry` inside `Kytin Settings`.
5. **Locked Brand Identity & Tri-Lock Vector Icon:** Use the exact hero slogan "Proof before disk." and subheading "Deterministic verification for AI coding agents—in any editor." in packages/vscode-extension/package.json (description), README.md, registry/kytin-harness.json, and the Welcome/Onboarding Webview header. Note explicitly that packages/vscode-extension/package.json "icon" MUST point to the 256x256 PNG (media/icon-harness.png) because vsce rejects SVG Marketplace icons, while media/icon-harness.svg is used for the Activity Bar icon. Ship the exact unframed Three-Key Aperture (Tri-Lock) SVG (viewBox="0 0 128 128", three fill="currentColor" paths d="M51.3 76H109.1L90 109H38L35.1 104Z" rotated at 0, 120, and 240 degrees around 64 64) at media/icon-harness.svg (plus 256x256 Marketplace PNG at media/icon-harness.png), as the Activity Bar icon, and rendered inline inside Onboarding/Sidebar/Settings Webviews strictly via document.createElementNS('http://www.w3.org/2000/svg', ...) with zero innerHTML.

=====================================================================
1. AUTO-LAUNCHING 4-STEP FIRST-INSTALL ONBOARDING WIZARD
=====================================================================
Create `packages/vscode-extension/src/views/onboardingWebview.ts`:
- **Auto-Launch Rule:** On extension `activate()`, check `context.globalState.get('kytin.onboardingCompleted')` AND `KytinRoutingConfigStore.onboardingCompleted`. If `false` (fresh install), automatically open the spacious **Welcome to Kytin** Webview tab once. Once completed or skipped, NEVER interrupt startup again—reopenable anytime via `Kytin: Run Onboarding Wizard` or the `Re-run Onboarding Wizard` button in `Kytin Settings`.
- **Single Source of Truth:** Every option reads from and writes directly to `KytinRoutingConfigStore` + `KytinSecretVault` so onboarding and `Kytin Settings` never drift.
- **4 Clean Steps (each option paired with an `(i)` info bubble + `Back` / `Next` / `Skip Setup`):**
  1. **Step 1 — Safety & Approval Style:** Pick `Review Every Edit (Recommended)` vs `Auto-Apply Verified Edits` and `Safe Terminal Policy` (`Auto-run safe checks, ask before changes` vs `Always ask`).
  2. **Step 2 — Connect Your Editor & AI:** Pick `Use My Existing Editor AI (MCP Gate — Recommended)` (auto-connects `kytin mcp` into VS Code Copilot / Cursor / Windsurf) AND/OR configure a Local/LAN `llama-server` URL or encrypted BYOK API key (`Gemini`, `Claude`, `Grok` — zero cloud relays).
  3. **Step 3 — Verification Engine Check:** Displays live 6-tier `SidecarResolutionReport` for the compiled `kytin-certifier` binary + a 1-click `Install Verification Engine` button (invoking `kytin engine install` with SHA-256 verification, or offline archive import when Air-Gap Mode is enabled) alongside `Locate Binary...` + a 1-click `Run Quick Check` button verifying `GET /health` and `POST /v1/workspaces/{workspace_id}/policy/evaluate` with plain green checkmarks.
  4. **Step 4 — Lock Your First Project Rule (Optional):** Explains `.kytin/invariants.resin` in one sentence with an `(i)` bubble, offers a 1-click `Create Starter Rules File` button and a 1-click `Test Kytin on a Sample Rule Violation` button running the 10-second `kytin demo` flow inline so new users witness "Proof before disk." immediately, include an opt-in checkbox with an `(i)` info bubble: **"Recommend Kytin Harness to teammates who open this repo"** — when checked, merges `"kytin.kytin-harness"` cleanly into the workspace's `.vscode/extensions.json` (`recommendations[]`) without overwriting existing entries, sets `onboardingCompleted = true`, closes the wizard tab, and focuses the workspace.

=====================================================================
2. ULTRA-CLEAN MINIMALIST FRONT END (ALL MECHANICS TUCKED IN SETTINGS)
=====================================================================
1. **Quiet Status Bar Pill (`src/statusBar.ts`):**
   - Renders a single calm pill (`Kytin • Ready`, `Kytin • Air-Gap`, or `Kytin • 0% VRAM`) with a plain-English hover tooltip (active locked rules count, audit ledger verification status, GPU sleep state). Clicking opens **`Kytin Settings`**.
2. **Minimalist Sidebar View (`src/views/sidebarWebview.ts`):**
   - Zero walls of sliders, dropdowns, or raw math. Contains ONLY 3 calm sections:
     1. **Compact Header:** Plain status dot (`Protected • N Locked Rules`) + a prominent **`Settings`** button (gear icon opening the full-width `Kytin Settings` tab).
     2. **Live Tri-Lock Aperture Stage (`src/views/triLockStage.ts` — NEW):** Positioned cleanly right beneath the compact header (~130px tall, calm and restrained like GitLens, zero bloat):
        - **Pure SVG & Strict CSP Compliance:** Built strictly via `document.createElementNS('http://www.w3.org/2000/svg', ...)` and nonce-scoped CSS `transform`/`opacity` transitions (60fps, ZERO external animation libraries, ZERO `innerHTML`, 100% `--vscode-*` theme-reactive across Obsidian, White, and Solarized, strictly respecting `@media (prefers-reduced-motion: reduce)`).
        - **3 Compact Visual Layers:**
          1. **Live Three-Key Aperture (Centerpiece):** Uses the exact unframed Tri-Lock 3-jaw geometry (`d="M51.3 76H109.1L90 109H38L35.1 104Z"` rotated 0, 120, 240 deg around `64 64`), translating each jaw radially along its axis in real time as gates clear: Jaw 1 = *Locked Rules* (`.resin` / Z3 SAT), Jaw 2 = *Code Health* (VS Code LSP & tests), Jaw 3 = *Disk Gate* (checkpoint saved, zero tension).
          2. **3-Node "Proof Before Disk" Rail:** Slim horizontal track (`Diff` -> `Verify` -> `Disk`) with an `(i)` info bubble and a soft highlight traveling along the connector in real time.
          3. **GitLens-Style Mini Receipt Chain:** Clean 3-node connected horizontal track (`#12 — #13 — #14`) at the bottom of the stage displaying the latest Ed25519 hash-chained receipts; slides in a new emerald node upon certified apply, and clicking any node opens the Diff & Receipt Inspector / 1-click Rollback for that receipt.
        - **8 Truthful Real-Time Engine States (Wired 1:1 to `@kytin/core` / `kytin-certifier` SSE Events — NEVER Fake Animations):**
          - `idle`: Jaws rest gently expanded in muted outline, zero motion distraction (`Ready • Watching N locked rules`).
          - `verifying_rules`: Jaw 1 slides smoothly inward with soft teal accent (`Checking project rules...`).
          - `checking_lsp`: Jaw 2 slides inward to meet Jaw 1 (`Checking for new code errors...`).
          - `awaiting_approval`: Jaws hold half-clamped with a slow calm amber pulse as the contextual Approve/Deny card unfolds below (`Paused • Waiting for your approval`).
          - `blocked`: Failing jaw halts and recoils with a crisp crimson hairline flash + lock icon on `Disk` (`Blocked before disk • Rule conflict caught`).
          - `certified`: All 3 jaws snap cleanly together around the center triangle with a brief emerald pulse and a new node appends to the mini receipt chain (`Verified & saved • Checkpoint ready`).
          - `vram_sleep`: Aperture shifts to a quiet dashed wireframe outline (`Engine resting • 0% GPU VRAM`).
          - `air_gap_locked` overlay: Clean thin perimeter shield ring enclosing the aperture whenever Strict Air-Gap Mode is active (`Air-Gap Locked • Local only`).
     3. **4 Quiet Quick Cards (each with an `(i)` info icon):** `Locked Project Rules (.resin)`, `Checkpoints & 1-Click Rollback`, `Signed Audit Ledger`, and `Free GPU Memory (0% VRAM)`.
     4. **Contextual Approval Card (Hidden Until Needed):** Surfaces ONLY when an active patch diff, Tier-2 shell command, or rule conflict (`Needs Clarification` / `COURAGE_PIVOT`) requires explicit human sign-off (`Approve`, `Inspect Diff`, `Deny`).

=====================================================================
3. UNIFIED `Kytin Settings` TAB (`src/views/settingsWebview.ts`)
=====================================================================
Full-width categorized Settings Webview tab (`Kytin: Open Settings`) where ALL configuration mechanics live cleanly out of sight—with a plain-English **`(i)` info bubble next to EVERY setting**:
1. **General & Display:** `Keep interface in plain English` vs `Show Technical Telemetry (V(s) / D(c) / G(pi))` toggle, and `Re-run Onboarding Wizard` button.
2. **Safety & Verification:** Edit Approval Style, Terminal Permissions, `Block Edits That Introduce Code Errors` (live VS Code LSP pre-apply lock), and `Strict Zero-Egress Air-Gap Lock` (with optional private LAN subnet allowlist).
3. **Models & Local GPU:** Encrypted BYOK keys (`Gemini`, `Claude`, `Grok` — masked input, `Configured`/`Not Set` pill, never echoed back), `+ Add Custom / Local Model` form (`llama-server` / `vllm`), `Split Fast / Deep Routing` toggle, and `Automatic 0% VRAM GPU Sleep` toggle + live GPU headroom display.
4. **Editor, CI & Engine Integration:** 1-click `Configure MCP in Workspace (.mcp.json)` (top-level `"mcpServers"` key), `Copy ACP Setup (Zed / JetBrains / Cursor)`, `Export GitHub Actions ci-gate Workflow`, 1-click `Recommend Extension to Team (.vscode/extensions.json)` button (with `(i)` info bubble explaining how teammates cloning the repo get an automatic 1-click install prompt), live 6-tier `kytin-certifier` binary diagnostics + `Locate Binary...` override, and `Verify Signed Audit Ledger` button.

=====================================================================
4. NATIVE MCP PROVIDER, `.resin` GRAMMAR & LIVE LSP BRIDGE
=====================================================================
1. **Native VS Code MCP Server Definition Provider (`src/mcpProvider.ts`):**
   - Contribute `contributes.mcpServerDefinitionProviders` in `packages/vscode-extension/package.json` (`id: "kytin.mcpProvider"`, `label: "Kytin Certified Gate"`).
   - Register via `vscode.lm.registerMcpServerDefinitionProvider('kytin.mcpProvider', ...)` returning `vscode.McpStdioServerDefinition` pointing to `kytin mcp` (keep `provideMcpServerDefinitions` strictly non-interactive; guard cleanly if running on an older VS Code fork/Cursor build where `vscode.lm.registerMcpServerDefinitionProvider` is absent, falling back seamlessly to `.mcp.json` workspace config with top-level `"mcpServers"` key).
   - Handle MCP form elicitation cancellation/declination strictly by refusing to proceed with any unapproved Tier-2 shell or patch apply action.
2. **First-Class `.resin` Language Support & Live Diagnostics:**

   - Register `contributes.languages` with `"id": "resin"`, `"extensions": [".resin"]`, and `"filenames": ["invariants.resin"]` so VS Code and Open VSX forks automatically trigger a Marketplace recommendation prompt whenever a developer opens a `.resin` file in an editor without the extension installed yet. Bundle `syntaxes/resin.tmLanguage.json` (highlighting `forbid_pattern`, `require_pattern`, `forbid_import`, and `expr` as first-class predicate keywords) and `language-configuration.json` and publish live 1-based line/column diagnostics for parse, drift, or malformed regex/`expr` syntax via `vscode.languages.createDiagnosticCollection('kytin-resin')`;
3. **Real-Time VS Code LSP Pre-Apply Lock (`src/lspDiagnosticBridge.ts`):**
   - Feeds `vscode.languages.getDiagnostics()` error markers into `@kytin/core`'s `IPreApplyDiagnosticChecker` so edits introducing live editor errors are blocked before touching disk.
4. **Diff & Receipt Inspector (`src/views/receiptInspectorWebview.ts`):**
   - Compact CSP-locked Webview showing per-hunk unified diffs, Ed25519 signature & hash-chain verification status, and 1-click Checkpoint Rollback.

=====================================================================
4B. MARKETPLACE PROFILE PAGE, FEATURES TAB & DISCOVERY METADATA (packages/vscode-extension/)
=====================================================================
- **Header & Right-Sidebar Metadata (`packages/vscode-extension/package.json`):**
  - `"name": "kytin-harness"`, `"displayName": "Kytin Harness"`, `"publisher": "kytin"`, `"version": "0.1.0"`, `"pricing": "Free"`, `"description": "Proof before disk. Deterministic verification for AI coding agents—in any editor."`
  - `"icon": "media/icon-harness.png"` (256x256 PNG of the unframed Tri-Lock mark; never SVG because `vsce` rejects SVG Marketplace icons)
  - `"galleryBanner": { "color": "#0D0F14", "theme": "dark" }` (matching the unframed Tri-Lock mark)
  - `"license": "SEE LICENSE IN LICENSE"`, `"homepage": "https://kytinltd.com"`, `"repository": { "type": "git", "url": "https://github.com/johnGreetme/kytin-harness" }`, `"bugs": { "url": "https://github.com/johnGreetme/kytin-harness/issues" }`, `"qna": "marketplace"`
  - `"categories": ["Linters", "Programming Languages", "Testing", "Machine Learning", "Other"]` (strictly using allowed VS Code Marketplace categories)
  - `"keywords"` (24 high-intent tags, strictly `<= 30` limit): `["mcp", "acp", "ai-agent", "verification", "formal-verification", "z3", "invariants", "resin", "guardrails", "safety", "air-gap", "local-llm", "audit-ledger", "ed25519", "writegate", "copilot", "cursor", "zed", "ci-gate", "diff-review", "rollback", "vram", "sovereign-ai", "claude-code"]`
  - Clean explicit `"activationEvents"` (`["onLanguage:resin", "workspaceContains:**/.kytin/**", "onCommand:kytin.openSettings", "onCommand:kytin.openOnboarding"]`) — NEVER use `"*"` wildcard activation.
- **`DETAILS` Tab (`packages/vscode-extension/README.md`):**
  - Write a crisp, scannable Marketplace profile page modeled after best-in-class developer tool extensions:
    - Title (`# Kytin Harness`) + bold hero slogan & subheading (`**Proof before disk.** Deterministic verification for AI coding agents—in any editor.`)
    - Scannable bullet list of core protections: Pre-patch verification against `.kytin/invariants.resin`, Atomic checkpoints & 1-click rollback, LSP error lock, 3-tier guarded terminal, Tamper-evident Ed25519 hash-chained audit ledger, Zero-egress Air-Gap Lock & 0% VRAM sleep, and Universal editor/CI support (MCP, ACP v1, `kytin ci-gate`)
    - Full documentation link (`https://kytinltd.com`)
    - `## Setup` section explaining the local compiled `kytin-certifier` binary (bundled automatically in platform-specific `.vsix` builds for macOS Apple Silicon, Linux x64, and Windows x64, plus 4-step Onboarding Wizard 1-click install / offline archive import and 10-second sample rule violation test)
    - 3-step `### Quick Start` and `## Privacy & Telemetry` (zero telemetry, no background network calls, Strict Air-Gap Mode)
    - Any embedded images or badges MUST use `https://` URLs and NO raw SVGs (except trusted badge providers).
- **`FEATURES` Tab (`contributes` in `packages/vscode-extension/package.json`):**
  - Populate clean plain-English titles and `markdownDescription` fields so VS Code, Cursor, and Open VSX auto-render a rich **Features** tab and clean gear-icon Settings view:
    - `contributes.commands`: All commands under `"category": "Kytin"` (`Open Settings`, `Run Onboarding Wizard`, `Sync Locked Rules (.resin)`, `Rollback Last Checkpoint`, `Verify Signed Audit Ledger`, `Free GPU Memory (0% VRAM)`, `Toggle Strict Air-Gap Lock`, `Open Diff & Receipt Inspector`, `Configure MCP in Workspace`, `Recommend Extension to Team`).
    - `contributes.configuration`: Mirror core Kytin toggles with plain-English `markdownDescription` (`kytin.editApprovalMode`, `kytin.blockNewCodeErrors`, `kytin.strictAirGapMode`, `kytin.autoGpuSleep`, `kytin.showTechnicalTelemetry`, `kytin.customCertifierPath`).
    - `contributes.languages` + `contributes.grammars`: First-class `resin` language registration (`.resin`, `invariants.resin`).
    - `contributes.viewsContainers`, `contributes.views`, and `contributes.mcpServerDefinitionProviders` (`id: "kytin.mcpProvider"`, `label: "Kytin Certified Gate"`).
- **`CHANGELOG` Tab & Trust Files (`packages/vscode-extension/CHANGELOG.md`, `LICENSE`, `SUPPORT.md`):**
  - Ship `CHANGELOG.md` starting with `## [0.1.0] - 2026-12-04` (`### Added`: Guided First-Install Onboarding, Minimalist Front End & Unified Settings, Native MCP & `.resin` Support, Pre-Apply Verification & Rollback, Signed Audit Ledger & Air-Gap Lock, Team & CI Integration).
  - Ship `LICENSE` and `SUPPORT.md` inside `packages/vscode-extension/` so all right-sidebar resource links resolve cleanly.

=====================================================================
5. `v0.1.0` RELEASE READINESS & FRESH-PROFILE E2E AUDIT
=====================================================================
1. **`scripts/verify-release-readiness.mjs`:** Verifies in one command:
   - Zero `.py` or `.wasm` files in `kytin-harness`
   - Zero telemetry URLs and zero licensing/billing dead code
   - Valid `packages/vscode-extension/package.json` (including `mcpServerDefinitionProviders`, `.resin` grammar, and confirming `"icon"` points to a `.png` file), `registry/kytin-harness.json`, `server.json` (Official MCP Registry manifest), and `templates/github-actions/kytin-ci-gate.yml`
   - Verification checks confirming `packages/vscode-extension/package.json` includes `contributes.languages` (`filenames: ["invariants.resin"]`), `categories`, `keywords.length <= 30`, `galleryBanner`, NO `"*"` wildcard in `activationEvents`, `"pricing": "Free"`, `"qna"`, `"homepage"`, `"repository"`, `"bugs"`, `contributes.commands` (with `"Kytin"` category), and `contributes.configuration` (with `markdownDescription` entries).
   - Confirm `packages/vscode-extension/` contains non-empty `README.md`, `CHANGELOG.md`, `LICENSE`, and `SUPPORT.md`
   - Verify the packaged `.vsix` contents cleanly with `vsce ls --tree` during release audit.
   - Zero `innerHTML` calls across `packages/vscode-extension/src/`
   - Clean ESM builds across all 5 packages (`core`, `cli`, `mcp-server`, `acp-agent`, `vscode-extension`)
2. **`tests/releaseE2E.test.ts` (Fresh-Profile End-to-End Test):**
   - Runs on an empty temp config dir + temp Git repo:
     1. Fresh install state (`onboardingCompleted === false`) triggers Onboarding; completing onboarding saves theme-neutral settings + encrypted BYOK key (zero plaintext on disk) + starter `.kytin/invariants.resin` and flips `onboardingCompleted = true`.
     2. Subsequent boot skips onboarding cleanly and reflects exact saved state in `Kytin Settings`.
     3. `src/views/triLockStage.ts` unit/E2E verification assertion confirming zero `innerHTML`, pure `createElementNS` SVG rendering with `@media (prefers-reduced-motion: reduce)`, 1:1 mapping of all 8 real engine states, and mini receipt chain click navigation to the Diff & Receipt Inspector.

     4. `kytin ci-gate` exits `0` on a valid PR diff and `1` on a rule-violating diff (verifying that a diff violating a `.resin` `forbid_pattern` or `forbid_import` exits `1` with exact file/line diagnostics and exits `0` once fixed).
     5. MCP `kytin_certify_patch` -> `kytin_apply_certified_manifest` -> `kytin verify-ledger` (Ed25519 valid) -> `kytin_rollback_checkpoint`.
     6. ACP v1 `initialize` -> `session/new` -> `session/prompt` -> `session/close` (0% VRAM sleep).
     7. Strict Air-Gap Mode blocks public egress while local `llama_server` and local verification keep passing.
3. **CI/CD Publishing Workflow (`.github/workflows/publish-extension.yml`):**
   - Build platform-specific `.vsix` bundles (`vsce package --target darwin-arm64`, `linux-x64`, `win32-x64`) with the compiled `kytin-certifier` binary bundled inside each target VSIX, publishing to VS Code Marketplace via GitHub Actions OIDC Trusted Publishing (zero Azure DevOps PATs) AND publishing to Open VSX (`ovsx`) for Cursor, VSCodium, and Windsurf.
4. **Final Verification Gates:**
   - `npm run typecheck` (0 errors)
   - `npm run build` (0 errors)
   - `npm test` (100% passing, 0 warnings)
   - `KYTIN_LIVE_SIDECAR=1 npm test` (100% passing against live `../kytin-certifier` `0.3.x`)
   - `node scripts/verify-release-readiness.mjs` (exits `0`)
   - Confirm `../kytin-certifier` and `../kytin-studio` `git status --porcelain` & `git diff` remain 100% untouched relative to baseline.

STOP and report the complete verification results, `.vsix` bundle readiness, and file list before committing Phase 4 or tagging `v0.1.0`.
```

# **Section 5 — Nuitka Native Binary Packaging & macOS App Store Connect Notarization (`kytin-certifier`)**

*(Run inside `kytin-certifier` when preparing public releases so zero raw `.py` files ship to end users)*

```
# 1. Verify programmatic entrypoint in kytin-certifier runs uvicorn.run(app, ..., workers=1)
#    (required so Nuitka traces FastAPI/Uvicorn cleanly without multi-worker spawn conflicts)

# 2. Build & smoke-test in standalone mode first (faster to diagnose missing shared libs like libz3)
#    Note: Nuitka names the standalone folder after the entry module (`cli.py` -> `dist/nuitka/cli.dist/kytin-certifier`).
python -m nuitka \
  --mode=standalone \
  --lto=yes \
  --python-flag=no_docstrings \
  --include-package=kytin_certifier \
  --include-package=fastapi \
  --include-package=uvicorn \
  --include-package=pydantic \
  --include-package=starlette \
  --include-package=z3 \
  --output-dir=dist/nuitka \
  --output-filename=kytin-certifier \
  src/kytin_certifier/cli.py

# 3. Once `dist/nuitka/cli.dist/kytin-certifier` passes GET /health + POST /v1/workspaces/{workspace_id}/policy/evaluate,
#    either package the signed `cli.dist` standalone bundle (Option A) OR build `--mode=onefile` (Option B -> single file `dist/nuitka/kytin-certifier`)
#    alongside a SHA-256 checksum manifest (per OS/arch: macOS arm64, Linux x64, Windows x64).
#
# Option B (single-file executable at `dist/nuitka/kytin-certifier`):
python -m nuitka \
  --mode=onefile \
  --lto=yes \
  --python-flag=no_docstrings \
  --include-package=kytin_certifier \
  --include-package=fastapi \
  --include-package=uvicorn \
  --include-package=pydantic \
  --include-package=starlette \
  --include-package=z3 \
  --output-dir=dist/nuitka \
  --output-filename=kytin-certifier \
  src/kytin_certifier/cli.py

# =====================================================================
# macOS DEVELOPER ID CODE SIGNING & APP STORE CONNECT NOTARIZATION
# =====================================================================
# Prerequisites:
# 1. Developer ID Application certificate ("Developer ID Application: <Name/Team> (<TEAM_ID>)") in Keychain or exported .p12 for CI.
# 2. App Store Connect API Key (App Store Connect -> Users & Access -> Integrations -> API Keys with Developer role).
#    Record APPLE_API_KEY_ID, APPLE_API_ISSUER, and path to AuthKey_<KEY_ID>.p8.
#
# Create Minimal Entitlements (entitlements.kytin-certifier.plist):
# <?xml version="1.0" encoding="UTF-8"?>
# <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
# <plist version="1.0"><dict/></plist>
# Note: Add com.apple.security.cs.allow-unsigned-executable-memory ONLY if Z3/Nuitka runtime requires it. NEVER include get-task-allow in release builds.

# Step 4A (Standalone `dist/nuitka/cli.dist` layout): Sign embedded libraries bottom-up, then main executable
find dist/nuitka/cli.dist -type f \( -name "*.dylib" -o -name "*.so" \) -exec codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" {} +
codesign --force --options runtime --timestamp --entitlements entitlements.kytin-certifier.plist --sign "$APPLE_SIGNING_IDENTITY" dist/nuitka/cli.dist/kytin-certifier

# Step 4B (Onefile `dist/nuitka/kytin-certifier` layout): Sign the single-file binary directly
codesign --force --options runtime --timestamp --entitlements entitlements.kytin-certifier.plist --sign "$APPLE_SIGNING_IDENTITY" dist/nuitka/kytin-certifier

# Step 5: Archive & Submit for Notarization via xcrun notarytool
# (Use `dist/nuitka/cli.dist` for standalone Option A, or `dist/nuitka/kytin-certifier` for onefile Option B)
ditto -c -k --keepParent dist/nuitka/kytin-certifier dist/nuitka/kytin-certifier-darwin-arm64.zip
xcrun notarytool submit dist/nuitka/kytin-certifier-darwin-arm64.zip \
  --key "$APPLE_API_KEY_PATH" \
  --key-id "$APPLE_API_KEY_ID" \
  --issuer "$APPLE_API_ISSUER" \
  --wait

# Step 6: Air-Gap Offline Stapling Note
# For 100% air-gapped offline Macs, wrap in a signed .pkg (productbuild --sign "Developer ID Installer: ...") or .dmg,
# submit to notarytool, and run `xcrun stapler staple kytin-certifier-darwin-arm64.pkg` so Gatekeeper verifies offline.

# Step 7: Local Gatekeeper & Notarization Verification (run against `dist/nuitka/kytin-certifier` or `dist/nuitka/cli.dist/kytin-certifier`)
codesign --verify --deep --strict --verbose=2 dist/nuitka/kytin-certifier
spctl --assess --verbose --type exec dist/nuitka/kytin-certifier

# Step 8: Generate SHA-256 Checksum Manifest
shasum -a 256 dist/nuitka/kytin-certifier-darwin-arm64.zip > dist/nuitka/SHA256SUMS.txt
```

