# Kytin Three-Repository Sovereign Architecture

**Product:** Kytin Harness  
**Hero Slogan:** *"Proof before disk."*  
**Subheading:** *"Deterministic verification for AI coding agents—in any editor."*  
**Edition:** 100% Free Open-Access Launch (Zero paywalls, zero licensing gates, zero telemetry)

---

## 1. The Three-Repository Split (`Law -> Harness -> Sovereign IDE`)

Kytin separates its formal verification engine, universal editor/CLI harness, and full desktop IDE across three strictly bounded repositories:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. kytin-certifier  ("The Law")                                         │
│    • Grounded verification kernel (v0.3.3 wire contract)                │
│    • Narrow grounded Z3 safety envelopes (typed numeric/VRAM/FSM bounds),│
│      discrete-time Control Barrier Functions (CBF), CBF-constrained     │
│      deterministic policy controller G(π), & isolated sandbox           │
│    • Distributed publicly as a stripped Nuitka --standalone native      │
│      directory bundle (zero raw .py or .wasm files in kytin-harness)    │
└───────────────────────────────────▲─────────────────────────────────────┘
                                    │ 127.0.0.1 HTTP + W3C SSE
                                    │ ConfigDict(extra="forbid")
┌───────────────────────────────────┴─────────────────────────────────────┐
│ 2. kytin-harness  ("The Universal Harness" — THIS REPOSITORY)           │
│    • Pure Node 20.18.2+ / TypeScript ESM npm-workspaces monorepo        │
│    • packages/core             (@kytin/core headless sovereign runtime) │
│    • packages/cli              (kytin CLI, REPL, verify-ledger, ci-gate)│
│    • packages/mcp-server       (kytin mcp for VS Code, Cursor, Claude)  │
│    • packages/acp-agent        (kytin acp ACP v1 JSON-RPC 2.0 agent)    │
│    • packages/vscode-extension (100% Free thin .vsix + Tri-Lock UI)     │
│    • Zero solver IP (.py/.wasm), zero VS Code coupling in @kytin/core,  │
│      zero OpenClaw-style Hands, zero telemetry, zero paywalls           │
└───────────────────────────────────▲─────────────────────────────────────┘
                                    │ Plugs VS Code IFileService into
                                    │ @kytin/core IKytinFs interface
┌───────────────────────────────────┴─────────────────────────────────────┐
│ 3. kytin-studio  ("The Sovereign IDE")                                  │
│    • Full standalone Code-OSS / VSCodium desktop IDE                    │
│    • Shares @kytin/core verification runtime via IKytinFs               │
│    • Exclusive home of OpenClaw-style Hands: interactive browser        │
│      automation, multimodal vision drop, cron/heartbeat automations,    │
│      frame-locked desktop computer use, paired remote compute nodes,    │
│      macOS Xcode App Store Connect submission, & .kytin/skills/         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Hard Architectural Invariants in `kytin-harness`

1. **Zero Solver IP & Zero Hands Bloat:**
   - `kytin-harness` bundles **zero** `.py` files and **zero** `.wasm` files.
   - All OpenClaw-style Hands remain strictly exclusive to `kytin-studio`.
   - Zero paywalls, trial gates, or billing logic anywhere in the codebase.

2. **Pure Node `20.18.2+` Headless Core (`@kytin/core`):**
   - Zero `vs/*` imports and zero `DOMException` / `lib.dom` browser globals (abort errors use plain `Error` with `err.name = 'AbortError'`).
   - All workspace filesystem reads and mutations flow through `IKytinFs` (with a default `NodeKytinFs` implementation), enabling `kytin-studio` or virtual test harnesses to inject custom filesystem backends with zero drift.

3. **Three-Key WriteGate + Pre-Apply Locks ("Proof before disk."):**
   - Every AI-proposed file mutation is staged as a canonical `PatchManifest` (`computeManifestSha256`) and blocked before touching disk unless accompanied by an unrevoked `WriteGateReceipt` satisfying:
     - **Key 1 (Symbolic + CBF):** `solver_verdict === 'SAT'`, `cbf_admissible === true`, `viability_v >= 0`
     - **Key 2 (Empirical):** `empirical_verified === true` (0 counterexamples)
     - **Key 3 (Zero Tension):** `residual_tension === 0.0`
   - **Unified Self-Tampering Governance Lock (`governanceGuard.ts`):** Blocks autonomous writes, deletes, renames, or shell tampering targeting `.kytin/invariants.resin`, `.kytin/checkpoints/**`, `.kytin/receipts/**`, `.kytin/runtime/**`, agent hook configs, and `.git/**` across `WriteGateInterceptor`, MCP tools, and `PreToolUse` hooks (zero `node:crypto` on the `kytin hook-eval` fast path).
   - **Pre-Apply `.resin` Predicate Lock:** Evaluates deterministic structural predicates (`forbid_pattern`, `require_pattern`, `forbid_import`, `forbid_layer_import`, `forbid_secret_literal`, `max_lines`) and fail-closed grounded `expr` bounds (`RESIN_UNGROUNDED_EXPR`) in `.kytin/invariants.resin` before mutating disk (`WriteGateResinPredicateError`).
   - **Pre-Apply Diagnostic State-Lock:** Runs `IPreApplyDiagnosticChecker` before mutating disk and refuses edits introducing net new compiler/LSP errors (`WriteGateDiagnosticLockError`).
   - **All-or-Nothing Atomic Apply & Checkpoints:** Captures pre-flight byte snapshots into `.kytin/checkpoints/<receipt_id>.json` and rolls back in reverse order on any mid-apply failure.

4. **Tamper-Evident Ed25519 Audit Ledger & Vaulted Secrets:**
   - All BYOK API keys and the device Ed25519 signing private key are encrypted at rest inside `KytinSecretVault` (`node:crypto` AES-256-GCM) with master-key custody backed by `vscode.SecretStorage` in the extension or stdin-only OS Keychain (`OsKeychainMasterKeyStore`) in CLI/MCP, failing closed in headless environments unless `KYTIN_VAULT_MASTER_KEY` is provided. Secrets are stripped recursively from config, session, and receipt JSON.
   - Every applied manifest appends an Ed25519-signed, SHA-256 hash-chained `SignedReceiptEnvelope` (`prevReceiptSha256` starting at `"GENESIS"`) verified offline via `verifyReceiptLedger`.

5. **3-Tier `ShellGuard`, 4-Lock Worktree Merge Gate, VRAM Governance & Air-Gap Lock:**
   - `ShellGuard` + `GuardedShellExecutor`: Classifies commands into `tier1_autonomous`, `tier2_approval`, or `hard_forbidden`, executing exclusively with `spawn(..., { shell: false })`, `realpath` symlink confinement, and 64 KB output caps.
   - `WorktreeSupervisor` + `WorktreeMergeGate`: Isolates parallel tasks inside `.kytin/worktrees/<workerId>` and requires all four locks (3-Key receipt, live manifest SHA-256 match, non-destructive `git merge-tree` conflict check, and pre-merge checkpoint + Ed25519 receipt) before `--no-ff` merge.
   - `KytinVramMonitor` & `AirGapGuard`: Governs GPU/Unified-Memory headroom (`enterSleep` -> 0% VRAM when headroom `< 0.25`) and blocks all non-loopback / non-allowlisted-private-LAN outbound URLs when `strictAirGapMode === true`.
