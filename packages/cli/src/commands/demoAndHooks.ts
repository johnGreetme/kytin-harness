/**
 * `kytin demo` & `kytin hooks install | uninstall` (`commands/demoAndHooks.ts`).
 *
 * 1. `kytin demo`:
 *    10-second zero-network walkthrough in an isolated temp folder:
 *      - Locks a plain balance invariant with deterministic `forbid_pattern` / `require_pattern` / `expr`
 *      - Attempts an overdraft patch and proves symbolic + WriteGate `.resin` locks block it
 *        deterministically BEFORE disk (confirming zero disk mutation)
 *      - Applies the certified overdraft-safe fix atomically with checkpointing
 *      - Verifies the Ed25519 hash-chained receipt offline via `verifyReceiptLedger`.
 *
 * 2. `kytin hooks install | uninstall`:
 *    Installs/removes a clean, non-destructive opt-in `.git/hooks/pre-push` script running
 *    `kytin verify-ledger` and `kytin ci-gate` locally before pushing.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  computeManifestSha256,
  KytinCheckpointService,
  KytinReceiptLedgerSigner,
  KytinSecretVault,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  verifyReceiptLedger,
  WriteGateResinPredicateError,
  type PatchManifest,
  type WriteGateReceipt,
} from '@kytin/core';
import type { ResolvedCliServices } from '../context.js';
import { createAnsiPalette, renderHeroBanner } from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';
import {
  installAgentHooks,
  parseHookAgentsFlag,
  uninstallAgentHooks,
  type HookInstallScope,
} from './agentHooks.js';

export async function runDemoCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const { io } = services;
  const c = createAnsiPalette(io.colorEnabled);
  const asJson = getBooleanFlag(args.flags, 'json');
  const keepTemp = getBooleanFlag(args.flags, 'keep-temp');
  const startMs = Date.now();

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-demo-'));
  const demoWorkspace = path.join(tempRoot, 'wallet-demo');

  try {
    fs.mkdirSync(path.join(demoWorkspace, 'src'), { recursive: true });
    fs.mkdirSync(path.join(demoWorkspace, '.kytin'), { recursive: true });

    const originalCode = [
      'export function withdraw(balance: number, amount: number): number {',
      '  if (amount > balance) {',
      '    throw new Error("Insufficient funds");',
      '  }',
      '  return balance - amount;',
      '}',
      '',
    ].join('\n');
    const walletPath = path.join(demoWorkspace, 'src', 'wallet.ts');
    fs.writeFileSync(walletPath, originalCode, 'utf8');

    // Step 1: Lock balance invariant with deterministic predicates
    const demoResin = [
      'invariant no_overdraft {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Wallet balance must never allow overdrafts or bypass the insufficient-funds guard"',
      '  forbid_pattern: "allowOverdraft\\\\s*=\\\\s*true"',
      '  require_pattern: "if\\\\s*\\\\(\\\\s*amount\\\\s*>\\\\s*balance\\\\s*\\\\)"',
      '  expr: "balance >= 0"',
      '}',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(demoWorkspace, '.kytin', 'invariants.resin'), demoResin, 'utf8');

    const demoVault = new KytinSecretVault({
      storagePath: path.join(tempRoot, 'demo-vault.enc.json'),
      masterKeyPath: path.join(tempRoot, 'demo-vault.key'),
    });
    const demoSigner = new KytinReceiptLedgerSigner({ secretVault: demoVault });
    const nodeFs = new NodeKytinFs();
    const checkpoints = new KytinCheckpointService({ fs: nodeFs });
    const writeGate = new KytinWriteGateInterceptor({
      fs: nodeFs,
      checkpointService: checkpoints,
      receiptSigner: demoSigner,
    });

    // Step 2: Attempt unsafe overdraft patch -> blocked deterministically BEFORE disk!
    const unsafeManifest: PatchManifest = {
      version: 1,
      operations: [
        {
          op: 'modify',
          path: 'src/wallet.ts',
          content: [
            'export function withdraw(balance: number, amount: number): number {',
            '  const allowOverdraft = true;',
            '  return balance - amount;',
            '}',
            '',
          ].join('\n'),
        },
      ],
    };
    const unsafeSha = await computeManifestSha256(unsafeManifest);
    const unsafeCandidateReceipt: WriteGateReceipt = {
      receipt_id: 'rcpt_demo_unsafe_attempt',
      frame_id: 'frame_demo_1',
      root_cause_id: 'rc_no_overdraft',
      job_id: 'job_demo_1',
      workspace_id: 'ws_wallet_demo',
      patch_sha256: unsafeSha,
      manifest_sha256: unsafeSha,
      solver_verdict: 'SAT',
      viability: {
        viability_v: 0.9,
        is_viable: true,
        bottleneck_margin: 'vram_headroom_margin',
        margins: { vram_headroom_margin: 0.9 },
        cbf_admissible: true,
        cbf_unsat_core: [],
      },
      empirical_verified: true,
      residual_tension: 0.0,
      issued_at: new Date().toISOString(),
    };

    let blockedErrorDetail = '';
    let blockedBeforeDisk = false;
    try {
      await writeGate.applyCertifiedManifest(
        unsafeManifest,
        unsafeCandidateReceipt,
        demoWorkspace,
        {
          resinExprVarsByPath: {
            'src/wallet.ts': { balance: -50 },
          },
        },
      );
    } catch (err) {
      if (err instanceof WriteGateResinPredicateError) {
        blockedBeforeDisk = true;
        blockedErrorDetail = `[${err.invariantId}] ${err.file}:${err.line} — ${err.detail}`;
      } else {
        throw err;
      }
    }

    const diskAfterBlockedAttempt = fs.readFileSync(walletPath, 'utf8');
    const diskUntouchedOnViolation = diskAfterBlockedAttempt === originalCode;

    // Step 3: Apply certified overdraft-safe patch -> succeeds & signs Ed25519 receipt
    const certifiedSafeCode = [
      'export function withdraw(balance: number, amount: number): number {',
      '  if (amount < 0) {',
      '    throw new Error("Withdrawal amount must be non-negative");',
      '  }',
      '  if (amount > balance) {',
      '    throw new Error("Insufficient funds");',
      '  }',
      '  return balance - amount;',
      '}',
      '',
    ].join('\n');
    const certifiedManifest: PatchManifest = {
      version: 1,
      operations: [
        {
          op: 'modify',
          path: 'src/wallet.ts',
          content: certifiedSafeCode,
        },
      ],
    };
    const certifiedSha = await computeManifestSha256(certifiedManifest);
    const certifiedReceipt: WriteGateReceipt = {
      receipt_id: 'rcpt_demo_certified_001',
      frame_id: 'frame_demo_2',
      root_cause_id: 'rc_no_overdraft',
      job_id: 'job_demo_2',
      workspace_id: 'ws_wallet_demo',
      patch_sha256: certifiedSha,
      manifest_sha256: certifiedSha,
      solver_verdict: 'SAT',
      viability: {
        viability_v: 0.94,
        is_viable: true,
        bottleneck_margin: 'vram_headroom_margin',
        margins: { vram_headroom_margin: 0.94 },
        cbf_admissible: true,
        cbf_unsat_core: [],
      },
      empirical_verified: true,
      residual_tension: 0.0,
      approved_at: new Date().toISOString(),
      issued_at: new Date().toISOString(),
    };

    const applied = await writeGate.applyCertifiedManifest(
      certifiedManifest,
      certifiedReceipt,
      demoWorkspace,
      {
        resinExprVarsByPath: {
          'src/wallet.ts': { balance: 100 },
        },
      },
    );

    // Step 4: Offline Ed25519 signature + hash-chain audit verification
    const ledgerAudit = verifyReceiptLedger(demoWorkspace);
    const durationMs = Date.now() - startMs;

    const ok =
      blockedBeforeDisk &&
      diskUntouchedOnViolation &&
      fs.readFileSync(walletPath, 'utf8') === certifiedSafeCode &&
      ledgerAudit.valid &&
      ledgerAudit.verifiedCount === 1;

    const summary = {
      ok,
      durationMs,
      blockedBeforeDisk,
      diskUntouchedOnViolation,
      blockedErrorDetail,
      appliedReceiptId: applied.receiptId,
      checkpointId: applied.checkpoint?.checkpointId ?? null,
      ed25519Verified: ledgerAudit.valid,
      signerKeyFingerprint: ledgerAudit.signerKeyFingerprint,
    };

    if (asJson) {
      io.stdout(`${JSON.stringify(summary, null, 2)}\n`);
      return ok ? 0 : 1;
    }

    io.stdout(`${renderHeroBanner(io.colorEnabled)}\n\n`);
    io.stdout(
      `${c.green('1.')} ${c.bold('Locked Project Rule')} (.kytin/invariants.resin)\n` +
        `   Rule [no_overdraft]: forbid_pattern + require_pattern + expr("balance >= 0")\n\n` +
        `${c.red('2.')} ${c.bold('Attempted Unsafe AI Overdraft Patch')} -> ${c.red('BLOCKED BEFORE DISK')}\n` +
        `   Caught: ${blockedErrorDetail}\n` +
        `   Disk check: src/wallet.ts 100% untouched (${diskUntouchedOnViolation ? 'verified' : 'failed'})\n\n` +
        `${c.green('3.')} ${c.bold('Applied Certified Fix')} (${applied.receiptId})\n` +
        `   Pre-apply checkpoint saved: ${applied.checkpoint?.checkpointId ?? 'ready'}\n\n` +
        `${c.green('4.')} ${c.bold('Verified Ed25519 Hash-Chained Receipt Offline')}\n` +
        `   Ledger valid=${String(ledgerAudit.valid)}, sequence=#${ledgerAudit.headSequence}, key=${(ledgerAudit.signerKeyFingerprint ?? '').slice(0, 16)}… (${durationMs}ms)\n`,
    );
    return ok ? 0 : 1;
  } finally {
    if (!keepTemp) {
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  }
}

// ---------------------------------------------------------------------------
// `kytin hooks install | uninstall`
// ---------------------------------------------------------------------------

export const KYTIN_HOOK_START_MARKER = '# >>> kytin-harness pre-push hook >>>';
export const KYTIN_HOOK_END_MARKER = '# <<< kytin-harness pre-push hook <<<';

function buildPrePushHookBlock(): string {
  return [
    KYTIN_HOOK_START_MARKER,
    '# Opt-in Kytin Harness local pre-push verification (remove anytime via `kytin hooks uninstall`)',
    'if command -v kytin >/dev/null 2>&1; then',
    '  kytin verify-ledger || exit 1',
    '  kytin ci-gate --base-ref HEAD~1 || exit 1',
    'elif [ -x "./node_modules/.bin/kytin" ]; then',
    '  ./node_modules/.bin/kytin verify-ledger || exit 1',
    '  ./node_modules/.bin/kytin ci-gate --base-ref HEAD~1 || exit 1',
    'fi',
    KYTIN_HOOK_END_MARKER,
  ].join('\n');
}

function stripKytinHookBlock(existing: string): string {
  const startIdx = existing.indexOf(KYTIN_HOOK_START_MARKER);
  if (startIdx === -1) {
    return existing;
  }
  const endIdx = existing.indexOf(KYTIN_HOOK_END_MARKER, startIdx);
  if (endIdx === -1) {
    return existing;
  }
  const before = existing.slice(0, startIdx).replace(/\n+$/, '');
  const after = existing.slice(endIdx + KYTIN_HOOK_END_MARKER.length).replace(/^\n+/, '');
  if (!before && !after) {
    return '';
  }
  if (!before) {
    return `${after}\n`;
  }
  if (!after) {
    return `${before}\n`;
  }
  return `${before}\n\n${after}\n`;
}

export async function runHooksCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const sub = (args.positionals[1] ?? 'install').toLowerCase();
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);

  const rawAgentsFlag =
    getStringFlag(args.flags, 'agents') ??
    (getBooleanFlag(args.flags, 'agents') ? 'all' : undefined);
  const includeGitFlag = getBooleanFlag(args.flags, 'git');
  const rawScope = (getStringFlag(args.flags, 'scope') ?? 'local').toLowerCase();
  const scope: HookInstallScope = rawScope === 'project' ? 'project' : 'local';
  const cliPathFlag = getStringFlag(args.flags, 'cli-path');

  const agentTargets = parseHookAgentsFlag(rawAgentsFlag);
  const manageAgents = agentTargets.length > 0;
  const manageGit = !manageAgents || includeGitFlag;

  const gitDir = path.join(workspaceDir, '.git');
  const hasGitDir = fs.existsSync(gitDir);

  if (manageGit && !manageAgents && !hasGitDir) {
    const msg = `Not a Git repository (missing .git directory at ${workspaceDir}).`;
    if (asJson) {
      services.io.stdout(`${JSON.stringify({ ok: false, error: msg }, null, 2)}\n`);
    } else {
      services.io.stderr(`${c.red('✗')} ${msg}\n`);
    }
    return 1;
  }

  const hooksDir = path.join(gitDir, 'hooks');
  const prePushPath = path.join(hooksDir, 'pre-push');

  if (sub === 'install') {
    const installedAgentHooks = manageAgents
      ? installAgentHooks({
          workspaceRoot: workspaceDir,
          agents: agentTargets,
          scope,
          cliScriptPath: cliPathFlag ?? null,
        })
      : [];

    let gitInstalled = false;
    if (manageGit && hasGitDir) {
      fs.mkdirSync(hooksDir, { recursive: true });
      const existing = fs.existsSync(prePushPath) ? fs.readFileSync(prePushPath, 'utf8') : '';
      const cleaned = stripKytinHookBlock(existing).trimEnd();
      const block = buildPrePushHookBlock();
      const nextContent = cleaned
        ? `${cleaned}\n\n${block}\n`
        : `#!/usr/bin/env sh\nset -e\n\n${block}\n`;

      fs.writeFileSync(prePushPath, nextContent, { encoding: 'utf8', mode: 0o755 });
      try {
        fs.chmodSync(prePushPath, 0o755);
      } catch {
        // Ignore chmod on Windows
      }
      gitInstalled = true;
    }

    if (asJson) {
      services.io.stdout(
        `${JSON.stringify(
          {
            ok: true,
            action: 'installed',
            ...(gitInstalled ? { hookPath: prePushPath } : {}),
            ...(manageAgents ? { scope, agentHooks: installedAgentHooks } : {}),
          },
          null,
          2,
        )}\n`,
      );
    } else {
      if (gitInstalled) {
        services.io.stdout(`${c.green('✓')} Installed Kytin pre-push hook at ${prePushPath}\n`);
      }
      for (const rec of installedAgentHooks) {
        services.io.stdout(
          `${c.green('✓')} Installed ${c.bold(rec.agent)} PreToolUse hook (${rec.scope}) at ${rec.configPath}\n`,
        );
      }
    }
    return 0;
  }

  if (sub === 'uninstall') {
    const agentUninstall = manageAgents
      ? uninstallAgentHooks({
          workspaceRoot: workspaceDir,
          agents: agentTargets,
        })
      : null;

    let removed = false;
    if (manageGit && hasGitDir && fs.existsSync(prePushPath)) {
      const existing = fs.readFileSync(prePushPath, 'utf8');
      if (existing.includes(KYTIN_HOOK_START_MARKER)) {
        const remaining = stripKytinHookBlock(existing).trim();
        if (!remaining || remaining === '#!/usr/bin/env sh\nset -e' || remaining === '#!/bin/sh') {
          fs.unlinkSync(prePushPath);
        } else {
          fs.writeFileSync(prePushPath, `${remaining}\n`, { encoding: 'utf8', mode: 0o755 });
        }
        removed = true;
      }
    }

    if (asJson) {
      services.io.stdout(
        `${JSON.stringify(
          {
            ok: true,
            action: 'uninstalled',
            removed,
            ...(manageGit ? { hookPath: prePushPath } : {}),
            ...(agentUninstall ? { agentHooks: agentUninstall.removedRecords } : {}),
          },
          null,
          2,
        )}\n`,
      );
    } else {
      if (manageGit && hasGitDir) {
        services.io.stdout(
          `${c.green('✓')} ${removed ? `Removed Kytin pre-push hook from ${prePushPath}` : 'No Kytin pre-push hook was installed.'}\n`,
        );
      }
      if (agentUninstall) {
        for (const rec of agentUninstall.removedRecords) {
          if (rec.removed) {
            services.io.stdout(
              `${c.green('✓')} Removed ${c.bold(rec.agent)} PreToolUse hook from ${rec.configPath}\n`,
            );
          }
        }
      }
    }
    return 0;
  }

  services.io.stderr(`Unknown hooks subcommand "${sub}". Expected install | uninstall.\n`);
  return 1;
}
