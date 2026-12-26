import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  BeliefLedger,
  classifyShellCommand,
  GuardedShellExecutor,
  InMemoryMasterKeyStore,
  KytinCheckpointService,
  KytinReceiptLedgerSigner,
  KytinSecretVault,
  NodeKytinFs,
  ShellWriteGateBypassError,
  verifyReceiptLedger,
  WorktreeMergeBlockedError,
  WorktreeMergeConflictError,
  WorktreeMergeGate,
  WorktreeSupervisor,
  type WriteGateReceipt,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runGitSync(cwd: string, args: readonly string[]): string {
  return execFileSync('git', [...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

test('3-tier ShellGuard & GuardedShellExecutor enforce tier1/tier2/hard_forbidden, --flag=path confinement, symlink defense, and 64KB cap', async () => {
  const tmpDir = makeTempDir('kytin-shell-test-');
  try {
    const workspaceRoot = path.join(tmpDir, 'ws');
    const outsideDir = path.join(tmpDir, 'outside');
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'hello.txt'), 'sovereign-proof\n', 'utf8');
    fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'outside-secret\n', 'utf8');

    // Tier 1 autonomous read-only / test runners
    const t1 = classifyShellCommand('git status --short', workspaceRoot);
    assert.equal(t1.tier, 'tier1_autonomous');
    assert.equal(classifyShellCommand('npm test', workspaceRoot).tier, 'tier1_autonomous');
    assert.equal(classifyShellCommand('npx tsc --noEmit', workspaceRoot).tier, 'tier1_autonomous');

    // Tier 2 interactive approval required
    const t2 = classifyShellCommand('npm install typescript', workspaceRoot);
    assert.equal(t2.tier, 'tier2_approval');
    assert.equal(classifyShellCommand('mkdir src/nested', workspaceRoot).tier, 'tier2_approval');
    assert.equal(classifyShellCommand('git checkout -b feat/test', workspaceRoot).tier, 'tier2_approval');

    // Hard forbidden: shell metacharacters, interpreters, destructive git, path escapes, --flag=path escape
    assert.throws(
      () => classifyShellCommand('git status && rm -rf /', workspaceRoot),
      ShellWriteGateBypassError,
    );
    assert.throws(
      () => classifyShellCommand('node -e "fs.writeFileSync(\'x\',\'y\')"', workspaceRoot),
      ShellWriteGateBypassError,
    );
    assert.throws(
      () => classifyShellCommand('git reset --hard HEAD~1', workspaceRoot),
      ShellWriteGateBypassError,
    );
    assert.throws(
      () => classifyShellCommand('cat ../outside/secret.txt', workspaceRoot),
      (err: unknown) => err instanceof ShellWriteGateBypassError && err.code === 'WORKSPACE_ESCAPE',
    );
    assert.throws(
      () => classifyShellCommand('rg --ignore-file=../outside/secret.txt proof', workspaceRoot),
      (err: unknown) => err instanceof ShellWriteGateBypassError && err.code === 'WORKSPACE_ESCAPE',
    );

    const executor = new GuardedShellExecutor({ maxOutputBytes: 1024 });

    // Execute Tier 1 command cleanly
    const catRes = await executor.execute({
      command: 'cat src/hello.txt',
      workspaceRoot,
    });
    assert.equal(catRes.exitCode, 0);
    assert.equal(catRes.stdout, 'sovereign-proof\n');

    // Unapproved Tier 2 command blocked
    await assert.rejects(
      () =>
        executor.execute({
          command: 'mkdir src/created_dir',
          workspaceRoot,
        }),
      (err: unknown) =>
        err instanceof ShellWriteGateBypassError && err.code === 'TIER2_APPROVAL_REQUIRED',
    );

    // Approved Tier 2 command succeeds
    const mkdirRes = await executor.execute({
      command: 'mkdir src/created_dir',
      workspaceRoot,
      tier2Approved: true,
      approvedCommand: 'mkdir src/created_dir',
    });
    assert.equal(mkdirRes.exitCode, 0);
    assert.equal(fs.existsSync(path.join(workspaceRoot, 'src', 'created_dir')), true);

    // Symlink inside workspace pointing outside workspace blocked by realpath confinement
    fs.symlinkSync(path.join(outsideDir, 'secret.txt'), path.join(workspaceRoot, 'src', 'link.txt'));
    await assert.rejects(
      () =>
        executor.execute({
          command: 'cat src/link.txt',
          workspaceRoot,
        }),
      (err: unknown) => err instanceof ShellWriteGateBypassError && err.code === 'WORKSPACE_ESCAPE',
    );

    // Output truncation cap enforced
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'big.txt'), 'X'.repeat(4096), 'utf8');
    const bigRes = await executor.execute({
      command: 'cat src/big.txt',
      workspaceRoot,
    });
    assert.equal(bigRes.truncated, true);
    assert.equal(Buffer.byteLength(bigRes.stdout, 'utf8'), 1024);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('WorktreeSupervisor & 4-Lock WorktreeMergeGate manage isolated git worktrees, detect tamper/conflicts, and sign merge receipts', async () => {
  const tmpDir = makeTempDir('kytin-worktree-test-');
  const supervisor = new WorktreeSupervisor();
  try {
    const repoRoot = path.join(tmpDir, 'repo');
    fs.mkdirSync(path.join(repoRoot, 'src'), { recursive: true });
    runGitSync(repoRoot, ['init', '-b', 'main']);
    runGitSync(repoRoot, ['config', 'core.autocrlf', 'false']);
    runGitSync(repoRoot, ['config', 'user.name', 'Kytin Test']);
    runGitSync(repoRoot, ['config', 'user.email', 'test@kytin.local']);
    fs.writeFileSync(path.join(repoRoot, '.gitignore'), '.kytin/\n', 'utf8');
    fs.writeFileSync(path.join(repoRoot, 'src', 'ledger.ts'), 'export const balance = 100;\n', 'utf8');
    runGitSync(repoRoot, ['add', '.gitignore', 'src/ledger.ts']);
    runGitSync(repoRoot, ['commit', '-m', 'Initial commit']);

    // 1. Create isolated worktree w1
    const wt1 = await supervisor.createWorktree(repoRoot, 'worker-alpha');
    assert.equal(wt1.branchName, 'kytin/desire-worker-alpha');
    assert.equal(fs.existsSync(path.join(wt1.worktreePath, 'src', 'ledger.ts')), true);

    // Modify & create files inside isolated worktree (primary remains untouched!)
    fs.writeFileSync(
      path.join(wt1.worktreePath, 'src', 'ledger.ts'),
      'export const balance = 250;\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(wt1.worktreePath, 'src', 'audit.ts'),
      'export const verified = true;\n',
      'utf8',
    );
    assert.equal(
      fs.readFileSync(path.join(repoRoot, 'src', 'ledger.ts'), 'utf8'),
      'export const balance = 100;\n',
    );

    const inspection = await supervisor.inspectWorktreeChanges(repoRoot, 'worker-alpha');
    assert.deepEqual([...inspection.changedPaths].sort(), ['src/audit.ts', 'src/ledger.ts']);

    const vault = new KytinSecretVault({
      storagePath: path.join(tmpDir, 'vault.enc.json'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    });
    const signer = new KytinReceiptLedgerSigner({ secretVault: vault });
    const primaryLedger = new BeliefLedger();
    primaryLedger.recordFileObservation({
      path: 'src/ledger.ts',
      content: 'export const balance = 100;\n',
      summary: 'Primary ledger.ts',
    });

    const nodeFs = new NodeKytinFs();
    const mergeGate = new WorktreeMergeGate({
      worktreeSupervisor: supervisor,
      fs: nodeFs,
      checkpointService: new KytinCheckpointService({
        fs: nodeFs,
        ledger: primaryLedger,
      }),
      receiptSigner: signer,
      primaryLedger,
    });

    const makeMergeReceipt = (sha: string, receiptId: string): WriteGateReceipt => ({
      receipt_id: receiptId,
      frame_id: 'frame_wt',
      root_cause_id: 'rc_wt',
      job_id: 'job_wt_1',
      workspace_id: wt1.workspaceId,
      patch_sha256: sha,
      manifest_sha256: sha,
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
      approved_at: '2026-01-01T00:00:00Z',
      issued_at: '2026-01-01T00:00:00Z',
    });

    // Lock 2 test: Post-certification tamper in worktree is caught by MANIFEST_TAMPERED
    fs.writeFileSync(
      path.join(wt1.worktreePath, 'src', 'audit.ts'),
      'export const verified = false; // tampered!\n',
      'utf8',
    );
    await assert.rejects(
      () =>
        mergeGate.mergeCertifiedWorktree({
          repoRoot,
          workerId: 'worker-alpha',
          receipt: makeMergeReceipt(inspection.manifestSha256, 'rcpt_wt_tampered'),
          certifiedManifest: inspection.manifest,
        }),
      (err: unknown) =>
        err instanceof WorktreeMergeBlockedError && err.code === 'MANIFEST_TAMPERED',
    );

    // Restore certified bytes & execute 4-lock certified --no-ff merge
    fs.writeFileSync(
      path.join(wt1.worktreePath, 'src', 'audit.ts'),
      'export const verified = true;\n',
      'utf8',
    );
    const merged = await mergeGate.mergeCertifiedWorktree({
      repoRoot,
      workerId: 'worker-alpha',
      receipt: makeMergeReceipt(inspection.manifestSha256, 'rcpt_wt_merged_1'),
      certifiedManifest: inspection.manifest,
    });

    assert.equal(merged.merged, true);
    assert.ok(merged.mergeCommitSha.length >= 7);
    assert.ok(merged.signedEnvelope);
    assert.equal(
      fs.readFileSync(path.join(repoRoot, 'src', 'ledger.ts'), 'utf8'),
      'export const balance = 250;\n',
    );
    assert.equal(
      fs.readFileSync(path.join(repoRoot, 'src', 'audit.ts'), 'utf8'),
      'export const verified = true;\n',
    );
    assert.equal(primaryLedger.observations[0]?.status, 'STALE');
    assert.equal(verifyReceiptLedger(repoRoot).valid, true);

    // Lock 3 test: Divergent conflicting primary commit blocked cleanly without dirtying primary HEAD
    const wt2 = await supervisor.createWorktree(repoRoot, 'worker-conflict');
    fs.writeFileSync(
      path.join(wt2.worktreePath, 'src', 'ledger.ts'),
      'export const balance = 500;\n',
      'utf8',
    );
    const insp2 = await supervisor.inspectWorktreeChanges(repoRoot, 'worker-conflict');

    // Advance primary repo on the same line
    fs.writeFileSync(
      path.join(repoRoot, 'src', 'ledger.ts'),
      'export const balance = 999;\n',
      'utf8',
    );
    runGitSync(repoRoot, ['add', 'src/ledger.ts']);
    runGitSync(repoRoot, ['commit', '-m', 'Primary divergent edit']);

    await assert.rejects(
      () =>
        mergeGate.mergeCertifiedWorktree({
          repoRoot,
          workerId: 'worker-conflict',
          receipt: makeMergeReceipt(insp2.manifestSha256, 'rcpt_wt_conflict'),
          certifiedManifest: insp2.manifest,
        }),
      (err: unknown) => {
        assert.ok(err instanceof WorktreeMergeConflictError);
        assert.ok(err.conflicts.includes('src/ledger.ts'));
        return true;
      },
    );

    await supervisor.cleanupAll();
    assert.equal(supervisor.activeWorktrees.length, 0);
  } finally {
    await supervisor.cleanupAll().catch(() => {});
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
