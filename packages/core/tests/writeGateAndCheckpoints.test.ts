import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  BeliefLedger,
  computeManifestSha256,
  InMemoryKytinFs,
  InMemoryMasterKeyStore,
  KytinCheckpointService,
  KytinReceiptLedgerSigner,
  KytinSecretVault,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  verifyReceiptLedger,
  WriteGateBlockedError,
  WriteGateDiagnosticLockError,
  WriteGateGovernanceLockError,
  WriteGateResinPredicateError,
  type IKytinFs,
  type PatchManifest,
  type WriteGateReceipt,
} from '../src/index.js';

async function makeCertifiedReceipt(
  manifest: PatchManifest,
  overrides: Partial<WriteGateReceipt> & {
    readonly solverVerdictOverride?: string;
    readonly viabilityVOverride?: number;
  } = {},
): Promise<WriteGateReceipt> {
  const sha = await computeManifestSha256(manifest);
  const vVal = overrides.viabilityVOverride ?? 0.82;
  const { solverVerdictOverride, viabilityVOverride: _vIgnore, ...rest } = overrides;
  return {
    receipt_id:
      overrides.receipt_id ?? `rcpt_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
    frame_id: 'frame_wg_1',
    root_cause_id: 'rc_wg_1',
    workspace_id: 'ws_writegate',
    job_id: 'job_wg_1',
    manifest_sha256: sha,
    patch_sha256: sha,
    solver_verdict: (solverVerdictOverride ?? 'SAT') as 'SAT',
    viability: {
      viability_v: vVal,
      is_viable: vVal >= 0,
      bottleneck_margin: 'vram_headroom_margin',
      margins: { vram_headroom_margin: vVal },
      cbf_admissible: vVal >= 0,
      cbf_unsat_core: [],
    },
    empirical_verified: true,
    residual_tension: 0.0,
    approved_at: '2026-01-01T00:00:00Z',
    issued_at: '2026-01-01T00:00:00Z',
    ...rest,
  };
}

test('WriteGate enforces Three-Key receipt checks, SHA-256 tamper lock, and workspace/.git confinement', async () => {
  const memFs = new InMemoryKytinFs();
  const root = '/workspace';
  await memFs.mkdir(`${root}/src`);
  await memFs.writeFile(`${root}/src/math.ts`, 'export const x = 1;\n');

  const writeGate = new KytinWriteGateInterceptor({ fs: memFs });
  const manifest: PatchManifest = {
    version: 1,
    operations: [
      { op: 'modify', path: 'src/math.ts', content: 'export const x = 2;\n' },
    ],
  };

  // 1. Missing receipt
  await assert.rejects(
    () => writeGate.applyCertifiedManifest(manifest, undefined, root),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'MISSING_RECEIPT',
  );

  // 2. Symbolic UNSAT
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        manifest,
        await makeCertifiedReceipt(manifest, { solverVerdictOverride: 'UNSAT' }),
        root,
      ),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'SYMBOLIC_UNSOUND',
  );

  // 3. CBF viability negative
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        manifest,
        await makeCertifiedReceipt(manifest, { viabilityVOverride: -0.05 }),
        root,
      ),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'CBF_VIABILITY_FAILED',
  );

  // 4. Empirical unverified
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        manifest,
        await makeCertifiedReceipt(manifest, { empirical_verified: false }),
        root,
      ),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'EMPIRICAL_UNGROUNDED',
  );

  // 5. Residual tension > 0
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        manifest,
        await makeCertifiedReceipt(manifest, { residual_tension: 0.12 }),
        root,
      ),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'NON_ZERO_TENSION',
  );

  // 6. Manifest tampered post-certification
  const validReceipt = await makeCertifiedReceipt(manifest);
  const tamperedManifest: PatchManifest = {
    version: 1,
    operations: [
      { op: 'modify', path: 'src/math.ts', content: 'export const x = 999;\n' },
    ],
  };
  await assert.rejects(
    () => writeGate.applyCertifiedManifest(tamperedManifest, validReceipt, root),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'DIGEST_MISMATCH',
  );

  // 7. Workspace traversal & protected governance / .git internal mutation blocked
  const traversalManifest: PatchManifest = {
    version: 1,
    operations: [{ op: 'create', path: '../outside/escape.ts', content: 'export const bad = 1;\n' }],
  };
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        traversalManifest,
        await makeCertifiedReceipt(traversalManifest),
        root,
      ),
    (err: unknown) => err instanceof WriteGateBlockedError && err.code === 'WORKSPACE_ESCAPE',
  );

  for (const protectedPath of [
    '.kytin/invariants.resin',
    '.kytin/extra.resin',
    '.kytin/checkpoints/cp_001.json',
    '.kytin/receipts/0001_rcpt.json',
    '.kytin/runtime/shared-beliefs.jsonl',
    '.agents/hooks.json',
    '.claude/settings.json',
    '.claude/settings.local.json',
    '.cursor/hooks.json',
    '.git/config',
    '.git/hooks/pre-commit',
  ]) {
    const createGov: PatchManifest = {
      version: 1,
      operations: [{ op: 'create', path: protectedPath, content: 'tampered\n' }],
    };
    await assert.rejects(
      async () =>
        writeGate.applyCertifiedManifest(createGov, await makeCertifiedReceipt(createGov), root),
      (err: unknown) =>
        err instanceof WriteGateGovernanceLockError && err.code === 'GOVERNANCE_PATH_LOCKED',
      `WriteGate must reject create on protected governance path ${protectedPath}`,
    );

    const deleteGov: PatchManifest = {
      version: 1,
      operations: [{ op: 'delete', path: protectedPath }],
    };
    await assert.rejects(
      async () =>
        writeGate.applyCertifiedManifest(deleteGov, await makeCertifiedReceipt(deleteGov), root),
      (err: unknown) =>
        err instanceof WriteGateGovernanceLockError && err.code === 'GOVERNANCE_PATH_LOCKED',
      `WriteGate must reject delete on protected governance path ${protectedPath}`,
    );

    const renameIntoGov: PatchManifest = {
      version: 1,
      operations: [{ op: 'rename', path: 'src/math.ts', newPath: protectedPath }],
    };
    await assert.rejects(
      async () =>
        writeGate.applyCertifiedManifest(
          renameIntoGov,
          await makeCertifiedReceipt(renameIntoGov),
          root,
        ),
      (err: unknown) =>
        err instanceof WriteGateGovernanceLockError && err.code === 'GOVERNANCE_PATH_LOCKED',
      `WriteGate must reject rename into protected governance path ${protectedPath}`,
    );
  }

  // Disk untouched across all blocked attempts
  assert.equal(await memFs.readFile(`${root}/src/math.ts`), 'export const x = 1;\n');
});

test('WriteGate performs reverse-order all-or-nothing rollback on mid-apply I/O failure', async () => {
  const baseFs = new InMemoryKytinFs();
  const root = '/workspace';
  await baseFs.mkdir(`${root}/src`);
  await baseFs.writeFile(`${root}/src/a.ts`, 'const a = "orig";\n');
  await baseFs.writeFile(`${root}/src/b.ts`, 'const b = "orig";\n');
  await baseFs.writeFile(`${root}/src/c.ts`, 'const c = "orig";\n');

  let sourceWriteCalls = 0;
  let failArmed = true;
  const faultyFs: IKytinFs = {
    readFile: (p) => baseFs.readFile(p),
    writeFile: async (p, content) => {
      if (failArmed && !p.includes('/.kytin/')) {
        sourceWriteCalls += 1;
        if (sourceWriteCalls === 3) {
          failArmed = false; // Allow subsequent rollback writes to succeed
          throw new Error('Simulated ENOSPC disk write fault on operation #3');
        }
      }
      await baseFs.writeFile(p, content);
    },
    deleteFile: (p) => baseFs.deleteFile(p),
    renameFile: (o, n) => baseFs.renameFile(o, n),
    exists: (p) => baseFs.exists(p),
    readDir: (p) => baseFs.readDir(p),
    stat: (p) => baseFs.stat(p),
    mkdir: (p) => baseFs.mkdir(p),
    realpath: (p) => baseFs.realpath(p),
  };

  const writeGate = new KytinWriteGateInterceptor({ fs: faultyFs });
  const manifest: PatchManifest = {
    version: 1,
    operations: [
      { op: 'modify', path: 'src/a.ts', content: 'const a = "mutated";\n' },
      { op: 'create', path: 'src/newFile.ts', content: 'export const created = true;\n' },
      { op: 'modify', path: 'src/c.ts', content: 'const c = "boom";\n' },
    ],
  };

  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        manifest,
        await makeCertifiedReceipt(manifest, { receipt_id: 'rcpt_mid_fail' }),
        root,
      ),
    /Simulated ENOSPC disk write fault/,
  );

  // Verify 100% byte-for-byte pre-apply restoration
  assert.equal(await baseFs.readFile(`${root}/src/a.ts`), 'const a = "orig";\n');
  assert.equal(await baseFs.readFile(`${root}/src/b.ts`), 'const b = "orig";\n');
  assert.equal(await baseFs.readFile(`${root}/src/c.ts`), 'const c = "orig";\n');
  assert.equal(await baseFs.exists(`${root}/src/newFile.ts`), false);
});

test('WriteGate enforces Hard Pre-Apply Diagnostic State-Lock and Hard Pre-Apply .resin Predicate Lock BEFORE mutating disk', async () => {
  const memFs = new InMemoryKytinFs();
  const root = '/workspace';
  await memFs.mkdir(`${root}/src`);
  await memFs.writeFile(`${root}/src/service.ts`, 'export function run(): number {\n  return 1;\n}\n');
  await memFs.writeFile(
    `${root}/.kytin/invariants.resin`,
    [
      'invariant no_eval_or_vm {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Never invoke eval() or import node:vm in src/"',
      '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
      '  forbid_import: "node:vm"',
      '  require_pattern: "export\\\\s+"',
      '}',
      '',
      '[deprecated]',
      'invariant old_rule {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Deprecated rule must be skipped"',
      '  forbid_pattern: "return"',
      '}',
    ].join('\n'),
  );

  const writeGate = new KytinWriteGateInterceptor({ fs: memFs });

  // Case A: forbid_import violation -> deterministic WriteGateResinPredicateError, zero disk mutation
  const badImportManifest: PatchManifest = {
    version: 1,
    operations: [
      {
        op: 'modify',
        path: 'src/service.ts',
        content: 'import vm from "node:vm";\nexport function run(): number {\n  return 2;\n}\n',
      },
    ],
  };
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        badImportManifest,
        await makeCertifiedReceipt(badImportManifest, { receipt_id: 'rcpt_resin_import' }),
        root,
      ),
    (err: unknown) => {
      assert.ok(err instanceof WriteGateResinPredicateError);
      assert.equal(err.invariantId, 'no_eval_or_vm');
      assert.equal(err.file, 'src/service.ts');
      assert.equal(err.line, 1);
      assert.match(err.rule, /Never invoke eval/);
      return true;
    },
  );
  assert.equal(
    await memFs.readFile(`${root}/src/service.ts`),
    'export function run(): number {\n  return 1;\n}\n',
  );

  // Case B: forbid_pattern violation -> deterministic WriteGateResinPredicateError
  const badPatternManifest: PatchManifest = {
    version: 1,
    operations: [
      {
        op: 'modify',
        path: 'src/service.ts',
        content: 'export function run(): number {\n  return eval("1 + 1");\n}\n',
      },
    ],
  };
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        badPatternManifest,
        await makeCertifiedReceipt(badPatternManifest, { receipt_id: 'rcpt_resin_pat' }),
        root,
      ),
    (err: unknown) => {
      assert.ok(err instanceof WriteGateResinPredicateError);
      assert.equal(err.invariantId, 'no_eval_or_vm');
      assert.equal(err.line, 2);
      return true;
    },
  );

  // Case C: require_pattern violation -> deterministic WriteGateResinPredicateError
  const missingRequireManifest: PatchManifest = {
    version: 1,
    operations: [
      {
        op: 'modify',
        path: 'src/service.ts',
        content: 'function internalOnly(): number {\n  return 42;\n}\n',
      },
    ],
  };
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        missingRequireManifest,
        await makeCertifiedReceipt(missingRequireManifest, { receipt_id: 'rcpt_resin_req' }),
        root,
      ),
    (err: unknown) =>
      err instanceof WriteGateResinPredicateError && err.invariantId === 'no_eval_or_vm',
  );

  // Case D: Hard Pre-Apply Diagnostic State-Lock blocks NET NEW errors, allows pre-existing baseline errors
  const cleanResinManifest: PatchManifest = {
    version: 1,
    operations: [
      {
        op: 'modify',
        path: 'src/service.ts',
        content: 'export function run(): number {\n  const broken: number = "str";\n  return broken;\n}\n',
      },
    ],
  };
  await assert.rejects(
    async () =>
      writeGate.applyCertifiedManifest(
        cleanResinManifest,
        await makeCertifiedReceipt(cleanResinManifest, { receipt_id: 'rcpt_diag_block' }),
        root,
        {
          baselineDiagnosticsProvider: () => [
            {
              filePath: 'src/service.ts',
              line: 1,
              column: 1,
              code: 'TS6133',
              message: 'Pre-existing baseline diagnostic',
              severity: 'error',
            },
          ],
          preApplyDiagnosticChecker: {
            checkCandidateDiagnostics: () => [
              {
                filePath: 'src/service.ts',
                line: 1,
                column: 1,
                code: 'TS6133',
                message: 'Pre-existing baseline diagnostic',
                severity: 'error',
              },
              {
                filePath: 'src/service.ts',
                line: 2,
                column: 9,
                code: 'TS2322',
                message: 'Type string is not assignable to type number.',
                severity: 'error',
              },
            ],
          },
        },
      ),
    (err: unknown) => {
      assert.ok(err instanceof WriteGateDiagnosticLockError);
      assert.equal(err.newErrors.length, 1);
      assert.equal(err.newErrors[0]?.code, 'TS2322');
      return true;
    },
  );

  // Disk STILL untouched!
  assert.equal(
    await memFs.readFile(`${root}/src/service.ts`),
    'export function run(): number {\n  return 1;\n}\n',
  );
});

test('WriteGate commits certified multi-file manifest, signs Ed25519 receipt, and supports 1-click checkpoint rollback', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-wg-checkpoint-'));
  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'keep.ts'), 'export const v = 1;\n', 'utf8');
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'legacy.ts'), 'export const old = true;\n', 'utf8');

    const nodeFs = new NodeKytinFs();
    const ledger = new BeliefLedger();
    ledger.recordFileObservation({
      path: 'src/keep.ts',
      content: 'export const v = 1;\n',
      summary: 'Observed keep.ts',
    });

    const vault = new KytinSecretVault({
      storagePath: path.join(tmpDir, 'vault.enc.json'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    });
    const signer = new KytinReceiptLedgerSigner({ secretVault: vault });
    const checkpoints = new KytinCheckpointService({
      fs: nodeFs,
      ledger,
    });
    const writeGate = new KytinWriteGateInterceptor({
      fs: nodeFs,
      checkpointService: checkpoints,
      receiptSigner: signer,
    });

    const manifest: PatchManifest = {
      version: 1,
      operations: [
        { op: 'modify', path: 'src/keep.ts', content: 'export const v = 2;\n' },
        { op: 'create', path: 'src/added.ts', content: 'export const added = 10;\n' },
        { op: 'delete', path: 'src/legacy.ts' },
      ],
    };
    const receipt = await makeCertifiedReceipt(manifest, { receipt_id: 'rcpt_apply_01' });
    const applied = await writeGate.applyCertifiedManifest(manifest, receipt, workspaceRoot);

    assert.equal(applied.receiptId, 'rcpt_apply_01');
    assert.ok(applied.checkpoint);
    assert.ok(applied.signedEnvelope);
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'keep.ts'), 'utf8'),
      'export const v = 2;\n',
    );
    assert.equal(fs.existsSync(path.join(workspaceRoot, 'src', 'added.ts')), true);
    assert.equal(fs.existsSync(path.join(workspaceRoot, 'src', 'legacy.ts')), false);
    assert.equal(
      fs.existsSync(path.join(workspaceRoot, '.kytin', 'checkpoints', 'rcpt_apply_01.json')),
      true,
    );

    const ledgerVerify = verifyReceiptLedger(workspaceRoot);
    assert.equal(ledgerVerify.valid, true);
    assert.equal(ledgerVerify.totalEntries, 1);

    // 1-click reverse-order rollback restores modified, removes created, recreates deleted, and marks BeliefLedger STALE
    await checkpoints.rollbackCheckpoint(workspaceRoot, 'rcpt_apply_01');
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'keep.ts'), 'utf8'),
      'export const v = 1;\n',
    );
    assert.equal(fs.existsSync(path.join(workspaceRoot, 'src', 'added.ts')), false);
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'legacy.ts'), 'utf8'),
      'export const old = true;\n',
    );
    assert.equal(ledger.observations[0]?.status, 'STALE');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
