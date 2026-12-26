import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  evaluateAgentPreToolUse,
  InMemoryMasterKeyStore,
  KytinCheckpointService,
  KytinSecretVault,
  NodeKytinFs,
  verifyReceiptLedger,
  type ApproveJobResponse,
  type CertifierStreamEvent,
  type CertifyJobResponse,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type InvariantItem,
  type LockInvariantResponse,
  type ProposerStepRequest,
  type WriteGateReceipt,
} from '@kytin/core';
import { createBufferedCliIo, runKytinCli } from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('kytin bdi status, kytin bdi clear-pivot, unconfigured-provider guard on kytin fix, and end-to-end kytin fix with dirty-tree checkpoint & Ed25519 receipt', async () => {
  const tmpDir = makeTempDir('kytin-v030-cli-');
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(workspaceDir, '.kytin'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workspaceDir, stdio: 'ignore' });

    const dirtyBeforeContent = 'export function calc(x: string): number {\n  return eval(x);\n}\n';
    fs.writeFileSync(path.join(workspaceDir, 'src', 'calc.ts'), dirtyBeforeContent, 'utf8');
    fs.writeFileSync(
      path.join(workspaceDir, '.kytin', 'invariants.resin'),
      [
        'invariant no_eval {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never call eval() in src/"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const sharedKeyStore = new InMemoryMasterKeyStore();
    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.key'),
      masterKeyStore: sharedKeyStore,
    };

    // 1. Trigger 2 consecutive PreToolUse violations -> active COURAGE_PIVOT streak
    evaluateAgentPreToolUse(
      {
        cwd: workspaceDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/calc.ts', content: dirtyBeforeContent },
      },
      { agent: 'claude' },
    );
    evaluateAgentPreToolUse(
      {
        cwd: workspaceDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/calc.ts', content: dirtyBeforeContent },
      },
      { agent: 'claude' },
    );

    const statusIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['bdi', 'status', '--json'], statusIo, overrides), 0);
    const statusJson = JSON.parse(statusIo.getStdout()) as {
      pivotActive: boolean;
      maxStreakCount: number;
      recommendedPolicy: string;
      ptsdAnchors: unknown[];
    };
    assert.equal(statusJson.pivotActive, true);
    assert.equal(statusJson.maxStreakCount, 2);
    assert.equal(statusJson.recommendedPolicy, 'COURAGE_PIVOT');
    assert.equal(statusJson.ptsdAnchors.length, 1);

    // 2. Unconfigured-provider guard on `kytin fix`: no BYOK key, no custom model, unreachable loopback
    const unconfiguredIo = createBufferedCliIo({
      cwd: workspaceDir,
      homedir: homeDir,
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    const unconfExit = await runKytinCli(['fix', '--json'], unconfiguredIo, overrides);
    assert.equal(unconfExit, 1);
    const unconfJson = JSON.parse(unconfiguredIo.getStdout()) as {
      fixed: boolean;
      code: string;
      error: string;
    };
    assert.equal(unconfJson.fixed, false);
    assert.equal(unconfJson.code, 'PROVIDER_NOT_CONFIGURED');
    assert.match(unconfJson.error, /kytin setup/);

    // 3. End-to-end `kytin fix` with injected BDI runtime using surgical `edits`:
    //    verifies pre-fix dirty-tree checkpoint, Ed25519 receipt, and shared-belief streak resolution!
    const secretVault = new KytinSecretVault({
      storagePath: overrides.vaultPath,
      masterKeyPath: overrides.masterKeyPath,
      masterKeyStore: sharedKeyStore,
    });
    let stepSeq = 0;
    const mockFixRuntime: IKytinBdiRuntime = {
      async health() {
        return {
          status: 'ok',
          version: '0.3.3',
          diana_os_core_online: true,
          diana_os_core_status: 'online',
          bwrap_available: false,
          sandbox_backend: 'subprocess_rlimit',
          supported_backends: ['llama_server'],
          capabilities: ['policy_evaluate'],
        };
      },
      async listInvariants(wsId) {
        return { workspace_id: wsId, count: 0, invariants: [] as InvariantItem[] };
      },
      async lockInvariant(wsId, req): Promise<LockInvariantResponse> {
        return {
          workspace_id: wsId,
          committed: false,
          verified: true,
          preview: {
            statement: req.statement ?? req.rule ?? 'fix',
            declarations: req.declarations ?? [],
            tracked_premises: [],
            target_state: 'true',
            formal_repr: 'true',
            resin_dsl: {},
            solver_verdict: 'SAT',
            unsat_core: [],
            core_hash: null,
          },
          invariant: null,
          receipt: null,
        };
      },
      async evaluatePolicy(wsId): Promise<EvaluatePolicyResponse> {
        return {
          workspace_id: wsId,
          evaluated_at: new Date().toISOString(),
          recommended_policy: 'SYMBOLIC_REVISE',
          cbf_admissible: true,
          viability: {
            v_score: 1.0,
            admissible: true,
            cbf_forward_invariant: true,
            margins: { test: 1.0 },
            vram_ratio: 0.1,
          },
          policy_ranking: [
            {
              action: 'SYMBOLIC_REVISE',
              g_score: -1.0,
              probability: 1.0,
              cbf_admissible: true,
            },
          ],
          courage_pivot_triggered: false,
          trigger_reason: null,
        };
      },
      async startCertifyJob(wsId): Promise<CertifyJobResponse> {
        const nowIso = new Date().toISOString();
        const viability = {
          viability_v: 1.0,
          is_viable: true,
          bottleneck_margin: 'test',
          margins: { test: 1.0 },
          cbf_admissible: true,
          cbf_unsat_core: [] as string[],
        };
        const receipt: WriteGateReceipt = {
          receipt_id: 'rcpt_autofix_001',
          frame_id: 'frame_fix_1',
          root_cause_id: 'no_eval',
          job_id: 'job_fix_1',
          workspace_id: wsId,
          solver_verdict: 'SAT',
          empirical_verified: true,
          residual_tension: 0,
          patch_sha256: '0'.repeat(64),
          viability,
          issued_at: nowIso,
          approved_at: nowIso,
        };
        return {
          job_id: 'job_fix_1',
          workspace_id: wsId,
          root_cause_id: 'no_eval',
          status: 'ready_for_approval',
          fsm_state: 'DREAM_REM',
          verdict: 'SAT',
          elimination_tension: 0,
          viability,
          efe_rankings: [],
          unsat_core: [],
          core_hash: null,
          anti_shortcut_alert: null,
          probe_request: null,
          courage_pivot: null,
          sandbox: null,
          receipt_ready: true,
          receipt,
          event_count: 1,
        };
      },
      async *streamJobEvents(wsId, jobId): AsyncIterable<CertifierStreamEvent> {
        yield {
          seq: 1,
          job_id: jobId,
          workspace_id: wsId,
          event_type: 'receipt_ready',
          fsm_state: 'DREAM_REM',
          verdict: 'SAT',
          receipt_ready: true,
          timestamp: new Date().toISOString(),
        };
      },
      async submitProbeAnswer(wsId): Promise<CertifyJobResponse> {
        return this.startCertifyJob(wsId, {});
      },
      async approveJob(wsId, jobId): Promise<ApproveJobResponse> {
        const nowIso = new Date().toISOString();
        const receipt: WriteGateReceipt = {
          receipt_id: 'rcpt_autofix_001',
          frame_id: 'frame_fix_1',
          root_cause_id: 'no_eval',
          job_id: jobId,
          workspace_id: wsId,
          solver_verdict: 'SAT',
          empirical_verified: true,
          residual_tension: 0,
          patch_sha256: '0'.repeat(64),
          viability: {
            viability_v: 1.0,
            is_viable: true,
            bottleneck_margin: 'test',
            margins: { test: 1.0 },
            cbf_admissible: true,
            cbf_unsat_core: [],
          },
          issued_at: nowIso,
          approved_at: nowIso,
        };
        return {
          job_id: jobId,
          workspace_id: wsId,
          status: 'approved',
          developer_id: 'kytin_fix',
          approved_at: nowIso,
          receipt,
          receipt_sha256: '0'.repeat(64),
          committed_invariant: null,
          pr_badge_markdown: 'badge',
        };
      },
      async enterSleep(req) {
        return {
          state: 'CERTIFY_SLEEP',
          scope: 'workspace',
          workspace_id: req?.workspace_id ?? null,
          vram_unloaded: true,
          wal_flushed: true,
          active_jobs_remaining: 0,
          vram_ratio: 0.0,
        };
      },
      async proposeAgentStep(req: ProposerStepRequest) {
        stepSeq += 1;
        assert.ok((req.ptsdAnchors?.length ?? 0) >= 1, 'Proposer must receive hydrated PTSDAnchor');
        assert.ok(req.falsifiedCoreHashes.some((h) => h.includes('no_eval')));
        if (stepSeq === 1 && !req.allowedTools.includes('draft_patch')) {
          return {
            reasoning: 'Read src/calc.ts first.',
            hypothesis: { claim: 'Read src/calc.ts', rationale: 'Inspect violating line.' },
            toolCall: { name: 'read_file', args: { path: 'src/calc.ts' } },
          };
        }
        return {
          reasoning: 'Replace eval(x) with Number.parseFloat(x).',
          hypothesis: {
            claim: 'Replace unsafe eval(x) with Number.parseFloat(x)',
            rationale: 'Eliminates dynamic code execution.',
          },
          toolCall: {
            name: 'draft_patch',
            args: {
              path: 'src/calc.ts',
              edits: [{ search: '  return eval(x);', replace: '  return Number.parseFloat(x);' }],
            },
          },
        };
      },
      async streamChatTurn() {
        return { markdown: 'ok', planDraft: null };
      },
      async executeGuardedCommand(req) {
        return {
          exitCode: 0,
          stdout: '',
          stderr: '',
          durationMs: 1,
          truncated: false,
          command: req.command,
        };
      },
    };

    const fixIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const fixExit = await runKytinCli(['fix', '--json'], fixIo, {
      ...overrides,
      secretVault,
      bdiRuntime: mockFixRuntime,
    });
    assert.equal(fixExit, 0);
    const fixJson = JSON.parse(fixIo.getStdout()) as {
      fixed: boolean;
      preFixCheckpointId: string | null;
      receiptId: string | null;
    };
    assert.equal(fixJson.fixed, true);
    assert.ok(fixJson.preFixCheckpointId, 'Must capture dirty-tree pre-fix checkpoint');
    assert.equal(fixJson.receiptId, 'rcpt_autofix_001');
    assert.equal(
      fs.readFileSync(path.join(workspaceDir, 'src', 'calc.ts'), 'utf8'),
      'export function calc(x: string): number {\n  return Number.parseFloat(x);\n}\n',
    );

    const ledgerAudit = verifyReceiptLedger(workspaceDir);
    assert.equal(ledgerAudit.valid, true);
    assert.equal(ledgerAudit.verifiedCount, 1);

    // Active streaks must now be 0; verify dirty-tree rollback restores exact original bytes!
    const statusAfterFixIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    await runKytinCli(['bdi', 'status', '--json'], statusAfterFixIo, overrides);
    assert.equal(JSON.parse(statusAfterFixIo.getStdout()).activeStreaks.length, 0);

    const cpService = new KytinCheckpointService({ fs: new NodeKytinFs() });
    await cpService.rollbackCheckpoint(workspaceDir, 'rcpt_autofix_001');
    assert.equal(
      fs.readFileSync(path.join(workspaceDir, 'src', 'calc.ts'), 'utf8'),
      dirtyBeforeContent,
    );

    // 4. `kytin bdi clear-pivot` clears manually re-created pivot streaks
    evaluateAgentPreToolUse(
      {
        cwd: workspaceDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/calc.ts', content: dirtyBeforeContent },
      },
      { agent: 'claude' },
    );
    evaluateAgentPreToolUse(
      {
        cwd: workspaceDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/calc.ts', content: dirtyBeforeContent },
      },
      { agent: 'claude' },
    );
    const clearIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(
      await runKytinCli(['bdi', 'clear-pivot', '--file', 'src/calc.ts', '--json'], clearIo, overrides),
      0,
    );
    assert.equal(JSON.parse(clearIo.getStdout()).clearedCount, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
