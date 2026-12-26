import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  computeManifestSha256,
  InMemoryMasterKeyStore,
  verifyReceiptLedger,
  type CertifierStreamEvent,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type ProposerStepOutput,
  type SleepRequest,
} from '@kytin/core';
import {
  attachStdioAcpTransport,
  createInMemoryAcpRpcPair,
  KYTIN_ACP_PROTOCOL_VERSION,
  KytinAcpAgent,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('ACP v1 E2E JSON-RPC: initialize (terminal auth) -> session/new -> set_config_option -> prompt streaming -> Tier-2, COURAGE_PIVOT & WriteGate elicitation -> session/load -> cancel -> close (0% VRAM sleep)', async () => {
  const tmpDir = makeTempDir('kytin-acp-e2e-');
  let agent: KytinAcpAgent | null = null;

  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.writeFileSync(
      path.join(workspaceRoot, 'src', 'quota.ts'),
      'export const limit = 10;\n',
      'utf8',
    );

    const updatedQuota = 'export const limit = 25;\n';
    let triggerPivotOnce = false;
    let stepCounter = 0;
    let cancelJobCalls = 0;
    const sleepCalls: SleepRequest[] = [];

    const mockRuntime: IKytinBdiRuntime = {
      health: async () => ({
        status: 'ok',
        version: '0.3.3',
        diana_os_core_online: true,
        diana_os_core_status: 'online',
        bwrap_available: false,
        sandbox_backend: 'subprocess_rlimit',
        supported_backends: ['llama_server'],
        capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
      }),
      listInvariants: async (wsId) => ({
        workspace_id: wsId,
        count: 1,
        invariants: [
          {
            invariant_id: 'inv_positive_quota',
            root_cause_id: 'rc_quota',
            statement: 'Quota limit must remain positive',
            formal_repr: '(> limit 0)',
            falsifiable: true,
            superseded_by: null,
            created_at: '2026-01-01T00:00:00Z',
          },
        ],
      }),
      lockInvariant: async (wsId, req) => ({
        workspace_id: wsId,
        verified: true,
        committed: true,
        preview: {
          statement: req.rule ?? 'rule',
          declarations: [],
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
      }),
      evaluatePolicy: async (wsId, req): Promise<EvaluatePolicyResponse> => {
        if (triggerPivotOnce) {
          triggerPivotOnce = false;
          return {
            workspace_id: wsId,
            evaluated_at: '2026-01-01T00:00:00Z',
            recommended_policy: 'COURAGE_PIVOT',
            cbf_admissible: true,
            viability: {
              v_score: 0.6,
              admissible: true,
              cbf_forward_invariant: true,
              margins: { vram_headroom_margin: 0.6 },
              vram_ratio: 0.4,
            },
            policy_ranking: [
              { action: 'COURAGE_PIVOT', g_score: -2.0, probability: 0.95, cbf_admissible: true },
            ],
            courage_pivot_triggered: true,
            trigger_reason: 'Confirm target quota ceiling',
          };
        }

        const action = (req.observation_count ?? 0) < 2 ? 'EPISTEMIC_PROBE' : 'SYMBOLIC_REVISE';
        return {
          workspace_id: wsId,
          evaluated_at: '2026-01-01T00:00:00Z',
          recommended_policy: action,
          cbf_admissible: true,
          viability: {
            v_score: 0.9,
            admissible: true,
            cbf_forward_invariant: true,
            margins: { vram_headroom_margin: 0.9 },
            vram_ratio: 0.1,
          },
          policy_ranking: [
            { action, g_score: -1.3, probability: 0.9, cbf_admissible: true },
          ],
          courage_pivot_triggered: false,
          trigger_reason: null,
        };
      },
      proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
        stepCounter += 1;
        if (req.activePolicy === 'EPISTEMIC_PROBE') {
          if (stepCounter === 1) {
            return {
              hypothesis: { claim: 'Create fixtures folder', rationale: 'Test Tier-2 ACP elicitation' },
              toolCall: { name: 'run_terminal', args: { command: 'mkdir src/acp_fixtures' } },
            };
          }
          return {
            hypothesis: { claim: 'Read src/quota.ts', rationale: 'Inspect limit' },
            toolCall: { name: 'read_file', args: { path: 'src/quota.ts' } },
          };
        }
        return {
          hypothesis: { claim: 'Update limit to 25', rationale: 'Satisfies limit > 0' },
          toolCall: {
            name: 'draft_patch',
            args: {
              claims: ['limit > 0'],
              operations: [{ op: 'modify', path: 'src/quota.ts', content: updatedQuota }],
            },
          },
        };
      },
      startCertifyJob: async (wsId) => {
        const sha = await computeManifestSha256({
          version: 1,
          operations: [{ op: 'modify', path: 'src/quota.ts', content: updatedQuota }],
        });
        return {
          job_id: 'job_acp_1',
          workspace_id: wsId,
          root_cause_id: 'rc_acp',
          status: 'ready_for_approval',
          fsm_state: 'DREAM_REM',
          verdict: 'SAT',
          elimination_tension: 0.0,
          viability: {
            viability_v: 0.9,
            is_viable: true,
            bottleneck_margin: 'vram_headroom_margin',
            margins: { vram_headroom_margin: 0.9 },
            cbf_admissible: true,
            cbf_unsat_core: [],
          },
          efe_rankings: [],
          unsat_core: [],
          core_hash: null,
          anti_shortcut_alert: null,
          probe_request: null,
          courage_pivot: null,
          sandbox: null,
          receipt_ready: true,
          receipt: {
            receipt_id: `rcpt_acp_${sha.slice(0, 8)}`,
            frame_id: 'frame_acp',
            root_cause_id: 'rc_acp',
            solver_verdict: 'SAT',
            empirical_verified: true,
            residual_tension: 0.0,
            issued_at: '2026-01-01T00:00:00Z',
          },
          event_count: 1,
        };
      },
      streamJobEvents: async function* (wsId, jobId): AsyncIterable<CertifierStreamEvent> {
        yield {
          seq: 1,
          job_id: jobId,
          workspace_id: wsId,
          event_type: 'receipt_ready',
          fsm_state: 'DREAM_REM',
          verdict: 'SAT',
          receipt_ready: true,
          timestamp: '2026-01-01T00:00:00Z',
        };
      },
      submitProbeAnswer: async () => {
        throw new Error('Not needed for pre-patch pivot');
      },
      approveJob: async (wsId, jobId) => ({
        job_id: jobId,
        workspace_id: wsId,
        status: 'approved',
        developer_id: 'acp_user',
        approved_at: '2026-01-01T00:00:00Z',
        receipt: {
          receipt_id: 'rcpt_acp_approved_1',
          frame_id: 'frame_acp',
          root_cause_id: 'rc_acp',
          solver_verdict: 'SAT',
          empirical_verified: true,
          residual_tension: 0.0,
          issued_at: '2026-01-01T00:00:00Z',
        },
        receipt_sha256: 'f'.repeat(64),
        committed_invariant: null,
        pr_badge_markdown: '![Kytin](https://kytinltd.com)',
      }),
      cancelJob: async (wsId, jobId) => {
        cancelJobCalls += 1;
        return {
          job_id: jobId,
          workspace_id: wsId,
          cancelled: true,
          previous_state: 'ACCEPT_VERIFY',
          terminal_state: 'CERTIFY_SLEEP',
          sandbox_terminated: true,
          receipt_revoked: false,
        };
      },
      enterSleep: async (req) => {
        sleepCalls.push(req ?? {});
        return {
          state: 'CERTIFY_SLEEP',
          scope: 'workspace',
          workspace_id: req?.workspace_id ?? null,
          wal_flushed: true,
          vram_unloaded: Boolean(req?.unload_local_vram),
          active_jobs_remaining: 0,
          vram_ratio: 0.0,
        };
      },
      streamChatTurn: async (req, opts) => {
        const text =
          req.mode === 'plan'
            ? '## Plan\nRaise quota limit to 25 while preserving limit > 0.'
            : 'Current quota limit is 10.';
        opts?.onDelta?.({
          streamId: 'chat-1',
          mode: req.mode,
          probeRoundIndex: 0,
          deltaText: text,
          accumulatedChars: text.length,
          done: true,
        });
        return {
          markdown: text,
          planDraft:
            req.mode === 'plan'
              ? { title: 'Raise quota limit to 25', affectedPaths: ['src/quota.ts'] }
              : null,
        };
      },
      executeGuardedCommand: async (req) => ({
        exitCode: 0,
        stdout: 'ok\n',
        stderr: '',
        durationMs: 2,
        truncated: false,
        command: req.command,
      }),
    };

    agent = new KytinAcpAgent({
      defaultWorkspaceRoot: workspaceRoot,
      configPath: path.join(homeDir, 'config.json'),
      vaultPath: path.join(homeDir, 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, 'vault.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      bdiRuntime: mockRuntime,
    });
    // Seed a BYOK key and verify ACP config options NEVER leak the raw secret!
    const secretKey = 'AIzaSyAcpSecretShouldNeverLeak987654321';
    agent.secretVault.setProviderKey('gemini', secretKey);

    const sessionUpdates: Array<Record<string, unknown>> = [];
    const permissionRequests: Array<Record<string, unknown>> = [];
    const elicitationRequests: Array<Record<string, unknown>> = [];

    const pair = createInMemoryAcpRpcPair({
      onNotification: (method, params) => {
        if (method === 'session/update') {
          sessionUpdates.push(params);
        }
      },
      onRequest: async (method, params) => {
        if (method === 'session/request_permission') {
          permissionRequests.push(params);
          return { outcome: { outcome: 'selected', optionId: 'allow_once' } };
        }
        if (method === 'session/elicitation') {
          elicitationRequests.push(params);
          return {
            content: {
              action: 'SUPPLY_FACT',
              fact: 'Target quota ceiling is 25.',
            },
          };
        }
        throw new Error(`Unexpected client RPC "${method}"`);
      },
    });
    agent.attachToEndpoint(pair.attachAgent);

    // 1. `initialize` + `authenticate` (explicit ACP Terminal Auth hook -> `kytin init`)
    const initRes = await pair.client.sendRequest<{
      protocolVersion: number;
      authMethods: Array<{ id: string; type: string; command: string; args: string[] }>;
    }>('initialize', { protocolVersion: 1 });
    assert.equal(initRes.protocolVersion, KYTIN_ACP_PROTOCOL_VERSION);
    assert.equal(initRes.authMethods[0]?.type, 'terminal');
    assert.equal(initRes.authMethods[0]?.command, 'kytin');
    assert.deepEqual(initRes.authMethods[0]?.args, ['init']);

    const authRes = await pair.client.sendRequest<{ authenticated: boolean }>('authenticate', {
      methodId: 'kytin-terminal-init',
    });
    assert.equal(authRes.authenticated, true);

    // 2. `session/new` (plus open a sibling session to verify multi-session VRAM sleep safety!)
    const sess1 = await pair.client.sendRequest<{
      sessionId: string;
      configOptions: unknown[];
    }>('session/new', { cwd: workspaceRoot });
    const sess2 = await pair.client.sendRequest<{ sessionId: string }>('session/new', {
      cwd: workspaceRoot,
    });
    assert.ok(sess1.sessionId);
    assert.equal(JSON.stringify(sess1).includes(secretKey), false);

    // 3. `session/set_config_option` (`ask` -> `plan` -> `certify` + `model`)
    await pair.client.sendRequest('session/set_config_option', {
      sessionId: sess1.sessionId,
      configId: 'mode',
      value: 'ask',
    });
    await pair.client.sendRequest('session/set_config_option', {
      sessionId: sess1.sessionId,
      configId: 'model',
      value: 'split_routing',
    });
    const askPrompt = await pair.client.sendRequest<{ stopReason: string }>('session/prompt', {
      sessionId: sess1.sessionId,
      prompt: [{ type: 'text', text: 'What is the current quota limit?' }],
    });
    assert.equal(askPrompt.stopReason, 'end_turn');

    await pair.client.sendRequest('session/set_config_option', {
      sessionId: sess1.sessionId,
      configId: 'mode',
      value: 'plan',
    });
    const planPrompt = await pair.client.sendRequest<{ stopReason: string }>('session/prompt', {
      sessionId: sess1.sessionId,
      prompt: [{ type: 'text', text: 'Plan raising quota limit to 25' }],
    });
    assert.equal(planPrompt.stopReason, 'end_turn');

    // 4. `certify` mode with `COURAGE_PIVOT`, `Tier-2 Shell`, and `WriteGateReceipt` (Manual Gate) elicitations!
    triggerPivotOnce = true;
    await pair.client.sendRequest('session/set_config_option', {
      sessionId: sess1.sessionId,
      configId: 'mode',
      value: 'certify',
    });
    const certPrompt = await pair.client.sendRequest<{
      stopReason: string;
      status: string;
      lastReceiptId: string | null;
    }>('session/prompt', {
      sessionId: sess1.sessionId,
      prompt: [{ type: 'text', text: 'Raise quota limit to 25' }],
    });
    assert.equal(certPrompt.stopReason, 'end_turn');
    assert.equal(certPrompt.status, 'completed');
    assert.equal(certPrompt.lastReceiptId, 'rcpt_acp_approved_1');
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'quota.ts'), 'utf8'),
      updatedQuota,
    );
    assert.equal(verifyReceiptLedger(workspaceRoot).valid, true);

    // Confirm all 3 ACP signature elicitations fired (COURAGE_PIVOT, Tier-2 Shell, WriteGateReceipt)
    assert.equal(elicitationRequests.length, 1);
    assert.equal(elicitationRequests[0]?.['kind'], 'courage_pivot');
    assert.equal(
      permissionRequests.some((p) => p['kind'] === 'tier2_shell'),
      true,
    );
    assert.equal(
      permissionRequests.some((p) => p['kind'] === 'write_gate_receipt'),
      true,
    );

    // Confirm streaming `session/update` chunks covered message, thought, tool_call, and plan
    const updateKinds = new Set(
      sessionUpdates.map((u) => (u['update'] as Record<string, unknown>)?.['sessionUpdate']),
    );
    assert.equal(updateKinds.has('agent_message_chunk'), true);
    assert.equal(updateKinds.has('agent_thought_chunk'), true);
    assert.equal(updateKinds.has('tool_call'), true);
    assert.equal(updateKinds.has('plan'), true);

    // 5. `session/cancel`
    const cancelRes = await pair.client.sendRequest<{ cancelled: boolean }>('session/cancel', {
      sessionId: sess1.sessionId,
    });
    assert.equal(cancelRes.cancelled, true);
    void cancelJobCalls;

    // 6. `session/close`: closing sess1 while sess2 is still open keeps VRAM (`unload_local_vram: false`);
    //    closing sess2 unloads local GPU VRAM (`unload_local_vram: true`)!
    const close1 = await pair.client.sendRequest<{
      closed: boolean;
      remainingSessions: number;
      vramUnloaded: boolean;
    }>('session/close', { sessionId: sess1.sessionId });
    assert.equal(close1.closed, true);
    assert.equal(close1.remainingSessions, 1);
    assert.equal(close1.vramUnloaded, false);

    // 7. Cold-restart `session/load` after external disk modification marks file STALE
    fs.writeFileSync(
      path.join(workspaceRoot, 'src', 'quota.ts'),
      'export const limit = 999; // external edit\n',
      'utf8',
    );
    const reloaded = await pair.client.sendRequest<{
      sessionId: string;
      staleObservationCount: number;
    }>('session/load', {
      sessionId: sess1.sessionId,
      cwd: workspaceRoot,
    });
    assert.equal(reloaded.sessionId, sess1.sessionId);
    assert.ok(reloaded.staleObservationCount >= 1);

    await pair.client.sendRequest('session/close', { sessionId: sess1.sessionId });
    const close2 = await pair.client.sendRequest<{
      closed: boolean;
      remainingSessions: number;
      vramUnloaded: boolean;
    }>('session/close', { sessionId: sess2.sessionId });
    assert.equal(close2.closed, true);
    assert.equal(close2.remainingSessions, 0);
    assert.equal(close2.vramUnloaded, true);
    assert.equal(sleepCalls.at(-1)?.unload_local_vram, true);
  } finally {
    await agent?.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test(
  'Live Sidecar kytin acp (KYTIN_LIVE_SIDECAR=1): spawns `kytin acp` stdio subprocess and verifies initialize -> session/new -> session/close 0% VRAM sleep against ../kytin-certifier 0.3.x',
  { skip: process.env['KYTIN_LIVE_SIDECAR'] !== '1' },
  async () => {
    const tmpDir = makeTempDir('kytin-acp-live-');
    const cliBinPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      '..',
      'cli',
      'dist',
      'bin.js',
    );

    const workspaceRoot = path.join(tmpDir, 'ws');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(workspaceRoot, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });

    const child = spawn(
      process.execPath,
      [cliBinPath, 'acp', '--workspace', workspaceRoot],
      {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
          ...process.env,
          KYTIN_HOME: path.join(homeDir, '.kytin'),
          KYTIN_VAULT_MASTER_KEY: 'a'.repeat(64),
        },
      },
    );

    try {
      const client = attachStdioAcpTransport({
        input: child.stdout,
        output: child.stdin,
        onRequest: async () => ({}),
      });

      const initRes = await client.sendRequest<{ protocolVersion: number }>('initialize', {
        protocolVersion: 1,
      });
      assert.equal(initRes.protocolVersion, 1);

      const newSess = await client.sendRequest<{ sessionId: string }>('session/new', {
        cwd: workspaceRoot,
      });
      assert.ok(newSess.sessionId);

      const closed = await client.sendRequest<{
        closed: boolean;
        walFlushed: boolean;
      }>('session/close', { sessionId: newSess.sessionId });
      assert.equal(closed.closed, true);
      assert.equal(closed.walFlushed, true);

      client.close();
    } finally {
      child.stdin.end();
      await new Promise<void>((resolve) => {
        child.once('exit', () => resolve());
        setTimeout(() => {
          try {
            child.kill('SIGTERM');
          } catch {
            // Ignore
          }
          resolve();
        }, 5_000).unref();
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);
