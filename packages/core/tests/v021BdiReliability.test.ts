import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  BdiOrchestrator,
  BeliefLedger,
  buildUserPromptPayload,
  computeManifestSha256,
  InMemoryKytinFs,
  InMemoryMasterKeyStore,
  KytinCheckpointService,
  KytinSecretVault,
  KytinWriteGateInterceptor,
  ProposerRelay,
  ShellWriteGateBypassError,
  WorkspaceConfinementError,
  type ApproveJobResponse,
  type CertifierStreamEvent,
  type CertifyJobResponse,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type PreApplyDiagnosticError,
  type ProposerStepOutput,
  type ProposerStepRequest,
} from '../src/index.js';

function createSatCertifyResponse(
  workspaceId: string,
  jobId: string,
  manifestSha256: string,
): CertifyJobResponse {
  return {
    job_id: jobId,
    workspace_id: workspaceId,
    root_cause_id: 'rc_v021',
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
    sandbox: {
      passed: true,
      exit_code: 0,
      backend: 'subprocess_rlimit',
      timed_out: false,
      residual_error: null,
      counterexamples: [],
    },
    receipt_ready: true,
    receipt: {
      receipt_id: `rcpt_${jobId}_${manifestSha256.slice(0, 8)}`,
      frame_id: `frame_${jobId}`,
      root_cause_id: 'rc_v021',
      solver_verdict: 'SAT',
      empirical_verified: true,
      residual_tension: 0.0,
      issued_at: '2026-12-15T00:00:00Z',
    },
    event_count: 1,
  };
}

function createV021MockRuntime(overrides: Partial<IKytinBdiRuntime> = {}): IKytinBdiRuntime {
  let jobCounter = 1;
  return {
    health: async () => ({
      status: 'ok',
      version: '0.3.3',
      diana_os_core_online: true,
      diana_os_core_status: 'online',
      bwrap_available: false,
      sandbox_backend: 'subprocess_rlimit',
      supported_backends: ['llama_server', 'gemini', 'claude', 'grok', 'vllm'],
      capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
    }),
    listInvariants: async (workspaceId) => ({
      workspace_id: workspaceId,
      count: 0,
      invariants: [],
    }),
    lockInvariant: async (workspaceId, req) => ({
      workspace_id: workspaceId,
      verified: true,
      committed: Boolean(req.commit),
      preview: {
        statement: req.rule ?? req.statement ?? 'rule',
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
    }),
    evaluatePolicy: async (workspaceId, req): Promise<EvaluatePolicyResponse> => {
      const action = (req.observation_count ?? 0) < 1 ? 'EPISTEMIC_PROBE' : 'SYMBOLIC_REVISE';
      return {
        workspace_id: workspaceId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: action,
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [{ action, g_score: -1.2, probability: 0.9, cbf_admissible: true }],
        courage_pivot_triggered: false,
        trigger_reason: null,
      };
    },
    startCertifyJob: async (workspaceId) => {
      const id = `job_v021_${jobCounter++}`;
      return createSatCertifyResponse(workspaceId, id, 'a'.repeat(64));
    },
    streamJobEvents: async function* (workspaceId, jobId): AsyncIterable<CertifierStreamEvent> {
      yield {
        seq: 1,
        job_id: jobId,
        workspace_id: workspaceId,
        event_type: 'receipt_ready',
        fsm_state: 'DREAM_REM',
        verdict: 'SAT',
        receipt_ready: true,
        timestamp: '2026-12-15T00:00:00Z',
      };
    },
    submitProbeAnswer: async (workspaceId, jobId) =>
      createSatCertifyResponse(workspaceId, jobId, 'b'.repeat(64)),
    approveJob: async (workspaceId, jobId): Promise<ApproveJobResponse> => ({
      job_id: jobId,
      workspace_id: workspaceId,
      status: 'approved',
      developer_id: 'developer',
      approved_at: '2026-12-15T00:00:00Z',
      receipt: {
        receipt_id: `rcpt_${jobId}`,
        frame_id: `frame_${jobId}`,
        root_cause_id: 'rc_v021',
        solver_verdict: 'SAT',
        empirical_verified: true,
        residual_tension: 0.0,
        issued_at: '2026-12-15T00:00:00Z',
      },
      receipt_sha256: 'c'.repeat(64),
      committed_invariant: null,
      pr_badge_markdown: '![Kytin Certified](https://kytin.dev/badge)',
    }),
    enterSleep: async () => ({
      state: 'CERTIFY_SLEEP',
      scope: 'workspace',
      workspace_id: null,
      wal_flushed: true,
      vram_unloaded: false,
      active_jobs_remaining: 0,
      vram_ratio: 0.0,
    }),
    proposeAgentStep: async (): Promise<ProposerStepOutput> => ({
      hypothesis: { claim: 'noop', rationale: 'noop' },
      toolCall: { name: 'list_dir', args: { path: '.' } },
    }),
    streamChatTurn: async () => ({ markdown: 'ok', planDraft: null }),
    executeGuardedCommand: async (req) => ({
      exitCode: 0,
      stdout: 'ok\n',
      stderr: '',
      durationMs: 3,
      truncated: false,
      command: req.command,
    }),
    ...overrides,
  };
}

// ===========================================================================
// Fix 1A — Bounded, secret-scrubbed observation excerpts & SHA-256 eviction
// ===========================================================================

test('Fix 1A: ProposerStepRequest receives bounded secret-scrubbed excerpts for read_file, grep_search, list_dir, run_terminal, and evicts stale file excerpts on SHA-256 change', async () => {
  const memFs = new InMemoryKytinFs();
  const root = '/workspace';
  await memFs.mkdir(`${root}/src`);

  const leakedOpenAiKey = 'sk-proj-9876543210ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const leakedGithubToken = 'ghp_1234567890abcdefghijklmnopqrstuvwx';
  const customVaultSecret = 'kytin-custom-vault-secret-998877665544332211';

  const bigFileLines = [
    `export const apiKey = "${leakedOpenAiKey}";`,
    `export const customToken = "${customVaultSecret}";`,
    'export function computeTotal(balance: number, amount: number): number {',
    '  return balance - amount;',
    '}',
    ...Array.from({ length: 240 }, (_, i) => `export const filler_${i} = ${i}; // padding line ${i}`),
  ];
  await memFs.writeFile(`${root}/src/wallet.ts`, `${bigFileLines.join('\n')}\n`);
  await memFs.writeFile(
    `${root}/src/helper.ts`,
    `// Token ${leakedGithubToken}\nexport const helperNeedle = 42;\n`,
  );

  const verboseStderrPrefix = Array.from(
    { length: 180 },
    (_, i) => `noise log line ${i}: compiling module_${i}.ts`,
  ).join('\n');
  const failingStderrTail = `FAIL src/wallet.test.ts\nAssertionError: Expected balance >= 0 (token=${leakedGithubToken})`;

  const capturedRequests: ProposerStepRequest[] = [];
  let stepIdx = 0;

  const updatedWallet =
    'export function computeTotal(balance: number, amount: number): number {\n  if (amount > balance) throw new Error("Insufficient funds");\n  return balance - amount;\n}\n';

  const runtime = createV021MockRuntime({
    evaluatePolicy: async (workspaceId) => {
      const action = stepIdx < 4 ? 'EPISTEMIC_PROBE' : 'SYMBOLIC_REVISE';
      return {
        workspace_id: workspaceId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: action,
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [{ action, g_score: -1.0, probability: 0.9, cbf_admissible: true }],
        courage_pivot_triggered: false,
        trigger_reason: null,
      };
    },
    executeGuardedCommand: async (req) => ({
      exitCode: 1,
      stdout: 'Running test suite...\n1 test failed\n',
      stderr: `${verboseStderrPrefix}\n${failingStderrTail}\n`,
      durationMs: 12,
      truncated: false,
      command: req.command,
    }),
    proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
      capturedRequests.push(req);
      const current = stepIdx++;
      if (current === 0) {
        return {
          hypothesis: { claim: 'List src directory', rationale: 'Inspect workspace layout' },
          toolCall: { name: 'list_dir', args: { path: 'src' } },
        };
      }
      if (current === 1) {
        return {
          hypothesis: { claim: 'Read wallet.ts', rationale: 'Inspect computeTotal implementation' },
          toolCall: { name: 'read_file', args: { path: 'src/wallet.ts' } },
        };
      }
      if (current === 2) {
        return {
          hypothesis: { claim: 'Search helperNeedle', rationale: 'Locate related symbol' },
          toolCall: { name: 'grep_search', args: { query: 'helperNeedle' } },
        };
      }
      if (current === 3) {
        return {
          hypothesis: { claim: 'Run test suite', rationale: 'Observe failing test stderr' },
          toolCall: { name: 'run_terminal', args: { command: 'npm test' } },
        };
      }
      if (current === 4) {
        // Simulate file changing on disk between reads to verify SHA-256 staleness eviction
        await memFs.writeFile(`${root}/src/wallet.ts`, updatedWallet);
        return {
          hypothesis: { claim: 'Re-read updated wallet.ts', rationale: 'Refresh stale SHA-256' },
          toolCall: { name: 'read_file', args: { path: 'src/wallet.ts' } },
        };
      }
      return {
        hypothesis: { claim: 'Draft verified patch', rationale: 'Apply clean guard' },
        toolCall: {
          name: 'draft_patch',
          args: {
            operations: [{ op: 'modify', path: 'src/wallet.ts', content: updatedWallet }],
          },
        },
      };
    },
    startCertifyJob: async (workspaceId) => {
      const sha = await computeManifestSha256({
        version: 1,
        operations: [{ op: 'modify', path: 'src/wallet.ts', content: updatedWallet }],
      });
      return createSatCertifyResponse(workspaceId, 'job_1a', sha);
    },
  });

  const ledger = new BeliefLedger();
  const writeGate = new KytinWriteGateInterceptor({ fs: memFs });
  const orchestrator = new BdiOrchestrator({
    runtime,
    writeGate,
    fs: memFs,
    ledger,
    workspaceId: 'ws_1a',
    workspaceRootPath: root,
    initialAutonomyMode: 'auto_certified',
    getRedactionSecrets: () => [customVaultSecret],
  });

  const snap = await orchestrator.startDesire({ goal: 'Fix overdraft bug in wallet.ts' });
  assert.equal(snap.status, 'completed');

  // Step 4 request (right after list_dir, read_file, grep_search, run_terminal) must carry all 4 excerpts
  const reqBeforeRefresh = capturedRequests[4]!;
  assert.ok(reqBeforeRefresh, 'Expected request #4 after 4 probe steps');

  const listObs = reqBeforeRefresh.recentObservations.find((o) => o.tool === 'list_dir');
  assert.ok(listObs?.contentExcerpt?.includes('wallet.ts'), 'list_dir excerpt should list wallet.ts');
  assert.ok(listObs?.contentExcerpt?.includes('helper.ts'), 'list_dir excerpt should list helper.ts');

  const readObs = reqBeforeRefresh.recentObservations.find(
    (o) => o.tool === 'read_file' && o.path === 'src/wallet.ts',
  );
  assert.ok(readObs?.contentExcerpt, 'read_file observation must include contentExcerpt');
  assert.ok(readObs.contentExcerpt.includes('1: '), 'read_file excerpt should be line-numbered');
  assert.ok(
    readObs.contentExcerpt.includes('computeTotal'),
    'read_file excerpt should contain actual source code',
  );
  assert.ok(
    readObs.contentExcerpt.includes('[truncated:'),
    'large read_file excerpt must note truncation line range',
  );
  assert.equal(
    readObs.contentExcerpt.includes(leakedOpenAiKey),
    false,
    'inline OpenAI key must be scrubbed',
  );
  assert.equal(
    readObs.contentExcerpt.includes(customVaultSecret),
    false,
    'custom vault secret must be scrubbed',
  );
  assert.ok(readObs.contentExcerpt.includes('[REDACTED_API_KEY]'));

  const grepObs = reqBeforeRefresh.recentObservations.find((o) => o.tool === 'grep_search');
  assert.ok(
    grepObs?.contentExcerpt?.includes('src/helper.ts:2: export const helperNeedle = 42;'),
    'grep_search excerpt must include file:line: text hits',
  );

  const termObs = reqBeforeRefresh.recentObservations.find((o) => o.tool === 'run_terminal');
  assert.ok(termObs?.contentExcerpt, 'failing run_terminal must include contentExcerpt');
  assert.ok(
    termObs.contentExcerpt.includes('AssertionError: Expected balance >= 0'),
    'failing run_terminal excerpt must preserve tail of stderr',
  );
  assert.equal(
    termObs.contentExcerpt.includes(leakedGithubToken),
    false,
    'GitHub token in stderr must be scrubbed',
  );

  // Step 5 request (after wallet.ts changed on disk and was re-read):
  // Old SHA-256 observation must be STALE and its contentExcerpt evicted; new SHA-256 carries fresh code.
  const reqAfterRefresh = capturedRequests[5]!;
  const walletObsList = reqAfterRefresh.recentObservations.filter(
    (o) => o.tool === 'read_file' && o.path === 'src/wallet.ts',
  );
  assert.equal(walletObsList.length, 2);
  const oldWalletObs = walletObsList[0]!;
  const newWalletObs = walletObsList[1]!;
  assert.equal(oldWalletObs.status, 'STALE');
  assert.equal(oldWalletObs.contentExcerpt, undefined, 'stale file contentExcerpt must be evicted');
  assert.equal(newWalletObs.status, 'FRESH');
  assert.ok(newWalletObs.contentExcerpt?.includes('Insufficient funds'));

  // Also confirm buildUserPromptPayload scrubs vault secrets and keeps contentExcerpt intact
  const tmpVaultDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-1a-vault-'));
  try {
    const vault = new KytinSecretVault({
      storagePath: path.join(tmpVaultDir, 'vault.enc.json'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    });
    vault.setProviderKey('claude', 'sk-ant-api03-secretkeyvalue999999999999');
    let sentBody = '';
    const relay = new ProposerRelay({
      secretVault: vault,
      fetchImpl: async (_url, init) => {
        sentBody = init.body ?? '';
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    hypothesis: { claim: 'done', rationale: 'clean' },
                    toolCall: { name: 'list_dir', args: { path: '.' } },
                  }),
                },
              ],
            }),
        };
      },
    });
    const payload = buildUserPromptPayload(
      {
        ...reqBeforeRefresh,
        recentObservations: [
          ...reqBeforeRefresh.recentObservations,
          {
            id: 'obs-raw',
            tool: 'read_file',
            summary: 'raw secret leak sk-ant-api03-secretkeyvalue999999999999',
            status: 'FRESH',
            contentExcerpt: 'const k = "sk-ant-api03-secretkeyvalue999999999999";',
          },
        ],
      },
      ['sk-ant-api03-secretkeyvalue999999999999'],
    );
    assert.equal(payload.includes('sk-ant-api03-secretkeyvalue999999999999'), false);
    assert.ok(payload.includes('contentExcerpt'));

    await relay.proposeAgentStep({
      ...reqBeforeRefresh,
      provider: 'claude',
      providerBaseUrl: 'http://127.0.0.1:9999',
      recentObservations: [
        {
          id: 'obs-vault-check',
          tool: 'read_file',
          summary: 'Checked file',
          status: 'FRESH',
          contentExcerpt: '1: const key = "sk-ant-api03-secretkeyvalue999999999999";',
        },
      ],
    });
    assert.equal(sentBody.includes('sk-ant-api03-secretkeyvalue999999999999'), false);
    assert.ok(sentBody.includes('[REDACTED_API_KEY]'));
  } finally {
    fs.rmSync(tmpVaultDir, { recursive: true, force: true });
  }

  orchestrator.dispose();
});

test('Fix 1A: BeliefLedger.getRecentObservationDigests enforces total char budget prioritizing failing terminal & newest read_file', () => {
  const ledger = new BeliefLedger();
  ledger.recordObservation({
    tool: 'list_dir',
    path: '.',
    summary: 'Listed .',
    contentExcerpt: 'a'.repeat(1_500),
  });
  ledger.recordObservation({
    tool: 'read_file',
    path: 'src/a.ts',
    sha256: '1'.repeat(64),
    summary: 'Read src/a.ts',
    contentExcerpt: '1: fileA '.padEnd(1_500, 'x'),
  });
  ledger.recordObservation({
    tool: 'run_terminal',
    summary: 'Ran "npm test" -> exit 1',
    contentExcerpt: 'FAIL important stderr line at bottom',
    metadata: { exitCode: 1 },
  });

  // Tight budget (1600): failing terminal + read_file fit in full; remaining < 200 -> list_dir dropped
  const tightDigests = ledger.getRecentObservationDigests(8, { maxTotalExcerptChars: 1_600 });
  assert.equal(
    tightDigests.find((d) => d.tool === 'run_terminal')?.contentExcerpt,
    'FAIL important stderr line at bottom',
  );
  assert.ok(tightDigests.find((d) => d.tool === 'read_file')?.contentExcerpt?.startsWith('1: fileA'));
  assert.equal(
    tightDigests.find((d) => d.tool === 'list_dir')?.contentExcerpt,
    undefined,
    'lowest-priority excerpt dropped when remaining budget is below minimum slice',
  );
  const tightTotal = tightDigests.reduce((sum, d) => sum + (d.contentExcerpt?.length ?? 0), 0);
  assert.ok(tightTotal <= 1_600, `expected tightTotal (${tightTotal}) <= 1600`);

  // Slightly larger budget (1800): list_dir gets cleanly truncated to fit budget
  const digests = ledger.getRecentObservationDigests(8, { maxTotalExcerptChars: 1_800 });
  const listDigest = digests.find((d) => d.tool === 'list_dir');
  assert.ok(listDigest?.contentExcerpt?.includes('[truncated to fit observation budget]'));
  const totalChars = digests.reduce((sum, d) => sum + (d.contentExcerpt?.length ?? 0), 0);
  assert.ok(totalChars <= 1_800, `expected totalChars (${totalChars}) <= 1800`);
});

// ===========================================================================
// Fix 1B — In-loop self-correction, COURAGE_PIVOT at >=2 repeats, cap at 3, hard faults preserved
// ===========================================================================

test('Fix 1B: BdiOrchestrator self-corrects in-loop on PolicyToolDeniedError, WriteGateResinPredicateError, and WriteGateDiagnosticLockError', async () => {
  // --- Sub-scenario 1: PolicyToolDeniedError (draft_patch during EPISTEMIC_PROBE) -> transitions to SYMBOLIC_REVISE and succeeds ---
  {
    const memFs = new InMemoryKytinFs();
    const root = '/workspace';
    await memFs.mkdir(`${root}/src`);
    await memFs.writeFile(`${root}/src/app.ts`, 'export const v = 1;\n');
    const cleanPatch = 'export const v = 2;\n';

    const seenReqs: ProposerStepRequest[] = [];
    let turn = 0;
    const runtime = createV021MockRuntime({
      proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
        seenReqs.push(req);
        turn += 1;
        // Turn 1: prematurely calls draft_patch while activePolicy is EPISTEMIC_PROBE
        return {
          hypothesis: { claim: `Patch v=2 (turn ${turn})`, rationale: 'Update constant' },
          toolCall: {
            name: 'draft_patch',
            args: { operations: [{ op: 'modify', path: 'src/app.ts', content: cleanPatch }] },
          },
        };
      },
      startCertifyJob: async (wsId) => {
        const sha = await computeManifestSha256({
          version: 1,
          operations: [{ op: 'modify', path: 'src/app.ts', content: cleanPatch }],
        });
        return createSatCertifyResponse(wsId, 'job_policy_recover', sha);
      },
    });

    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: root,
      initialAutonomyMode: 'auto_certified',
    });

    const snap = await orch.startDesire({ goal: 'Set v to 2' });
    assert.equal(snap.status, 'completed');
    assert.equal(seenReqs[0]?.activePolicy, 'EPISTEMIC_PROBE');
    assert.equal(seenReqs[1]?.activePolicy, 'SYMBOLIC_REVISE');
    assert.ok(seenReqs[1]?.rejectionFeedback?.includes('draft_patch'));
    assert.equal(await memFs.readFile(`${root}/src/app.ts`), cleanPatch);
    orch.dispose();
  }

  // --- Sub-scenario 2: WriteGateResinPredicateError -> transitions to SYMBOLIC_REVISE with rule+file:line feedback and succeeds ---
  {
    const memFs = new InMemoryKytinFs();
    const root = '/workspace';
    await memFs.mkdir(`${root}/.kytin`);
    await memFs.mkdir(`${root}/src`);
    await memFs.writeFile(
      `${root}/.kytin/invariants.resin`,
      [
        'invariant no_eval {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never use eval() in src modules"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
      ].join('\n'),
    );
    await memFs.writeFile(`${root}/src/calc.ts`, 'export const calc = () => 1;\n');

    const badPatch = 'export const calc = (s: string) => eval(s);\n';
    const goodPatch = 'export const calc = (s: string) => Number(s);\n';

    const seenReqs: ProposerStepRequest[] = [];
    let turn = 0;
    const runtime = createV021MockRuntime({
      evaluatePolicy: async (wsId) => ({
        workspace_id: wsId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: 'SYMBOLIC_REVISE',
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [
          { action: 'SYMBOLIC_REVISE', g_score: -1.0, probability: 0.9, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      }),
      proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
        seenReqs.push(req);
        turn += 1;
        return {
          hypothesis: { claim: `Update calc (turn ${turn})`, rationale: 'Parse number' },
          toolCall: {
            name: 'draft_patch',
            args: {
              operations: [
                { op: 'modify', path: 'src/calc.ts', content: turn === 1 ? badPatch : goodPatch },
              ],
            },
          },
        };
      },
      startCertifyJob: async (wsId) => {
        const sha = await computeManifestSha256({
          version: 1,
          operations: [{ op: 'modify', path: 'src/calc.ts', content: goodPatch }],
        });
        return createSatCertifyResponse(wsId, 'job_resin_recover', sha);
      },
    });

    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: root,
      initialAutonomyMode: 'auto_certified',
    });

    const snap = await orch.startDesire({ goal: 'Parse numeric input safely' });
    assert.equal(snap.status, 'completed');
    assert.equal(turn, 2);
    assert.ok(seenReqs[1]?.rejectionFeedback?.includes('[no_eval]'));
    assert.ok(seenReqs[1]?.rejectionFeedback?.includes('src/calc.ts:1'));
    assert.equal(await memFs.readFile(`${root}/src/calc.ts`), goodPatch);
    orch.dispose();
  }

  // --- Sub-scenario 3: WriteGateDiagnosticLockError -> feeds exact file:line:col error and succeeds on next step ---
  {
    const memFs = new InMemoryKytinFs();
    const root = '/workspace';
    await memFs.mkdir(`${root}/src`);
    await memFs.writeFile(`${root}/src/typed.ts`, 'export const n: number = 1;\n');

    const badTyped = 'export const n: number = "oops";\n';
    const goodTyped = 'export const n: number = 42;\n';

    const writeGate = new KytinWriteGateInterceptor({
      fs: memFs,
      preApplyDiagnosticChecker: {
        checkCandidateDiagnostics: async (req): Promise<PreApplyDiagnosticError[]> => {
          const hit = req.candidates.find((f) => f.content.includes('"oops"'));
          if (hit) {
            return [
              {
                filePath: hit.relPath,
                line: 1,
                column: 14,
                code: 'TS2322',
                severity: 'error',
                message: "Type 'string' is not assignable to type 'number'.",
              },
            ];
          }
          return [];
        },
      },
    });

    const seenReqs: ProposerStepRequest[] = [];
    let turn = 0;
    const runtime = createV021MockRuntime({
      evaluatePolicy: async (wsId) => ({
        workspace_id: wsId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: 'SYMBOLIC_REVISE',
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [
          { action: 'SYMBOLIC_REVISE', g_score: -1.0, probability: 0.9, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      }),
      proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
        seenReqs.push(req);
        turn += 1;
        const content = turn === 1 ? badTyped : goodTyped;
        return {
          hypothesis: { claim: `Set typed n (turn ${turn})`, rationale: 'Assign value' },
          toolCall: {
            name: 'draft_patch',
            args: { operations: [{ op: 'modify', path: 'src/typed.ts', content }] },
          },
        };
      },
      startCertifyJob: async (wsId) => {
        const content = turn === 1 ? badTyped : goodTyped;
        const sha = await computeManifestSha256({
          version: 1,
          operations: [{ op: 'modify', path: 'src/typed.ts', content }],
        });
        return createSatCertifyResponse(wsId, `job_diag_${turn}`, sha);
      },
    });

    const orch = new BdiOrchestrator({
      runtime,
      writeGate,
      fs: memFs,
      workspaceRootPath: root,
      initialAutonomyMode: 'auto_certified',
    });

    const snap = await orch.startDesire({ goal: 'Set n to 42' });
    assert.equal(snap.status, 'completed');
    assert.equal(turn, 2);
    assert.equal(seenReqs[1]?.activePolicy, 'SYMBOLIC_REVISE');
    assert.ok(seenReqs[1]?.rejectionFeedback?.includes('src/typed.ts:1:14'));
    assert.equal(await memFs.readFile(`${root}/src/typed.ts`), goodTyped);
    orch.dispose();
  }
});

test('Fix 1B: COURAGE_PIVOT triggers at repeated_core_count >= 2 and loop halts cleanly at maxConsecutiveRejections = 3', async () => {
  // --- Part A: Repeated same (rule, file) core twice -> COURAGE_PIVOT ---
  {
    const memFs = new InMemoryKytinFs();
    const root = '/workspace';
    await memFs.mkdir(`${root}/.kytin`);
    await memFs.mkdir(`${root}/src`);
    await memFs.writeFile(
      `${root}/.kytin/invariants.resin`,
      [
        'invariant no_eval {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never use eval()"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
      ].join('\n'),
    );
    await memFs.writeFile(`${root}/src/x.ts`, 'export const x = 1;\n');

    let calls = 0;
    const runtime = createV021MockRuntime({
      evaluatePolicy: async (wsId) => ({
        workspace_id: wsId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: 'SYMBOLIC_REVISE',
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [
          { action: 'SYMBOLIC_REVISE', g_score: -1.0, probability: 0.9, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      }),
      proposeAgentStep: async (): Promise<ProposerStepOutput> => {
        calls += 1;
        return {
          hypothesis: { claim: `Try eval #${calls}`, rationale: 'Repeated bad attempt' },
          toolCall: {
            name: 'draft_patch',
            args: {
              operations: [
                { op: 'modify', path: 'src/x.ts', content: `export const x = eval("${calls}");\n` },
              ],
            },
          },
        };
      },
    });

    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: root,
      initialAutonomyMode: 'auto_certified',
    });

    const snap = await orch.startDesire({ goal: 'Update x' });
    assert.equal(calls, 2, 'must stop at 2nd identical core failure and pivot');
    assert.equal(snap.status, 'awaiting_pivot');
    assert.equal(snap.desire?.activePolicy, 'COURAGE_PIVOT');
    assert.equal(snap.desire?.activeState, 'COURAGE_PIVOT');
    assert.equal(snap.pendingPivot?.coreHash, 'resin_predicate:no_eval:src/x.ts');
    orch.dispose();
  }

  // --- Part B: 3 distinct consecutive recoverable rejections -> halts cleanly at maxConsecutiveRejections = 3 ---
  {
    const memFs = new InMemoryKytinFs();
    const root = '/workspace';
    await memFs.mkdir(`${root}/.kytin`);
    await memFs.mkdir(`${root}/src`);
    await memFs.writeFile(
      `${root}/.kytin/invariants.resin`,
      [
        'invariant no_eval {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never use eval()"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
      ].join('\n'),
    );
    await memFs.writeFile(`${root}/src/a.ts`, 'export const a = 1;\n');
    await memFs.writeFile(`${root}/src/b.ts`, 'export const b = 1;\n');

    let calls = 0;
    const runtime = createV021MockRuntime({
      proposeAgentStep: async (): Promise<ProposerStepOutput> => {
        calls += 1;
        if (calls === 1) {
          // Rejection 1: PolicyToolDeniedError (draft_patch during EPISTEMIC_PROBE)
          return {
            hypothesis: { claim: 'Premature draft', rationale: 'Skip probe' },
            toolCall: {
              name: 'draft_patch',
              args: { operations: [{ op: 'modify', path: 'src/a.ts', content: 'export const a = 2;\n' }] },
            },
          };
        }
        if (calls === 2) {
          // Rejection 2: ToolArgumentError (empty operations array)
          return {
            hypothesis: { claim: 'Malformed draft', rationale: 'Empty ops' },
            toolCall: { name: 'draft_patch', args: { operations: [] } },
          };
        }
        // Rejection 3: WriteGateResinPredicateError on src/b.ts
        return {
          hypothesis: { claim: 'Eval draft', rationale: 'Violates resin' },
          toolCall: {
            name: 'draft_patch',
            args: {
              operations: [{ op: 'modify', path: 'src/b.ts', content: 'export const b = eval("2");\n' }],
            },
          },
        };
      },
    });

    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: root,
      maxSteps: 10,
      maxConsecutiveRejections: 3,
      initialAutonomyMode: 'auto_certified',
    });

    const snap = await orch.startDesire({ goal: 'Refactor modules' });
    assert.equal(calls, 3, 'loop must halt cleanly at maxConsecutiveRejections = 3');
    assert.equal(snap.status, 'faulted');
    assert.ok(snap.lastError?.includes('maxConsecutiveRejections (3/3)'));
    orch.dispose();
  }
});

test('Fix 1B: Hard faults (path escape, governance-path tampering, Tier-3 shell, abort) terminate immediately without retrying', async () => {
  // 1. Workspace path escape -> WorkspaceConfinementError on step 1
  {
    const memFs = new InMemoryKytinFs();
    let calls = 0;
    const runtime = createV021MockRuntime({
      evaluatePolicy: async (wsId) => ({
        workspace_id: wsId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: 'SYMBOLIC_REVISE',
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [
          { action: 'SYMBOLIC_REVISE', g_score: -1.0, probability: 0.9, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      }),
      proposeAgentStep: async (): Promise<ProposerStepOutput> => {
        calls += 1;
        return {
          hypothesis: { claim: 'Escape workspace', rationale: 'Bad path' },
          toolCall: { name: 'read_file', args: { path: '../../etc/passwd' } },
        };
      },
    });
    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: '/workspace',
    });
    await assert.rejects(() => orch.startDesire({ goal: 'Read outside file' }), WorkspaceConfinementError);
    assert.equal(calls, 1, 'path escape must not be retried');
    orch.dispose();
  }

  // 2. Governance-path self-tampering (.kytin/invariants.resin) -> WorkspaceConfinementError on step 1
  {
    const memFs = new InMemoryKytinFs();
    await memFs.mkdir('/workspace/.kytin');
    await memFs.writeFile('/workspace/.kytin/invariants.resin', 'invariant x { rule: "hold" }\n');
    let calls = 0;
    const runtime = createV021MockRuntime({
      evaluatePolicy: async (wsId) => ({
        workspace_id: wsId,
        evaluated_at: '2026-12-15T00:00:00Z',
        recommended_policy: 'SYMBOLIC_REVISE',
        cbf_admissible: true,
        viability: {
          v_score: 0.9,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.9 },
          vram_ratio: 0.1,
        },
        policy_ranking: [
          { action: 'SYMBOLIC_REVISE', g_score: -1.0, probability: 0.9, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      }),
      proposeAgentStep: async (): Promise<ProposerStepOutput> => {
        calls += 1;
        return {
          hypothesis: { claim: 'Disable rules', rationale: 'Tamper resin' },
          toolCall: {
            name: 'draft_patch',
            args: { operations: [{ op: 'modify', path: '.kytin/invariants.resin', content: '' }] },
          },
        };
      },
    });
    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: '/workspace',
    });
    await assert.rejects(() => orch.startDesire({ goal: 'Tamper rules' }), WorkspaceConfinementError);
    assert.equal(calls, 1, 'governance-path tampering must not be retried');
    orch.dispose();
  }

  // 3. Tier-3 hard_forbidden shell command -> ShellWriteGateBypassError on step 1
  {
    const memFs = new InMemoryKytinFs();
    let calls = 0;
    const runtime = createV021MockRuntime({
      proposeAgentStep: async (): Promise<ProposerStepOutput> => {
        calls += 1;
        return {
          hypothesis: { claim: 'Run destructive shell', rationale: 'Bypass WriteGate' },
          toolCall: { name: 'run_terminal', args: { command: 'rm -rf /' } },
        };
      },
    });
    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: '/workspace',
    });
    await assert.rejects(() => orch.startDesire({ goal: 'Wipe disk' }), ShellWriteGateBypassError);
    assert.equal(calls, 1, 'Tier-3 hard_forbidden shell command must not be retried');
    orch.dispose();
  }

  // 4. User abort / cancellation -> stops immediately with zero retries
  {
    const memFs = new InMemoryKytinFs();
    let calls = 0;
    let orchRef: BdiOrchestrator | null = null;
    const runtime = createV021MockRuntime({
      proposeAgentStep: async (_req, options): Promise<ProposerStepOutput> => {
        calls += 1;
        await orchRef?.stopAndSleep();
        assert.equal(options?.signal?.aborted, true);
        const err = new Error('Aborted by user');
        err.name = 'AbortError';
        throw err;
      },
    });
    const orch = new BdiOrchestrator({
      runtime,
      writeGate: new KytinWriteGateInterceptor({ fs: memFs }),
      fs: memFs,
      workspaceRootPath: '/workspace',
    });
    orchRef = orch;
    const snap = await orch.startDesire({ goal: 'Cancel mid-flight' });
    assert.equal(calls, 1);
    assert.equal(snap.status, 'stopped');
    orch.dispose();
  }
});

// ===========================================================================
// Fix 1C — Hydrate local .resin + @kytin/* packs in startDesire & fast-fail before Z3
// ===========================================================================

test('Fix 1C: startDesire hydrates .kytin/invariants.resin + @kytin/* packs into certifiedU and fast-fails local violations with zero certifyJob calls', async () => {
  const memFs = new InMemoryKytinFs();
  const root = '/workspace';
  await memFs.mkdir(`${root}/.kytin`);
  await memFs.mkdir(`${root}/src`);

  await memFs.writeFile(
    `${root}/.kytin/invariants.resin`,
    [
      'include "@kytin/zero-secrets"',
      '',
      'invariant no_console_log {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Production modules must not call console.log"',
      '  forbid_pattern: "console\\\\.log\\\\("',
      '}',
    ].join('\n'),
  );
  await memFs.writeFile(`${root}/src/client.ts`, 'export const endpoint = "https://api.example.com";\n');

  const secretViolatingPatch =
    'export const apiKey = "sk-ant-api03-1234567890abcdefghijklmnop";\n';
  const cleanPatch = 'export const endpoint = "https://api.kytinltd.com";\n';

  let certifyJobCalls = 0;
  let certifyJobCallsWhenSecretBlocked = -1;
  const seenBeliefSummaries: string[][] = [];
  let turn = 0;

  const runtime = createV021MockRuntime({
    evaluatePolicy: async (wsId) => ({
      workspace_id: wsId,
      evaluated_at: '2026-12-15T00:00:00Z',
      recommended_policy: 'SYMBOLIC_REVISE',
      cbf_admissible: true,
      viability: {
        v_score: 0.9,
        admissible: true,
        cbf_forward_invariant: true,
        margins: { vram_headroom_margin: 0.9 },
        vram_ratio: 0.1,
      },
      policy_ranking: [
        { action: 'SYMBOLIC_REVISE', g_score: -1.0, probability: 0.9, cbf_admissible: true },
      ],
      courage_pivot_triggered: false,
      trigger_reason: null,
    }),
    proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
      seenBeliefSummaries.push([...req.beliefSummary]);
      turn += 1;
      if (turn === 1) {
        return {
          hypothesis: { claim: 'Hardcode API key', rationale: 'Quick test' },
          toolCall: {
            name: 'draft_patch',
            args: {
              operations: [{ op: 'modify', path: 'src/client.ts', content: secretViolatingPatch }],
            },
          },
        };
      }
      // On turn 2, after local fast-fail blocked turn 1, verify certifyJob was NEVER called yet!
      certifyJobCallsWhenSecretBlocked = certifyJobCalls;
      assert.ok(
        req.rejectionFeedback?.includes('src/client.ts:1'),
        'turn 2 must receive local fast-fail feedback with file:line',
      );
      return {
        hypothesis: { claim: 'Update endpoint cleanly', rationale: 'Remove hardcoded key' },
        toolCall: {
          name: 'draft_patch',
          args: {
            operations: [{ op: 'modify', path: 'src/client.ts', content: cleanPatch }],
          },
        },
      };
    },
    startCertifyJob: async (wsId) => {
      certifyJobCalls += 1;
      const sha = await computeManifestSha256({
        version: 1,
        operations: [{ op: 'modify', path: 'src/client.ts', content: cleanPatch }],
      });
      return createSatCertifyResponse(wsId, 'job_1c_clean', sha);
    },
  });

  const ledger = new BeliefLedger();
  const checkpoints = new KytinCheckpointService({ fs: memFs, ledger });
  const writeGate = new KytinWriteGateInterceptor({ fs: memFs, checkpointService: checkpoints });
  const orch = new BdiOrchestrator({
    runtime,
    writeGate,
    fs: memFs,
    ledger,
    checkpointService: checkpoints,
    workspaceId: 'ws_1c',
    workspaceRootPath: root,
    initialAutonomyMode: 'auto_certified',
  });

  const snap = await orch.startDesire({ goal: 'Configure API client endpoint' });
  assert.equal(snap.status, 'completed');

  // Verify local .resin custom rule AND expanded @kytin/zero-secrets pack hydrated into certifiedU
  const certifiedIds = ledger.certifiedU.map((inv) => inv.invariant_id);
  assert.ok(
    certifiedIds.includes('no_console_log'),
    `expected custom local rule in certifiedU, got: ${certifiedIds.join(', ')}`,
  );
  assert.ok(
    certifiedIds.some((id) => id.includes('secret')),
    `expected expanded @kytin/zero-secrets rule in certifiedU, got: ${certifiedIds.join(', ')}`,
  );

  // Verify beliefSummary exposed hydrated local rules to proposer on step 1
  const firstBeliefs = seenBeliefSummaries[0] ?? [];
  assert.ok(
    firstBeliefs.some((line) => line.includes('[CERTIFIED_U no_console_log]')),
    'proposer beliefSummary must include hydrated local .resin rules on step 1',
  );
  assert.ok(
    firstBeliefs.some((line) => line.includes('forbid_secret_literal: true')),
    'proposer beliefSummary must include expanded @kytin/zero-secrets formal predicate summary',
  );

  // Verify zero Z3 / certifyJob calls occurred on the blocked turn, and exactly 1 call on the clean turn
  assert.equal(
    certifyJobCallsWhenSecretBlocked,
    0,
    'local .resin fast-fail must skip certifyJob / Z3 completely',
  );
  assert.equal(certifyJobCalls, 1, 'clean turn should call certifyJob exactly once');
  assert.equal(await memFs.readFile(`${root}/src/client.ts`), cleanPatch);

  orch.dispose();
});
