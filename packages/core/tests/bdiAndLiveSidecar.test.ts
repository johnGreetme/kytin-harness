import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  BdiOrchestrator,
  BeliefLedger,
  computeManifestSha256,
  InMemoryKytinFs,
  InMemoryMasterKeyStore,
  KytinActiveJobCoordinator,
  KytinCheckpointService,
  KytinReceiptLedgerSigner,
  KytinSecretVault,
  KytinSidecarSupervisor,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  PolicyToolDeniedError,
  resolvePolicyRoute,
  ToolRegistry,
  verifyReceiptLedger,
  type ApproveJobResponse,
  type CertifierStreamEvent,
  type CertifyJobResponse,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type ProposerStepOutput,
  type ProposerStepRequest,
  type SleepRequest,
  type SplitPolicyRoutingConfig,
} from '../src/index.js';

function createMockSatCertifyResponse(
  workspaceId: string,
  jobId: string,
  manifestSha256: string,
): CertifyJobResponse {
  return {
    job_id: jobId,
    workspace_id: workspaceId,
    root_cause_id: 'rc_bdi',
    status: 'ready_for_approval',
    fsm_state: 'DREAM_REM',
    verdict: 'SAT',
    elimination_tension: 0.0,
    viability: {
      viability_v: 0.88,
      is_viable: true,
      bottleneck_margin: 'vram_headroom_margin',
      margins: { vram_headroom_margin: 0.88 },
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
      root_cause_id: 'rc_bdi',
      solver_verdict: 'SAT',
      empirical_verified: true,
      residual_tension: 0.0,
      issued_at: '2026-01-01T00:00:00Z',
    },
    event_count: 1,
  };
}

function createBaseMockRuntime(overrides: Partial<IKytinBdiRuntime> = {}): IKytinBdiRuntime {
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
      count: 1,
      invariants: [
        {
          invariant_id: 'inv_no_overdraft',
          root_cause_id: 'rc_overdraft',
          statement: 'Account balance must never drop below zero',
          formal_repr: '(>= balance 0)',
          falsifiable: true,
          superseded_by: null,
          created_at: '2026-01-01T00:00:00Z',
        },
      ],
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
        formal_repr: '(>= balance 0)',
        resin_dsl: {},
        solver_verdict: 'SAT',
        unsat_core: [],
        core_hash: null,
      },
      invariant: {
        invariant_id: req.invariant_id ?? 'inv_locked',
        root_cause_id: 'rc_locked',
        statement: req.rule ?? req.statement ?? 'rule',
        formal_repr: '(>= balance 0)',
        falsifiable: true,
        superseded_by: null,
        created_at: '2026-01-01T00:00:00Z',
      },
      receipt: null,
    }),
    evaluatePolicy: async (workspaceId, req): Promise<EvaluatePolicyResponse> => {
      const action = (req.observation_count ?? 0) < 1 ? 'EPISTEMIC_PROBE' : 'SYMBOLIC_REVISE';
      return {
        workspace_id: workspaceId,
        evaluated_at: '2026-01-01T00:00:00Z',
        recommended_policy: action,
        cbf_admissible: true,
        viability: {
          v_score: 0.85,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.85 },
          vram_ratio: 0.15,
        },
        policy_ranking: [
          { action, g_score: -1.5, probability: 0.9, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      };
    },
    startCertifyJob: async (workspaceId) =>
      createMockSatCertifyResponse(workspaceId, 'job_default', 'a'.repeat(64)),
    streamJobEvents: async function* (workspaceId, jobId): AsyncIterable<CertifierStreamEvent> {
      yield {
        seq: 1,
        job_id: jobId,
        workspace_id: workspaceId,
        event_type: 'receipt_ready',
        fsm_state: 'DREAM_REM',
        verdict: 'SAT',
        receipt_ready: true,
        timestamp: '2026-01-01T00:00:00Z',
      };
    },
    submitProbeAnswer: async (workspaceId, jobId) =>
      createMockSatCertifyResponse(workspaceId, jobId, 'b'.repeat(64)),
    approveJob: async (workspaceId, jobId): Promise<ApproveJobResponse> => ({
      job_id: jobId,
      workspace_id: workspaceId,
      status: 'approved',
      developer_id: 'developer',
      approved_at: '2026-01-01T00:00:00Z',
      receipt: {
        receipt_id: `rcpt_${jobId}`,
        frame_id: `frame_${jobId}`,
        root_cause_id: 'rc_bdi',
        solver_verdict: 'SAT',
        empirical_verified: true,
        residual_tension: 0.0,
        issued_at: '2026-01-01T00:00:00Z',
      },
      receipt_sha256: 'c'.repeat(64),
      committed_invariant: null,
      pr_badge_markdown: '![Kytin Certified](https://kytin.dev/badge)',
    }),
    enterSleep: async (req) => ({
      state: 'CERTIFY_SLEEP',
      scope: 'workspace',
      workspace_id: req?.workspace_id ?? null,
      wal_flushed: true,
      vram_unloaded: Boolean(req?.unload_local_vram),
      active_jobs_remaining: 0,
      vram_ratio: 0.0,
    }),
    proposeAgentStep: async (): Promise<ProposerStepOutput> => ({
      hypothesis: {
        claim: 'Read ledger file',
        rationale: 'Gather empirical ground truth first',
      },
      toolCall: {
        name: 'read_file',
        args: { path: 'src/ledger.ts' },
      },
    }),
    streamChatTurn: async (req) => ({
      markdown:
        req.mode === 'plan'
          ? '## Plan\n1. Add overdraft check to `src/ledger.ts` preserving balance >= 0.'
          : 'The `withdraw` function currently subtracts `amount` directly.',
      planDraft:
        req.mode === 'plan'
          ? {
              title: 'Enforce non-negative overdraft guard in withdraw()',
              affectedPaths: ['src/ledger.ts'],
              potentialRuleConflicts: ['inv_no_overdraft'],
            }
          : null,
    }),
    executeGuardedCommand: async (req) => ({
      exitCode: 0,
      stdout: 'ok\n',
      stderr: '',
      durationMs: 5,
      truncated: false,
      command: req.command,
    }),
    ...overrides,
  };
}

test('BdiOrchestrator enforces Ask read-only probes, Plan invariant cross-check, Certify BDI commit, Split Policy Routing, and Multi-Job VRAM safety', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-bdi-test-'));
  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(workspaceRoot, 'src', 'ledger.ts'),
      'export function withdraw(balance: number, amt: number): number {\n  return balance - amt;\n}\n',
      'utf8',
    );

    const nodeFs = new NodeKytinFs();
    const ledger = new BeliefLedger();

    // 1. PolicyToolDeniedError strictly blocks draft_patch during EPISTEMIC_PROBE
    const toolReg = new ToolRegistry({
      fs: nodeFs,
      runtime: createBaseMockRuntime(),
      writeGate: new KytinWriteGateInterceptor({ fs: nodeFs }),
      ledger,
      workspaceRootPath: workspaceRoot,
    });
    await assert.rejects(
      () =>
        toolReg.dispatch({
          activePolicy: 'EPISTEMIC_PROBE',
          workspaceId: 'ws_bdi',
          toolCall: {
            name: 'draft_patch',
            args: {
              operations: [{ op: 'modify', path: 'src/ledger.ts', content: 'hacked' }],
            },
          },
        }),
      PolicyToolDeniedError,
    );

    // 2. Split Policy Routing routes EPISTEMIC_PROBE vs SYMBOLIC_REVISE to distinct models
    const splitRouting: SplitPolicyRoutingConfig = {
      enabled: true,
      probeRoute: { provider: 'gemini', modelId: 'gemini-2.5-flash' },
      reviseRoute: { provider: 'claude', modelId: 'claude-sonnet-4-20250514' },
      defaultRoute: { provider: 'deterministic', modelId: 'deterministic-v1' },
    };
    assert.equal(resolvePolicyRoute(splitRouting, 'EPISTEMIC_PROBE').provider, 'gemini');
    assert.equal(resolvePolicyRoute(splitRouting, 'SYMBOLIC_REVISE').provider, 'claude');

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

    const coordinator = new KytinActiveJobCoordinator();
    const siblingLease = coordinator.acquire('sibling-worker-99');

    const observedProposerCalls: Array<{ policy: string; provider: string; modelId: string | null | undefined }> = [];
    const observedSleepCalls: SleepRequest[] = [];

    const patchedContent =
      'export function withdraw(balance: number, amt: number): number {\n  if (amt > balance) throw new Error("Overdraft");\n  return balance - amt;\n}\n';

    const runtime = createBaseMockRuntime({
      enterSleep: async (req) => {
        observedSleepCalls.push(req ?? {});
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
      proposeAgentStep: async (req: ProposerStepRequest): Promise<ProposerStepOutput> => {
        observedProposerCalls.push({
          policy: req.activePolicy,
          provider: req.provider,
          modelId: req.modelId,
        });
        if (req.activePolicy === 'EPISTEMIC_PROBE') {
          return {
            hypothesis: {
              claim: 'Inspect src/ledger.ts',
              rationale: 'Read withdraw implementation before drafting certified patch',
            },
            toolCall: {
              name: 'read_file',
              args: { path: 'src/ledger.ts' },
            },
          };
        }
        return {
          hypothesis: {
            claim: 'Guard withdraw() against overdraft',
            rationale: 'Ensure balance >= 0 invariant holds',
          },
          toolCall: {
            name: 'draft_patch',
            args: {
              claims: ['balance >= 0'],
              operations: [
                {
                  op: 'modify',
                  path: 'src/ledger.ts',
                  content: patchedContent,
                },
              ],
            },
          },
        };
      },
      startCertifyJob: async (workspaceId) => {
        const sha = await computeManifestSha256({
          version: 1,
          operations: [{ op: 'modify', path: 'src/ledger.ts', content: patchedContent }],
        });
        return createMockSatCertifyResponse(workspaceId, 'job_cert_1', sha);
      },
    });

    const orchestrator = new BdiOrchestrator({
      runtime,
      writeGate,
      fs: nodeFs,
      ledger,
      checkpointService: checkpoints,
      jobCoordinator: coordinator,
      workspaceId: 'ws_bdi',
      workspaceRootPath: workspaceRoot,
      epistemicProbeMinObservations: 1,
      initialAutonomyMode: 'auto_certified',
      splitRouting,
    });

    // 3. Ask mode: read-only turn (with @file: mention pre-hydration)
    const askSnap = await orchestrator.sendAskMessage('Explain @file:src/ledger.ts');
    assert.equal(askSnap.composerMode, 'ask');
    assert.ok(askSnap.threadItems.some((m) => m.role === 'assistant'));
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'ledger.ts'), 'utf8').includes('Overdraft'),
      false,
    );

    // Start a fresh session so Plan -> Certify starts with 0 observations and exercises both EPISTEMIC_PROBE and SYMBOLIC_REVISE
    await orchestrator.startNewSession();

    // 4. Plan mode: checks Certified U invariants & surfaces conflict warnings
    const planSnap = await orchestrator.sendPlanMessage('Plan overdraft protection for withdraw()');
    assert.equal(planSnap.composerMode, 'plan');
    assert.ok(planSnap.latestPlan);
    assert.equal(planSnap.latestPlan.checkedInvariants.length, 1);
    assert.ok(planSnap.latestPlan.conflictWarnings.length >= 1);

    // 5. Execute Plan in Certify mode (auto_certified) -> EPISTEMIC_PROBE -> SYMBOLIC_REVISE -> WriteGate -> Ed25519 Receipt
    const certSnap = await orchestrator.executePlanInCertify(planSnap.latestPlan.planId, {
      autonomyMode: 'auto_certified',
    });
    assert.equal(certSnap.status, 'completed');
    assert.ok(certSnap.lastApprovedReceipt);
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'ledger.ts'), 'utf8'),
      patchedContent,
    );

    // Verify Split Policy Routing dispatched probe to gemini and revise to claude
    const probeCall = observedProposerCalls.find((c) => c.policy === 'EPISTEMIC_PROBE');
    const reviseCall = observedProposerCalls.find((c) => c.policy === 'SYMBOLIC_REVISE');
    assert.equal(probeCall?.provider, 'gemini');
    assert.equal(reviseCall?.provider, 'claude');

    // Verify Multi-Job VRAM safety: while siblingLease was active, unload_local_vram was FALSE!
    assert.ok(observedSleepCalls.length >= 1);
    assert.equal(observedSleepCalls.at(-1)?.unload_local_vram, false);

    // Release sibling job and call stopAndSleep -> unload_local_vram is now TRUE!
    siblingLease.dispose();
    await orchestrator.stopAndSleep();
    assert.equal(observedSleepCalls.at(-1)?.unload_local_vram, true);

    // Verify Ed25519 ledger integrity on disk
    const ledgerAudit = verifyReceiptLedger(workspaceRoot);
    assert.equal(ledgerAudit.valid, true);
    assert.equal(ledgerAudit.totalEntries, 1);

    orchestrator.dispose();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('BdiOrchestrator handles COURAGE_PIVOT pause/resolution, Tier-2 shell approval pause, and cold-restart session SHA-256 disk re-hashing', async () => {
  const memFs = new InMemoryKytinFs();
  const root = '/workspace';
  await memFs.mkdir(`${root}/src`);
  await memFs.writeFile(`${root}/src/config.ts`, 'export const maxRetries = 3;\n');

  const writeGate = new KytinWriteGateInterceptor({ fs: memFs });

  // Part A: Tier-2 shell approval pause -> resolveTier2Approval(true)
  let stepCounter = 0;
  const tier2Runtime = createBaseMockRuntime({
    evaluatePolicy: async (workspaceId) => ({
      workspace_id: workspaceId,
      evaluated_at: '2026-01-01T00:00:00Z',
      recommended_policy: 'EPISTEMIC_PROBE',
      cbf_admissible: true,
      viability: {
        v_score: 0.9,
        admissible: true,
        cbf_forward_invariant: true,
        margins: { vram_headroom_margin: 0.9 },
        vram_ratio: 0.1,
      },
      policy_ranking: [
        { action: 'EPISTEMIC_PROBE', g_score: -1.0, probability: 1.0, cbf_admissible: true },
      ],
      courage_pivot_triggered: false,
      trigger_reason: null,
    }),
    proposeAgentStep: async () => {
      stepCounter += 1;
      if (stepCounter === 1) {
        return {
          hypothesis: { claim: 'Create test fixture directory', rationale: 'Tier-2 command test' },
          toolCall: { name: 'run_terminal', args: { command: 'mkdir src/fixtures' } },
        };
      }
      return {
        hypothesis: { claim: 'Read config.ts', rationale: 'Finish probe' },
        toolCall: { name: 'read_file', args: { path: 'src/config.ts' } },
      };
    },
  });

  const orch1 = new BdiOrchestrator({
    runtime: tier2Runtime,
    writeGate,
    fs: memFs,
    workspaceId: 'ws_pivot',
    workspaceRootPath: root,
    maxSteps: 2,
    terminalApprovalPolicy: 'tier1_auto_tier2_ask',
  });

  const pausedTier2 = await orch1.startDesire({ goal: 'Prepare fixtures and read config' });
  assert.equal(pausedTier2.status, 'awaiting_tier2_approval');
  assert.equal(pausedTier2.pendingTier2Command?.command, 'mkdir src/fixtures');

  const resumedAfterTier2 = await orch1.resolveTier2Approval(true);
  assert.notEqual(resumedAfterTier2.status, 'awaiting_tier2_approval');
  const savedSessionId = resumedAfterTier2.sessionId;

  // Mutate src/config.ts on disk while session is offline, then cold-restart resumeSession()
  await memFs.writeFile(`${root}/src/config.ts`, 'export const maxRetries = 99; // external edit\n');

  const orchColdRestart = new BdiOrchestrator({
    runtime: tier2Runtime,
    writeGate,
    fs: memFs,
    workspaceId: 'ws_pivot',
    workspaceRootPath: root,
  });
  const rehydrated = await orchColdRestart.resumeSession(savedSessionId);
  const configObs = rehydrated.ledger.observations.find((o) => o.path === 'src/config.ts');
  assert.ok(configObs);
  assert.equal(configObs.status, 'STALE');

  // Part B: Pre-patch COURAGE_PIVOT pause -> resolveCouragePivot('DEFER_REM') records PTSD anchor
  const pivotRuntime = createBaseMockRuntime({
    evaluatePolicy: async (workspaceId) => ({
      workspace_id: workspaceId,
      evaluated_at: '2026-01-01T00:00:00Z',
      recommended_policy: 'COURAGE_PIVOT',
      cbf_admissible: true,
      viability: {
        v_score: 0.4,
        admissible: true,
        cbf_forward_invariant: true,
        margins: { why_budget_margin: 0.4 },
        vram_ratio: 0.1,
      },
      policy_ranking: [
        { action: 'COURAGE_PIVOT', g_score: -2.0, probability: 0.95, cbf_admissible: true },
      ],
      courage_pivot_triggered: true,
      trigger_reason: 'Repeated UNSAT conflict on currency_precision',
    }),
  });

  const orchPivot = new BdiOrchestrator({
    runtime: pivotRuntime,
    writeGate,
    fs: memFs,
    workspaceId: 'ws_pivot',
    workspaceRootPath: root,
  });
  const pivotSnap = await orchPivot.startDesire({ goal: 'Resolve currency rounding rules' });
  assert.equal(pivotSnap.status, 'awaiting_pivot');
  assert.ok(pivotSnap.pendingPivot);

  const deferredSnap = await orchPivot.resolveCouragePivot('DEFER_REM');
  assert.equal(deferredSnap.status, 'stopped');
  assert.equal(deferredSnap.ledger.ptsdAnchors.length, 1);

  orch1.dispose();
  orchColdRestart.dispose();
  orchPivot.dispose();
});

test(
  'Live Sidecar Integration (KYTIN_LIVE_SIDECAR=1): spawns ../kytin-certifier over loopback and verifies full v0.3.x wire lifecycle',
  { skip: process.env['KYTIN_LIVE_SIDECAR'] !== '1' },
  async () => {
    const tmpDataRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-live-sidecar-data-'));
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-live-sidecar-home-'));
    const supervisor = new KytinSidecarSupervisor({
      host: '127.0.0.1',
      port: 0,
      skipInitialSleep: true,
      dataRoot: tmpDataRoot,
      discoveryHooks: {
        homedir: tmpHome,
        env: { ...process.env, KYTIN_HOME: path.join(tmpHome, '.kytin') },
      },
    });

    try {
      const diagBefore = supervisor.getSidecarDiagnostics();
      assert.notEqual(
        diagBefore.source,
        'not_found',
        'Expected 6-tier resolver to locate ../kytin-certifier/.venv/bin/kytin-certifier',
      );

      const started = await supervisor.start();
      assert.equal(started.status, 'healthy');
      assert.ok(started.lastHealth);
      assert.match(started.lastHealth.version, /^0\.3\./);

      const client = supervisor.createClient();
      const wsId = `ws_live_${Date.now()}`;

      // 1. GET /health
      const health = await client.health();
      assert.equal(health.status, 'ok');
      assert.match(health.version, /^0\.3\./);

      // 2. POST /v1/workspaces/{ws}/invariants/lock
      const locked = await client.lockInvariant(wsId, {
        rule: 'Account balance must never drop below zero',
        declarations: ['(declare-const balance Int)'],
        formal_hint: '(>= balance 0)',
        commit: true,
        provider: 'deterministic',
      });
      assert.equal(locked.workspace_id, wsId);
      assert.equal(locked.committed, true);
      assert.ok(locked.invariant);

      // 3. GET /v1/workspaces/{ws}/invariants
      const listed = await client.listInvariants(wsId);
      assert.equal(listed.workspace_id, wsId);
      assert.ok(listed.count >= 1);

      // 4. POST /v1/workspaces/{ws}/policy/evaluate
      const policyEval = await client.evaluatePolicy(wsId, {
        desire_goal: 'Add overdraft guard to withdraw()',
        observation_count: 1,
      });
      assert.equal(policyEval.workspace_id, wsId);
      assert.equal(typeof policyEval.viability.v_score, 'number');
      assert.ok(policyEval.policy_ranking.length > 0);

      // 5. POST /v1/workspaces/{ws}/jobs/certify + SSE stream + approve
      const sseEvents: CertifierStreamEvent[] = [];
      const certified = await client.certifyJob(
        wsId,
        {
          claims: ['(>= balance 0)'],
          declarations: ['(declare-const balance Int)'],
          target_state: '(= balance 100)',
          sandbox_code: 'balance = 100\nassert balance >= 0\n',
          provider: 'deterministic',
        },
        {
          onEvent: (ev) => sseEvents.push(ev),
        },
      );
      assert.equal(certified.workspace_id, wsId);
      assert.equal(certified.verdict, 'SAT');
      assert.equal(certified.receipt_ready, true);
      assert.ok(sseEvents.length >= 1);

      const approved = await client.approveJob(wsId, certified.job_id, {
        developer_id: 'kytin_harness_ci',
        note: 'Phase 1 live sidecar integration test',
      });
      assert.equal(approved.status, 'approved');
      assert.equal(approved.receipt.solver_verdict, 'SAT');

      // 6. Start a job and exercise cancelJob
      const jobToCancel = await client.startCertifyJob(wsId, {
        claims: ['(>= balance 0)'],
        declarations: ['(declare-const balance Int)'],
        target_state: '(= balance 50)',
        sandbox_code: 'balance = 50\nassert balance >= 0\n',
        provider: 'deterministic',
      });
      const cancelled = await client.cancelJob(wsId, jobToCancel.job_id, {
        reason: 'live_test_cancel',
      });
      assert.equal(cancelled.workspace_id, wsId);
      assert.equal(cancelled.cancelled, true);

      // 7. POST /v1/sleep
      const slept = await client.enterSleep({
        workspace_id: wsId,
        unload_local_vram: true,
        flush_wal: true,
      });
      assert.equal(slept.wal_flushed, true);

      // 8. Clean SIGTERM shutdown
      const report = await supervisor.shutdown();
      assert.equal(report.cleanExit, true);
      assert.equal(supervisor.status, 'stopped');
    } finally {
      await supervisor.shutdown().catch(() => {});
      fs.rmSync(tmpDataRoot, { recursive: true, force: true });
    }
  },
);
