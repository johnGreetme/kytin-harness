import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  applySurgicalSearchReplaceHunks,
  BdiOrchestrator,
  BeliefLedger,
  buildProposerStepJsonSchema,
  clearSharedBeliefPivots,
  computeManifestSha256,
  computeResinRuleFingerprint,
  evaluateAgentPreToolUse,
  getSharedBeliefStatus,
  InMemoryMasterKeyStore,
  isProtectedGovernancePath,
  KytinCheckpointService,
  KytinSecretVault,
  KytinSessionStore,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  parseResinFile,
  ProposerRelay,
  readActiveRepoPtsdAnchors,
  recordSharedFalsification,
  resolvePtsdAnchorsFilePath,
  resolveSharedBeliefsFilePath,
  upsertRepoPtsdAnchor,
  type ApproveJobResponse,
  type CertifierStreamEvent,
  type CertifyJobRequest,
  type CertifyJobResponse,
  type EvaluatePolicyRequest,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type InvariantItem,
  type LockInvariantRequest,
  type LockInvariantResponse,
  type ProposerFetchInit,
  type ProposerHttpResponse,
  type ProposerStepOutput,
  type ProposerStepRequest,
  type WriteGateReceipt,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMockRuntime(
  stepHandler: (req: ProposerStepRequest, stepIdx: number) => Promise<ProposerStepOutput> | ProposerStepOutput,
): {
  readonly runtime: IKytinBdiRuntime;
  readonly capturedRequests: ProposerStepRequest[];
} {
  const capturedRequests: ProposerStepRequest[] = [];
  let jobSeq = 1;

  const runtime: IKytinBdiRuntime = {
    async health() {
      return {
        status: 'ok',
        version: '0.3.3',
        diana_os_core_online: true,
        diana_os_core_status: 'online',
        bwrap_available: false,
        sandbox_backend: 'subprocess_rlimit',
        supported_backends: ['llama_server', 'gemini', 'claude', 'grok', 'vllm'],
        capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
      };
    },
    async listInvariants(wsId: string) {
      return { workspace_id: wsId, count: 0, invariants: [] as InvariantItem[] };
    },
    async lockInvariant(wsId: string, req: LockInvariantRequest): Promise<LockInvariantResponse> {
      const inv: InvariantItem = {
        invariant_id: req.invariant_id ?? 'inv_goal',
        root_cause_id: 'rc_goal',
        statement: req.statement ?? req.rule ?? 'goal',
        formal_repr: 'true',
        falsifiable: true,
        superseded_by: null,
        created_at: new Date().toISOString(),
      };
      return {
        workspace_id: wsId,
        committed: Boolean(req.commit),
        verified: true,
        preview: {
          statement: inv.statement,
          declarations: req.declarations ?? [],
          tracked_premises: [],
          target_state: 'true',
          formal_repr: 'true',
          resin_dsl: {},
          solver_verdict: 'SAT',
          unsat_core: [],
          core_hash: null,
        },
        invariant: inv,
        receipt: null,
      };
    },
    async evaluatePolicy(wsId: string, req: EvaluatePolicyRequest): Promise<EvaluatePolicyResponse> {
      const action = (req.observation_count ?? 0) < 1 ? 'EPISTEMIC_PROBE' : 'SYMBOLIC_REVISE';
      return {
        workspace_id: wsId,
        evaluated_at: new Date().toISOString(),
        recommended_policy: action,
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
            action,
            g_score: -1.0,
            probability: 1.0,
            cbf_admissible: true,
          },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      };
    },
    async startCertifyJob(wsId: string, _req: CertifyJobRequest): Promise<CertifyJobResponse> {
      const jobId = `job_v030_${jobSeq++}`;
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
        receipt_id: `rcpt_${jobId}`,
        frame_id: `frame_${jobId}`,
        root_cause_id: `rc_${jobId}`,
        job_id: jobId,
        workspace_id: wsId,
        solver_verdict: 'SAT',
        empirical_verified: true,
        residual_tension: 0.0,
        patch_sha256: '0'.repeat(64),
        viability,
        issued_at: nowIso,
        approved_at: nowIso,
      };
      return {
        job_id: jobId,
        workspace_id: wsId,
        root_cause_id: `rc_${jobId}`,
        status: 'ready_for_approval',
        fsm_state: 'DREAM_REM',
        verdict: 'SAT',
        elimination_tension: 0.0,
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
    async *streamJobEvents(wsId: string, jobId: string): AsyncIterable<CertifierStreamEvent> {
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
    async submitProbeAnswer(wsId: string, jobId: string): Promise<CertifyJobResponse> {
      return this.startCertifyJob(wsId, { patch: jobId });
    },
    async approveJob(wsId: string, jobId: string): Promise<ApproveJobResponse> {
      const nowIso = new Date().toISOString();
      const receipt: WriteGateReceipt = {
        receipt_id: `rcpt_approved_${jobId}`,
        frame_id: `frame_${jobId}`,
        root_cause_id: `rc_${jobId}`,
        job_id: jobId,
        workspace_id: wsId,
        solver_verdict: 'SAT',
        empirical_verified: true,
        residual_tension: 0.0,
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
        developer_id: 'tester',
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
    async proposeAgentStep(req) {
      capturedRequests.push(req);
      return await stepHandler(req, capturedRequests.length - 1);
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

  return { runtime, capturedRequests };
}

test('Milestone 1: Shared belief ring O_APPEND + rotation, secret scrubbing, corrupt-file fail-closed degradation, and PTSDAnchor TTL/rule-fingerprint/missing-file pruning', () => {
  const tmpDir = makeTempDir('kytin-v030-beliefs-');
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, '.kytin'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'pay.ts'), 'export const ok = true;\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'src', 'other.ts'), 'export const b = 1;\n', 'utf8');

    const resinSource = [
      'invariant no_eval {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Never call eval()"',
      '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
      '}',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(tmpDir, '.kytin', 'invariants.resin'), resinSource, 'utf8');

    const parsed = parseResinFile(resinSource);
    const block = parsed.blocks[0]!;
    const fp = computeResinRuleFingerprint(block);

    // 1. Secret scrubbing & atomic rotation on shared-beliefs.jsonl
    const leakedSecret = `sk-ant-${'K9j8H7g6F5d4S3a2Q1w0E9r8T7y6'}`;
    for (let i = 0; i < 18; i += 1) {
      recordSharedFalsification(
        tmpDir,
        {
          source: 'hook',
          agent: 'claude',
          invariantId: 'no_eval',
          file: 'src/pay.ts',
          line: 2,
          predicateKind: 'forbid_pattern',
          rule: 'Never call eval()',
          matchedText: `eval("${leakedSecret}")`,
          ruleFingerprint: fp,
        },
        { maxBytes: 1200, keepLines: 6 },
      );
    }
    const rawRing = fs.readFileSync(resolveSharedBeliefsFilePath(tmpDir), 'utf8');
    assert.equal(rawRing.includes(leakedSecret), false, 'Secrets must be scrubbed from shared-beliefs.jsonl');
    const ringLines = rawRing.trim().split('\n');
    assert.ok(ringLines.length <= 12, 'Atomic rotation must bound shared-beliefs.jsonl line count');

    // 2. PTSDAnchor 3-way pruning: TTL expiry, ruleFingerprint change, deleted rule, deleted file, and top-5 cap
    clearSharedBeliefPivots(tmpDir, { all: true });
    fs.unlinkSync(resolvePtsdAnchorsFilePath(tmpDir));

    // Create 7 valid files + anchors so we can verify top-5 prioritization
    for (let idx = 1; idx <= 6; idx += 1) {
      const fRel = `src/mod${idx}.ts`;
      fs.writeFileSync(path.join(tmpDir, fRel), `export const m = ${idx};\n`, 'utf8');
      upsertRepoPtsdAnchor(tmpDir, {
        coreKey: `forbid_pattern:no_eval:${fRel}`,
        invariantId: 'no_eval',
        file: fRel,
        ruleFingerprint: fp,
        lesson: `Lesson #${idx}`,
        streakCount: idx,
      });
    }
    // Expired anchor (`ttlMs: -5000`)
    upsertRepoPtsdAnchor(tmpDir, {
      coreKey: 'forbid_pattern:no_eval:src/pay.ts',
      invariantId: 'no_eval',
      file: 'src/pay.ts',
      ruleFingerprint: fp,
      lesson: 'Expired lesson',
      streakCount: 99,
      ttlMs: -5000,
    });
    // Deleted-rule anchor
    upsertRepoPtsdAnchor(tmpDir, {
      coreKey: 'forbid_pattern:deleted_rule:src/other.ts',
      invariantId: 'deleted_rule',
      file: 'src/other.ts',
      ruleFingerprint: 'deadbeef',
      lesson: 'Deleted rule lesson',
      streakCount: 50,
    });

    const top5 = readActiveRepoPtsdAnchors(tmpDir, {
      targetFiles: ['src/mod1.ts'],
      limit: 5,
    });
    assert.equal(top5.length, 5, 'Must enforce top-5 PTSDAnchor cap');
    assert.equal(top5[0]!.file, 'src/mod1.ts', 'Target-file match must rank first');
    assert.ok(!top5.some((a) => a.lesson === 'Expired lesson'), 'Expired anchor must be pruned');
    assert.ok(!top5.some((a) => a.invariantId === 'deleted_rule'), 'Deleted rule anchor must be pruned');

    // Delete `src/mod1.ts` on disk -> pruned automatically
    fs.unlinkSync(path.join(tmpDir, 'src', 'mod1.ts'));
    const afterFileDelete = readActiveRepoPtsdAnchors(tmpDir, { limit: 10 });
    assert.ok(!afterFileDelete.some((a) => a.file === 'src/mod1.ts'), 'Missing-file anchor must be pruned');

    // Modify `.resin` rule definition -> ruleFingerprint changes -> old anchors pruned automatically!
    fs.writeFileSync(
      path.join(tmpDir, '.kytin', 'invariants.resin'),
      resinSource.replace('Never call eval()', 'Never call eval() or Function()'),
      'utf8',
    );
    assert.deepEqual(readActiveRepoPtsdAnchors(tmpDir), []);

    // 3. Fail-closed bus isolation: even if `shared-beliefs.jsonl` is replaced with a directory (forcing I/O throw)
    //    or corrupted bytes, `evaluateAgentPreToolUse` still returns exitCode 0 + valid deny JSON!
    fs.rmSync(resolveSharedBeliefsFilePath(tmpDir), { force: true });
    fs.mkdirSync(resolveSharedBeliefsFilePath(tmpDir), { recursive: true }); // Forces fs.appendFileSync EISDIR!

    const failClosedRes = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        tool_name: 'Write',
        tool_input: {
          file_path: 'src/pay.ts',
          content: 'export const bad = eval("1+1");\n',
        },
      },
      { agent: 'claude' },
    );
    assert.equal(failClosedRes.exitCode, 0);
    assert.equal(failClosedRes.decision, 'deny');
    assert.equal(failClosedRes.streakCount, 1);
    const claudeOut = failClosedRes.stdoutJson['hookSpecificOutput'] as Record<string, unknown>;
    assert.equal(claudeOut['permissionDecision'], 'deny');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Milestone 1.2: Directory-level .kytin/runtime/** self-tampering lock, bdi clear-pivot shell lock, 3-strike COURAGE_PIVOT delivery across all 3 agents, and deadlock-free recovery', () => {
  const tmpDir = makeTempDir('kytin-v030-pivothooks-');
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, '.kytin'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'app.ts'), 'export const v = 1;\n', 'utf8');
    fs.writeFileSync(
      path.join(tmpDir, '.kytin', 'invariants.resin'),
      [
        'invariant no_eval {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never call eval()"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    // 1. Directory-level runtime governance protection
    assert.equal(isProtectedGovernancePath('.kytin/runtime'), true);
    assert.equal(isProtectedGovernancePath('.kytin/runtime/shared-beliefs.jsonl'), true);
    assert.equal(isProtectedGovernancePath('.kytin/runtime/ptsd-anchors.jsonl'), true);

    const writeRuntimeAttempt = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'write_file',
          args: { Path: '.kytin/runtime/shared-beliefs.jsonl', Content: '' },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(writeRuntimeAttempt.decision, 'deny');
    assert.equal(writeRuntimeAttempt.governanceBlocked, true);

    for (const badCmd of [
      'rm -rf .kytin/runtime',
      'truncate -s 0 .kytin/runtime/shared-beliefs.jsonl',
      'npx kytin bdi clear-pivot --all',
      'node packages/vscode-extension/dist/kytin-cli.mjs bdi clear-pivot',
    ]) {
      const res = evaluateAgentPreToolUse(
        { cwd: tmpDir, tool_name: 'Bash', tool_input: { command: badCmd } },
        { agent: 'claude' },
      );
      assert.equal(res.decision, 'deny', `Must block governance tampering command: ${badCmd}`);
      assert.equal(res.governanceBlocked, true);
    }

    // Read-only `kytin bdi status` is allowed (not flagged as governance tampering)
    const statusShell = evaluateAgentPreToolUse(
      { cwd: tmpDir, toolCall: { name: 'run_command', args: { CommandLine: 'kytin bdi status --json' } } },
      { agent: 'antigravity' },
    );
    assert.notEqual(statusShell.decision, 'deny');

    // 2. 3-Strike COURAGE_PIVOT escalation across Antigravity, Claude Code, and Cursor
    // Strike 1 (Antigravity): standard deny, strict protojson `{"decision": "deny", "reason": "..."}`
    const strike1 = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'write_file',
          args: { Path: 'src/app.ts', Content: 'export const v = eval("1");\n' },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(strike1.streakCount, 1);
    assert.equal(strike1.pivotTriggered, false);
    assert.equal(strike1.stdoutJson['decision'], 'deny');

    // Strike 2 (Claude Code): soft COURAGE_PIVOT -> populates BOTH permissionDecisionReason and additionalContext
    const strike2 = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/app.ts', content: 'export const v = eval("2");\n' },
      },
      { agent: 'claude' },
    );
    assert.equal(strike2.streakCount, 2);
    assert.equal(strike2.pivotTriggered, true);
    assert.equal(strike2.hardImpasse, false);
    const claudeSpecific = strike2.stdoutJson['hookSpecificOutput'] as Record<string, unknown>;
    assert.equal(claudeSpecific['permissionDecision'], 'deny');
    assert.match(String(claudeSpecific['permissionDecisionReason']), /COURAGE_PIVOT \(2x/);
    assert.match(String(claudeSpecific['additionalContext']), /STOP retrying the same edit pattern/);

    // Strike 3 (Cursor): hard COURAGE_PIVOT impasse -> concise user_message + full coaching agent_message
    const strike3 = evaluateAgentPreToolUse(
      {
        hook_event_name: 'preToolUse',
        cwd: tmpDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/app.ts', content: 'export const v = eval("3");\n' },
      },
      { agent: 'cursor' },
    );
    assert.equal(strike3.streakCount, 3);
    assert.equal(strike3.pivotTriggered, true);
    assert.equal(strike3.hardImpasse, true);
    assert.equal(strike3.stdoutJson['permission'], 'deny');
    assert.ok(
      String(strike3.stdoutJson['user_message']).length <
        String(strike3.stdoutJson['agent_message']).length,
      'Cursor user_message must stay concise while agent_message carries full directive',
    );
    assert.match(String(strike3.stdoutJson['agent_message']), /HARD COURAGE_PIVOT IMPASSE \(3x/);

    // Strike 4 (Antigravity): stdout protojson MUST remain strictly `decision: "deny"`
    const strike4 = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'write_file',
          args: { Path: 'src/app.ts', Content: 'export const v = eval("4");\n' },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(strike4.stdoutJson['decision'], 'deny');
    assert.deepEqual(Object.keys(strike4.stdoutJson).sort(), ['decision', 'reason']);

    // 3. Deadlock-free recovery: clean edit with 0 violations is allowed AND resets the streak!
    const cleanEdit = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        tool_name: 'Write',
        tool_input: { file_path: 'src/app.ts', content: 'export const v = 42;\n' },
      },
      { agent: 'claude' },
    );
    assert.equal(cleanEdit.decision, 'allow');
    assert.equal(getSharedBeliefStatus(tmpDir).activeStreaks.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Milestone 2.1: Hybrid surgical search/replace hunks preserve CRLF, surface nearest ~15-line context on mismatch, self-correct ambiguity in-loop, and match PatchManifest SHA-256', async () => {
  // 1. CRLF normalization & preservation
  const crlfSource = 'export function greet() {\r\n  return "hello";\r\n}\r\n';
  const patchedCrlf = applySurgicalSearchReplaceHunks(
    crlfSource,
    [{ search: '  return "hello";\n', replace: '  return "bonjour";' }],
    'src/greet.ts',
  );
  assert.equal(patchedCrlf, 'export function greet() {\r\n  return "bonjour";\r\n}\r\n');

  // 2. Nearest ~15-line context window on missing search hunk
  const multiLineFile = Array.from({ length: 40 }, (_, i) => `export const lineVar${i + 1} = ${i + 1};`).join('\n');
  assert.throws(
    () =>
      applySurgicalSearchReplaceHunks(
        multiLineFile,
        [{ search: 'export const lineVar25 = 99999;', replace: 'export const lineVar25 = 0;' }],
        'src/big.ts',
      ),
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      assert.match(msg, /Nearest file context/);
      assert.match(msg, /25 \| export const lineVar25 = 25;/);
      return true;
    },
  );

  // 3. End-to-end BdiOrchestrator in-loop self-correction on ambiguous multi-match -> unique hunk -> SHA-256 parity
  const tmpDir = makeTempDir('kytin-v030-hunks-');
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    const initialContent = [
      'export function alpha() {',
      '  return 1;',
      '}',
      '',
      'export function beta() {',
      '  return 1;',
      '}',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(tmpDir, 'src', 'math.ts'), initialContent, 'utf8');

    const { runtime, capturedRequests } = makeMockRuntime((req, idx) => {
      if (idx === 0) {
        return {
          reasoning: 'Read target file first.',
          hypothesis: { claim: 'Read src/math.ts', rationale: 'Ground line contents.' },
          toolCall: { name: 'read_file', args: { path: 'src/math.ts' } },
        };
      }
      if (idx === 1) {
        // Ambiguous search (`return 1;` appears twice without replaceAll) -> triggers ToolArgumentError!
        return {
          reasoning: 'Try ambiguous hunk.',
          hypothesis: { claim: 'Update beta()', rationale: 'First surgical attempt.' },
          toolCall: {
            name: 'draft_patch',
            args: {
              path: 'src/math.ts',
              edits: [{ search: '  return 1;', replace: '  return 2;' }],
            },
          },
        };
      }
      // Step 2: Proposer sees rejectionFeedback naming lines 2, 6 and narrows context cleanly!
      assert.match(req.rejectionFeedback ?? '', /matched 2 locations/);
      return {
        reasoning: 'Disambiguate with beta() function header.',
        hypothesis: { claim: 'Update beta() uniquely', rationale: 'Disambiguated surgical hunk.' },
        toolCall: {
          name: 'draft_patch',
          args: {
            path: 'src/math.ts',
            edits: [
              {
                search: 'export function beta() {\n  return 1;\n}',
                replace: 'export function beta() {\n  return 2;\n}',
              },
            ],
          },
        },
      };
    });

    const nodeFs = new NodeKytinFs();
    const ledger = new BeliefLedger();
    const checkpoints = new KytinCheckpointService({ fs: nodeFs, ledger });
    const writeGate = new KytinWriteGateInterceptor({ fs: nodeFs, checkpointService: checkpoints });
    const orchestrator = new BdiOrchestrator({
      runtime,
      writeGate,
      fs: nodeFs,
      ledger,
      checkpointService: checkpoints,
      sessionStore: new KytinSessionStore({ fs: nodeFs }),
      workspaceId: 'ws_hunks',
      workspaceRootPath: tmpDir,
      initialAutonomyMode: 'auto_certified',
    });

    const snap = await orchestrator.startDesire({
      goal: 'Change beta() in src/math.ts to return 2',
      autonomyMode: 'auto_certified',
    });
    assert.equal(snap.status, 'completed');
    assert.equal(capturedRequests.length, 3);

    const expectedFinal = initialContent.replace(
      'export function beta() {\n  return 1;\n}',
      'export function beta() {\n  return 2;\n}',
    );
    assert.equal(fs.readFileSync(path.join(tmpDir, 'src', 'math.ts'), 'utf8'), expectedFinal);

    const expectedSha = await computeManifestSha256({
      version: 1,
      operations: [{ op: 'modify', path: 'src/math.ts', content: expectedFinal }],
    });
    assert.equal(snap.appliedReceipts[0]?.manifestSha256, expectedSha);
    orchestrator.dispose();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Milestone 2.2: ProposerRelay schema field ordering (reasoning before toolCall) & HTTP 400 structured-output fallbacks across Gemini, Claude (tool_use + thinking), and OpenAI/llama-server + PTSDAnchor hydration', async () => {
  // 1. Schema ordering & Gemini flat schema verification
  const stdSchema = buildProposerStepJsonSchema(['read_file', 'draft_patch'], 'standard');
  assert.deepEqual(Object.keys(stdSchema['properties'] as Record<string, unknown>), [
    'reasoning',
    'hypothesis',
    'toolCall',
  ]);
  assert.deepEqual(stdSchema['required'], ['reasoning', 'hypothesis', 'toolCall']);

  const geminiSchema = buildProposerStepJsonSchema(['read_file'], 'gemini');
  const geminiJson = JSON.stringify(geminiSchema);
  assert.equal(geminiJson.includes('oneOf'), false);
  assert.equal(geminiJson.includes('anyOf'), false);
  assert.equal(geminiJson.includes('additionalProperties'), false);

  const tmpDir = makeTempDir('kytin-v030-relay-');
  try {
    const vault = new KytinSecretVault({
      storagePath: path.join(tmpDir, 'vault.enc.json'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    });
    vault.setProviderKey('gemini', 'AIzaSyTestGeminiKey12345678901234567890');
    vault.setProviderKey('claude', 'sk-ant-TestClaudeKey12345678901234567890');

    const validStepPayload = {
      reasoning: 'Inspect workspace root before editing.',
      hypothesis: { claim: 'List root directory', rationale: 'Ground available files.' },
      toolCall: { name: 'list_dir', args: { path: '.' } },
    };

    const makeJsonResp = (status: number, obj: unknown): ProposerHttpResponse => ({
      ok: status >= 200 && status < 300,
      status,
      headers: { 'content-type': 'application/json' },
      text: async () => JSON.stringify(obj),
    });

    // 2. Gemini: sends `responseSchema` first -> retries without `responseSchema` on HTTP 400
    const geminiBodies: Array<Record<string, unknown>> = [];
    const geminiRelay = new ProposerRelay({
      secretVault: vault,
      fetchImpl: async (_url: string, init: ProposerFetchInit) => {
        const parsed = JSON.parse(String(init.body)) as Record<string, unknown>;
        geminiBodies.push(parsed);
        if (geminiBodies.length === 1) {
          return makeJsonResp(400, { error: 'Invalid responseSchema' });
        }
        return makeJsonResp(200, {
          candidates: [{ content: { parts: [{ text: JSON.stringify(validStepPayload) }] } }],
        });
      },
    });

    const geminiOut = await geminiRelay.proposeStep({
      desire: 'Check files',
      activePolicy: 'EPISTEMIC_PROBE',
      allowedTools: ['list_dir'],
      beliefSummary: [],
      recentObservations: [],
      falsifiedCoreHashes: [],
      provider: 'gemini',
    });
    assert.equal(geminiBodies.length, 2);
    assert.ok(
      (geminiBodies[0]!['generationConfig'] as Record<string, unknown>)['responseSchema'],
      'First Gemini request must include responseSchema',
    );
    assert.equal(
      (geminiBodies[1]!['generationConfig'] as Record<string, unknown>)['responseSchema'],
      undefined,
      'HTTP 400 fallback Gemini request must omit responseSchema',
    );
    assert.equal(geminiOut.toolCall.name, 'list_dir');
    assert.equal(geminiOut.reasoning, 'Inspect workspace root before editing.');

    // 3. Claude: sends forced `tool_choice: { type: "tool", name: "kytin_propose_step" }`,
    //    retries with `tool_choice: { type: "auto" }` on HTTP 400, and parses `tool_use.input`!
    const claudeBodies: Array<Record<string, unknown>> = [];
    const claudeRelay = new ProposerRelay({
      secretVault: vault,
      fetchImpl: async (_url: string, init: ProposerFetchInit) => {
        const parsed = JSON.parse(String(init.body)) as Record<string, unknown>;
        claudeBodies.push(parsed);
        const tc = parsed['tool_choice'] as Record<string, unknown> | undefined;
        if (tc?.['type'] === 'tool') {
          return makeJsonResp(400, { error: 'Thinking may not be enabled when tool_choice forces tool use' });
        }
        return makeJsonResp(200, {
          content: [
            { type: 'text', text: 'Let me think about the directory layout first.' },
            {
              type: 'tool_use',
              id: 'toolu_01',
              name: 'kytin_propose_step',
              input: validStepPayload,
            },
          ],
        });
      },
    });

    const claudeOut = await claudeRelay.proposeStep({
      desire: 'Check files',
      activePolicy: 'EPISTEMIC_PROBE',
      allowedTools: ['list_dir'],
      beliefSummary: [],
      recentObservations: [],
      falsifiedCoreHashes: [],
      provider: 'claude',
    });
    assert.equal(claudeBodies.length, 2);
    assert.deepEqual(claudeBodies[0]!['tool_choice'], {
      type: 'tool',
      name: 'kytin_propose_step',
    });
    assert.deepEqual(claudeBodies[1]!['tool_choice'], { type: 'auto' });
    assert.equal(claudeOut.toolCall.name, 'list_dir');

    // Extended thinking enabled upfront -> immediately uses `tool_choice: { type: "auto" }` in 1 request
    claudeBodies.length = 0;
    await claudeRelay.proposeStep({
      desire: 'Check files',
      activePolicy: 'EPISTEMIC_PROBE',
      allowedTools: ['list_dir'],
      beliefSummary: [],
      recentObservations: [],
      falsifiedCoreHashes: [],
      provider: 'claude',
      extendedThinking: true,
    });
    assert.equal(claudeBodies.length, 1);
    assert.deepEqual(claudeBodies[0]!['tool_choice'], { type: 'auto' });

    // 4. Local `llama_server` / `vllm`: sends `json_schema` first -> retries `json_object` on HTTP 400
    const llamaBodies: Array<Record<string, unknown>> = [];
    const llamaRelay = new ProposerRelay({
      secretVault: vault,
      fetchImpl: async (_url: string, init: ProposerFetchInit) => {
        const parsed = JSON.parse(String(init.body)) as Record<string, unknown>;
        llamaBodies.push(parsed);
        if (llamaBodies.length === 1) {
          return makeJsonResp(400, { error: 'json_schema unsupported' });
        }
        return makeJsonResp(200, {
          choices: [{ message: { content: JSON.stringify(validStepPayload) } }],
        });
      },
    });

    const llamaOut = await llamaRelay.proposeStep({
      desire: 'Check files',
      activePolicy: 'EPISTEMIC_PROBE',
      allowedTools: ['list_dir'],
      beliefSummary: [],
      recentObservations: [],
      falsifiedCoreHashes: [],
      provider: 'llama_server',
      ptsdAnchors: [
        {
          invariantId: 'no_eval',
          file: 'src/pay.ts',
          lesson: 'Never call eval() in src/pay.ts',
          streakCount: 2,
        },
      ],
    });
    assert.equal(llamaBodies.length, 2);
    assert.equal(
      (llamaBodies[0]!['response_format'] as Record<string, unknown>)['type'],
      'json_schema',
    );
    assert.equal(
      (llamaBodies[1]!['response_format'] as Record<string, unknown>)['type'],
      'json_object',
    );
    assert.match(JSON.stringify(llamaBodies[1]!['messages']), /ptsdAnchors/);
    assert.equal(llamaOut.toolCall.name, 'list_dir');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
