import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createInMemoryAcpRpcPair,
  KYTIN_ACP_PROTOCOL_VERSION,
  KytinAcpAgent,
} from '@kytin/acp-agent';
import { createBufferedCliIo, runKytinCli } from '@kytin/cli';
import {
  AirGapEgressBlockedError,
  assertOutboundUrlAllowed,
  computeManifestSha256,
  evaluateAgentPreToolUse,
  getSharedBeliefStatus,
  InMemoryMasterKeyStore,
  KytinSecretVault,
  KytinSidecarSupervisor,
  KytinWriteGateInterceptor,
  ProposerRelay,
  verifyReceiptLedger,
  WriteGateDiagnosticLockError,
  type ApproveJobResponse,
  type CertifierStreamEvent,
  type CertifyJobResponse,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type InvariantItem,
  type LockInvariantResponse,
  type PatchManifest,
  type ProposerStepRequest,
  type SleepRequest,
  type WriteGateReceipt,
} from '@kytin/core';
import {
  createInMemoryJsonRpcPair,
  KYTIN_MCP_DEFAULT_PROTOCOL_VERSION,
  KytinMcpServer,
  type McpToolCallResult,
} from '@kytin/mcp-server';
import {
  ALL_TRI_LOCK_ENGINE_STATES,
  buildKytinMcpStdioDescriptor,
  computeRadialJawOffsets,
  computeResinEditorDiagnostics,
  configureWorkspaceMcpJson,
  createInfoBubble,
  createTriLockIconSvg,
  createVsCodeLspDiagnosticBridge,
  formatKytinStatusBar,
  InMemoryExtensionSecretStorage,
  InMemoryGlobalState,
  KytinExtensionController,
  mapCoreEventsToTriLockState,
  mountOnboardingDom,
  mountReceiptInspectorDom,
  mountSettingsDom,
  mountSidebarDom,
  mountTriLockStage,
  registerNativeMcpProviderIfSupported,
  renderOnboardingWebviewHtml,
  renderReceiptInspectorWebviewHtml,
  renderSettingsWebviewHtml,
  renderSidebarWebviewHtml,
  resolveMcpElicitationApproval,
  SecretStorageMasterKeyStore,
  TRI_LOCK_JAW_PATH_D,
  TRI_LOCK_STAGE_CSS,
  VirtualDomDocument,
  type GetEditorDiagnosticsFn,
} from '../src/index.js';

const extRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(repoDir: string): void {
  fs.mkdirSync(repoDir, { recursive: true });
  execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'core.autocrlf', 'false'], { cwd: repoDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@kytinltd.com'], {
    cwd: repoDir,
    stdio: 'ignore',
  });
  execFileSync('git', ['config', 'user.name', 'Kytin Test'], { cwd: repoDir, stdio: 'ignore' });
}

function startMockCertifierHttp(): Promise<{
  readonly baseUrl: string;
  readonly sleepRequests: SleepRequest[];
  readonly close: () => Promise<void>;
}> {
  const invariants: Array<Record<string, unknown>> = [];
  const sleepRequests: SleepRequest[] = [];

  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const url = req.url ?? '/';
      const body =
        chunks.length > 0
          ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>)
          : {};

      if (req.method === 'GET' && url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'ok',
            version: '0.3.3',
            diana_os_core_online: true,
            diana_os_core_status: 'online',
            bwrap_available: false,
            sandbox_backend: 'subprocess_rlimit',
            supported_backends: ['llama_server'],
            capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
          }),
        );
        return;
      }

      if (req.method === 'POST' && url === '/v1/sleep') {
        sleepRequests.push(body as unknown as SleepRequest);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            state: 'CERTIFY_SLEEP',
            scope: 'workspace',
            workspace_id: body['workspace_id'] ?? null,
            wal_flushed: true,
            vram_unloaded: Boolean(body['unload_local_vram']),
            active_jobs_remaining: 0,
            vram_ratio: 0.0,
          }),
        );
        return;
      }

      const m = /^\/v1\/workspaces\/([^/]+)\/(.+)$/.exec(url);
      if (m) {
        const wsId = decodeURIComponent(m[1]!);
        const sub = m[2]!;

        if (req.method === 'GET' && sub === 'invariants') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              count: invariants.length,
              invariants,
            }),
          );
          return;
        }

        if (req.method === 'POST' && sub === 'invariants/lock') {
          const inv = {
            invariant_id: String(body['invariant_id'] ?? `inv_${invariants.length + 1}`),
            root_cause_id: 'rc_e2e',
            statement: String(body['rule'] ?? body['statement'] ?? ''),
            formal_repr: 'true',
            falsifiable: true,
            superseded_by: null,
            created_at: '2026-01-01T00:00:00Z',
          };
          invariants.push(inv);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              verified: true,
              committed: true,
              preview: {
                statement: inv.statement,
                declarations: [],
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
            }),
          );
          return;
        }

        if (req.method === 'POST' && sub === 'policy/evaluate') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              evaluated_at: '2026-01-01T00:00:00Z',
              recommended_policy: 'SANDBOX_COMMIT',
              cbf_admissible: true,
              viability: {
                v_score: 0.94,
                admissible: true,
                cbf_forward_invariant: true,
                margins: { vram_headroom_margin: 0.94 },
                vram_ratio: 0.06,
              },
              policy_ranking: [
                {
                  action: 'SANDBOX_COMMIT',
                  g_score: -1.8,
                  probability: 0.96,
                  cbf_admissible: true,
                },
              ],
              courage_pivot_triggered: false,
              trigger_reason: null,
            }),
          );
          return;
        }

        if (req.method === 'POST' && sub === 'jobs/certify') {
          res.writeHead(202, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              job_id: 'job_e2e_1',
              workspace_id: wsId,
              root_cause_id: 'rc_e2e',
              status: 'ready_for_approval',
              fsm_state: 'DREAM_REM',
              verdict: 'SAT',
              elimination_tension: 0.0,
              viability: {
                viability_v: 0.94,
                is_viable: true,
                bottleneck_margin: 'vram_headroom_margin',
                margins: { vram_headroom_margin: 0.94 },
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
                receipt_id: `rcpt_e2e_${Date.now()}`,
                frame_id: 'frame_e2e_1',
                root_cause_id: 'rc_e2e',
                solver_verdict: 'SAT',
                empirical_verified: true,
                residual_tension: 0.0,
                issued_at: '2026-01-01T00:00:00Z',
              },
              event_count: 1,
            }),
          );
          return;
        }

        if (req.method === 'GET' && sub.startsWith('jobs/job_e2e_1/stream')) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          res.write(
            `id: 1\nevent: receipt_ready\ndata: ${JSON.stringify({
              seq: 1,
              job_id: 'job_e2e_1',
              workspace_id: wsId,
              event_type: 'receipt_ready',
              fsm_state: 'DREAM_REM',
              verdict: 'SAT',
              receipt_ready: true,
              timestamp: '2026-01-01T00:00:00Z',
            })}\n\n`,
          );
          res.end();
          return;
        }

        if (req.method === 'POST' && sub === 'jobs/job_e2e_1/approve') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              job_id: 'job_e2e_1',
              workspace_id: wsId,
              status: 'approved',
              developer_id: 'kytin_e2e_gate',
              approved_at: '2026-01-01T00:00:00Z',
              receipt: {
                receipt_id: `rcpt_e2e_${Date.now()}`,
                frame_id: 'frame_e2e_1',
                root_cause_id: 'rc_e2e',
                solver_verdict: 'SAT',
                empirical_verified: true,
                residual_tension: 0.0,
                issued_at: '2026-01-01T00:00:00Z',
              },
              receipt_sha256: 'e'.repeat(64),
              committed_invariant: null,
              pr_badge_markdown: '![Kytin](https://kytinltd.com)',
            }),
          );
          return;
        }
      }

      res.writeHead(404);
      res.end();
    });
  });

  return new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      assert.ok(addr && typeof addr === 'object');
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        sleepRequests,
        close: () => new Promise<void>((r) => srv.close(() => r())),
      });
    });
  });
}

test('Fresh-Profile E2E 1 & 2: Auto-launch 4-step Onboarding -> encrypted BYOK (zero plaintext) + starter .resin + sample demo + team extensions.json -> subsequent boot skips onboarding & syncs Kytin Settings', async () => {
  const tmpDir = makeTempDir('kytin-fresh-profile-e2e-');
  const mockEngine = await startMockCertifierHttp();

  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    const configDir = path.join(tmpDir, 'config');
    initGitRepo(workspaceRoot);
    fs.mkdirSync(configDir, { recursive: true });

    // Pre-populate `.vscode/extensions.json` with an existing recommendation to verify non-destructive merge
    fs.mkdirSync(path.join(workspaceRoot, '.vscode'), { recursive: true });
    fs.writeFileSync(
      path.join(workspaceRoot, '.vscode', 'extensions.json'),
      JSON.stringify({ recommendations: ['esbenp.prettier-vscode'] }, null, 2),
      'utf8',
    );

    const configPath = path.join(configDir, 'config.json');
    const vaultPath = path.join(configDir, 'secrets.vault');
    const masterKeyPath = path.join(configDir, 'vault.key');
    const sharedMasterKeyStore = new InMemoryMasterKeyStore();
    const globalState = new InMemoryGlobalState();

    const controller = new KytinExtensionController({
      workspaceRoot,
      extensionPath: extRoot,
      globalState,
      configPath,
      vaultPath,
      masterKeyPath,
      masterKeyStore: sharedMasterKeyStore,
      engineBaseUrl: mockEngine.baseUrl,
    });

    // 1. Fresh install (`onboardingCompleted === false`) auto-launches Onboarding
    const firstBoot = controller.boot();
    assert.equal(firstBoot.autoLaunchedOnboarding, true);
    assert.equal(controller.isOnboardingOpen, true);

    // Verify strict CSP HTML shell and VirtualDom mounting for Onboarding
    const initialModel = controller.getOnboardingViewModel();
    const html = renderOnboardingWebviewHtml({
      cspSource: 'vscode-webview://test',
      clientScriptUri: 'vscode-webview://test/webview-client.js',
      initialModel,
    });
    assert.match(html, /Content-Security-Policy/);
    assert.match(html, /script-src 'nonce-[A-Za-z0-9_-]+'/);

    const vdoc = new VirtualDomDocument();
    const dispatchedActions: unknown[] = [];
    const mountedOnboarding = mountOnboardingDom(vdoc, vdoc.root, initialModel, (act) => {
      dispatchedActions.push(act);
    });
    assert.ok(vdoc.createElementCalls > 10);
    assert.ok(vdoc.createElementNSCalls >= 4, 'Must render unframed Tri-Lock SVG via createElementNS');

    // Step 1: Save approval style & terminal policy
    await controller.handleOnboardingAction({
      type: 'updateStep1',
      editApprovalMode: 'auto_certified',
      terminalApprovalPolicy: 'always_ask',
      strictAirGapMode: false,
    });

    // Step 2: Configure `.mcp.json` + save encrypted BYOK key
    await controller.handleOnboardingAction({ type: 'setStep', step: 2 });
    await controller.handleOnboardingAction({
      type: 'configureMcpGate',
      localLlamaUrl: 'http://127.0.0.1:8080',
    });
    const rawSecretKey = 'sk-gemini-fresh-profile-secret-8877665544332211';
    const step2Model = await controller.handleOnboardingAction({
      type: 'saveByokKey',
      provider: 'gemini',
      apiKey: rawSecretKey,
    });
    mountedOnboarding.update(step2Model);
    assert.equal(step2Model.configuredByokProviders.gemini, true);

    // Confirm `.mcp.json` uses top-level `"mcpServers"`
    const mcpJsonRaw = JSON.parse(
      fs.readFileSync(path.join(workspaceRoot, '.mcp.json'), 'utf8'),
    ) as { mcpServers?: Record<string, unknown> };
    assert.ok(mcpJsonRaw.mcpServers?.['kytin-harness']);

    // Confirm zero plaintext BYOK secret anywhere on disk
    const rawConfigText = fs.readFileSync(configPath, 'utf8');
    const rawVaultBytes = fs.readFileSync(vaultPath, 'utf8');
    assert.equal(rawConfigText.includes(rawSecretKey), false);
    assert.equal(rawVaultBytes.includes(rawSecretKey), false);
    assert.equal(controller.secretVault.resolveProviderKey('gemini'), rawSecretKey);

    // Step 3: Run engine quick check (`GET /health` + `POST /v1/workspaces/.../policy/evaluate`)
    await controller.handleOnboardingAction({ type: 'setStep', step: 3 });
    const step3Model = await controller.handleOnboardingAction({ type: 'runQuickCheck' });
    assert.equal(step3Model.quickCheckPassed, true);

    // Step 4: Create starter `.kytin/invariants.resin`, run 10-second sample violation demo, and recommend extension to team
    await controller.handleOnboardingAction({ type: 'setStep', step: 4 });
    const step4AfterRules = await controller.handleOnboardingAction({
      type: 'createStarterRules',
    });
    assert.equal(step4AfterRules.starterRulesCreated, true);
    assert.equal(
      fs.existsSync(path.join(workspaceRoot, '.kytin', 'invariants.resin')),
      true,
    );

    const step4AfterDemo = await controller.handleOnboardingAction({
      type: 'runSampleViolationDemo',
    });
    assert.equal(step4AfterDemo.demoPassed, true);

    await controller.handleOnboardingAction({
      type: 'completeOnboarding',
      recommendToTeammates: true,
    });
    assert.equal(controller.isOnboardingOpen, false);
    assert.equal(controller.routingStore.onboardingCompleted, true);
    assert.equal(globalState.get<boolean>('kytin.onboardingCompleted'), true);

    // Verify `.vscode/extensions.json` preserved existing entry and merged `"kytin.kytin-harness"`
    const extJson = JSON.parse(
      fs.readFileSync(path.join(workspaceRoot, '.vscode', 'extensions.json'), 'utf8'),
    ) as { recommendations: string[] };
    assert.deepEqual(extJson.recommendations, [
      'esbenp.prettier-vscode',
      'kytin.kytin-harness',
    ]);

    // 2. Subsequent boot skips onboarding cleanly and reflects exact saved state in `Kytin Settings`
    const secondController = new KytinExtensionController({
      workspaceRoot,
      extensionPath: extRoot,
      globalState,
      configPath,
      vaultPath,
      masterKeyPath,
      masterKeyStore: sharedMasterKeyStore,
      engineBaseUrl: mockEngine.baseUrl,
    });

    const secondBoot = secondController.boot();
    assert.equal(secondBoot.autoLaunchedOnboarding, false);
    assert.equal(secondController.isOnboardingOpen, false);

    const settingsModel = await secondController.getSettingsViewModel();
    assert.equal(settingsModel.defaultAutonomyMode, 'auto_certified');
    assert.equal(settingsModel.terminalApprovalPolicy, 'always_ask');
    assert.equal(settingsModel.byokConfigured.gemini, true);
    assert.equal(settingsModel.byokConfigured.claude, false);
    assert.equal(JSON.stringify(settingsModel).includes(rawSecretKey), false);

    // Mount unified Kytin Settings DOM and verify `(i)` info bubble popover interaction
    const settingsDoc = new VirtualDomDocument();
    mountSettingsDom(settingsDoc, settingsDoc.root, settingsModel, () => {});
    const infoButtons = settingsDoc.root.querySelectorAll?.('.kytin-info-btn') ?? [];
    assert.ok(
      infoButtons.length >= 12,
      `Expected an (i) info bubble next to every setting, found ${infoButtons.length}`,
    );
    const firstBubbleBtn = infoButtons[0]!;
    assert.equal(firstBubbleBtn.getAttribute('aria-expanded'), 'false');
    firstBubbleBtn.dispatchEvent?.('click');
    assert.equal(firstBubbleBtn.getAttribute('aria-expanded'), 'true');

    const settingsHtml = renderSettingsWebviewHtml({
      cspSource: 'vscode-webview://test',
      clientScriptUri: 'vscode-webview://test/webview-client.js',
      initialModel: settingsModel,
    });
    assert.match(settingsHtml, /Content-Security-Policy/);

    // Verify quiet Status Bar states (`Ready`, `Air-Gap`, `0% VRAM`)
    assert.match(
      formatKytinStatusBar({
        strictAirGapMode: false,
        vramSleeping: false,
        lockedRulesCount: 2,
        ledgerValid: true,
        ledgerVerifiedCount: 1,
      }).text,
      /Kytin • Ready/,
    );
    assert.match(
      formatKytinStatusBar({
        strictAirGapMode: true,
        vramSleeping: false,
        lockedRulesCount: 2,
        ledgerValid: true,
        ledgerVerifiedCount: 1,
      }).text,
      /Kytin • Air-Gap/,
    );
    assert.match(
      formatKytinStatusBar({
        strictAirGapMode: false,
        vramSleeping: true,
        lockedRulesCount: 2,
        ledgerValid: true,
        ledgerVerifiedCount: 1,
      }).text,
      /Kytin • 0% VRAM/,
    );
  } finally {
    await mockEngine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fresh-Profile E2E 3: Live Tri-Lock Aperture Stage (`triLockStage.ts`) — zero innerHTML, pure createElementNS SVG, prefers-reduced-motion, 1:1 mapping of all 8 engine states, and mini receipt chain navigation', () => {
  const triLockSrcPath = path.join(extRoot, 'src', 'views', 'triLockStage.ts');
  const triLockSource = fs.readFileSync(triLockSrcPath, 'utf8');
  assert.equal(/\binnerHTML\b/.test(triLockSource), false);
  assert.match(TRI_LOCK_STAGE_CSS, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  assert.equal(ALL_TRI_LOCK_ENGINE_STATES.length, 8);

  const vdoc = new VirtualDomDocument();
  const clickedReceipts: string[] = [];

  const initialStageModel = mapCoreEventsToTriLockState({
    lockedRulesCount: 3,
    recentReceipts: [
      { receiptId: 'rcpt_12', ledgerSequence: 12 },
      { receiptId: 'rcpt_13', ledgerSequence: 13 },
      { receiptId: 'rcpt_14', ledgerSequence: 14 },
    ],
  });
  assert.equal(initialStageModel.state, 'idle');

  const stage = mountTriLockStage(vdoc, vdoc.root, initialStageModel, {
    onSelectReceipt: (receiptId) => {
      clickedReceipts.push(receiptId);
    },
  });

  assert.ok(vdoc.createElementNSCalls >= 10, 'Tri-Lock stage must construct SVG strictly via createElementNS');
  const jawPaths = stage.element.querySelectorAll?.('path') ?? [];
  assert.equal(jawPaths.length, 3);
  for (const jawPath of jawPaths) {
    assert.equal(jawPath.namespaceURI, 'http://www.w3.org/2000/svg');
    assert.equal(jawPath.getAttribute('d'), TRI_LOCK_JAW_PATH_D);
  }

  // Exercise 1:1 mapping & live updates across all 8 real engine states
  const mappedVerifying = mapCoreEventsToTriLockState({
    latestSseEvent: { event_type: 'solver_verdict', fsm_state: 'ACCEPT_VERIFY', verdict: 'PENDING' },
    lockedRulesCount: 3,
  });
  assert.equal(mappedVerifying.state, 'verifying_rules');

  const mappedCheckingLsp = mapCoreEventsToTriLockState({
    checkingLsp: true,
    lockedRulesCount: 3,
  });
  assert.equal(mappedCheckingLsp.state, 'checking_lsp');

  const mappedAwaiting = mapCoreEventsToTriLockState({
    orchestrator: {
      status: 'awaiting_approval',
      pendingApproval: {} as never,
      pendingTier2Command: null,
      pendingPivot: null,
      lastError: null,
      appliedReceipts: [],
    },
    lockedRulesCount: 3,
  });
  assert.equal(mappedAwaiting.state, 'awaiting_approval');

  const mappedBlocked = mapCoreEventsToTriLockState({
    latestSseEvent: { event_type: 'anti_shortcut_violation', fsm_state: 'FRICTION_WHY', verdict: 'UNSAT' },
    lockedRulesCount: 3,
  });
  assert.equal(mappedBlocked.state, 'blocked');

  const mappedCertified = mapCoreEventsToTriLockState({
    orchestrator: {
      status: 'completed',
      pendingApproval: null,
      pendingTier2Command: null,
      pendingPivot: null,
      lastError: null,
      appliedReceipts: [{ receiptId: 'rcpt_15', ledgerSequence: 15 } as never],
    },
    lockedRulesCount: 3,
  });
  assert.equal(mappedCertified.state, 'certified');
  assert.deepEqual(computeRadialJawOffsets('certified'), {
    jaw1OffsetPx: 0,
    jaw2OffsetPx: 0,
    jaw3OffsetPx: 0,
    activeRailStep: 'disk',
  });

  const mappedSleep = mapCoreEventsToTriLockState({
    vramSleeping: true,
    lockedRulesCount: 3,
  });
  assert.equal(mappedSleep.state, 'vram_sleep');

  const mappedAirGap = mapCoreEventsToTriLockState({
    strictAirGapMode: true,
    lockedRulesCount: 3,
  });
  assert.equal(mappedAirGap.state, 'air_gap_locked');
  assert.equal(mappedAirGap.airGapOverlayActive, true);

  for (const state of ALL_TRI_LOCK_ENGINE_STATES) {
    stage.update({
      state,
      airGapOverlayActive: state === 'air_gap_locked',
      lockedRulesCount: 3,
      recentReceipts: [
        { receiptId: 'rcpt_12', ledgerSequence: 12 },
        { receiptId: 'rcpt_13', ledgerSequence: 13 },
        { receiptId: 'rcpt_14', ledgerSequence: 14 },
      ],
    });
    assert.equal(stage.element.getAttribute('data-engine-state'), state);
  }

  // Click mini receipt chain node `#13` -> must fire navigation callback to Diff & Receipt Inspector
  const chainNodes = stage.element.querySelectorAll?.('.kytin-chain-btn') ?? [];
  assert.equal(chainNodes.length, 3);
  chainNodes[1]!.dispatchEvent?.('click');
  assert.deepEqual(clickedReceipts, ['rcpt_13']);

  // Also verify Sidebar Webview mounts cleanly with Tri-Lock stage + 4 quick cards + CSP shell
  const sidebarDoc = new VirtualDomDocument();
  const sidebarActions: unknown[] = [];
  const sidebarModel = {
    lockedRulesCount: 3,
    activeCheckpointsCount: 1,
    ledgerVerifiedCount: 3,
    ledgerValid: true,
    vramFreePercent: 84,
    vramSleeping: false,
    showTechnicalTelemetry: false,
    technicalSummary: null,
    triLock: initialStageModel,
    pendingApproval: null,
  };
  mountSidebarDom(sidebarDoc, sidebarDoc.root, sidebarModel, (a) => sidebarActions.push(a));
  const sidebarReceiptNodes = sidebarDoc.root.querySelectorAll?.('.kytin-chain-btn') ?? [];
  sidebarReceiptNodes[2]!.dispatchEvent?.('click');
  assert.deepEqual(sidebarActions, [{ type: 'openReceiptInspector', receiptId: 'rcpt_14' }]);
  assert.match(
    renderSidebarWebviewHtml({
      cspSource: 'vscode-webview://test',
      clientScriptUri: 'vscode-webview://test/webview-client.js',
      initialModel: sidebarModel,
    }),
    /Content-Security-Policy/,
  );

  // Verify standalone helpers
  assert.equal(createTriLockIconSvg(vdoc, 24).tagName, 'svg');
  assert.equal(
    createInfoBubble(vdoc, { label: 'Rule', plainText: 'Plain text' }).tagName,
    'SPAN',
  );
});

test('Fresh-Profile E2E 4: `kytin ci-gate` exits 1 on a `.resin` `forbid_pattern` / `forbid_import` violation with exact file/line diagnostics and exits 0 once fixed', async () => {
  const tmpDir = makeTempDir('kytin-cigate-e2e-');
  const mockEngine = await startMockCertifierHttp();

  try {
    const repoDir = path.join(tmpDir, 'repo');
    initGitRepo(repoDir);

    fs.mkdirSync(path.join(repoDir, '.kytin'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });

    const resinContent = [
      'invariant no_child_process_or_eval {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Source modules must never import node:child_process or invoke eval()."',
      '  forbid_import: ["node:child_process"]',
      '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
      '}',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(repoDir, '.kytin', 'invariants.resin'), resinContent, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'src', 'handler.ts'),
      'export function runSafe(x: number): number {\n  return x * 2;\n}\n',
      'utf8',
    );

    execFileSync('git', ['add', '.'], { cwd: repoDir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'Initial clean main'], { cwd: repoDir, stdio: 'ignore' });

    // Create feature branch introducing a `.resin` violation on line 1 & line 4
    execFileSync('git', ['checkout', '-b', 'feat/bad-diff'], { cwd: repoDir, stdio: 'ignore' });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'handler.ts'),
      [
        "import { execSync } from 'node:child_process';",
        '',
        'export function runUnsafe(code: string): unknown {',
        '  return eval(code) ?? execSync;',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );
    execFileSync('git', ['add', 'src/handler.ts'], { cwd: repoDir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'Introduce violating diff'], {
      cwd: repoDir,
      stdio: 'ignore',
    });

    const badReportPath = path.join(tmpDir, 'bad-report.json');
    const badIo = createBufferedCliIo({ cwd: repoDir, homedir: tmpDir });
    const badExit = await runKytinCli(
      ['ci-gate', '--base-ref', 'main', '--json-out', badReportPath],
      badIo,
      { engineBaseUrl: mockEngine.baseUrl, masterKeyStore: new InMemoryMasterKeyStore() },
    );
    assert.equal(badExit, 1, 'ci-gate must exit 1 on .resin predicate violation');

    const badReport = JSON.parse(fs.readFileSync(badReportPath, 'utf8')) as {
      passed: boolean;
      hardPredicateViolations: ReadonlyArray<{
        invariantId: string;
        filePath: string;
        line: number;
      }>;
    };
    assert.equal(badReport.passed, false);
    assert.ok(badReport.hardPredicateViolations.length >= 2);
    assert.equal(badReport.hardPredicateViolations[0]!.invariantId, 'no_child_process_or_eval');
    assert.equal(badReport.hardPredicateViolations[0]!.filePath, 'src/handler.ts');
    assert.ok(badReport.hardPredicateViolations.some((v) => v.line === 1));
    assert.ok(badReport.hardPredicateViolations.some((v) => v.line === 4));

    // Fix the violation and confirm `kytin ci-gate` exits `0`
    fs.writeFileSync(
      path.join(repoDir, 'src', 'handler.ts'),
      'export function runSafe(x: number): number {\n  return x + 10;\n}\n',
      'utf8',
    );
    execFileSync('git', ['add', 'src/handler.ts'], { cwd: repoDir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'Fix violation'], { cwd: repoDir, stdio: 'ignore' });

    const goodReportPath = path.join(tmpDir, 'good-report.json');
    const goodIo = createBufferedCliIo({ cwd: repoDir, homedir: tmpDir });
    const goodExit = await runKytinCli(
      ['ci-gate', '--base-ref', 'main', '--json-out', goodReportPath],
      goodIo,
      { engineBaseUrl: mockEngine.baseUrl, masterKeyStore: new InMemoryMasterKeyStore() },
    );
    assert.equal(goodExit, 0, 'ci-gate must exit 0 once .resin violations are fixed');
    const goodReport = JSON.parse(fs.readFileSync(goodReportPath, 'utf8')) as { passed: boolean };
    assert.equal(goodReport.passed, true);
  } finally {
    await mockEngine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fresh-Profile E2E 5: MCP `kytin_certify_patch` -> `kytin_apply_certified_manifest` -> `kytin verify-ledger` (Ed25519 valid) & Receipt Inspector -> `kytin_rollback_checkpoint`, plus Native MCP Provider, `.resin` & LSP Bridges', async () => {
  const tmpDir = makeTempDir('kytin-mcp-inspector-e2e-');
  const mockEngine = await startMockCertifierHttp();
  let mcpServer: KytinMcpServer | null = null;

  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    const configDir = path.join(tmpDir, 'config');
    initGitRepo(workspaceRoot);
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.mkdirSync(configDir, { recursive: true });

    const ledgerFile = path.join(workspaceRoot, 'src', 'ledger.ts');
    const originalSource = 'export const balance = 100;\n';
    const certifiedSource = 'export const balance = 250;\n';
    fs.writeFileSync(ledgerFile, originalSource, 'utf8');

    const controller = new KytinExtensionController({
      workspaceRoot,
      extensionPath: extRoot,
      globalState: new InMemoryGlobalState(),
      configPath: path.join(configDir, 'config.json'),
      vaultPath: path.join(configDir, 'secrets.vault'),
      masterKeyPath: path.join(configDir, 'vault.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      engineBaseUrl: mockEngine.baseUrl,
    });

    // Verify Native MCP Server Definition Provider (supported + older-fork fallback + fail-closed elicitation)
    const descriptor = buildKytinMcpStdioDescriptor({
      extensionPath: extRoot,
      workspaceRoot,
    });
    assert.ok(descriptor.args.some((a) => a.endsWith('kytin-cli.mjs')));
    assert.ok(descriptor.args.includes('mcp'));

    const nativeReg = registerNativeMcpProviderIfSupported(
      {
        lm: {
          registerMcpServerDefinitionProvider: (id, provider) => {
            assert.equal(id, 'kytin.mcpProvider');
            const defs = provider.provideMcpServerDefinitions();
            assert.equal(defs.length, 1);
            return { dispose: () => {} };
          },
        },
      },
      { extensionPath: extRoot, workspaceRoot },
    );
    assert.equal(nativeReg.registeredNative, true);

    const fallbackReg = registerNativeMcpProviderIfSupported(
      {},
      { extensionPath: extRoot, workspaceRoot },
    );
    assert.equal(fallbackReg.registeredNative, false);
    const writtenFallback = configureWorkspaceMcpJson(workspaceRoot, extRoot);
    assert.ok(fs.existsSync(writtenFallback.filePath));

    assert.equal(resolveMcpElicitationApproval(null), false);
    assert.equal(resolveMcpElicitationApproval({ action: 'cancel' }), false);
    assert.equal(resolveMcpElicitationApproval({ action: 'decline' }), false);
    assert.equal(
      resolveMcpElicitationApproval({ action: 'accept', content: { approve: false } }),
      false,
    );
    assert.equal(
      resolveMcpElicitationApproval({ action: 'accept', content: { approve: true } }),
      true,
    );

    // Verify `.resin` 1-based -> 0-based VS Code line/column diagnostics & Live VS Code LSP Pre-Apply Lock
    const badResinDiags = computeResinEditorDiagnostics(
      'invariant broken {\n  scope: "src/**/*.ts"\n  forbid_pattern: "[unclosed"\n}\n',
    );
    assert.ok(badResinDiags.length >= 1);
    assert.equal(badResinDiags[0]!.startLine0, 2);

    const getEditorDiags: GetEditorDiagnosticsFn = () => [];
    const lspBridge = createVsCodeLspDiagnosticBridge({
      getDiagnostics: getEditorDiags,
      validateCandidateInEditor: () => [
        {
          filePath: 'src/ledger.ts',
          line: 1,
          column: 14,
          message: "Type 'string' is not assignable to type 'number'.",
          severity: 'error',
          source: 'ts',
          code: '2322',
        },
      ],
    });
    const lspGuardedGate = new KytinWriteGateInterceptor({
      preApplyDiagnosticChecker: lspBridge.preApplyChecker,
      baselineDiagnosticsProvider: lspBridge.baselineProvider,
      receiptSigner: controller.receiptSigner,
      requireExplicitRelease: false,
    });
    const lspBadManifest: PatchManifest = {
      version: 1,
      operations: [
        {
          op: 'modify',
          path: 'src/ledger.ts',
          content: 'export const balance: number = "oops";\n',
        },
      ],
    };
    const lspBadSha = await computeManifestSha256(lspBadManifest);
    await assert.rejects(
      () =>
        lspGuardedGate.applyCertifiedManifest(
          lspBadManifest,
          {
            receipt_id: 'rcpt_lsp_test',
            job_id: 'job_lsp',
            workspace_id: 'ws_e2e',
            frame_id: 'f1',
            root_cause_id: 'rc1',
            patch_sha256: lspBadSha,
            manifest_sha256: lspBadSha,
            solver_verdict: 'SAT',
            empirical_verified: true,
            residual_tension: 0.0,
            issued_at: '2026-01-01T00:00:00Z',
            viability: {
              viability_v: 0.9,
              is_viable: true,
              bottleneck_margin: 'm',
              margins: {},
              cbf_admissible: true,
              cbf_unsat_core: [],
            },
          },
          workspaceRoot,
        ),
      (err: unknown) => err instanceof WriteGateDiagnosticLockError,
    );
    assert.equal(fs.readFileSync(ledgerFile, 'utf8'), originalSource);

    // Now execute full MCP certify -> apply -> kytin verify-ledger -> Receipt Inspector -> rollback
    mcpServer = new KytinMcpServer({
      defaultWorkspaceRoot: workspaceRoot,
      routingStore: controller.routingStore,
      secretVault: controller.secretVault,
      engineBaseUrl: mockEngine.baseUrl,
    });

    const pair = createInMemoryJsonRpcPair({
      onRequest: async () => ({ action: 'accept', content: { approve: true } }),
    });
    mcpServer.attachToEndpoint(pair.attachServer);

    await pair.client.sendRequest('initialize', {
      protocolVersion: KYTIN_MCP_DEFAULT_PROTOCOL_VERSION,
      capabilities: { elicitation: {} },
      clientInfo: { name: 'vscode-e2e', version: '0.1.0' },
    });

    const manifest = {
      version: 1 as const,
      operations: [{ op: 'modify' as const, path: 'src/ledger.ts', content: certifiedSource }],
    };

    const certifyRes = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_certify_patch',
      arguments: {
        goal: 'Increase ledger balance safely',
        manifest,
      },
    });
    assert.notEqual(certifyRes.isError, true);
    const certifiedPayload = certifyRes.structuredContent as {
      verdict: string;
      manifest_sha256: string;
      certificationHandle: string;
    };
    assert.equal(certifiedPayload.verdict, 'SAT');
    assert.ok(certifiedPayload.certificationHandle);

    const applyRes = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_apply_certified_manifest',
      arguments: {
        manifest,
        manifestSha256: certifiedPayload.manifest_sha256,
        certificationHandle: certifiedPayload.certificationHandle,
      },
    });
    assert.notEqual(applyRes.isError, true);
    assert.equal(fs.readFileSync(ledgerFile, 'utf8'), certifiedSource);

    const appliedPayload = applyRes.structuredContent as {
      applied: boolean;
      receipt_id?: string;
      receiptId?: string;
    };
    assert.equal(appliedPayload.applied, true);
    const appliedReceiptId = appliedPayload.receiptId ?? appliedPayload.receipt_id;

    // Verify signed Ed25519 audit ledger via `kytin verify-ledger`
    const verifyIo = createBufferedCliIo({ cwd: workspaceRoot });
    const verifyExit = await runKytinCli(['verify-ledger', '--json'], verifyIo, {
      routingStore: controller.routingStore,
      secretVault: controller.secretVault,
    });
    assert.equal(verifyExit, 0);
    const ledgerVerification = verifyReceiptLedger(workspaceRoot);
    assert.equal(ledgerVerification.valid, true);
    assert.equal(ledgerVerification.verifiedCount, 1);

    // Inspect applied receipt in Diff & Receipt Inspector Webview
    const inspectorModel = await controller.getReceiptInspectorViewModel(appliedReceiptId);
    assert.ok(inspectorModel);
    assert.equal(inspectorModel.ed25519Valid, true);
    assert.equal(inspectorModel.hashChainValid, true);
    assert.equal(inspectorModel.canRollback, true);
    assert.equal(inspectorModel.diffPreviews.length, 1);

    const inspectorDoc = new VirtualDomDocument();
    mountReceiptInspectorDom(inspectorDoc, inspectorDoc.root, inspectorModel, () => {});
    assert.match(
      renderReceiptInspectorWebviewHtml({
        cspSource: 'vscode-webview://test',
        clientScriptUri: 'vscode-webview://test/webview-client.js',
        initialModel: inspectorModel,
      }),
      /Content-Security-Policy/,
    );

    // Rollback checkpoint via MCP `kytin_rollback_checkpoint`
    const rollbackRes = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rollback_checkpoint',
      arguments: {},
    });
    assert.notEqual(rollbackRes.isError, true);
    assert.equal(fs.readFileSync(ledgerFile, 'utf8'), originalSource);

    const postRollbackLedger = verifyReceiptLedger(workspaceRoot);
    assert.equal(postRollbackLedger.valid, true);
    assert.equal(postRollbackLedger.revokedReceiptIds.length, 1);
  } finally {
    await mcpServer?.close();
    await mockEngine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fresh-Profile E2E 6 & 7: ACP v1 (`initialize` -> `session/new` -> `session/prompt` -> `session/close` 0% VRAM sleep) AND Strict Air-Gap Mode blocking public egress while local `llama_server` passes', async () => {
  const tmpDir = makeTempDir('kytin-acp-airgap-e2e-');
  const mockEngine = await startMockCertifierHttp();
  let acpAgent: KytinAcpAgent | null = null;

  // Spin up a mock local `llama-server` on 127.0.0.1 to prove local LLM + verification works under Strict Air-Gap Mode
  const mockLlama = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        choices: [
          {
            message: {
              content: 'Local air-gapped llama-server response verified.',
            },
          },
        ],
      }),
    );
  });
  const llamaUrl = await new Promise<string>((resolve) => {
    mockLlama.listen(0, '127.0.0.1', () => {
      const addr = mockLlama.address();
      assert.ok(addr && typeof addr === 'object');
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });

  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    const configDir = path.join(tmpDir, 'config');
    initGitRepo(workspaceRoot);
    fs.mkdirSync(configDir, { recursive: true });

    const sleepCalls: SleepRequest[] = [];
    const mockRuntime: IKytinBdiRuntime = {
      health: async () => ({
        status: 'ok',
        version: '0.3.2',
        diana_os_core_online: true,
        diana_os_core_status: 'online',
        bwrap_available: false,
        sandbox_backend: 'subprocess_rlimit',
        supported_backends: ['mock', 'llama_server'],
        capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
      }),
      listInvariants: async (wsId) => ({ workspace_id: wsId, count: 0, invariants: [] }),
      lockInvariant: async (wsId) => ({
        workspace_id: wsId,
        verified: true,
        committed: true,
        preview: {
          statement: 'true',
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
      evaluatePolicy: async (wsId) => ({
        workspace_id: wsId,
        evaluated_at: '2026-01-01T00:00:00Z',
        recommended_policy: 'SANDBOX_COMMIT',
        cbf_admissible: true,
        viability: {
          v_score: 0.95,
          admissible: true,
          cbf_forward_invariant: true,
          margins: { vram_headroom_margin: 0.95 },
          vram_ratio: 0.05,
        },
        policy_ranking: [
          { action: 'SANDBOX_COMMIT', g_score: -1.5, probability: 0.95, cbf_admissible: true },
        ],
        courage_pivot_triggered: false,
        trigger_reason: null,
      }),
      proposeAgentStep: async () => ({
        hypothesis: { claim: 'Read status', rationale: 'Inspect' },
        toolCall: { name: 'list_dir', args: { path: '.' } },
      }),
      executeGuardedCommand: async (req) => ({
        tier: 'tier1_autonomous',
        command: req.command,
        exitCode: 0,
        stdout: '',
        stderr: '',
        timedOut: false,
        truncated: false,
        durationMs: 1,
      }),
      startCertifyJob: async () => {
        throw new Error('Not invoked in ask mode');
      },
      streamJobEvents: async function* (): AsyncIterable<CertifierStreamEvent> {
        // Not invoked in ask mode
      },
      submitProbeAnswer: async () => {
        throw new Error('Not invoked in ask mode');
      },
      approveJob: async () => {
        throw new Error('Not invoked in ask mode');
      },
      cancelJob: async (wsId, jobId) => ({
        job_id: jobId,
        workspace_id: wsId,
        cancelled: true,
        previous_state: 'ACCEPT_VERIFY',
        terminal_state: 'CERTIFY_SLEEP',
        sandbox_terminated: true,
        receipt_revoked: false,
      }),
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
        const markdown = 'Repository protection summary verified.';
        opts?.onDelta?.({
          streamId: 'acp-ask-1',
          mode: req.mode,
          probeRoundIndex: 0,
          deltaText: markdown,
          accumulatedChars: markdown.length,
          done: true,
        });
        return { markdown };
      },
    };

    // 6. ACP v1 `initialize` -> `session/new` -> `session/prompt` -> `session/close` (0% VRAM sleep)
    acpAgent = new KytinAcpAgent({
      defaultWorkspaceRoot: workspaceRoot,
      configPath: path.join(configDir, 'acp-config.json'),
      vaultPath: path.join(configDir, 'acp-secrets.vault'),
      masterKeyPath: path.join(configDir, 'acp-vault.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      engineBaseUrl: mockEngine.baseUrl,
      bdiRuntime: mockRuntime,
    });
    const pair = createInMemoryAcpRpcPair({
      onNotification: () => {},
      onRequest: async () => ({ outcome: { outcome: 'cancelled' } }),
    });
    acpAgent.attachToEndpoint(pair.attachAgent);

    const initResp = await pair.client.sendRequest<{ protocolVersion: number }>('initialize', {
      protocolVersion: KYTIN_ACP_PROTOCOL_VERSION,
      clientCapabilities: {},
      clientInfo: { name: 'zed-e2e', version: '0.1.0' },
    });
    assert.equal(initResp.protocolVersion, KYTIN_ACP_PROTOCOL_VERSION);

    const newSess = await pair.client.sendRequest<{ sessionId: string }>('session/new', {
      cwd: workspaceRoot,
      mcpServers: [],
    });
    assert.ok(newSess.sessionId);

    await pair.client.sendRequest('session/set_config_option', {
      sessionId: newSess.sessionId,
      configId: 'mode',
      value: 'ask',
    });

    const promptResp = await pair.client.sendRequest<{ stopReason: string }>('session/prompt', {
      sessionId: newSess.sessionId,
      prompt: [{ type: 'text', text: 'Summarize repository protection status.' }],
    });
    assert.equal(promptResp.stopReason, 'end_turn');

    const closeResp = await pair.client.sendRequest<{ closed: boolean; vramUnloaded: boolean }>(
      'session/close',
      {
        sessionId: newSess.sessionId,
      },
    );
    assert.equal(closeResp.closed, true);
    assert.equal(closeResp.vramUnloaded, true);
    assert.equal(sleepCalls.length, 1);
    assert.equal(sleepCalls[0]!.unload_local_vram, true);

    // 7. Strict Air-Gap Mode blocks public egress while local `llama_server` and local verification keep passing
    const controller = new KytinExtensionController({
      workspaceRoot,
      extensionPath: extRoot,
      globalState: new InMemoryGlobalState(),
      configPath: path.join(configDir, 'config.json'),
      vaultPath: path.join(configDir, 'secrets.vault'),
      masterKeyPath: path.join(configDir, 'vault.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      engineBaseUrl: mockEngine.baseUrl,
    });
    controller.secretVault.setProviderKey('gemini', 'sk-airgap-cloud-key-123456');
    await controller.handleSettingsAction({
      type: 'patchConfig',
      patch: { strictAirGapMode: true },
    });

    const airGapCfg = controller.routingStore.getConfig();
    assert.equal(airGapCfg.strictAirGapMode, true);

    // Public internet URL must throw AirGapEgressBlockedError immediately
    assert.throws(
      () =>
        assertOutboundUrlAllowed(
          'https://generativelanguage.googleapis.com/v1beta/models',
          airGapCfg,
        ),
      (err: unknown) => err instanceof AirGapEgressBlockedError,
    );

    const relay = new ProposerRelay({
      secretVault: controller.secretVault,
      defaultLlamaServerUrl: llamaUrl,
      getAirGapConfig: () => controller.routingStore.getConfig(),
    });

    await assert.rejects(
      () =>
        relay.streamChatTurn({
          provider: 'gemini',
          modelId: 'gemini-2.5-pro',
          mode: 'ask',
          prompt: 'Attempt cloud call while air-gapped',
        }),
      (err: unknown) => err instanceof AirGapEgressBlockedError,
    );

    // Local loopback `llama_server` AND local `kytin-certifier` engine check continue passing under Strict Air-Gap Mode
    const localChat = await relay.streamChatTurn({
      provider: 'llama_server',
      providerBaseUrl: llamaUrl,
      modelId: 'qwen2.5-coder-7b',
      mode: 'ask',
      prompt: 'Run local air-gapped reasoning',
      allowReadOnlyProbes: false,
    });
    assert.match(localChat.markdown, /Local air-gapped llama-server response verified/);

    const airGapQuickCheck = await controller.handleOnboardingAction({ type: 'runQuickCheck' });
    assert.equal(airGapQuickCheck.quickCheckPassed, true);
  } finally {
    await acpAgent?.close();
    await new Promise<void>((r) => mockLlama.close(() => r()));
    await mockEngine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test(
  'Opt-in Live Sidecar Extension E2E (`KYTIN_LIVE_SIDECAR=1`): Onboarding Quick Check + 0% VRAM Sleep against live ../kytin-certifier',
  { skip: process.env['KYTIN_LIVE_SIDECAR'] !== '1' },
  async () => {
    const tmpDir = makeTempDir('kytin-ext-live-sidecar-');
    const sidecarDataDir = path.join(tmpDir, 'sidecar-data');
    fs.mkdirSync(sidecarDataDir, { recursive: true });
    const supervisor = new KytinSidecarSupervisor({
      host: '127.0.0.1',
      port: 0,
      skipInitialSleep: true,
      dataRoot: sidecarDataDir,
      discoveryHooks: {
        homedir: tmpDir,
        env: { ...process.env, KYTIN_HOME: path.join(tmpDir, '.kytin') },
      },
    });

    try {
      await supervisor.start();
      const baseUrl = supervisor.endpoint;
      assert.ok(baseUrl);

      const workspaceRoot = path.join(tmpDir, 'repo');
      const configDir = path.join(tmpDir, 'config');
      initGitRepo(workspaceRoot);
      fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
      fs.mkdirSync(configDir, { recursive: true });
      fs.writeFileSync(path.join(workspaceRoot, 'src', 'app.ts'), 'export const v = 1;\n', 'utf8');

      const controller = new KytinExtensionController({
        workspaceRoot,
        extensionPath: extRoot,
        globalState: new InMemoryGlobalState(),
        configPath: path.join(configDir, 'config.json'),
        vaultPath: path.join(configDir, 'secrets.vault'),
        masterKeyPath: path.join(configDir, 'vault.key'),
        masterKeyStore: new InMemoryMasterKeyStore(),
        engineBaseUrl: baseUrl,
      });

      const qc = await controller.handleOnboardingAction({ type: 'runQuickCheck' });
      assert.equal(qc.quickCheckPassed, true);

      await controller.freeGpuMemory();
      const freeGpuModel = await controller.getSidebarViewModel();
      assert.equal(freeGpuModel.vramSleeping, true);
      assert.equal(freeGpuModel.triLock.state, 'vram_sleep');
    } finally {
      await supervisor.shutdown();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);

test('Compiled CommonJS dist/extension.cjs activates cleanly in VS Code / Antigravity Extension Host and resolves kytin.sidebarView HTML', async () => {
  const { createRequire, Module } = await import('node:module');
  const tmpDir = makeTempDir('kytin-cjs-host-');
  const workspaceRoot = path.join(tmpDir, 'workspace');
  const kytinHome = path.join(tmpDir, 'kytin-home');
  fs.mkdirSync(workspaceRoot, { recursive: true });
  fs.mkdirSync(kytinHome, { recursive: true });

  const prevKytinHome = process.env['KYTIN_HOME'];
  process.env['KYTIN_HOME'] = kytinHome;

  const registeredViews = new Map<
    string,
    { resolveWebviewView(view: unknown): Promise<void> | void }
  >();
  const registeredCommands = new Map<string, (...args: unknown[]) => unknown>();
  const createdPanels: Array<{ viewType: string; title: string; html: string }> = [];
  let statusBarText = '';

  const mockVscode = {
    StatusBarAlignment: { Left: 1, Right: 2 },
    ViewColumn: { One: 1, Active: -1 },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    Uri: {
      file: (fsPath: string) => ({
        fsPath,
        toString: () => `file://${fsPath}`,
      }),
    },
    Range: class {
      public constructor(
        public readonly startLine: number,
        public readonly startChar: number,
        public readonly endLine: number,
        public readonly endChar: number,
      ) {}
    },
    Diagnostic: class {
      public code?: string;
      public source?: string;
      public constructor(
        public readonly range: unknown,
        public readonly message: string,
        public readonly severity: number,
      ) {}
    },
    env: {
      clipboard: {
        writeText: async () => {},
      },
    },
    lm: {
      // Simulate an IDE fork where proposed MCP provider API throws at runtime
      registerMcpServerDefinitionProvider: () => {
        throw new Error('Proposed API not enabled in this fork');
      },
    },
    languages: {
      createDiagnosticCollection: () => ({
        set: () => {},
        delete: () => {},
        dispose: () => {},
      }),
    },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: workspaceRoot } }],
      textDocuments: [],
      onDidOpenTextDocument: () => ({ dispose: () => {} }),
      onDidChangeTextDocument: () => ({ dispose: () => {} }),
      onDidCloseTextDocument: () => ({ dispose: () => {} }),
      openTextDocument: async (uri: { fsPath: string }) => ({ uri }),
    },
    window: {
      createStatusBarItem: () => ({
        get text() {
          return statusBarText;
        },
        set text(v: string) {
          statusBarText = v;
        },
        tooltip: undefined as unknown,
        command: undefined as unknown,
        show: () => {},
        hide: () => {},
        dispose: () => {},
      }),
      registerWebviewViewProvider: (
        viewId: string,
        provider: { resolveWebviewView(view: unknown): Promise<void> | void },
      ) => {
        registeredViews.set(viewId, provider);
        return { dispose: () => {} };
      },
      createWebviewPanel: (viewType: string, title: string) => {
        const panelRecord = { viewType, title, html: '' };
        createdPanels.push(panelRecord);
        return {
          webview: {
            cspSource: 'https://file+.vscode-resource.vscode-cdn.net',
            asWebviewUri: (u: { fsPath: string }) => ({
              toString: () => `https://file+.vscode-resource.vscode-cdn.net${u.fsPath}`,
            }),
            get html() {
              return panelRecord.html;
            },
            set html(val: string) {
              panelRecord.html = val;
            },
            onDidReceiveMessage: () => ({ dispose: () => {} }),
            postMessage: async () => true,
          },
          reveal: () => {},
          onDidDispose: () => ({ dispose: () => {} }),
          dispose: () => {},
        };
      },
      showOpenDialog: async () => undefined,
      showTextDocument: async () => {},
      showInformationMessage: async () => undefined,
      showWarningMessage: async () => undefined,
    },
    commands: {
      registerCommand: (id: string, handler: (...args: unknown[]) => unknown) => {
        registeredCommands.set(id, handler);
        return { dispose: () => {} };
      },
      executeCommand: async (id: string, ...args: unknown[]) => {
        const fn = registeredCommands.get(id);
        return fn ? await fn(...args) : undefined;
      },
    },
  };

  const modInternal = Module as unknown as {
    _load: (request: string, parent: unknown, isMain: boolean) => unknown;
  };
  const origLoad = modInternal._load;
  modInternal._load = (request: string, parent: unknown, isMain: boolean): unknown => {
    if (request === 'vscode') {
      return mockVscode;
    }
    return origLoad.call(Module, request, parent, isMain);
  };

  try {
    const cjsBundlePath = path.join(extRoot, 'dist', 'extension.cjs');
    const req = createRequire(import.meta.url);
    delete req.cache[req.resolve(cjsBundlePath)];
    const cjsExports = req(cjsBundlePath) as {
      activate: (ctx: unknown) => Promise<void>;
      deactivate: () => void;
    };

    const subscriptions: Array<{ dispose(): void }> = [];
    await cjsExports.activate({
      extensionPath: extRoot,
      globalState: new InMemoryGlobalState(),
      secrets: new InMemoryExtensionSecretStorage(),
      subscriptions,
    });

    assert.ok(registeredViews.has('kytin.sidebarView'), 'kytin.sidebarView must be registered');
    assert.equal(registeredCommands.size, 13, 'All 13 kytin.* commands must be registered');
    assert.ok(
      registeredCommands.has('kytin.autoFixLastViolation'),
      'kytin.autoFixLastViolation must be registered',
    );
    assert.match(statusBarText, /Kytin • Ready/);
    assert.equal(createdPanels.length, 1, 'First-install Onboarding Wizard must auto-launch');
    assert.match(createdPanels[0]!.html, /Welcome to Kytin/);

    // Execute `kytin.installAgentHooks` command in mock host and confirm local hook files exist
    await mockVscode.commands.executeCommand('kytin.installAgentHooks');
    assert.equal(
      fs.existsSync(path.join(workspaceRoot, '.agents', 'hooks.json')),
      true,
      'kytin.installAgentHooks must write .agents/hooks.json',
    );

    let sidebarHtml = '';
    const sidebarProvider = registeredViews.get('kytin.sidebarView')!;
    await sidebarProvider.resolveWebviewView({
      webview: {
        options: {},
        cspSource: 'https://file+.vscode-resource.vscode-cdn.net',
        asWebviewUri: (u: { fsPath: string }) => ({
          toString: () => `https://file+.vscode-resource.vscode-cdn.net${u.fsPath}`,
        }),
        get html() {
          return sidebarHtml;
        },
        set html(val: string) {
          sidebarHtml = val;
        },
        onDidReceiveMessage: () => ({ dispose: () => {} }),
        postMessage: async () => true,
      },
    });

    assert.match(sidebarHtml, /Kytin Protection/);
    assert.match(sidebarHtml, /webview-client\.js/);
    assert.match(
      sidebarHtml,
      /script-src 'nonce-[A-Za-z0-9_-]+' https:\/\/file\+\.vscode-resource\.vscode-cdn\.net/,
    );

    cjsExports.deactivate();
  } finally {
    modInternal._load = origLoad;
    if (prevKytinHome === undefined) {
      delete process.env['KYTIN_HOME'];
    } else {
      process.env['KYTIN_HOME'] = prevKytinHome;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v0.3.0 Sidebar COURAGE PIVOT Card: unconfigured provider hint -> 1-Click Auto-Fix with Kytin BDI -> Clear Pivot', async () => {
  const tmpDir = makeTempDir('kytin-v030-sidebar-pivot-');
  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    const configDir = path.join(tmpDir, 'config');
    initGitRepo(workspaceRoot);
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.mkdirSync(path.join(workspaceRoot, '.kytin'), { recursive: true });
    fs.mkdirSync(configDir, { recursive: true });

    const violatingCode = 'export function unsafeRun(code: string): unknown {\n  return eval(code);\n}\n';
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'worker.ts'), violatingCode, 'utf8');
    fs.writeFileSync(
      path.join(workspaceRoot, '.kytin', 'invariants.resin'),
      [
        'invariant no_eval_in_worker {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never call eval() inside src/"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    // 1. Trigger 3 consecutive blocked agent PreToolUse edits to escalate into a 3-strike COURAGE_PIVOT
    for (let i = 0; i < 3; i += 1) {
      const hookRes = evaluateAgentPreToolUse(
        {
          cwd: workspaceRoot,
          tool_name: 'Write',
          tool_input: {
            file_path: 'src/worker.ts',
            content: violatingCode,
          },
        },
        { agent: 'claude' },
      );
      assert.equal(hookRes.exitCode, 0);
      assert.equal(hookRes.decision, 'deny');
    }

    const beliefBefore = getSharedBeliefStatus(workspaceRoot);
    assert.equal(beliefBefore.pivotActive, true);
    assert.equal(beliefBefore.maxStreakCount, 3);

    // 2. Controller WITHOUT a configured local/BYOK proposer -> renders COURAGE PIVOT card + setup hint
    const unconfiguredController = new KytinExtensionController({
      workspaceRoot,
      extensionPath: extRoot,
      globalState: new InMemoryGlobalState(),
      configPath: path.join(configDir, 'config.json'),
      vaultPath: path.join(configDir, 'secrets.vault'),
      masterKeyPath: path.join(configDir, 'vault.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    assert.equal(unconfiguredController.isProposerConfigured(), false);

    const unconfModel = await unconfiguredController.getSidebarViewModel();
    assert.equal(unconfModel.proposerConfigured, false);
    assert.ok(unconfModel.lastBlockedViolation);
    assert.equal(unconfModel.lastBlockedViolation?.streakCount, 3);
    assert.equal(unconfModel.lastBlockedViolation?.pivotTriggered, true);

    const unconfDoc = new VirtualDomDocument();
    const unconfActions: unknown[] = [];
    mountSidebarDom(unconfDoc, unconfDoc.root, unconfModel, (a) => unconfActions.push(a));

    const pivotCard = unconfDoc.root.querySelector?.('[data-courage-pivot="true"]');
    assert.ok(pivotCard, 'Sidebar must render [data-courage-pivot="true"] card');
    assert.equal(pivotCard?.getAttribute('data-streak-count'), '3');

    const pivotTitle = unconfDoc.root.querySelector?.('.kytin-pivot-title');
    assert.match(pivotTitle?.textContent ?? '', /COURAGE PIVOT • 3× Blocked \[no_eval_in_worker\]/);

    const setupHint = unconfDoc.root.querySelector?.('[data-autofix-setup-hint="true"]');
    assert.ok(setupHint, 'Unconfigured Auto-Fix must render clear setup hint');
    assert.match(
      setupHint?.textContent ?? '',
      /Connect a local model or BYOK key in Settings to enable Auto-Fix/,
    );

    const unconfAutoFixBtn = unconfDoc.root.querySelector?.('[data-action="autoFixSetupRequired"]');
    assert.ok(unconfAutoFixBtn, 'Unconfigured Auto-Fix button must carry data-action="autoFixSetupRequired"');
    unconfAutoFixBtn?.dispatchEvent?.('click');
    assert.deepEqual(unconfActions, [{ type: 'openSettings' }]);

    // 3. Controller WITH configured BDI runtime -> active Auto-Fix button repairs violation, checkpoints, & signs Ed25519 receipt
    let stepSeq = 0;
    const mockAutoFixRuntime: IKytinBdiRuntime = {
      async health() {
        return {
          status: 'ok',
          version: '0.3.2',
          diana_os_core_online: true,
          diana_os_core_status: 'online',
          bwrap_available: false,
          sandbox_backend: 'subprocess_rlimit',
          supported_backends: ['mock'],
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
          receipt_id: 'rcpt_sidebar_autofix_001',
          frame_id: 'frame_ext_fix_1',
          root_cause_id: 'no_eval_in_worker',
          job_id: 'job_ext_fix_1',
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
          job_id: 'job_ext_fix_1',
          workspace_id: wsId,
          root_cause_id: 'no_eval_in_worker',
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
          receipt_id: 'rcpt_sidebar_autofix_001',
          frame_id: 'frame_ext_fix_1',
          root_cause_id: 'no_eval_in_worker',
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
          developer_id: 'kytin_sidebar_autofix',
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
        if (stepSeq === 1 && !req.allowedTools.includes('draft_patch')) {
          return {
            reasoning: 'Inspect src/worker.ts before patching.',
            hypothesis: { claim: 'Read src/worker.ts', rationale: 'Locate eval call.' },
            toolCall: { name: 'read_file', args: { path: 'src/worker.ts' } },
          };
        }
        return {
          reasoning: 'Replace eval(code) with JSON.parse(code) via surgical search/replace hunk.',
          hypothesis: {
            claim: 'Replace eval with JSON.parse',
            rationale: 'Satisfy no_eval_in_worker rule cleanly.',
          },
          toolCall: {
            name: 'draft_patch',
            args: {
              operations: [
                {
                  op: 'modify',
                  path: 'src/worker.ts',
                  edits: [
                    {
                      search: '  return eval(code);',
                      replace: '  return JSON.parse(code);',
                    },
                  ],
                },
              ],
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

    const configuredController = new KytinExtensionController({
      workspaceRoot,
      extensionPath: extRoot,
      globalState: new InMemoryGlobalState(),
      configPath: path.join(configDir, 'config.json'),
      vaultPath: path.join(configDir, 'secrets.vault'),
      masterKeyPath: path.join(configDir, 'vault.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      bdiRuntime: mockAutoFixRuntime,
    });
    assert.equal(configuredController.isProposerConfigured(), true);

    const confModel = await configuredController.getSidebarViewModel();
    assert.equal(confModel.proposerConfigured, true);

    const confDoc = new VirtualDomDocument();
    const confActions: unknown[] = [];
    mountSidebarDom(confDoc, confDoc.root, confModel, (a) => confActions.push(a));
    assert.equal(
      confDoc.root.querySelector?.('[data-autofix-setup-hint="true"]'),
      null,
      'Setup hint must not render when proposer is configured',
    );
    const activeAutoFixBtn = confDoc.root.querySelector?.('[data-action="autoFixViolation"]');
    assert.ok(activeAutoFixBtn, 'Active Auto-Fix button must render when proposer is configured');
    activeAutoFixBtn?.dispatchEvent?.('click');
    assert.equal(confActions.length, 1);
    assert.equal((confActions[0] as { type: string }).type, 'autoFixViolation');

    const fixResult = await configuredController.autoFixBlockedViolation({
      file: 'src/worker.ts',
      invariantId: 'no_eval_in_worker',
      line: 2,
    });
    assert.equal(fixResult.fixed, true);
    assert.ok(fixResult.preFixCheckpointId, 'Auto-Fix must capture pre-fix dirty-tree checkpoint');
    assert.equal(fixResult.receiptId, 'rcpt_sidebar_autofix_001');
    assert.match(fs.readFileSync(path.join(workspaceRoot, 'src', 'worker.ts'), 'utf8'), /JSON\.parse\(code\)/);
    assert.equal(verifyReceiptLedger(workspaceRoot).valid, true);

    const postFixModel = await configuredController.getSidebarViewModel();
    assert.equal(postFixModel.triLock.state, 'certified');
    assert.equal(getSharedBeliefStatus(workspaceRoot).activeStreaks.length, 0);

    // 4. Verify Clear Pivot resets active streaks cleanly
    for (let i = 0; i < 2; i += 1) {
      evaluateAgentPreToolUse(
        {
          cwd: workspaceRoot,
          tool_name: 'Write',
          tool_input: { file_path: 'src/worker.ts', content: violatingCode },
        },
        { agent: 'claude' },
      );
    }
    assert.equal(getSharedBeliefStatus(workspaceRoot).pivotActive, true);
    const cleared = configuredController.clearViolationPivot('src/worker.ts');
    assert.equal(cleared.clearedCount, 1);
    assert.equal(getSharedBeliefStatus(workspaceRoot).pivotActive, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P0-B VS Code SecretStorageMasterKeyStore: generates master key with zero keyfile on disk and migrates + unlinks legacy vault.master.key after verified decryption', async () => {
  const tmpDir = makeTempDir('kytin-secret-storage-keystore-');
  try {
    // 1. Fresh initialization stores 64-hex master key in ExtensionContext.secrets with zero disk keyfile
    const freshSecrets = new InMemoryExtensionSecretStorage();
    const freshVaultPath = path.join(tmpDir, 'fresh', 'vault.enc.json');
    const freshLegacyKeyPath = path.join(tmpDir, 'fresh', 'vault.master.key');
    const freshStore = await SecretStorageMasterKeyStore.initialize(freshSecrets, {
      legacyMasterKeyPath: freshLegacyKeyPath,
      vaultStoragePath: freshVaultPath,
    });
    assert.equal(freshStore.migratedLegacyKeyfile, false);
    assert.match(freshStore.getMasterKeyHex() ?? '', /^[0-9a-f]{64}$/);
    assert.equal(fs.existsSync(freshLegacyKeyPath), false);

    // 2. Legacy `~/.kytin/vault.master.key` + existing encrypted `vault.enc.json`:
    //    migrates into ExtensionContext.secrets, verifies existing entries decrypt, and unlinks keyfile!
    const legacyDir = path.join(tmpDir, 'legacy');
    fs.mkdirSync(legacyDir, { recursive: true });
    const legacyKeyPath = path.join(legacyDir, 'vault.master.key');
    const legacyVaultPath = path.join(legacyDir, 'vault.enc.json');
    const legacyHex = 'c3'.repeat(32);
    fs.writeFileSync(legacyKeyPath, `${legacyHex}\n`, { mode: 0o600 });

    const seedVault = new KytinSecretVault({
      storagePath: legacyVaultPath,
      masterKeyPath: legacyKeyPath,
      allowInsecureKeyfile: true,
      onWarning: () => {},
    });
    seedVault.setProviderKey('claude', 'sk-ant-legacy-secret-9988776655443322');
    const pubPemBefore = seedVault.getOrCreateDeviceEd25519Keypair().publicKeyPem;
    assert.equal(fs.existsSync(legacyKeyPath), true);
    assert.equal(fs.existsSync(legacyVaultPath), true);

    const migratedSecrets = new InMemoryExtensionSecretStorage();
    const migratedStore = await SecretStorageMasterKeyStore.initialize(migratedSecrets, {
      legacyMasterKeyPath: legacyKeyPath,
      vaultStoragePath: legacyVaultPath,
    });
    assert.equal(migratedStore.migratedLegacyKeyfile, true);
    assert.equal(migratedStore.getMasterKeyHex(), legacyHex);
    assert.equal(fs.existsSync(legacyKeyPath), false, 'Legacy vault.master.key must be unlinked');

    const postMigrationVault = new KytinSecretVault({
      storagePath: legacyVaultPath,
      masterKeyPath: legacyKeyPath,
      masterKeyStore: migratedStore,
    });
    assert.equal(
      postMigrationVault.resolveProviderKey('claude'),
      'sk-ant-legacy-secret-9988776655443322',
    );
    assert.equal(
      postMigrationVault.getOrCreateDeviceEd25519Keypair().publicKeyPem,
      pubPemBefore,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
