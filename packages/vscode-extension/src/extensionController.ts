/**
 * Headless-Testable Kytin Extension Controller (`extensionController.ts`).
 *
 * Unifies Onboarding, Sidebar (with Live Tri-Lock Stage), Unified Settings, Diff & Receipt
 * Inspector, `.mcp.json` / ACP / GitHub Actions exports, and `.resin` / Checkpoint / Ledger
 * actions against a single source of truth (`KytinRoutingConfigStore` + `KytinSecretVault`).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ALL_HOOK_AGENTS,
  createBufferedCliIo,
  executeScopedBdiFix,
  hasConfiguredProposerSync,
  installAgentHooks,
  recommendKytinExtension,
  runKytinCli,
  STARTER_RESIN_TEMPLATE,
  type ExecuteScopedBdiFixResult,
  type InstalledAgentHookRecord,
} from '@kytin/cli';
import {
  appendKytinLiveEvent,
  buildManifestDiff,
  clearSharedBeliefPivots,
  ensureKytinGitignoreSync,
  getSharedBeliefStatus,
  getSidecarDiagnostics,
  inferResinFromWorkspace,
  KytinCheckpointService,
  KytinEngineClient,
  KytinReceiptLedgerSigner,
  KytinRoutingConfigStore,
  KytinSecretVault,
  KytinSidecarSupervisor,
  KytinVramMonitor,
  NodeKytinFs,
  normalizeAirGapAllowedLanCidrs,
  parseResinFile,
  readLatestKytinLiveEvent,
  verifyReceiptLedger,
  type CloudBYOKProvider,
  type FileDiffPreview,
  type IKytinBdiRuntime,
  type IKytinMasterKeyStore,
  type ProposerFetchFn,
  type SidecarDiscoveryHooks,
} from '@kytin/core';
import { configureWorkspaceMcpJson } from './mcpProvider.js';
import { formatKytinStatusBar, type ComputedStatusBarPresentation } from './statusBar.js';
import {
  ONBOARDING_GLOBAL_STATE_KEY,
  shouldAutoLaunchOnboarding,
  type OnboardingStepNumber,
  type OnboardingViewModel,
  type OnboardingWebviewAction,
} from './views/onboardingWebview.js';
import type {
  ReceiptInspectorAction,
  ReceiptInspectorViewModel,
} from './views/receiptInspectorWebview.js';
import type {
  SettingsViewModel,
  SettingsWebviewAction,
} from './views/settingsWebview.js';
import type {
  SidebarBlockedViolationBanner,
  SidebarContextualApproval,
  SidebarViewModel,
} from './views/sidebarWebview.js';
import {
  mapCoreEventsToTriLockState,
  type MiniReceiptChainNode,
  type TriLockEngineState,
} from './views/triLockStage.js';

export interface ExtensionGlobalStateLike {
  get<T>(key: string): T | undefined;
  update(key: string, value: unknown): PromiseLike<void> | void;
}

export class InMemoryGlobalState implements ExtensionGlobalStateLike {
  private readonly _map = new Map<string, unknown>();

  public get<T>(key: string): T | undefined {
    return this._map.get(key) as T | undefined;
  }

  public async update(key: string, value: unknown): Promise<void> {
    this._map.set(key, value);
  }
}

export interface KytinExtensionControllerOptions {
  readonly workspaceRoot: string;
  readonly extensionPath: string;
  readonly globalState: ExtensionGlobalStateLike;
  readonly configPath?: string;
  readonly vaultPath?: string;
  readonly masterKeyPath?: string;
  readonly masterKeyStore?: IKytinMasterKeyStore;
  readonly allowInsecureKeyfile?: boolean;
  readonly routingStore?: KytinRoutingConfigStore;
  readonly secretVault?: KytinSecretVault;
  readonly vramMonitor?: KytinVramMonitor;
  readonly discoveryHooks?: SidecarDiscoveryHooks;
  readonly engineBaseUrl?: string;
  readonly bdiRuntime?: IKytinBdiRuntime;
  readonly fetchImpl?: ProposerFetchFn;
  readonly onClipboardWrite?: (text: string) => Promise<void> | void;
  readonly onPickBinaryPath?: () => Promise<string | null>;
}

const GITHUB_ACTIONS_CI_WORKFLOW_TEMPLATE = `name: Kytin Certified PR Gate

on:
  pull_request:

jobs:
  kytin-verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: johnGreetme/kytin-harness@v0.3.1
        with:
          verify-ledger: true
`;

export class KytinExtensionController {
  public readonly workspaceRoot: string;
  public readonly extensionPath: string;
  public readonly globalState: ExtensionGlobalStateLike;
  public readonly routingStore: KytinRoutingConfigStore;
  public readonly secretVault: KytinSecretVault;
  public readonly receiptSigner: KytinReceiptLedgerSigner;
  public readonly vramMonitor: KytinVramMonitor;
  public readonly checkpointService: KytinCheckpointService;

  private readonly _nodeFs = new NodeKytinFs();
  private readonly _discoveryHooks?: SidecarDiscoveryHooks;
  private readonly _engineBaseUrl?: string;
  private readonly _bdiRuntime?: IKytinBdiRuntime;
  private readonly _fetchImpl?: ProposerFetchFn;
  private readonly _onClipboardWrite?: (text: string) => Promise<void> | void;
  private readonly _onPickBinaryPath?: () => Promise<string | null>;

  private _onboardingOpen = false;
  private _onboardingStep: OnboardingStepNumber = 1;
  private _localLlamaUrl = 'http://127.0.0.1:8080';
  private _quickCheckPassed: boolean | null = null;
  private _quickCheckSummary: string | null = null;
  private _demoPassed: boolean | null = null;
  private _demoSummary: string | null = null;
  private _recommendToTeammates = false;
  private _vramSleeping = false;
  private _overrideEngineState: TriLockEngineState | null = null;
  private _pendingApproval: SidebarContextualApproval | null = null;
  private _settingsBanner: string | null = null;
  private _activeInspectedReceiptId: string | null = null;
  private _dismissedLiveEventTimestamp: string | null = null;

  public constructor(options: KytinExtensionControllerOptions) {
    this.workspaceRoot = path.resolve(options.workspaceRoot);
    this.extensionPath = path.resolve(options.extensionPath);
    this.globalState = options.globalState;

    const kytinHome = process.env['KYTIN_HOME']?.trim() || path.join(os.homedir(), '.kytin');
    this.routingStore =
      options.routingStore ??
      new KytinRoutingConfigStore({
        configPath: options.configPath ?? path.join(kytinHome, 'config.json'),
      });
    this.secretVault =
      options.secretVault ??
      new KytinSecretVault({
        storagePath: options.vaultPath ?? path.join(kytinHome, 'vault.enc.json'),
        legacyMasterKeyPath: options.masterKeyPath ?? path.join(kytinHome, 'vault.master.key'),
        ...(options.masterKeyStore ? { masterKeyStore: options.masterKeyStore } : {}),
        ...(options.allowInsecureKeyfile !== undefined
          ? { allowInsecureKeyfile: options.allowInsecureKeyfile }
          : {}),
      });
    this.receiptSigner = new KytinReceiptLedgerSigner({ secretVault: this.secretVault });
    this.vramMonitor = options.vramMonitor ?? new KytinVramMonitor();
    this.checkpointService = new KytinCheckpointService({ fs: this._nodeFs });

    this._discoveryHooks = options.discoveryHooks;
    this._engineBaseUrl = options.engineBaseUrl;
    this._bdiRuntime = options.bdiRuntime;
    this._fetchImpl = options.fetchImpl;
    this._onClipboardWrite = options.onClipboardWrite;
    this._onPickBinaryPath = options.onPickBinaryPath;
  }

  public get isOnboardingOpen(): boolean {
    return this._onboardingOpen;
  }

  public get activeInspectedReceiptId(): string | null {
    return this._activeInspectedReceiptId;
  }

  /**
   * Executes startup auto-launch check: opens Onboarding Wizard ONCE on fresh install,
   * and skips cleanly on every subsequent boot.
   */
  public boot(): { readonly autoLaunchedOnboarding: boolean } {
    const globalDone = this.globalState.get<boolean>(ONBOARDING_GLOBAL_STATE_KEY);
    const storeDone = this.routingStore.onboardingCompleted;
    if (shouldAutoLaunchOnboarding(globalDone, storeDone)) {
      this._onboardingOpen = true;
      this._onboardingStep = 1;
      return { autoLaunchedOnboarding: true };
    }
    this._onboardingOpen = false;
    return { autoLaunchedOnboarding: false };
  }

  public openOnboarding(): void {
    this._onboardingOpen = true;
    this._onboardingStep = 1;
  }

  public setLiveTriLockState(
    state: TriLockEngineState | null,
    pendingApproval: SidebarContextualApproval | null = null,
  ): void {
    this._overrideEngineState = state;
    this._pendingApproval = pendingApproval;
  }

  public dismissLastViolation(): void {
    const latest = readLatestKytinLiveEvent(this.workspaceRoot);
    if (latest) {
      this._dismissedLiveEventTimestamp = latest.timestamp;
    }
    if (this._overrideEngineState === 'blocked') {
      this._overrideEngineState = null;
    }
  }

  public isProposerConfigured(): boolean {
    if (this._bdiRuntime) {
      return true;
    }
    return hasConfiguredProposerSync(this.routingStore, this.secretVault);
  }

  public clearViolationPivot(file?: string): { readonly clearedCount: number; readonly target: string } {
    const cleared = clearSharedBeliefPivots(this.workspaceRoot, {
      file: file ?? null,
      all: !file,
      source: 'extension',
    });
    appendKytinLiveEvent(this.workspaceRoot, {
      source: 'extension',
      eventKind: 'resolution',
      engineState: 'idle',
      summary:
        cleared.target === '*'
          ? `Cleared ${cleared.clearedCount} COURAGE_PIVOT streak(s)`
          : `Cleared ${cleared.clearedCount} streak(s) on ${cleared.target}`,
    });
    this.dismissLastViolation();
    return cleared;
  }

  public async autoFixBlockedViolation(params?: {
    readonly file?: string;
    readonly invariantId?: string;
    readonly line?: number;
  }): Promise<ExecuteScopedBdiFixResult> {
    const res = await executeScopedBdiFix({
      workspaceRoot: this.workspaceRoot,
      routingStore: this.routingStore,
      secretVault: this.secretVault,
      receiptSigner: this.receiptSigner,
      vramMonitor: this.vramMonitor,
      discoveryHooks: this._effectiveDiscoveryHooks(),
      ...(this._fetchImpl ? { fetchImpl: this._fetchImpl } : {}),
      ...(this._bdiRuntime ? { bdiRuntime: this._bdiRuntime } : {}),
      ...(this._engineBaseUrl ? { engineBaseUrl: this._engineBaseUrl } : {}),
      ...(params?.file ? { targetFile: params.file } : {}),
      ...(params?.invariantId ? { targetRuleId: params.invariantId } : {}),
      ...(typeof params?.line === 'number' ? { targetLine: params.line } : {}),
    });
    if (res.fixed) {
      this._overrideEngineState = 'certified';
      const latest = readLatestKytinLiveEvent(this.workspaceRoot);
      if (latest) {
        this._dismissedLiveEventTimestamp = latest.timestamp;
      }
    }
    return res;
  }

  public enforceLocalAgentHooks(): readonly InstalledAgentHookRecord[] {
    const bundledCliCandidate = path.join(this.extensionPath, 'dist', 'kytin-cli.mjs');
    const cliScriptPath = fs.existsSync(bundledCliCandidate) ? bundledCliCandidate : null;
    return installAgentHooks({
      workspaceRoot: this.workspaceRoot,
      agents: ALL_HOOK_AGENTS,
      scope: 'local',
      cliScriptPath,
    });
  }

  public hasEnforcedAgentHooks(): boolean {
    const candidates = [
      path.join(this.workspaceRoot, '.agents', 'hooks.json'),
      path.join(this.workspaceRoot, '.claude', 'settings.local.json'),
      path.join(this.workspaceRoot, '.claude', 'settings.json'),
      path.join(this.workspaceRoot, '.cursor', 'hooks.json'),
    ];
    for (const filePath of candidates) {
      if (fs.existsSync(filePath)) {
        try {
          if (fs.readFileSync(filePath, 'utf8').includes('hook-eval --agent')) {
            return true;
          }
        } catch {
          // Ignore unreadable hook file
        }
      }
    }
    return false;
  }

  public async inferWorkspaceRules(): Promise<{
    readonly inferredCount: number;
    readonly scannedFiles: readonly string[];
    readonly path: string;
  }> {
    const preview = inferResinFromWorkspace(this.workspaceRoot);
    const io = createBufferedCliIo({ cwd: this.workspaceRoot });
    await runKytinCli(
      ['rules', 'infer', '--write', '--workspace', this.workspaceRoot, '--json'],
      io,
      {
        routingStore: this.routingStore,
        secretVault: this.secretVault,
      },
    );
    return {
      inferredCount: preview.inferred.length,
      scannedFiles: preview.scannedFiles,
      path: path.join(this.workspaceRoot, '.kytin', 'invariants.resin'),
    };
  }

  private _effectiveDiscoveryHooks(): SidecarDiscoveryHooks {
    const cfg = this.routingStore.getConfig();
    const extResourcesDir = path.join(this.extensionPath, 'resources');
    return {
      resourcesPath: fs.existsSync(extResourcesDir) ? extResourcesDir : undefined,
      ...this._discoveryHooks,
      customSidecarPath:
        cfg.customSidecarPath ?? this._discoveryHooks?.customSidecarPath ?? null,
    };
  }

  private _countActiveResinRules(): number {
    const resinPath = path.join(this.workspaceRoot, '.kytin', 'invariants.resin');
    if (!fs.existsSync(resinPath)) {
      return 0;
    }
    const parsed = parseResinFile(fs.readFileSync(resinPath, 'utf8'));
    return parsed.blocks.filter((b) => !b.deprecated).length;
  }

  private _readRecentReceiptNodes(): MiniReceiptChainNode[] {
    const indexPath = path.join(this.workspaceRoot, '.kytin', 'receipts', 'ledger-index.json');
    if (!fs.existsSync(indexPath)) {
      return [];
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as {
        entries?: ReadonlyArray<{
          readonly ledgerSequence: number;
          readonly receiptId: string;
          readonly entryKind?: string;
        }>;
      };
      return (parsed.entries ?? [])
        .filter((e) => e.entryKind !== 'revocation_tombstone')
        .slice(-3)
        .map((e) => ({
          receiptId: e.receiptId,
          ledgerSequence: e.ledgerSequence,
        }));
    } catch {
      return [];
    }
  }

  public getStatusBarPresentation(): ComputedStatusBarPresentation {
    const cfg = this.routingStore.getConfig();
    const ledger = verifyReceiptLedger(this.workspaceRoot);
    return formatKytinStatusBar({
      strictAirGapMode: cfg.strictAirGapMode,
      vramSleeping: this._vramSleeping,
      lockedRulesCount: this._countActiveResinRules(),
      ledgerValid: ledger.valid,
      ledgerVerifiedCount: ledger.verifiedCount,
    });
  }

  public getOnboardingViewModel(): OnboardingViewModel {
    const cfg = this.routingStore.getConfig();
    const resinPath = path.join(this.workspaceRoot, '.kytin', 'invariants.resin');
    return {
      step: this._onboardingStep,
      editApprovalMode: cfg.defaultAutonomyMode,
      terminalApprovalPolicy: cfg.terminalApprovalPolicy,
      strictAirGapMode: cfg.strictAirGapMode,
      useEditorMcpGate: true,
      localLlamaUrl: this._localLlamaUrl,
      configuredByokProviders: {
        gemini: this.secretVault.hasProviderKey('gemini'),
        claude: this.secretVault.hasProviderKey('claude'),
        grok: this.secretVault.hasProviderKey('grok'),
      },
      sidecarReport: getSidecarDiagnostics(this._effectiveDiscoveryHooks()),
      quickCheckPassed: this._quickCheckPassed,
      quickCheckSummary: this._quickCheckSummary,
      starterRulesCreated: fs.existsSync(resinPath),
      demoPassed: this._demoPassed,
      demoSummary: this._demoSummary,
      recommendToTeammates: this._recommendToTeammates,
    };
  }

  public async getSidebarViewModel(): Promise<SidebarViewModel> {
    const cfg = this.routingStore.getConfig();
    const lockedRulesCount = this._countActiveResinRules();
    const checkpoints = await this.checkpointService.listCheckpoints(this.workspaceRoot);
    const activeCheckpointsCount = checkpoints.filter((c) => c.status === 'active').length;
    const ledger = verifyReceiptLedger(this.workspaceRoot);
    const vram = await this.vramMonitor.getTelemetry();
    const recentReceipts = this._readRecentReceiptNodes();

    const baseTriLock = mapCoreEventsToTriLockState({
      vramSleeping: this._vramSleeping,
      strictAirGapMode: cfg.strictAirGapMode,
      lockedRulesCount,
      recentReceipts,
    });

    const latestLive = readLatestKytinLiveEvent(this.workspaceRoot);
    const isFreshLiveEvent =
      latestLive !== null &&
      latestLive.timestamp !== this._dismissedLiveEventTimestamp &&
      Date.now() - Date.parse(latestLive.timestamp) < 10 * 60 * 1000;

    const beliefStatus = getSharedBeliefStatus(this.workspaceRoot);
    let lastBlockedViolation: SidebarBlockedViolationBanner | null = null;
    if (isFreshLiveEvent && latestLive?.engineState === 'blocked' && latestLive.violation) {
      const matchingStreak = beliefStatus.activeStreaks.find(
        (s) =>
          s.file === latestLive.violation!.file &&
          s.invariantId === latestLive.violation!.invariantId,
      );
      const streakCount = Math.max(
        latestLive.violation.streakCount ?? 1,
        matchingStreak?.streakCount ?? 0,
      );
      const pivotTriggered =
        latestLive.violation.pivotTriggered === true ||
        matchingStreak?.pivotTriggered === true ||
        streakCount >= 2;
      lastBlockedViolation = {
        invariantId: latestLive.violation.invariantId,
        file: latestLive.violation.file,
        line: latestLive.violation.line,
        rule: latestLive.violation.rule,
        summary: latestLive.summary,
        streakCount,
        pivotTriggered,
      };
    } else if (beliefStatus.activeStreaks.length > 0 && beliefStatus.pivotActive) {
      const topStreak = beliefStatus.activeStreaks[0]!;
      const isFreshStreak = Date.now() - Date.parse(topStreak.lastTimestamp) < 10 * 60 * 1000;
      if (isFreshStreak && topStreak.lastTimestamp !== this._dismissedLiveEventTimestamp) {
        lastBlockedViolation = {
          invariantId: topStreak.invariantId,
          file: topStreak.file,
          line: topStreak.line,
          rule: topStreak.rule,
          summary: topStreak.lastSummary,
          streakCount: topStreak.streakCount,
          pivotTriggered: topStreak.pivotTriggered,
        };
      }
    }

    const triLock = this._overrideEngineState
      ? {
          ...baseTriLock,
          state: this._overrideEngineState,
        }
      : isFreshLiveEvent && latestLive
        ? {
            ...baseTriLock,
            state: latestLive.engineState,
            ...(latestLive.failingJaw ? { failingJaw: latestLive.failingJaw } : {}),
            ...(latestLive.summary ? { statusCaption: latestLive.summary } : {}),
          }
        : baseTriLock;

    return {
      lockedRulesCount,
      activeCheckpointsCount,
      ledgerVerifiedCount: ledger.verifiedCount,
      ledgerValid: ledger.valid,
      vramFreePercent: vram.available ? Math.round(vram.vramHeadroomMargin * 100) : null,
      vramSleeping: this._vramSleeping,
      showTechnicalTelemetry: cfg.showTechnicalTelemetry,
      technicalSummary: cfg.showTechnicalTelemetry
        ? `V(s)=${vram.vramHeadroomMargin.toFixed(3)} • D(c)=0.000 • AirGap=${String(cfg.strictAirGapMode)}`
        : null,
      triLock,
      pendingApproval: this._pendingApproval,
      lastBlockedViolation,
      agentHooksEnforced: this.hasEnforcedAgentHooks(),
      proposerConfigured: this.isProposerConfigured(),
    };
  }

  public async getSettingsViewModel(): Promise<SettingsViewModel> {
    const cfg = this.routingStore.getConfig();
    const vram = await this.vramMonitor.getTelemetry();
    const ledger = verifyReceiptLedger(this.workspaceRoot);
    return {
      showTechnicalTelemetry: cfg.showTechnicalTelemetry,
      defaultAutonomyMode: cfg.defaultAutonomyMode,
      terminalApprovalPolicy: cfg.terminalApprovalPolicy,
      preApplyDiagnosticGateEnabled: cfg.preApplyDiagnosticGateEnabled,
      strictAirGapMode: cfg.strictAirGapMode,
      airGapAllowedLanCidrs: cfg.airGapAllowedLanCidrs,
      autoGpuSleepEnabled: cfg.autoGpuSleepEnabled,
      splitRoutingEnabled: cfg.splitRouting.enabled,
      customModels: cfg.customModels,
      byokConfigured: {
        gemini: this.secretVault.hasProviderKey('gemini'),
        claude: this.secretVault.hasProviderKey('claude'),
        grok: this.secretVault.hasProviderKey('grok'),
      },
      hardwareVram: vram,
      sidecarReport: getSidecarDiagnostics(this._effectiveDiscoveryHooks()),
      ledgerSummary: ledger.valid
        ? `Valid • ${ledger.verifiedCount} signed receipt(s), head=#${ledger.headSequence}`
        : `Tampered [${ledger.tamperDetail?.code ?? 'INVALID'}]: ${ledger.tamperDetail?.message ?? ''}`,
      statusBanner: this._settingsBanner,
    };
  }

  public async handleOnboardingAction(
    action: OnboardingWebviewAction,
  ): Promise<OnboardingViewModel> {
    switch (action.type) {
      case 'setStep':
        this._onboardingStep = action.step;
        break;

      case 'updateStep1':
        this.routingStore.updateConfig({
          defaultAutonomyMode: action.editApprovalMode,
          terminalApprovalPolicy: action.terminalApprovalPolicy,
          strictAirGapMode: action.strictAirGapMode,
        });
        break;

      case 'configureMcpGate':
        this._localLlamaUrl = action.localLlamaUrl.trim() || 'http://127.0.0.1:8080';
        configureWorkspaceMcpJson(this.workspaceRoot, this.extensionPath);
        break;

      case 'saveByokKey':
        this.secretVault.setProviderKey(
          action.provider as CloudBYOKProvider,
          action.apiKey,
        );
        break;

      case 'installEngine': {
        const io = createBufferedCliIo({ cwd: this.workspaceRoot });
        const code = await runKytinCli(['engine', 'install', '--json'], io, {
          routingStore: this.routingStore,
          secretVault: this.secretVault,
        });
        this._quickCheckPassed = code === 0;
        this._quickCheckSummary =
          code === 0
            ? 'Installed SHA-256 verified kytin-certifier binary.'
            : io.getStdout() || io.getStderr() || 'Engine install blocked or failed.';
        break;
      }

      case 'locateEngineBinary': {
        const picked = await this._onPickBinaryPath?.();
        if (picked) {
          this.routingStore.updateConfig({ customSidecarPath: picked });
        }
        break;
      }

      case 'runQuickCheck': {
        await this._runEngineQuickCheck();
        break;
      }

      case 'createStarterRules': {
        const resinPath = path.join(this.workspaceRoot, '.kytin', 'invariants.resin');
        ensureKytinGitignoreSync(this.workspaceRoot);
        if (!fs.existsSync(resinPath)) {
          fs.mkdirSync(path.dirname(resinPath), { recursive: true });
          fs.writeFileSync(resinPath, STARTER_RESIN_TEMPLATE, 'utf8');
        }
        break;
      }

      case 'inferRulesFromDocs': {
        const res = await this.inferWorkspaceRules();
        this._demoSummary = `✓ Compiled ${res.inferredCount} rule(s) from [${res.scannedFiles.join(', ') || 'workspace topology'}] into .kytin/invariants.resin.`;
        break;
      }

      case 'runSampleViolationDemo': {
        const io = createBufferedCliIo({ cwd: this.workspaceRoot });
        const exitCode = await runKytinCli(['demo', '--json'], io, {
          routingStore: this.routingStore,
          secretVault: this.secretVault,
        });
        this._demoPassed = exitCode === 0;
        this._demoSummary =
          exitCode === 0
            ? 'Sample overdraft violation caught before disk, safe fix applied, and Ed25519 receipt verified!'
            : 'Sample violation demo encountered an error.';
        break;
      }

      case 'completeOnboarding': {
        this._recommendToTeammates = action.recommendToTeammates;
        if (action.recommendToTeammates) {
          recommendKytinExtension(this.workspaceRoot);
        }
        this.routingStore.updateConfig({ onboardingCompleted: true });
        await this.globalState.update(ONBOARDING_GLOBAL_STATE_KEY, true);
        this._onboardingOpen = false;
        break;
      }

      case 'skipOnboarding': {
        this.routingStore.updateConfig({ onboardingCompleted: true });
        await this.globalState.update(ONBOARDING_GLOBAL_STATE_KEY, true);
        this._onboardingOpen = false;
        break;
      }
    }

    return this.getOnboardingViewModel();
  }

  public async handleSettingsAction(
    action: SettingsWebviewAction,
  ): Promise<SettingsViewModel> {
    this._settingsBanner = null;

    switch (action.type) {
      case 'patchConfig': {
        const current = this.routingStore.getConfig();
        this.routingStore.updateConfig({
          ...(action.patch.showTechnicalTelemetry !== undefined
            ? { showTechnicalTelemetry: action.patch.showTechnicalTelemetry }
            : {}),
          ...(action.patch.defaultAutonomyMode !== undefined
            ? { defaultAutonomyMode: action.patch.defaultAutonomyMode }
            : {}),
          ...(action.patch.terminalApprovalPolicy !== undefined
            ? { terminalApprovalPolicy: action.patch.terminalApprovalPolicy }
            : {}),
          ...(action.patch.preApplyDiagnosticGateEnabled !== undefined
            ? { preApplyDiagnosticGateEnabled: action.patch.preApplyDiagnosticGateEnabled }
            : {}),
          ...(action.patch.strictAirGapMode !== undefined
            ? { strictAirGapMode: action.patch.strictAirGapMode }
            : {}),
          ...(action.patch.airGapAllowedLanCidrs !== undefined
            ? {
                airGapAllowedLanCidrs: normalizeAirGapAllowedLanCidrs(
                  action.patch.airGapAllowedLanCidrs,
                ),
              }
            : {}),
          ...(action.patch.autoGpuSleepEnabled !== undefined
            ? { autoGpuSleepEnabled: action.patch.autoGpuSleepEnabled }
            : {}),
          ...(action.patch.splitRoutingEnabled !== undefined
            ? {
                splitRouting: {
                  ...current.splitRouting,
                  enabled: action.patch.splitRoutingEnabled,
                },
              }
            : {}),
        });
        break;
      }

      case 'rerunOnboarding':
        this.openOnboarding();
        break;

      case 'saveByokKey':
        this.secretVault.setProviderKey(action.provider, action.apiKey);
        this._settingsBanner = `✓ Saved encrypted ${action.provider.toUpperCase()} API key.`;
        break;

      case 'addCustomModel':
        this.routingStore.addCustomModel({
          label: action.label,
          provider: action.provider,
          modelId: action.modelId,
          endpointUrl: action.endpointUrl,
          tierLabel: 'Local',
          requiresKey: false,
        });
        this._settingsBanner = `✓ Added local model ${action.modelId}.`;
        break;

      case 'configureWorkspaceMcp': {
        const res = configureWorkspaceMcpJson(this.workspaceRoot, this.extensionPath);
        this._settingsBanner = `✓ Configured MCP in ${res.filePath}`;
        break;
      }

      case 'enforceAgentHooks': {
        const recs = this.enforceLocalAgentHooks();
        this._settingsBanner = `✓ Enforced local PreToolUse hooks across ${recs.map((r) => r.agent).join(', ')}.`;
        break;
      }

      case 'inferRulesFromDocs': {
        const inferred = await this.inferWorkspaceRules();
        this._settingsBanner = `✓ Inferred ${inferred.inferredCount} rule(s) into ${inferred.path}`;
        break;
      }

      case 'copyAcpSetup': {
        const snippet = JSON.stringify(
          {
            agent_servers: {
              'Kytin Harness': {
                command: 'kytin',
                args: ['acp'],
              },
            },
          },
          null,
          2,
        );
        await this._onClipboardWrite?.(snippet);
        this._settingsBanner = '✓ Copied ACP v1 setup snippet to clipboard.';
        break;
      }

      case 'exportGithubCiGate': {
        const wfPath = path.join(
          this.workspaceRoot,
          '.github',
          'workflows',
          'kytin-ci-gate.yml',
        );
        fs.mkdirSync(path.dirname(wfPath), { recursive: true });
        fs.writeFileSync(wfPath, GITHUB_ACTIONS_CI_WORKFLOW_TEMPLATE, 'utf8');
        this._settingsBanner = `✓ Exported workflow to ${wfPath}`;
        break;
      }

      case 'recommendExtensionToTeam': {
        const res = recommendKytinExtension(this.workspaceRoot);
        this._settingsBanner = `✓ Recommended kytin.kytin-harness in ${res.filePath}`;
        break;
      }

      case 'locateEngineBinary': {
        const picked = await this._onPickBinaryPath?.();
        if (picked) {
          this.routingStore.updateConfig({ customSidecarPath: picked });
          this._settingsBanner = `✓ Updated custom binary path: ${picked}`;
        }
        break;
      }

      case 'verifyAuditLedger': {
        const res = verifyReceiptLedger(this.workspaceRoot);
        this._settingsBanner = res.valid
          ? `✓ Audit Ledger valid (${res.verifiedCount} signed receipt(s) verified).`
          : `✗ Audit Ledger tampered (${res.tamperDetail?.code ?? 'INVALID'}).`;
        break;
      }
    }

    return this.getSettingsViewModel();
  }

  public async getReceiptInspectorViewModel(
    receiptId?: string,
  ): Promise<ReceiptInspectorViewModel> {
    const ledger = verifyReceiptLedger(this.workspaceRoot);
    const checkpoints = await this.checkpointService.listCheckpoints(this.workspaceRoot);
    const targetId =
      receiptId?.trim() ||
      checkpoints[0]?.receiptId ||
      'GENESIS';
    this._activeInspectedReceiptId = targetId;

    const receiptPath = path.join(
      this.workspaceRoot,
      '.kytin',
      'receipts',
      `${targetId}.json`,
    );
    let ledgerSeq: number | null = null;
    let prevSha: string | null = null;
    let manifestSha = '0'.repeat(64);
    let keyFp: string | null = ledger.signerKeyFingerprint;

    if (fs.existsSync(receiptPath)) {
      try {
        const raw = JSON.parse(fs.readFileSync(receiptPath, 'utf8')) as Record<string, unknown>;
        if (typeof raw['ledgerSequence'] === 'number') {
          ledgerSeq = raw['ledgerSequence'];
        }
        if (typeof raw['prevReceiptSha256'] === 'string') {
          prevSha = raw['prevReceiptSha256'];
        }
        if (typeof raw['manifestSha256'] === 'string') {
          manifestSha = raw['manifestSha256'];
        }
        if (typeof raw['signerKeyFingerprint'] === 'string') {
          keyFp = raw['signerKeyFingerprint'];
        }
      } catch {
        // Ignore parse fallback
      }
    }

    const cp = checkpoints.find(
      (c) => c.receiptId === targetId || c.checkpointId === targetId,
    );
    let diffPreviews: readonly FileDiffPreview[] = [];
    if (cp) {
      const originals = new Map<string, string | null>();
      const ops = cp.entries.map((entry) => {
        originals.set(entry.path, entry.existedBefore ? (entry.originalContent ?? '') : null);
        const targetRel = entry.appliedOp === 'rename' && entry.newPath ? entry.newPath : entry.path;
        const abs = path.join(this.workspaceRoot, targetRel);
        const currentContent = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : '';
        return {
          op: entry.appliedOp,
          path: entry.path,
          ...(entry.newPath ? { newPath: entry.newPath } : {}),
          ...(entry.appliedOp !== 'delete' ? { content: currentContent } : {}),
        };
      });
      diffPreviews = buildManifestDiff({ version: 1, operations: ops }, originals);
    }

    return {
      receiptId: targetId,
      ledgerSequence: ledgerSeq,
      prevReceiptSha256: prevSha,
      manifestSha256: manifestSha,
      signerKeyFingerprint: keyFp,
      ed25519Valid: ledger.valid,
      hashChainValid: ledger.valid,
      revoked: ledger.revokedReceiptIds.includes(targetId) || cp?.status === 'rolled_back',
      canRollback: cp?.status === 'active',
      diffPreviews,
    };
  }

  public async handleReceiptInspectorAction(
    action: ReceiptInspectorAction,
  ): Promise<ReceiptInspectorViewModel> {
    if (action.type === 'rollbackReceipt') {
      const record = await this.checkpointService.rollbackCheckpoint(
        this.workspaceRoot,
        action.receiptId,
      );
      await this.receiptSigner
        .revokeReceipt(
          this.workspaceRoot,
          record.receiptId,
          `Rolled back checkpoint ${record.checkpointId} in Receipt Inspector`,
        )
        .catch(() => {});
    }
    return this.getReceiptInspectorViewModel(action.receiptId);
  }

  public async freeGpuMemory(): Promise<void> {
    this._vramSleeping = true;
    this._overrideEngineState = 'vram_sleep';
    if (this._engineBaseUrl) {
      const client = new KytinEngineClient({ baseUrl: this._engineBaseUrl });
      await client
        .enterSleep({ unload_local_vram: true, flush_wal: true })
        .catch(() => {});
    }
  }

  private async _runEngineQuickCheck(): Promise<void> {
    if (this._engineBaseUrl) {
      const client = new KytinEngineClient({ baseUrl: this._engineBaseUrl });
      const health = await client.health();
      const policy = await client.evaluatePolicy('ws_quick_check', {
        desire_goal: 'Onboarding quick check',
        observation_count: 1,
      });
      this._quickCheckPassed = health.status === 'ok';
      this._quickCheckSummary = `Health ${health.status} (v${health.version}) • Next step: ${policy.recommended_policy}`;
      return;
    }

    const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-ext-check-'));
    const supervisor = new KytinSidecarSupervisor({
      host: '127.0.0.1',
      port: 0,
      skipInitialSleep: true,
      dataRoot: tmpData,
      discoveryHooks: this._effectiveDiscoveryHooks(),
    });
    try {
      await supervisor.start();
      const client = supervisor.createClient();
      const health = await client.health();
      const policy = await client.evaluatePolicy('ws_quick_check', {
        desire_goal: 'Onboarding quick check',
        observation_count: 1,
      });
      this._quickCheckPassed = health.status === 'ok';
      this._quickCheckSummary = `Health ${health.status} (v${health.version}) • Next step: ${policy.recommended_policy}`;
    } catch (err) {
      this._quickCheckPassed = false;
      this._quickCheckSummary = err instanceof Error ? err.message : String(err);
    } finally {
      await supervisor.shutdown().catch(() => {});
      fs.rmSync(tmpData, { recursive: true, force: true });
    }
  }
}
