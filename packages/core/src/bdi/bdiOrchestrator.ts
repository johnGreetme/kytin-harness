/**
 * Headless Autonomous Neuro-Symbolic BDI Agent Orchestrator (`bdi/bdiOrchestrator.ts`).
 *
 * Drives `Ask` (read-only), `Plan` (invariant cross-check + 1-click `executePlanInCertify`),
 * and `Certify` (multi-turn BDI + `COURAGE_PIVOT` + Tier-2 shell approval + Split Policy Routing
 * + multi-job VRAM sleep safety + Three-Key `WriteGate` + Ed25519 receipts + 1-click checkpoints)
 * with versioned `.kytin/sessions/` persistence and cold-restart SHA-256 disk re-hashing.
 *
 * Abstracted behind `IKytinFs` and `IKytinBdiRuntime` — zero `vs/*` imports, zero browser globals,
 * and zero OpenClaw-style Hands.
 */

import type { KytinEngineClient } from '../certifier/sidecarSupervisor.js';
import {
  DisposableStore,
  KytinEmitter,
  NodeKytinFs,
  WorkspaceConfinementError,
  isAbortError,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  toDisposable,
  toWorkspaceRelativePath,
  type IDisposable,
  type IKytinFs,
  type KytinEvent,
} from '../common/fs.js';
import {
  fnv1a32Hex,
  getSharedBeliefStatus,
  readActiveRepoPtsdAnchors,
  recordSharedFalsification,
} from '../common/sharedBeliefBus.js';
import {
  cycleNextComposerMode,
  HOST_VRAM_HEADROOM_MARGIN_KEY,
  isCloudBYOKProvider,
  isHeavyLocalBuildCommand,
  READ_ONLY_PROBE_TOOLS,
  resolvePolicyRoute,
  sha256Hex,
  VRAM_AUTO_SLEEP_THRESHOLD,
  type ApproveJobRequest,
  type ApproveJobResponse,
  type BdiAutonomyMode,
  type BdiToolName,
  type CancelJobRequest,
  type CancelJobResponse,
  type CertifierStreamEvent,
  type CertifyJobRequest,
  type CertifyJobResponse,
  type ChatConversationHistoryEntry,
  type ChatProbeToolOutput,
  type ChatStreamDelta,
  type ChatTurnMessage,
  type ComposerMode,
  type CouragePivotSummary,
  type EmpiricalProbeModel,
  type EngineState,
  type EvaluatePolicyRequest,
  type EvaluatePolicyResponse,
  type GuardedShellRequest,
  type GuardedShellResult,
  type HardwareTelemetrySnapshot,
  type HealthResponse,
  type InvariantItem,
  type InvariantListResponse,
  type KytinHarnessConfig,
  type KytinServerCapability,
  type LockInvariantRequest,
  type LockInvariantResponse,
  type PlanArtifact,
  type PlanInvariantConflictWarning,
  type PolicyAction,
  type PolicyRankItem,
  type ProbeAnswerRequest,
  type ProposerPtsdAnchorDigest,
  type ProposerStepOutput,
  type ProposerStepRequest,
  type ProposerStreamDelta,
  type ProviderChoice,
  type ProviderKeyStatus,
  type ReceiptSignInput,
  type ScoredPolicySummary,
  type SignedReceiptEnvelope,
  type SleepRequest,
  type SleepResponse,
  type SplitPolicyRoutingConfig,
  type StreamChatTurnRequest,
  type StreamChatTurnResult,
  type TerminalApprovalPolicy,
  type Tier2ApprovalAuditRecord,
  type ViabilitySnapshotModel,
  type WriteGateReceipt,
} from '../common/types.js';
import { KytinVramMonitor } from '../hardware/vramMonitor.js';
import { AirGapEgressBlockedError } from '../security/airGapGuard.js';
import { GuardedShellExecutor } from '../security/guardedShellExecutor.js';
import type { KytinReceiptLedgerSigner } from '../security/receiptLedgerSigner.js';
import type { KytinRoutingConfigStore } from '../security/routingConfigStore.js';
import {
  InvalidBYOKKeyError,
  SecretVaultUnavailableError,
  type KytinSecretVault,
} from '../security/secretVault.js';
import { ShellWriteGateBypassError } from '../security/shellGuard.js';
import { parseResinFile, type ResinInvariantBlock } from '../workspace/resinInvariants.js';
import {
  KytinCheckpointService,
  type WorkspaceCheckpointRecord,
} from '../writegate/checkpointService.js';
import {
  WriteGateDiagnosticLockError,
  WriteGateResinPredicateError,
  type KytinWriteGateInterceptor,
} from '../writegate/writeGateInterceptor.js';
import {
  BeliefLedger,
  DesireFrame,
  parseContextMentions,
  type BeliefLedgerSnapshot,
  type ContextMention,
  type DesireFrameSnapshot,
  type HypothesisBelief,
} from './bdiLedger.js';
import type { ProposerRelay } from './proposerRelay.js';
import {
  KytinSessionStore,
  type AppliedReceiptSessionEntry,
  type BdiIntentionStepCard,
  type BdiOrchestratorStatus,
  type BdiSessionSummary,
  type PendingTier2ActionState,
  type PendingTier2CommandState,
  type PersistedBdiSession,
} from './sessionStore.js';
import {
  getAllowedToolsForPolicy,
  POLICY_ALLOWED_TOOLS,
  PolicyToolDeniedError,
  ToolArgumentError,
  ToolRegistry,
  type DraftedPatchCandidate,
  type IKytinDiagnosticsProvider,
  type IKytinSymbolProvider,
} from './toolRegistry.js';

export const DEFAULT_MAX_BDI_STEPS = 12;
export const MAX_WHY_DEPTH = 4;
export const DEFAULT_MAX_CONSECUTIVE_REJECTIONS = 3;
export const REPEATED_CORE_PIVOT_THRESHOLD = 2;

export type CouragePivotUserAction = 'SUPPLY_FACT' | 'PIVOT_STRATEGY' | 'DEFER_REM';

// ---------------------------------------------------------------------------
// Multi-Job VRAM Sleep Safety Coordinator (`KytinActiveJobCoordinator`)
// ---------------------------------------------------------------------------

export class KytinActiveJobCoordinator {
  private readonly _activeOwners = new Map<string, number>();

  public acquire(ownerId: string): IDisposable {
    const prev = this._activeOwners.get(ownerId) ?? 0;
    this._activeOwners.set(ownerId, prev + 1);
    return toDisposable(() => {
      const curr = this._activeOwners.get(ownerId) ?? 0;
      if (curr <= 1) {
        this._activeOwners.delete(ownerId);
      } else {
        this._activeOwners.set(ownerId, curr - 1);
      }
    });
  }

  public get totalActiveCount(): number {
    let sum = 0;
    for (const count of this._activeOwners.values()) {
      sum += count;
    }
    return sum;
  }

  public countOtherActive(excludingOwnerId: string): number {
    let sum = 0;
    for (const [owner, count] of this._activeOwners.entries()) {
      if (owner !== excludingOwnerId) {
        sum += count;
      }
    }
    return sum;
  }
}

// ---------------------------------------------------------------------------
// Headless Runtime Adapter (`IKytinBdiRuntime` & `createLocalBdiRuntime`)
// ---------------------------------------------------------------------------

export interface IKytinBdiRuntime {
  checkHealth?(signal?: AbortSignal): Promise<HealthResponse>;
  health?(signal?: AbortSignal): Promise<HealthResponse>;
  listInvariants(workspaceId: string, signal?: AbortSignal): Promise<InvariantListResponse>;
  lockInvariant(
    workspaceId: string,
    request: LockInvariantRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<LockInvariantResponse>;
  evaluatePolicy?(
    workspaceId: string,
    request: EvaluatePolicyRequest,
    signal?: AbortSignal,
  ): Promise<EvaluatePolicyResponse>;
  startCertifyJob(
    workspaceId: string,
    request: CertifyJobRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<CertifyJobResponse>;
  streamJobEvents(
    workspaceId: string,
    jobId: string,
    options?: { readonly sinceSeq?: number; readonly signal?: AbortSignal },
  ): AsyncIterable<CertifierStreamEvent>;
  submitProbeAnswer(
    workspaceId: string,
    jobId: string,
    request: ProbeAnswerRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<CertifyJobResponse>;
  approveJob(
    workspaceId: string,
    jobId: string,
    request?: ApproveJobRequest,
    signal?: AbortSignal,
  ): Promise<ApproveJobResponse>;
  cancelJob?(
    workspaceId: string,
    jobId: string,
    request?: CancelJobRequest,
    signal?: AbortSignal,
  ): Promise<CancelJobResponse>;
  enterSleep?(request?: SleepRequest, signal?: AbortSignal): Promise<SleepResponse>;
  proposeAgentStep(
    request: ProposerStepRequest,
    options?: {
      readonly signal?: AbortSignal;
      readonly onDelta?: (delta: ProposerStreamDelta) => void;
    },
  ): Promise<ProposerStepOutput>;
  streamChatTurn?(
    request: StreamChatTurnRequest,
    options?: {
      readonly signal?: AbortSignal;
      readonly onDelta?: (delta: ChatStreamDelta) => void;
    },
  ): Promise<StreamChatTurnResult>;
  executeGuardedCommand(
    request: GuardedShellRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<GuardedShellResult>;
  getHardwareTelemetry?(options?: {
    readonly forceRefresh?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<HardwareTelemetrySnapshot>;
  signAndAppendReceipt?(
    workspaceRoot: string,
    payload: ReceiptSignInput,
  ): Promise<SignedReceiptEnvelope>;
  revokeReceipt?(
    workspaceRoot: string,
    receiptId: string,
    reason: string,
  ): Promise<SignedReceiptEnvelope>;
  listProviderStatuses?(): Promise<readonly ProviderKeyStatus[]> | readonly ProviderKeyStatus[];
  readonly onDidConfigChange?: KytinEvent<KytinHarnessConfig>;
}

export interface CreateLocalBdiRuntimeOptions {
  readonly engineClient: KytinEngineClient;
  readonly proposerRelay: ProposerRelay;
  readonly shellExecutor?: GuardedShellExecutor;
  readonly vramMonitor?: KytinVramMonitor | null;
  readonly receiptSigner?: KytinReceiptLedgerSigner | null;
  readonly secretVault?: KytinSecretVault | null;
  readonly routingConfigStore?: KytinRoutingConfigStore | null;
}

export function createLocalBdiRuntime(options: CreateLocalBdiRuntimeOptions): IKytinBdiRuntime {
  const shell = options.shellExecutor ?? new GuardedShellExecutor();
  const resolveApiKey = (provider?: ProviderChoice | null): string | undefined => {
    if (!provider || !options.secretVault || !isCloudBYOKProvider(provider)) {
      return undefined;
    }
    if (!options.secretVault.hasProviderKey(provider)) {
      return undefined;
    }
    return options.secretVault.resolveProviderKey(provider);
  };

  return {
    health: (signal) => options.engineClient.health(signal),
    checkHealth: (signal) => options.engineClient.checkHealth(signal),
    listInvariants: (workspaceId, signal) =>
      options.engineClient.listInvariants(workspaceId, signal),
    lockInvariant: (workspaceId, request, callOpts) =>
      options.engineClient.lockInvariant(workspaceId, request, {
        apiKey: resolveApiKey(request.provider),
        signal: callOpts?.signal,
      }),
    evaluatePolicy: (workspaceId, request, signal) =>
      options.engineClient.evaluatePolicy(workspaceId, request, signal),
    startCertifyJob: (workspaceId, request, callOpts) =>
      options.engineClient.startCertifyJob(workspaceId, request, {
        apiKey: resolveApiKey(request.provider),
        signal: callOpts?.signal,
      }),
    streamJobEvents: (workspaceId, jobId, streamOpts) =>
      options.engineClient.streamJobEvents(workspaceId, jobId, streamOpts),
    submitProbeAnswer: (workspaceId, jobId, request, callOpts) =>
      options.engineClient.submitProbeAnswer(workspaceId, jobId, request, {
        apiKey: resolveApiKey(request.provider),
        signal: callOpts?.signal,
      }),
    approveJob: (workspaceId, jobId, request, signal) =>
      options.engineClient.approveJob(workspaceId, jobId, request, signal),
    cancelJob: (workspaceId, jobId, request, signal) =>
      options.engineClient.cancelJob(workspaceId, jobId, request, signal),
    enterSleep: (request, signal) => options.engineClient.enterSleep(request, signal),
    proposeAgentStep: (request, callOpts) =>
      options.proposerRelay.proposeAgentStep(request, callOpts?.signal, callOpts?.onDelta),
    streamChatTurn: (request, callOpts) =>
      options.proposerRelay.streamChatTurn(request, callOpts?.onDelta, callOpts?.signal),
    executeGuardedCommand: (request, callOpts) => shell.execute(request, callOpts?.signal),
    ...(options.vramMonitor
      ? {
          getHardwareTelemetry: (hwOpts) => options.vramMonitor!.getTelemetry(hwOpts),
        }
      : {}),
    ...(options.receiptSigner
      ? {
          signAndAppendReceipt: (workspaceRoot, payload) =>
            options.receiptSigner!.signAndAppendReceipt(workspaceRoot, payload),
          revokeReceipt: (workspaceRoot, receiptId, reason) =>
            options.receiptSigner!.revokeReceipt(workspaceRoot, receiptId, reason),
        }
      : {}),
    ...(options.secretVault
      ? {
          listProviderStatuses: () => options.secretVault!.listProviderStatuses(),
        }
      : {}),
    ...(options.routingConfigStore
      ? {
          onDidConfigChange: options.routingConfigStore.onDidConfigChange,
        }
      : {}),
  };
}

// ---------------------------------------------------------------------------
// BDI Orchestrator State & Snapshots
// ---------------------------------------------------------------------------

export interface PendingCouragePivotState {
  readonly workspaceId: string;
  readonly jobId: string;
  readonly hasServerJob?: boolean;
  readonly candidate: DraftedPatchCandidate | null;
  readonly probeRequest: EmpiricalProbeModel | null;
  readonly couragePivot: CouragePivotSummary | null;
  readonly coreHash: string | null;
  readonly triggerReason?: string | null;
  readonly lastSeenSeq: number;
}

export interface PendingReceiptApprovalState {
  readonly workspaceId: string;
  readonly jobId: string;
  readonly candidate: DraftedPatchCandidate;
  readonly candidateReceipt: WriteGateReceipt;
  readonly hypothesisId: string | null;
}

export interface ActiveProposerStreamState {
  readonly streamId: string;
  readonly stepIndex: number;
  readonly policyBadge: PolicyAction;
  readonly text: string;
  readonly accumulatedChars: number;
}

export interface ActiveChatStreamState {
  readonly streamId: string;
  readonly messageId: string;
  readonly mode: 'ask' | 'plan';
  readonly probeRoundIndex: number;
  readonly text: string;
  readonly accumulatedChars: number;
}

export interface SendChatTurnOptions {
  readonly provider?: ProviderChoice;
  readonly modelId?: string | null;
  readonly maxProbeRounds?: number;
}

export interface BdiOrchestratorSnapshot {
  readonly sessionId: string;
  readonly sessions: readonly BdiSessionSummary[];
  readonly appliedReceipts: readonly AppliedReceiptSessionEntry[];
  readonly composerMode: ComposerMode;
  readonly threadItems: readonly ChatTurnMessage[];
  readonly planArtifacts: readonly PlanArtifact[];
  readonly latestPlan: PlanArtifact | null;
  readonly streamingChat: ActiveChatStreamState | null;
  readonly status: BdiOrchestratorStatus;
  readonly workspaceId: string;
  readonly stepCount: number;
  readonly maxSteps: number;
  readonly provider: ProviderChoice;
  readonly modelId: string | null;
  readonly desire: DesireFrameSnapshot | null;
  readonly ledger: BeliefLedgerSnapshot;
  readonly steps: readonly BdiIntentionStepCard[];
  readonly streamingProposal: ActiveProposerStreamState | null;
  readonly antiShortcutAlert: string | null;
  readonly pendingPivot: PendingCouragePivotState | null;
  readonly pendingTier2Command: PendingTier2CommandState | null;
  readonly pendingTier2Action: PendingTier2ActionState | null;
  readonly pendingApproval: PendingReceiptApprovalState | null;
  readonly lastApprovedReceipt: WriteGateReceipt | null;
  readonly lastReceiptFilePath: string | null;
  readonly lastError: string | null;
}

export interface BdiPoolSleepHookContext {
  readonly workspaceId: string;
  readonly reason: 'completed' | 'paused' | 'stopped';
  readonly status: BdiOrchestratorStatus;
  readonly activeOtherJobs: number;
}

export interface BdiOrchestratorOptions {
  readonly runtime: IKytinBdiRuntime;
  readonly writeGate: KytinWriteGateInterceptor;
  readonly fs?: IKytinFs;
  readonly diagnosticsProvider?: IKytinDiagnosticsProvider | null;
  readonly symbolProvider?: IKytinSymbolProvider | null;
  readonly ledger?: BeliefLedger;
  readonly toolRegistry?: ToolRegistry;
  readonly checkpointService?: KytinCheckpointService;
  readonly sessionStore?: KytinSessionStore;
  readonly jobCoordinator?: KytinActiveJobCoordinator | null;
  readonly workspaceId?: string;
  readonly workspaceRootPath?: string;
  readonly workerId?: string;
  readonly maxSteps?: number;
  readonly maxConsecutiveRejections?: number;
  readonly epistemicProbeMinObservations?: number;
  readonly getRedactionSecrets?: () => readonly (string | null | undefined)[];
  readonly initialAutonomyMode?: BdiAutonomyMode;
  readonly initialComposerMode?: ComposerMode;
  readonly initialProvider?: ProviderChoice;
  readonly modelId?: string | null;
  readonly providerBaseUrl?: string | null;
  readonly splitRouting?: SplitPolicyRoutingConfig | null;
  readonly terminalApprovalPolicy?: TerminalApprovalPolicy;
  readonly getCustomMargins?: () => Record<string, number>;
  readonly onDidExecuteStep?: (stepCount: number) => void;
  readonly onStreamEvent?: (event: CertifierStreamEvent) => void;
  readonly sleepHook?: (context: BdiPoolSleepHookContext) => Promise<void>;
  readonly isAutoGpuSleepEnabled?: () => boolean;
}

export interface StartDesireParams {
  readonly goal: string;
  readonly workspaceId?: string;
  readonly lockAsInvariant?: boolean;
  readonly autonomyMode?: BdiAutonomyMode;
  readonly provider?: ProviderChoice;
  readonly modelId?: string | null;
  readonly initialPolicy?: PolicyAction;
  readonly maxSteps?: number;
  readonly skipUserThreadEcho?: boolean;
}

function selectTopAdmissiblePolicy(
  rankings: readonly ScoredPolicySummary[],
): ScoredPolicySummary | null {
  if (rankings.length === 0) {
    return null;
  }
  const admissible = rankings.filter((r) => r.admissible);
  const pool = admissible.length > 0 ? admissible : rankings;
  return [...pool].sort((a, b) => a.efe_score - b.efe_score)[0] ?? null;
}

function convertPolicyEvalToSnapshots(
  evalResp: EvaluatePolicyResponse,
  currentTension: number,
): {
  viability: ViabilitySnapshotModel;
  scoredPolicies: ScoredPolicySummary[];
} {
  let bottleneckKey = 'vram_headroom_margin';
  let minVal = Number.POSITIVE_INFINITY;
  for (const [k, v] of Object.entries(evalResp.viability.margins)) {
    if (typeof v === 'number' && v < minVal) {
      minVal = v;
      bottleneckKey = k;
    }
  }

  const cbfOk = evalResp.cbf_admissible && evalResp.viability.admissible;
  const viability: ViabilitySnapshotModel = {
    viability_v: evalResp.viability.v_score,
    is_viable: evalResp.viability.admissible && evalResp.viability.v_score >= 0,
    bottleneck_margin: bottleneckKey,
    margins: { ...evalResp.viability.margins },
    cbf_admissible: cbfOk,
    cbf_unsat_core: cbfOk ? [] : ['cbf:policy_evaluate_boundary'],
  };

  const scoredPolicies: ScoredPolicySummary[] = evalResp.policy_ranking.map(
    (item: PolicyRankItem, idx: number) => ({
      policy_id: `eval-${idx}-${item.action}`,
      action: item.action,
      admissible: item.cbf_admissible,
      v_current: evalResp.viability.v_score,
      v_next: evalResp.viability.v_score,
      pragmatic_risk: 0,
      epistemic_ambiguity: 0,
      post_elimination_tension: currentTension,
      efe_score: item.g_score,
      probability: item.probability,
    }),
  );

  return { viability, scoredPolicies };
}

let globalSessionCounter = 1;
let globalOrchestratorCounter = 1;

function nextSessionId(): string {
  return `sess-${Date.now()}-${globalSessionCounter++}`;
}

export class BdiOrchestrator implements IDisposable {
  private readonly _instanceId = `bdi-orch-${globalOrchestratorCounter++}`;
  private readonly _disposables = new DisposableStore();
  private readonly _runtime: IKytinBdiRuntime;
  private readonly _writeGate: KytinWriteGateInterceptor;
  private readonly _fs: IKytinFs;
  public readonly ledger: BeliefLedger;
  public readonly toolRegistry: ToolRegistry;
  public readonly checkpointService: KytinCheckpointService;
  public readonly sessionStore: KytinSessionStore;

  private readonly _jobCoordinator: KytinActiveJobCoordinator | null;
  private _workspaceId: string;
  private _workspaceRootPath: string;
  private readonly _workerId?: string;
  private _maxSteps: number;
  private readonly _maxConsecutiveRejections: number;
  private readonly _epistemicProbeMinObservations: number;
  private _autonomyMode: BdiAutonomyMode;
  private _composerMode: ComposerMode;
  private _provider: ProviderChoice;
  private _modelId: string | null;
  private _providerBaseUrl: string | null;
  private _splitRouting: SplitPolicyRoutingConfig | null;
  private _terminalApprovalPolicy: TerminalApprovalPolicy;
  private readonly _getCustomMargins?: () => Record<string, number>;
  private readonly _onDidExecuteStep?: (stepCount: number) => void;
  private readonly _onStreamEvent?: (event: CertifierStreamEvent) => void;
  private readonly _sleepHook?: (context: BdiPoolSleepHookContext) => Promise<void>;
  private readonly _isAutoGpuSleepEnabled?: () => boolean;
  private _tier2ApprovalAuditLog: Tier2ApprovalAuditRecord[] = [];

  private _sessionId: string;
  private _sessionCreatedAt: string;
  private _hasPersistedCurrentSession = false;
  private _sessionSummaries: BdiSessionSummary[] = [];
  private _appliedReceipts: AppliedReceiptSessionEntry[] = [];
  private _threadItems: ChatTurnMessage[] = [];
  private _planArtifacts: PlanArtifact[] = [];
  private _streamingChat: ActiveChatStreamState | null = null;
  private _nextMsgSeq = 1;
  private _nextPlanSeq = 1;
  private _saveQueue: Promise<void> = Promise.resolve();

  private _desireFrame: DesireFrame | null = null;
  private _status: BdiOrchestratorStatus = 'idle';
  private _stepCount = 0;
  private _whyDepth = 0;
  private _nextCardSeq = 1;
  private _steps: BdiIntentionStepCard[] = [];
  private _streamingProposal: ActiveProposerStreamState | null = null;
  private _antiShortcutAlert: string | null = null;
  private _pendingPivot: PendingCouragePivotState | null = null;
  private _pendingTier2Command: PendingTier2CommandState | null = null;
  private _pendingTier2Action: PendingTier2ActionState | null = null;
  private _pendingApproval: PendingReceiptApprovalState | null = null;
  private _lastApprovedReceipt: WriteGateReceipt | null = null;
  private _lastReceiptFilePath: string | null = null;
  private _lastError: string | null = null;
  private _rejectionFeedback: string | null = null;
  private _consecutiveRejectionCount = 0;
  private _consecutiveRejectionSummaries: string[] = [];
  private _preserveSymbolicRevisePolicyForNextStep = false;
  private _probeBaselineObsCount = 0;
  private _desireSeq = 1;

  private _discoveredCapabilities: Set<string> | null = null;
  private _activeCertifyJobId: string | null = null;
  private _isApplyingCertifiedPatch = false;
  private _abortController: AbortController | null = null;

  private readonly _stateEmitter = new KytinEmitter<BdiOrchestratorSnapshot>();
  public readonly onDidChangeState: KytinEvent<BdiOrchestratorSnapshot> = this._stateEmitter.event;

  public constructor(options: BdiOrchestratorOptions) {
    this._runtime = options.runtime;
    this._writeGate = options.writeGate;
    this._fs = options.fs ?? options.writeGate.fs ?? new NodeKytinFs();
    this._jobCoordinator = options.jobCoordinator ?? null;
    this._workspaceRootPath =
      normalizePosixPath(options.workspaceRootPath ?? '/workspace') || '/workspace';
    this._workspaceId = options.workspaceId ?? 'kytin_workspace';
    this._workerId = options.workerId;
    this._maxSteps = options.maxSteps ?? DEFAULT_MAX_BDI_STEPS;
    this._maxConsecutiveRejections = Math.max(
      1,
      Math.trunc(options.maxConsecutiveRejections ?? DEFAULT_MAX_CONSECUTIVE_REJECTIONS),
    );
    this._epistemicProbeMinObservations = options.epistemicProbeMinObservations ?? 2;
    this._autonomyMode = options.initialAutonomyMode ?? 'manual';
    this._composerMode = options.initialComposerMode ?? 'certify';
    this._provider = options.initialProvider ?? 'llama_server';
    this._modelId = options.modelId ?? null;
    this._providerBaseUrl = options.providerBaseUrl ?? null;
    this._splitRouting = options.splitRouting ?? null;
    this._terminalApprovalPolicy = options.terminalApprovalPolicy ?? 'tier1_auto_tier2_ask';
    this._getCustomMargins = options.getCustomMargins;
    this._onDidExecuteStep = options.onDidExecuteStep;
    this._onStreamEvent = options.onStreamEvent;
    this._sleepHook = options.sleepHook;
    this._isAutoGpuSleepEnabled = options.isAutoGpuSleepEnabled;

    this._sessionId = nextSessionId();
    this._sessionCreatedAt = new Date().toISOString();

    this.ledger = options.ledger ?? this._disposables.add(new BeliefLedger());
    this.toolRegistry =
      options.toolRegistry ??
      new ToolRegistry({
        fs: this._fs,
        runtime: this._runtime,
        writeGate: this._writeGate,
        ledger: this.ledger,
        workspaceRootPath: this._workspaceRootPath,
        workerId: this._workerId,
        diagnosticsProvider: options.diagnosticsProvider ?? null,
        symbolProvider: options.symbolProvider ?? null,
        getRedactionSecrets: options.getRedactionSecrets,
      });

    this.checkpointService =
      options.checkpointService ??
      new KytinCheckpointService({
        fs: this._fs,
        ledger: this.ledger,
        resolveGitHeadSha: async (root) => {
          const res = await this._runtime.executeGuardedCommand({
            command: 'git rev-parse HEAD',
            workspaceRoot: root,
            timeoutMs: 3_000,
          });
          return res.exitCode === 0 ? res.stdout.trim() : null;
        },
      });

    this.sessionStore =
      options.sessionStore ??
      new KytinSessionStore({
        fs: this._fs,
      });

    this._disposables.add(
      this.ledger.onDidChange(() => {
        this._emitState();
      }),
    );

    if (this._fs.onDidFilesChange) {
      this._disposables.add(
        this._fs.onDidFilesChange((changedPaths) => {
          this._handleExternalFilesChanged(changedPaths);
        }),
      );
    }

    if (this._runtime.onDidConfigChange) {
      this._disposables.add(
        this._runtime.onDidConfigChange((cfg) => {
          this._splitRouting = cfg.splitRouting;
          this._terminalApprovalPolicy = cfg.terminalApprovalPolicy;
        }),
      );
    }
  }

  public get status(): BdiOrchestratorStatus {
    return this._status;
  }

  public get composerMode(): ComposerMode {
    return this._composerMode;
  }

  public get desireFrame(): DesireFrame | null {
    return this._desireFrame;
  }

  public setComposerMode(mode: ComposerMode): ComposerMode {
    this._composerMode = mode;
    this._emitState();
    return this._composerMode;
  }

  public cycleComposerMode(): ComposerMode {
    this._composerMode = cycleNextComposerMode(this._composerMode);
    this._emitState();
    return this._composerMode;
  }

  public setAutonomyMode(mode: BdiAutonomyMode): void {
    this._autonomyMode = mode;
    this._desireFrame?.setAutonomyMode(mode);
    this._emitState();
  }

  public setSplitRouting(config: SplitPolicyRoutingConfig | null): void {
    this._splitRouting = config;
    this._emitState();
  }

  public setTerminalApprovalPolicy(policy: TerminalApprovalPolicy): void {
    this._terminalApprovalPolicy = policy;
    this._emitState();
  }

  public setProvider(
    provider: ProviderChoice,
    modelId?: string | null,
    providerBaseUrl?: string | null,
  ): void {
    this._provider = provider;
    if (modelId !== undefined) {
      this._modelId = modelId;
    }
    if (providerBaseUrl !== undefined) {
      this._providerBaseUrl = providerBaseUrl;
    }
    this._emitState();
  }

  public getSnapshot(): BdiOrchestratorSnapshot {
    return {
      sessionId: this._sessionId,
      sessions: [...this._sessionSummaries],
      appliedReceipts: [...this._appliedReceipts],
      composerMode: this._composerMode,
      threadItems: [...this._threadItems],
      planArtifacts: [...this._planArtifacts],
      latestPlan: this._planArtifacts.at(-1) ?? null,
      streamingChat: this._streamingChat,
      status: this._status,
      workspaceId: this._workspaceId,
      stepCount: this._stepCount,
      maxSteps: this._maxSteps,
      provider: this._provider,
      modelId: this._modelId,
      desire: this._desireFrame ? this._desireFrame.toSnapshot() : null,
      ledger: this.ledger.getSnapshot(),
      steps: [...this._steps],
      streamingProposal: this._streamingProposal,
      antiShortcutAlert: this._antiShortcutAlert,
      pendingPivot: this._pendingPivot,
      pendingTier2Command: this._pendingTier2Command,
      pendingTier2Action: this._pendingTier2Action,
      pendingApproval: this._pendingApproval,
      lastApprovedReceipt: this._lastApprovedReceipt,
      lastReceiptFilePath: this._lastReceiptFilePath,
      lastError: this._lastError,
    };
  }

  private _emitState(): void {
    this._stateEmitter.fire(this.getSnapshot());
  }

  private _handleExternalFilesChanged(changedPaths: readonly string[]): void {
    if (this._isApplyingCertifiedPatch) {
      return;
    }
    for (const rawPath of changedPaths) {
      const norm = normalizePosixPath(rawPath);
      const rel = toWorkspaceRelativePath(norm, this._workspaceRootPath);
      if (rel.startsWith('.kytin/')) {
        continue;
      }
      this.ledger.markPathStale(rel);
    }
  }

  private _abortInFlightOnly(): void {
    if (this._abortController) {
      this._abortController.abort();
      this._abortController = null;
    }
    this._streamingProposal = null;
    this._streamingChat = null;
  }

  private _countOtherActiveJobs(): number {
    return this._jobCoordinator ? this._jobCoordinator.countOtherActive(this._instanceId) : 0;
  }

  private async _triggerIdleSleepIfPermitted(
    reason: 'completed' | 'paused' | 'stopped',
  ): Promise<void> {
    const activeOtherJobs = this._countOtherActiveJobs();
    if (this._sleepHook) {
      await this._sleepHook({
        workspaceId: this._workspaceId,
        reason,
        status: this._status,
        activeOtherJobs,
      });
      return;
    }
    if (this._isAutoGpuSleepEnabled && !this._isAutoGpuSleepEnabled() && reason !== 'stopped') {
      return;
    }
    if (
      this._hasCapability('explicit_sleep') &&
      typeof this._runtime.enterSleep === 'function'
    ) {
      await this._runtime
        .enterSleep({
          workspace_id: this._workspaceId,
          // Multi-job safety: NEVER unload local GPU weights while a sibling job is active
          unload_local_vram: activeOtherJobs === 0,
          flush_wal: true,
        })
        .catch(() => {});
    }
  }

  private _appendStepCard(input: Omit<BdiIntentionStepCard, 'id' | 'timestamp'>): BdiIntentionStepCard {
    const card: BdiIntentionStepCard = {
      ...input,
      id: `bdi-step-${this._nextCardSeq++}`,
      timestamp: new Date().toISOString(),
    };
    this._steps = [...this._steps, card];
    this._emitState();
    return card;
  }

  private _appendThreadItem(
    input: Omit<ChatTurnMessage, 'id' | 'createdAt'>,
  ): ChatTurnMessage {
    const msg: ChatTurnMessage = {
      ...input,
      id: `turn-${this._nextMsgSeq++}`,
      createdAt: new Date().toISOString(),
    };
    this._threadItems = [...this._threadItems, msg];
    this._emitState();
    return msg;
  }

  private _updateThreadMessageContent(
    messageId: string,
    content: string,
    streaming: boolean,
    extra?: Partial<Pick<ChatTurnMessage, 'plan'>>,
  ): void {
    this._threadItems = this._threadItems.map((item) =>
      item.id === messageId
        ? {
            ...item,
            content,
            streaming,
            ...(extra?.plan !== undefined ? { plan: extra.plan } : {}),
          }
        : item,
    );
  }

  private async _discoverCapabilities(): Promise<void> {
    if (this._discoveredCapabilities !== null) {
      return;
    }
    const healthFn = this._runtime.health ?? this._runtime.checkHealth;
    if (typeof healthFn !== 'function') {
      this._discoveredCapabilities = new Set<string>();
      return;
    }
    try {
      const h = await healthFn.call(this._runtime);
      this._discoveredCapabilities = new Set(
        Array.isArray(h.capabilities) ? h.capabilities : [],
      );
    } catch {
      this._discoveredCapabilities = new Set<string>();
    }
  }

  private _hasCapability(cap: KytinServerCapability): boolean {
    return Boolean(this._discoveredCapabilities?.has(cap));
  }

  private async _persistSessionSafe(): Promise<void> {
    if (
      !this._hasPersistedCurrentSession &&
      this._threadItems.length === 0 &&
      !this._desireFrame &&
      this._steps.length === 0
    ) {
      return;
    }
    this._hasPersistedCurrentSession = true;
    const firstUserTurn = this._threadItems.find((t) => t.role === 'user');
    const title =
      this._desireFrame?.naturalLanguageGoal ||
      this._planArtifacts.at(-1)?.title ||
      firstUserTurn?.content.slice(0, 80) ||
      'Kytin Verification Session';

    const payload: PersistedBdiSession = {
      schemaVersion: 2,
      sessionId: this._sessionId,
      workspaceId: this._workspaceId,
      title,
      createdAt: this._sessionCreatedAt,
      updatedAt: new Date().toISOString(),
      status: this._status,
      composerMode: this._composerMode,
      threadItems: this._threadItems,
      planArtifacts: this._planArtifacts,
      stepCount: this._stepCount,
      whyDepth: this._whyDepth,
      autonomyMode: this._autonomyMode,
      provider: this._provider,
      modelId: this._modelId,
      desireFrame: this._desireFrame ? this._desireFrame.toSnapshot() : null,
      steps: this._steps,
      ledgerSnapshot: this.ledger.toSnapshot(),
      appliedReceipts: this._appliedReceipts,
      lastApprovedReceipt: this._lastApprovedReceipt,
      lastReceiptFilePath: this._lastReceiptFilePath,
      pendingPivot: this._pendingPivot
        ? {
            workspaceId: this._pendingPivot.workspaceId,
            jobId: this._pendingPivot.jobId,
            hasServerJob: this._pendingPivot.hasServerJob,
            probeRequest: this._pendingPivot.probeRequest,
            couragePivot: this._pendingPivot.couragePivot,
            coreHash: this._pendingPivot.coreHash,
            triggerReason: this._pendingPivot.triggerReason,
            lastSeenSeq: this._pendingPivot.lastSeenSeq,
          }
        : null,
      pendingTier2Command: this._pendingTier2Command,
      pendingTier2Action: this._pendingTier2Action,
    };

    const runSave = async (): Promise<void> => {
      try {
        await this.sessionStore.saveSession(this._workspaceRootPath, payload);
        this._sessionSummaries = await this.sessionStore.listSessions(this._workspaceRootPath);
      } catch {
        // Non-fatal if virtual workspace root cannot persist sessions
      }
    };
    this._saveQueue = this._saveQueue.then(runSave, runSave);
    await this._saveQueue;
  }

  private async _preHydrateContextMentions(
    goalText: string,
    signal: AbortSignal,
    options: { readonly emitStepCards?: boolean } = {},
  ): Promise<string[]> {
    const emitCards = options.emitStepCards !== false;
    const mentions = parseContextMentions(goalText, this._workspaceRootPath);
    const hydratedTokens: string[] = [];

    for (const mention of mentions) {
      if (signal.aborted) {
        return hydratedTokens;
      }

      if (mention.kind === 'file' && mention.path) {
        const absPath = await resolveWorkspacePathWithFs(
          this._fs,
          mention.path,
          this._workspaceRootPath,
          { context: mention.token },
        );
        if (await this._fs.exists(absPath)) {
          const content = await this._fs.readFile(absPath);
          const obs = this.ledger.recordFileObservation({
            path: mention.path,
            content,
            summary: `Pre-hydrated ${mention.token} (${content.length} bytes, sha256:${sha256Hex(content).slice(0, 12)})`,
          });
          hydratedTokens.push(mention.token);
          if (emitCards) {
            this._appendStepCard({
              stepIndex: 0,
              title: `Hydrated ${mention.token}`,
              detail: obs.summary,
              policyBadge: 'EPISTEMIC_PROBE',
              fsmState: 'INTAKE_DAM',
              toolName: 'read_file',
              status: 'ok',
            });
          }
        }
        continue;
      }

      if (mention.kind === 'folder' && mention.path) {
        const absPath = await resolveWorkspacePathWithFs(
          this._fs,
          mention.path,
          this._workspaceRootPath,
          { context: mention.token },
        );
        let entries: string[] = [];
        if (await this._fs.exists(absPath)) {
          const dirEntries = await this._fs.readDir(absPath);
          entries = dirEntries
            .map((c) => (c.isDirectory ? `${c.name}/` : c.name))
            .sort((a, b) => a.localeCompare(b));
        }
        const obs = this.ledger.recordObservation({
          tool: 'list_dir',
          path: mention.path,
          summary: `Pre-hydrated ${mention.token} (${entries.length} entries)`,
          metadata: { entries, source: 'mention' },
        });
        hydratedTokens.push(mention.token);
        if (emitCards) {
          this._appendStepCard({
            stepIndex: 0,
            title: `Hydrated ${mention.token}`,
            detail: obs.summary,
            policyBadge: 'EPISTEMIC_PROBE',
            fsmState: 'INTAKE_DAM',
            toolName: 'list_dir',
            status: 'ok',
          });
        }
        continue;
      }

      if (mention.kind === 'diagnostics') {
        const diagRes = await this.toolRegistry.dispatch({
          activePolicy: 'EPISTEMIC_PROBE',
          toolCall: { name: 'read_diagnostics', args: {} },
          workspaceId: this._workspaceId,
          signal,
        });
        hydratedTokens.push(mention.token);
        if (emitCards && diagRes.kind === 'read_diagnostics') {
          this._appendStepCard({
            stepIndex: 0,
            title: `Hydrated ${mention.token}`,
            detail: diagRes.observation.summary,
            policyBadge: 'EPISTEMIC_PROBE',
            fsmState: 'INTAKE_DAM',
            toolName: 'read_diagnostics',
            status: diagRes.errorCount > 0 ? 'conflict' : 'ok',
          });
        }
        continue;
      }

      if (mention.kind === 'invariants') {
        try {
          const invList = await this._runtime.listInvariants(this._workspaceId, signal);
          this.ledger.hydrateCertifiedU(invList.invariants);
        } catch {
          // Offline resilient
        }
        await this._hydrateLocalResinIntoLedger();
        hydratedTokens.push(mention.token);
        if (emitCards) {
          this._appendStepCard({
            stepIndex: 0,
            title: `Hydrated ${mention.token}`,
            detail: `Loaded ${this.ledger.certifiedU.length} locked project rule(s)`,
            policyBadge: 'EPISTEMIC_PROBE',
            fsmState: 'INTAKE_DAM',
            status: 'ok',
          });
        }
        continue;
      }

      if (mention.kind === 'git') {
        const commands =
          mention.gitScope === 'status'
            ? ['git status']
            : mention.gitScope === 'diff'
              ? ['git diff']
              : ['git status', 'git diff'];

        for (const cmd of commands) {
          if (signal.aborted) {
            return hydratedTokens;
          }
          const res = await this._runtime.executeGuardedCommand(
            {
              command: cmd,
              workspaceRoot: this._workspaceRootPath,
              ...(this._workerId ? { workerId: this._workerId } : {}),
            },
            { signal },
          );
          const preview = res.stdout.trim().slice(0, 120);
          const obs = this.ledger.recordObservation({
            tool: 'run_terminal',
            summary: `Pre-hydrated ${mention.token} (${cmd}): ${preview || `exit ${res.exitCode}`}`,
            metadata: {
              command: res.command,
              exitCode: res.exitCode,
              stdout: res.stdout,
              stderr: res.stderr,
              source: 'mention',
            },
          });
          if (emitCards) {
            this._appendStepCard({
              stepIndex: 0,
              title: `Hydrated ${cmd}`,
              detail: obs.summary,
              policyBadge: 'EPISTEMIC_PROBE',
              fsmState: 'INTAKE_DAM',
              toolName: 'run_terminal',
              status: 'ok',
            });
          }
        }
        hydratedTokens.push(mention.token);
      }
    }

    return hydratedTokens;
  }

  /**
   * Starts a `Certify` BDI desire loop.
   */
  public async startDesire(params: StartDesireParams): Promise<BdiOrchestratorSnapshot> {
    const goal = params.goal.trim();
    if (!goal) {
      throw new Error('Desire goal must be a non-empty natural-language objective.');
    }

    this._abortInFlightOnly();
    const runController = new AbortController();
    this._abortController = runController;

    if (params.workspaceId) {
      this._workspaceId = params.workspaceId;
    }
    if (params.autonomyMode) {
      this._autonomyMode = params.autonomyMode;
    }
    if (params.provider) {
      this._provider = params.provider;
    }
    if (params.modelId !== undefined) {
      this._modelId = params.modelId;
    }
    const maxSteps = params.maxSteps ?? this._maxSteps;
    this._maxSteps = maxSteps;
    this._composerMode = 'certify';

    if (!params.skipUserThreadEcho) {
      let parsedMentions: string[] = [];
      try {
        parsedMentions = parseContextMentions(goal, this._workspaceRootPath).map((m) => m.token);
      } catch {
        parsedMentions = [];
      }
      this._appendThreadItem({
        kind: 'user_message',
        role: 'user',
        mode: 'certify',
        content: goal,
        ...(parsedMentions.length > 0 ? { mentions: parsedMentions } : {}),
      });
    }

    this._status = 'running';
    this._stepCount = 0;
    this._whyDepth = 0;
    this._steps = [];
    this._streamingProposal = null;
    this._antiShortcutAlert = null;
    this._pendingPivot = null;
    this._pendingTier2Command = null;
    this._pendingTier2Action = null;
    this._pendingApproval = null;
    this._activeCertifyJobId = null;
    this._lastError = null;
    this._rejectionFeedback = null;
    this._consecutiveRejectionCount = 0;
    this._consecutiveRejectionSummaries = [];
    this._preserveSymbolicRevisePolicyForNextStep = false;
    this.toolRegistry.clearVirtualBuffers();

    const lease = this._jobCoordinator?.acquire(this._instanceId) ?? null;

    try {
      await this._discoverCapabilities();
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }

      const invList = await this._runtime.listInvariants(this._workspaceId, runController.signal);
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }
      this.ledger.hydrateCertifiedU(invList.invariants);

      // Fix 1C: Hydrate local `.kytin/invariants.resin` and resolved `@kytin/*` packs into Certified U.
      const localResinInvariants = await this._hydrateLocalResinIntoLedger();
      this._hydrateSharedBeliefsAndAnchors();
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }

      await this._preHydrateContextMentions(goal, runController.signal);
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }

      const lockAsInvariant = Boolean(params.lockAsInvariant);
      const lockResp = await this._runtime.lockInvariant(
        this._workspaceId,
        {
          rule: goal,
          statement: goal,
          commit: lockAsInvariant,
          provider: this._provider,
          model_id: this._modelId,
        },
        { signal: runController.signal },
      );
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }

      const compiledInvariants: InvariantItem[] = [...invList.invariants];
      for (const localInv of localResinInvariants) {
        if (!compiledInvariants.some((i) => i.invariant_id === localInv.invariant_id)) {
          compiledInvariants.push(localInv);
        }
      }
      if (lockResp.committed && lockResp.invariant && lockResp.receipt) {
        this.ledger.commitCertifiedInvariant(lockResp.invariant, lockResp.receipt);
        if (!compiledInvariants.some((i) => i.invariant_id === lockResp.invariant!.invariant_id)) {
          compiledInvariants.push(lockResp.invariant);
        }
      } else if (lockResp.invariant) {
        compiledInvariants.push(lockResp.invariant);
      } else {
        compiledInvariants.push({
          invariant_id: `desire-preview-${this._desireSeq}`,
          root_cause_id: `rc-desire-${this._desireSeq}`,
          statement: lockResp.preview.statement || goal,
          formal_repr: lockResp.preview.formal_repr || null,
          falsifiable: true,
          superseded_by: null,
          created_at: new Date().toISOString(),
        });
      }

      const freshObsCount = this.ledger.getFreshObservationCount();
      this._probeBaselineObsCount = freshObsCount;
      const initialPolicy: PolicyAction =
        params.initialPolicy ??
        (freshObsCount < this._epistemicProbeMinObservations
          ? 'EPISTEMIC_PROBE'
          : 'SYMBOLIC_REVISE');

      this._desireFrame?.dispose();
      this._desireFrame = new DesireFrame({
        desireId: `desire-${this._desireSeq++}`,
        naturalLanguageGoal: goal,
        lockAsInvariant,
        compiledInvariants,
        eliminationTension: Math.max(1.0, compiledInvariants.length * 1.0),
        activeState: 'INTAKE_DAM',
        activePolicy: initialPolicy,
        autonomyMode: this._autonomyMode,
      });
      this._disposables.add(
        this._desireFrame.onDidChange(() => {
          this._emitState();
        }),
      );

      await this._persistSessionSafe();
      this._emitState();

      await this._runAutonomousLoop(runController);
      await this._persistSessionSafe();
      this._emitState();
      return this.getSnapshot();
    } catch (err) {
      if (isAbortError(err) || (this._status as BdiOrchestratorStatus) === 'stopped') {
        await this._persistSessionSafe();
        return this.getSnapshot();
      }
      this._status = 'faulted';
      this._lastError = err instanceof Error ? err.message : String(err);
      await this._persistSessionSafe();
      this._emitState();
      throw err;
    } finally {
      lease?.dispose();
    }
  }

  private async _evaluatePrePatchPolicyIfSupported(
    desire: DesireFrame,
    runController: AbortController,
  ): Promise<'continue' | 'halted'> {
    if (
      !this._hasCapability('policy_evaluate') ||
      typeof this._runtime.evaluatePolicy !== 'function'
    ) {
      return 'continue';
    }

    const staleCount = this.ledger.getStaleObservationCount();
    const mergedCustomMargins: Record<string, number> = this._getCustomMargins
      ? { ...this._getCustomMargins() }
      : {};
    if (typeof this._runtime.getHardwareTelemetry === 'function') {
      const hw = await this._runtime
        .getHardwareTelemetry({ signal: runController.signal })
        .catch(() => null);
      if (
        hw &&
        typeof hw.vramHeadroomMargin === 'number' &&
        Number.isFinite(hw.vramHeadroomMargin)
      ) {
        mergedCustomMargins[HOST_VRAM_HEADROOM_MARGIN_KEY] = hw.vramHeadroomMargin;
      }
    }

    const evalResp = await this._runtime.evaluatePolicy(
      this._workspaceId,
      {
        desire_goal: desire.naturalLanguageGoal,
        observation_count: Math.max(staleCount, this.ledger.getTotalObservationCount()),
        stale_observation_count: staleCount,
        failed_test_count: this.ledger.getFailedTestCount(),
        unresolved_core_hashes: this.ledger.getFalsifiedCoreHashes(),
        repeated_core_count: this.ledger.getRepeatedCoreCount(),
        why_depth: this._whyDepth,
        has_candidate_patch: false,
        custom_margins: mergedCustomMargins,
      },
      runController.signal,
    );

    if (runController.signal.aborted || this._status !== 'running') {
      return 'halted';
    }

    const { viability, scoredPolicies } = convertPolicyEvalToSnapshots(
      evalResp,
      desire.eliminationTension,
    );

    const nextFsmState: EngineState = evalResp.courage_pivot_triggered
      ? 'COURAGE_PIVOT'
      : desire.activeState;

    const preserveSymbolicRevise =
      this._preserveSymbolicRevisePolicyForNextStep &&
      !evalResp.courage_pivot_triggered &&
      evalResp.recommended_policy !== 'COURAGE_PIVOT' &&
      evalResp.recommended_policy !== 'DEFER_REM';
    this._preserveSymbolicRevisePolicyForNextStep = false;

    const effectivePolicy: PolicyAction = preserveSymbolicRevise
      ? 'SYMBOLIC_REVISE'
      : evalResp.recommended_policy;

    desire.update({
      activeState: nextFsmState,
      viability,
      activePolicy: effectivePolicy,
      policyRankings: scoredPolicies,
      policy_ranking: evalResp.policy_ranking,
    });

    if (evalResp.courage_pivot_triggered || evalResp.recommended_policy === 'COURAGE_PIVOT') {
      const reason = evalResp.trigger_reason ?? 'SUFFERING_LOCK';
      const cores = this.ledger.getFalsifiedCoreHashes();
      this._pendingPivot = {
        workspaceId: this._workspaceId,
        jobId: this._activeCertifyJobId ?? `policy-pivot-${desire.desireId}`,
        hasServerJob: this._activeCertifyJobId !== null,
        candidate: null,
        probeRequest: {
          request_id: `probe-${desire.desireId}-${this._stepCount + 1}`,
          frame_id: desire.desireId,
          root_cause_id: desire.desireId,
          probe_kind: 'RETRIEVAL_QUERY',
          query: `System 2 triggered COURAGE_PIVOT (${reason}); supply empirical boundary fact to continue.`,
          missing_variables: [],
          unsat_core: cores,
        },
        couragePivot: {
          evicted_frame_id: desire.desireId,
          pivoted_frame_id: `${desire.desireId}-pivoted`,
          strategy: 'POLICY_EVALUATE_PIVOT',
          impasse_reason: reason,
          impasse_signature: cores[0] ?? null,
        },
        coreHash: cores[0] ?? null,
        triggerReason: reason,
        lastSeenSeq: 0,
      };
      this._appendStepCard({
        stepIndex: this._stepCount + 1,
        title: `COURAGE_PIVOT (${reason})`,
        detail: `Pre-patch G(pi) evaluation halted loop: ${reason}`,
        policyBadge: 'COURAGE_PIVOT',
        fsmState: 'COURAGE_PIVOT',
        status: 'blocked',
      });
      this._status = 'awaiting_pivot';
      this._appendThreadItem({
        kind: 'courage_pivot',
        role: 'assistant',
        mode: 'certify',
        content:
          this._pendingPivot.probeRequest?.query ??
          'Needs Clarification: supply boundary detail to resolve rule conflict.',
      });
      await this._persistSessionSafe();
      this._emitState();
      await this._triggerIdleSleepIfPermitted('paused');
      return 'halted';
    }

    if (evalResp.recommended_policy === 'DEFER_REM') {
      this._status = 'stopped';
      await this._persistSessionSafe();
      this._emitState();
      await this._triggerIdleSleepIfPermitted('stopped');
      return 'halted';
    }

    return 'continue';
  }

  private _extractRecoverableRejection(
    err: unknown,
    toolName: BdiToolName | string,
  ): {
    readonly kind: 'policy_denied' | 'tool_argument' | 'resin_predicate' | 'diagnostic_lock';
    readonly coreHash: string;
    readonly title: string;
    readonly detail: string;
    readonly feedback: string;
    readonly filePath: string | null;
    readonly unsatCore: readonly string[];
    readonly recordDiagnosticsObservation: boolean;
    readonly metadata: Readonly<Record<string, unknown>>;
  } | null {
    // Hard faults MUST terminate immediately and never be retried in-loop.
    if (
      isAbortError(err) ||
      err instanceof WorkspaceConfinementError ||
      err instanceof ShellWriteGateBypassError ||
      err instanceof AirGapEgressBlockedError ||
      err instanceof SecretVaultUnavailableError ||
      err instanceof InvalidBYOKKeyError
    ) {
      return null;
    }

    if (err instanceof PolicyToolDeniedError) {
      const reviseTools = POLICY_ALLOWED_TOOLS['SYMBOLIC_REVISE'] ?? [];
      const coreHash = `policy_tool_denied:${err.activePolicy}:${err.requestedTool}`;
      const detail = `${err.message} Allowed under ${err.activePolicy}: [${err.allowedTools.join(', ')}].`;
      return {
        kind: 'policy_denied',
        coreHash,
        title: `Policy Denied: ${err.requestedTool}`,
        detail,
        feedback: `${detail} Transitioned to SYMBOLIC_REVISE; use an allowed tool from [${reviseTools.join(', ')}].`,
        filePath: null,
        unsatCore: [coreHash],
        recordDiagnosticsObservation: false,
        metadata: {
          rejectionKind: 'policy_denied',
          activePolicy: err.activePolicy,
          requestedTool: err.requestedTool,
        },
      };
    }

    if (err instanceof ToolArgumentError) {
      const coreHash = `tool_arg_invalid:${err.toolName}:${sha256Hex(err.message).slice(0, 12)}`;
      return {
        kind: 'tool_argument',
        coreHash,
        title: `Invalid Arguments: ${err.toolName}`,
        detail: err.message,
        feedback: `Malformed arguments for "${err.toolName}": ${err.message} Supply valid arguments before resubmitting.`,
        filePath: null,
        unsatCore: [coreHash],
        recordDiagnosticsObservation: false,
        metadata: {
          rejectionKind: 'tool_argument',
          toolName: err.toolName,
        },
      };
    }

    if (err instanceof WriteGateResinPredicateError) {
      const coreHash = `resin_predicate:${err.invariantId}:${err.filePath}`;
      const detail = `Pre-apply hard .resin invariant violation [${err.invariantId}] at ${err.filePath}:${err.line}: ${err.detail}`;
      return {
        kind: 'resin_predicate',
        coreHash,
        title: `Blocked by .resin rule [${err.invariantId}]`,
        detail,
        feedback: `${detail}. Fix the rule violation at ${err.filePath}:${err.line} before resubmitting.`,
        filePath: err.filePath,
        unsatCore: [err.invariantId, coreHash],
        recordDiagnosticsObservation: true,
        metadata: {
          preApplyGateBlocked: true,
          rejectionKind: 'resin_predicate',
          code: err.code,
          invariantId: err.invariantId,
          filePath: err.filePath,
          line: err.line,
          detail: err.detail,
        },
      };
    }

    if (err instanceof WriteGateDiagnosticLockError) {
      const firstErr = err.newErrors[0];
      const errSig = firstErr
        ? firstErr.code
          ? String(firstErr.code)
          : sha256Hex(firstErr.message).slice(0, 12)
        : 'diagnostic';
      const filePath = firstErr?.filePath ?? 'workspace';
      const coreHash = `diagnostic_lock:${errSig}:${filePath}`;
      const formattedErrors = err.newErrors
        .map((e) => `${e.filePath}:${e.line}:${e.column} ${e.message}`)
        .join('; ');
      const detail = `Pre-apply diagnostic lock detected ${err.newErrors.length} new error(s): ${formattedErrors}`;
      return {
        kind: 'diagnostic_lock',
        coreHash,
        title: 'Blocked by Pre-Apply Diagnostic Gate',
        detail,
        feedback: `${detail}. Fix all introduced compiler/LSP errors before resubmitting.`,
        filePath: firstErr?.filePath ?? null,
        unsatCore: [coreHash],
        recordDiagnosticsObservation: true,
        metadata: {
          preApplyGateBlocked: true,
          rejectionKind: 'diagnostic_lock',
          code: err.code,
          errorCount: err.newErrors.length,
          newErrors: err.newErrors,
        },
      };
    }

    // Any other error (transport, sidecar crash, filesystem fault) is unrecoverable.
    void toolName;
    return null;
  }

  private async _handleRecoverableRejection(params: {
    readonly err: unknown;
    readonly desire: DesireFrame;
    readonly hypothesis: HypothesisBelief | null;
    readonly stepIndex: number;
    readonly toolName: BdiToolName;
    readonly stepProvider?: ProviderChoice;
    readonly stepModelId?: string | null;
  }): Promise<'continue' | 'halted' | null> {
    const info = this._extractRecoverableRejection(params.err, params.toolName);
    if (!info) {
      return null;
    }

    this._consecutiveRejectionCount += 1;
    this._consecutiveRejectionSummaries.push(info.detail);
    this._whyDepth = Math.min(MAX_WHY_DEPTH, this._whyDepth + 1);

    if (info.recordDiagnosticsObservation) {
      this.ledger.recordObservation({
        tool: 'read_diagnostics',
        path: info.filePath,
        summary: info.detail,
        contentExcerpt: info.detail,
        metadata: info.metadata,
      });
    }

    if (params.hypothesis) {
      this.ledger.falsifyHypothesis(
        params.hypothesis.id,
        info.coreHash,
        info.detail,
        info.unsatCore,
      );
    }

    if (info.kind === 'resin_predicate' && this._fs instanceof NodeKytinFs && params.err instanceof WriteGateResinPredicateError) {
      try {
        const firstV = params.err.violations[0];
        const recorded = recordSharedFalsification(this._workspaceRootPath, {
          source: 'bdi',
          agent: 'kytin-bdi',
          invariantId: params.err.invariantId,
          file: params.err.filePath,
          line: params.err.line,
          predicateKind: firstV?.predicateKind ?? 'resin',
          rule: params.err.rule,
          ...(firstV?.matchedText ? { matchedText: firstV.matchedText } : {}),
        });
        if (recorded.pivotTriggered) {
          const existingAnchor = this.ledger.ptsdAnchors.some(
            (a) => a.signature === recorded.coreKey,
          );
          if (!existingAnchor) {
            this.ledger.recordPtsdAnchor({
              anchor_id: `ptsd-${recorded.coreFingerprint}`,
              root_cause_id: params.err.invariantId,
              signature: recorded.coreKey,
              raw_payload: JSON.stringify({
                file: params.err.filePath,
                invariantId: params.err.invariantId,
                lesson: `Avoid repeating [${params.err.invariantId}] violation in ${params.err.filePath}: ${params.err.rule}`,
                streakCount: recorded.streakCount,
              }),
              frame_id: params.desire.desireId,
              created_at: new Date().toISOString(),
              resolved: false,
            });
          }
        }
      } catch {
        // Non-fatal shared belief ring write failure
      }
    }

    this._appendStepCard({
      stepIndex: params.stepIndex,
      title: info.title,
      detail: info.detail,
      policyBadge: 'SYMBOLIC_REVISE',
      fsmState: 'FRICTION_WHY',
      toolName: params.toolName,
      routedProvider: params.stepProvider,
      routedModelId: params.stepModelId,
      whyDepth: Math.max(1, this._whyDepth),
      status: 'conflict',
    });

    const coreRepeatCount = this.ledger.getCoreRepeatCount(info.coreHash);
    if (coreRepeatCount >= REPEATED_CORE_PIVOT_THRESHOLD) {
      const pivotReason = `REPEATED_CORE_FAILURE:${info.coreHash}`;
      const query = `Repeated failure (${coreRepeatCount}x) on ${info.coreHash}: ${info.detail}. Supply a boundary fact or pivot strategy to continue.`;
      this._activeCertifyJobId = null;
      this._pendingApproval = null;
      this._pendingPivot = {
        workspaceId: this._workspaceId,
        jobId: `local-pivot-${params.desire.desireId}-${params.stepIndex}`,
        hasServerJob: false,
        candidate: null,
        probeRequest: {
          request_id: `probe-${params.desire.desireId}-${params.stepIndex}`,
          frame_id: params.desire.desireId,
          root_cause_id: params.desire.desireId,
          probe_kind: 'RETRIEVAL_QUERY',
          query,
          missing_variables: [],
          unsat_core: [...info.unsatCore],
        },
        couragePivot: {
          evicted_frame_id: params.desire.desireId,
          pivoted_frame_id: `${params.desire.desireId}-pivoted`,
          strategy: 'REPEATED_CORE_PIVOT',
          impasse_reason: pivotReason,
          impasse_signature: info.coreHash,
        },
        coreHash: info.coreHash,
        triggerReason: pivotReason,
        lastSeenSeq: 0,
      };
      this._rejectionFeedback = info.feedback;
      params.desire.update({
        activeState: 'COURAGE_PIVOT',
        activePolicy: 'COURAGE_PIVOT',
      });
      this._status = 'awaiting_pivot';
      this._appendStepCard({
        stepIndex: params.stepIndex,
        title: `COURAGE_PIVOT (${pivotReason})`,
        detail: query,
        policyBadge: 'COURAGE_PIVOT',
        fsmState: 'COURAGE_PIVOT',
        status: 'blocked',
      });
      this._appendThreadItem({
        kind: 'courage_pivot',
        role: 'assistant',
        mode: 'certify',
        content: query,
      });
      await this._persistSessionSafe();
      this._emitState();
      await this._triggerIdleSleepIfPermitted('paused');
      return 'halted';
    }

    if (this._consecutiveRejectionCount >= this._maxConsecutiveRejections) {
      const summary = `BDI loop halted after reaching maxConsecutiveRejections (${this._consecutiveRejectionCount}/${this._maxConsecutiveRejections}): ${this._consecutiveRejectionSummaries.join(' | ')}`;
      this._activeCertifyJobId = null;
      this._pendingApproval = null;
      this._rejectionFeedback = info.feedback;
      this._lastError = summary;
      params.desire.update({
        activeState: 'FRICTION_WHY',
        activePolicy: 'SYMBOLIC_REVISE',
      });
      this._status = 'faulted';
      this._appendStepCard({
        stepIndex: params.stepIndex,
        title: `Halted (${this._consecutiveRejectionCount}/${this._maxConsecutiveRejections} consecutive rejections)`,
        detail: summary,
        policyBadge: 'SYMBOLIC_REVISE',
        fsmState: 'FRICTION_WHY',
        status: 'blocked',
      });
      this._appendThreadItem({
        kind: 'assistant_markdown',
        role: 'assistant',
        mode: 'certify',
        content: summary,
      });
      await this._persistSessionSafe();
      this._emitState();
      await this._triggerIdleSleepIfPermitted('stopped');
      return 'halted';
    }

    this._rejectionFeedback = info.feedback;
    params.desire.update({
      activePolicy: 'SYMBOLIC_REVISE',
      activeState: 'FRICTION_WHY',
    });
    this._preserveSymbolicRevisePolicyForNextStep = true;
    await this._persistSessionSafe();
    this._emitState();
    return 'continue';
  }

  private _resetConsecutiveRejections(): void {
    this._consecutiveRejectionCount = 0;
    this._consecutiveRejectionSummaries = [];
  }

  private async _runAutonomousLoop(runController: AbortController): Promise<void> {
    while (
      this._status === 'running' &&
      !runController.signal.aborted &&
      this._stepCount < this._maxSteps
    ) {
      const desire = this._desireFrame;
      if (!desire) {
        break;
      }

      const evalStatus = await this._evaluatePrePatchPolicyIfSupported(desire, runController);
      if (evalStatus === 'halted') {
        return;
      }

      const activePolicy = desire.activePolicy;
      if (activePolicy === 'COURAGE_PIVOT' || activePolicy === 'DEFER_REM') {
        this._status = activePolicy === 'COURAGE_PIVOT' ? 'awaiting_pivot' : 'stopped';
        this._emitState();
        await this._triggerIdleSleepIfPermitted(
          activePolicy === 'COURAGE_PIVOT' ? 'paused' : 'stopped',
        );
        return;
      }

      const allowedTools = getAllowedToolsForPolicy(activePolicy);
      const currentStepNumber = this._stepCount + 1;
      this._stepCount = currentStepNumber;
      this._onDidExecuteStep?.(this._stepCount);
      const streamId = `stream-${desire.desireId}-${currentStepNumber}`;

      this._streamingProposal = {
        streamId,
        stepIndex: currentStepNumber,
        policyBadge: activePolicy,
        text: '',
        accumulatedChars: 0,
      };
      this._emitState();

      const resolvedRoute = resolvePolicyRoute(this._splitRouting, activePolicy, {
        provider: this._provider,
        modelId: this._modelId,
        endpointUrl: this._providerBaseUrl,
      });
      const stepProvider = resolvedRoute.provider;
      const stepModelId = resolvedRoute.modelId;
      const stepBaseUrl =
        resolvedRoute.endpointUrl !== undefined
          ? resolvedRoute.endpointUrl
          : this._providerBaseUrl;

      let proposal: ProposerStepOutput;
      try {
        proposal = await this._runtime.proposeAgentStep(
          {
            workspaceId: this._workspaceId,
            desire: desire.naturalLanguageGoal,
            activePolicy,
            allowedTools,
            beliefSummary: this.ledger.buildBeliefSummary(),
            recentObservations: this.ledger.getRecentObservationDigests(),
            falsifiedCoreHashes: this.ledger.getFalsifiedCoreHashes(),
            ptsdAnchors: this._selectTopPtsdAnchorsForStep(desire.naturalLanguageGoal),
            provider: stepProvider,
            modelId: stepModelId,
            providerBaseUrl: stepBaseUrl,
            stepIndex: currentStepNumber - 1,
            rejectionFeedback: this._rejectionFeedback,
            streamId,
          },
          {
            signal: runController.signal,
            onDelta: (delta) => {
              if (!this._streamingProposal || delta.streamId !== this._streamingProposal.streamId) {
                return;
              }
              if (!delta.done && delta.deltaText.length > 0) {
                this._streamingProposal = {
                  ...this._streamingProposal,
                  text: `${this._streamingProposal.text}${delta.deltaText}`,
                  accumulatedChars: delta.accumulatedChars,
                };
                this._emitState();
              }
            },
          },
        );
      } finally {
        this._streamingProposal = null;
      }
      this._rejectionFeedback = null;

      if (runController.signal.aborted || this._status !== 'running') {
        return;
      }

      const hypothesis = this.ledger.recordHypothesis(proposal.hypothesis);

      if (
        this._terminalApprovalPolicy === 'always_ask' &&
        proposal.toolCall.name === 'run_terminal'
      ) {
        const rawCmd =
          typeof proposal.toolCall.args['command'] === 'string'
            ? proposal.toolCall.args['command'].trim()
            : '';
        if (rawCmd) {
          const shellPending: PendingTier2CommandState = {
            command: rawCmd,
            argv: rawCmd.split(/\s+/),
            cwd: this._workspaceRootPath,
            riskSummary: 'Always-Ask Terminal Policy: command paused for explicit review.',
            stepIndex: currentStepNumber,
            hypothesisId: hypothesis.id,
          };
          this._pendingTier2Command = shellPending;
          this._pendingTier2Action = { kind: 'shell', ...shellPending };
          this._appendStepCard({
            stepIndex: currentStepNumber,
            title: `Awaiting Terminal Approval: ${rawCmd}`,
            detail: shellPending.riskSummary,
            policyBadge: activePolicy,
            fsmState: desire.activeState,
            toolName: 'run_terminal',
            routedProvider: stepProvider,
            routedModelId: stepModelId,
            status: 'blocked',
          });
          this._status = 'awaiting_tier2_approval';
          this._appendThreadItem({
            kind: 'tier2_approval',
            role: 'assistant',
            mode: 'certify',
            content: `Review Required: ${rawCmd}`,
          });
          await this._persistSessionSafe();
          this._emitState();
          await this._triggerIdleSleepIfPermitted('paused');
          return;
        }
      }

      if (proposal.toolCall.name === 'run_terminal') {
        const maybeCmd =
          typeof proposal.toolCall.args['command'] === 'string'
            ? proposal.toolCall.args['command']
            : '';
        if (maybeCmd) {
          await this._maybeYieldLocalVramBeforeHeavyBuild(maybeCmd, runController.signal);
        }
      }

      let hwSnapshot: HardwareTelemetrySnapshot | null = null;
      if (
        proposal.toolCall.name === 'draft_patch' &&
        typeof this._runtime.getHardwareTelemetry === 'function'
      ) {
        hwSnapshot = await this._runtime
          .getHardwareTelemetry({ signal: runController.signal })
          .catch(() => null);
      }

      let dispatchResult;
      try {
        dispatchResult = await this.toolRegistry.dispatch({
          activePolicy,
          toolCall: proposal.toolCall,
          workspaceId: this._workspaceId,
          provider: stepProvider,
          modelId: stepModelId,
          ...(hwSnapshot && hwSnapshot.available
            ? {
                vramRatio: KytinVramMonitor.toVramRatio(hwSnapshot),
                customMargins: {
                  ...(this._getCustomMargins?.() ?? {}),
                  [HOST_VRAM_HEADROOM_MARGIN_KEY]: hwSnapshot.vramHeadroomMargin,
                },
              }
            : this._getCustomMargins
              ? { customMargins: this._getCustomMargins() }
              : {}),
          signal: runController.signal,
        });
      } catch (err) {
        if (isAbortError(err) || runController.signal.aborted || (this._status as BdiOrchestratorStatus) === 'stopped') {
          throw err;
        }
        const recovery = await this._handleRecoverableRejection({
          err,
          desire,
          hypothesis,
          stepIndex: currentStepNumber,
          toolName: proposal.toolCall.name,
          stepProvider,
          stepModelId,
        });
        if (recovery === 'continue') {
          continue;
        }
        if (recovery === 'halted') {
          return;
        }

        const errMsg = err instanceof Error ? err.message : String(err);
        this.ledger.falsifyHypothesis(
          hypothesis.id,
          `policy_or_gate_denied:${proposal.toolCall.name}`,
          errMsg,
        );
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Blocked ${proposal.toolCall.name}`,
          detail: errMsg,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: proposal.toolCall.name,
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'blocked',
        });
        throw err;
      }

      if (runController.signal.aborted || this._status !== 'running') {
        return;
      }

      if (dispatchResult.kind === 'run_terminal_tier2_pending') {
        const shellPending: PendingTier2CommandState = {
          command: dispatchResult.command,
          argv: dispatchResult.argv,
          cwd: dispatchResult.cwd,
          riskSummary: dispatchResult.riskSummary,
          stepIndex: currentStepNumber,
          timeoutMs: dispatchResult.timeoutMs,
          hypothesisId: hypothesis.id,
        };
        this._pendingTier2Command = shellPending;
        this._pendingTier2Action = { kind: 'shell', ...shellPending };
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Awaiting Tier-2 Approval: ${dispatchResult.normalizedCommand}`,
          detail: dispatchResult.riskSummary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'run_terminal',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'blocked',
        });
        this._status = 'awaiting_tier2_approval';
        this._appendThreadItem({
          kind: 'tier2_approval',
          role: 'assistant',
          mode: 'certify',
          content: `Review Required: ${dispatchResult.normalizedCommand}`,
        });
        await this._persistSessionSafe();
        this._emitState();
        await this._triggerIdleSleepIfPermitted('paused');
        return;
      }

      if (dispatchResult.kind === 'read_file') {
        this._resetConsecutiveRejections();
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Read ${dispatchResult.path}`,
          detail: dispatchResult.observation.summary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'read_file',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'ok',
        });
        this._maybeAdvanceFromEpistemicProbe();
        await this._persistSessionSafe();
        continue;
      }

      if (dispatchResult.kind === 'list_dir') {
        this._resetConsecutiveRejections();
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Listed ${dispatchResult.path}`,
          detail: dispatchResult.observation.summary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'list_dir',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'ok',
        });
        this._maybeAdvanceFromEpistemicProbe();
        await this._persistSessionSafe();
        continue;
      }

      if (dispatchResult.kind === 'grep_search') {
        this._resetConsecutiveRejections();
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Searched "${dispatchResult.query}"`,
          detail: dispatchResult.observation.summary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'grep_search',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'ok',
        });
        this._maybeAdvanceFromEpistemicProbe();
        await this._persistSessionSafe();
        continue;
      }

      if (dispatchResult.kind === 'read_diagnostics') {
        if (dispatchResult.errorCount === 0) {
          this._resetConsecutiveRejections();
        }
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: 'Read workspace diagnostics',
          detail: dispatchResult.observation.summary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'read_diagnostics',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: dispatchResult.errorCount > 0 ? 'conflict' : 'ok',
        });
        this._maybeAdvanceFromEpistemicProbe();
        await this._persistSessionSafe();
        continue;
      }

      if (dispatchResult.kind === 'find_symbols') {
        this._resetConsecutiveRejections();
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Found symbols "${dispatchResult.query}"`,
          detail: dispatchResult.observation.summary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'find_symbols',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'ok',
        });
        this._maybeAdvanceFromEpistemicProbe();
        await this._persistSessionSafe();
        continue;
      }

      if (dispatchResult.kind === 'run_terminal') {
        if (dispatchResult.shellResult.exitCode === 0) {
          this._resetConsecutiveRejections();
        } else {
          this.ledger.falsifyHypothesis(
            hypothesis.id,
            `natural_exposure:${sha256Hex(dispatchResult.shellResult.command).slice(0, 12)}`,
            `Natural Exposure: "${dispatchResult.shellResult.command}" exited with code ${dispatchResult.shellResult.exitCode}.`,
          );
        }
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Ran ${dispatchResult.shellResult.command}`,
          detail: dispatchResult.observation.summary,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'run_terminal',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: dispatchResult.shellResult.exitCode === 0 ? 'ok' : 'conflict',
        });
        this._maybeAdvanceFromEpistemicProbe();
        await this._persistSessionSafe();
        continue;
      }

      if (dispatchResult.kind === 'draft_patch') {
        this._appendStepCard({
          stepIndex: currentStepNumber,
          title: `Drafted ${dispatchResult.candidate.relPath}`,
          detail: `sha256:${dispatchResult.candidate.patchSha256.slice(0, 12)} -> job ${dispatchResult.jobResponse.job_id}`,
          policyBadge: activePolicy,
          fsmState: desire.activeState,
          toolName: 'draft_patch',
          routedProvider: stepProvider,
          routedModelId: stepModelId,
          status: 'running',
        });

        await this._processCertifyJobAndStream({
          stepIndex: currentStepNumber,
          hypothesis,
          candidate: dispatchResult.candidate,
          jobResponse: dispatchResult.jobResponse,
          runController,
          sinceSeq: 0,
        });

        if (this._status !== 'running' || runController.signal.aborted) {
          return;
        }
      }
    }
  }

  /**
   * Resolves a paused interactive Tier-2 shell approval (`approved: true | false`).
   */
  public async resolveTier2Approval(approved: boolean): Promise<BdiOrchestratorSnapshot> {
    const pending: PendingTier2CommandState | null =
      this._pendingTier2Command ?? this._pendingTier2Action;
    if (!pending || this._status !== 'awaiting_tier2_approval') {
      throw new Error('Cannot resolve Tier-2 approval: no command is awaiting approval.');
    }

    this._pendingTier2Command = null;
    this._pendingTier2Action = null;
    const runController = new AbortController();
    this._abortController = runController;
    this._status = 'running';
    this._emitState();

    const desire = this._desireFrame;
    const policyBadge: PolicyAction = desire?.activePolicy ?? 'EPISTEMIC_PROBE';
    const fsmState: EngineState = desire?.activeState ?? 'INTAKE_DAM';
    const lease = this._jobCoordinator?.acquire(this._instanceId) ?? null;

    if (approved) {
      this._tier2ApprovalAuditLog.push({
        actionKind: 'shell',
        commandOrAction: pending.command,
        approvedAt: new Date().toISOString(),
        stepIndex: pending.stepIndex,
      });
    }

    try {
      if (!approved) {
        const denialMsg = `Human denied Tier-2 command: ${pending.command}`;
        this.ledger.recordObservation({
          tool: 'run_terminal',
          summary: denialMsg,
          metadata: {
            command: pending.command,
            denied: true,
          },
        });
        if (pending.hypothesisId) {
          this.ledger.falsifyHypothesis(
            pending.hypothesisId,
            `tier2_denied:${sha256Hex(pending.command).slice(0, 12)}`,
            denialMsg,
          );
        }
        this._rejectionFeedback = `${denialMsg}. Choose an alternative path without "${pending.command}".`;
        this._appendStepCard({
          stepIndex: pending.stepIndex,
          title: `Denied ${pending.command}`,
          detail: denialMsg,
          policyBadge,
          fsmState,
          toolName: 'run_terminal',
          status: 'conflict',
        });

        await this._runAutonomousLoop(runController);
        await this._persistSessionSafe();
        this._emitState();
        return this.getSnapshot();
      }

      await this._maybeYieldLocalVramBeforeHeavyBuild(pending.command, runController.signal);

      const shellRes = await this._runtime.executeGuardedCommand(
        {
          command: pending.command,
          workspaceRoot: pending.cwd,
          timeoutMs: pending.timeoutMs,
          tier2Approved: true,
          approvedCommand: pending.command,
          ...(this._workerId ? { workerId: this._workerId } : {}),
        },
        { signal: runController.signal },
      );

      this.ledger.markAllFileObservationsStale('tier2_shell_mutation');

      const obs = this.ledger.recordObservation({
        tool: 'run_terminal',
        summary: `Approved & ran "${shellRes.command}" -> exit ${shellRes.exitCode} (${shellRes.durationMs}ms)`,
        metadata: {
          command: shellRes.command,
          exitCode: shellRes.exitCode,
          stdout: shellRes.stdout,
          stderr: shellRes.stderr,
          truncated: shellRes.truncated,
          tier2Approved: true,
        },
      });

      if (shellRes.exitCode !== 0 && pending.hypothesisId) {
        this.ledger.falsifyHypothesis(
          pending.hypothesisId,
          `natural_exposure:${sha256Hex(shellRes.command).slice(0, 12)}`,
          `Natural Exposure: "${shellRes.command}" exited with code ${shellRes.exitCode}.`,
        );
      }

      this._appendStepCard({
        stepIndex: pending.stepIndex,
        title: `Approved & Ran ${shellRes.command}`,
        detail: obs.summary,
        policyBadge,
        fsmState,
        toolName: 'run_terminal',
        status: shellRes.exitCode === 0 ? 'ok' : 'conflict',
      });

      this._maybeAdvanceFromEpistemicProbe();
      await this._runAutonomousLoop(runController);
      await this._persistSessionSafe();
      this._emitState();
      return this.getSnapshot();
    } catch (err) {
      if (isAbortError(err) || (this._status as BdiOrchestratorStatus) === 'stopped') {
        return this.getSnapshot();
      }
      this._status = 'faulted';
      this._lastError = err instanceof Error ? err.message : String(err);
      this._emitState();
      throw err;
    } finally {
      lease?.dispose();
    }
  }

  private _maybeAdvanceFromEpistemicProbe(): void {
    if (this._hasCapability('policy_evaluate') && typeof this._runtime.evaluatePolicy === 'function') {
      return;
    }
    const desire = this._desireFrame;
    if (!desire || desire.activePolicy !== 'EPISTEMIC_PROBE') {
      return;
    }
    const freshCount = this.ledger.getFreshObservationCount();
    const gainedSinceProbe = freshCount - this._probeBaselineObsCount;
    const requiredGain =
      this._probeBaselineObsCount === 0 ? this._epistemicProbeMinObservations : 1;

    if (gainedSinceProbe >= requiredGain) {
      desire.update({
        activePolicy: 'SYMBOLIC_REVISE',
      });
    }
  }

  private async _processCertifyJobAndStream(params: {
    readonly stepIndex: number;
    readonly hypothesis: HypothesisBelief | null;
    readonly candidate: DraftedPatchCandidate;
    readonly jobResponse: CertifyJobResponse;
    readonly runController: AbortController;
    readonly sinceSeq: number;
  }): Promise<void> {
    const { stepIndex, hypothesis, candidate, jobResponse, runController, sinceSeq } = params;
    const desire = this._desireFrame;
    if (!desire) {
      return;
    }

    this._activeCertifyJobId = jobResponse.job_id;

    let latestReceipt: WriteGateReceipt | null = jobResponse.receipt
      ? {
          ...jobResponse.receipt,
          job_id: jobResponse.job_id,
          workspace_id: this._workspaceId,
          patch_sha256: candidate.patchSha256,
          viability: jobResponse.viability,
          sandbox: jobResponse.sandbox,
        }
      : null;

    let pivotedEvent: CertifierStreamEvent | null = null;
    let seenEvents = 0;
    let maxSeqSeen = sinceSeq;
    let hypothesisFalsified = hypothesis?.status === 'FALSIFIED';

    const falsifyCurrentOnce = (
      coreHash: string,
      reason: string,
      unsatCore: readonly string[] = [],
    ): void => {
      if (hypothesis && !hypothesisFalsified) {
        this.ledger.falsifyHypothesis(hypothesis.id, coreHash, reason, unsatCore);
        hypothesisFalsified = true;
      }
    };

    const targetEventCount = Math.max(0, jobResponse.event_count - sinceSeq);

    if (targetEventCount > 0 || jobResponse.event_count > sinceSeq) {
      for await (const ev of this._runtime.streamJobEvents(
        this._workspaceId,
        jobResponse.job_id,
        { sinceSeq, signal: runController.signal },
      )) {
        seenEvents += 1;
        if (ev.seq > maxSeqSeen) {
          maxSeqSeen = ev.seq;
        }
        this._onStreamEvent?.(ev);

        const topPolicy = selectTopAdmissiblePolicy(ev.efe_rankings ?? []);
        const isAntiShortcut =
          ev.event_type === 'anti_shortcut_violation' || Boolean(ev.anti_shortcut_alert);

        if (
          ev.fsm_state === 'FRICTION_WHY' ||
          (ev.previous_state === 'FRICTION_WHY' && ev.fsm_state === 'ACCEPT_VERIFY')
        ) {
          this._whyDepth = Math.min(MAX_WHY_DEPTH, this._whyDepth + 1);
        }

        desire.update({
          activeState: ev.fsm_state,
          eliminationTension:
            typeof ev.elimination_tension === 'number' ? ev.elimination_tension : undefined,
          viability: ev.viability ?? undefined,
          policyRankings:
            ev.efe_rankings && ev.efe_rankings.length > 0 ? ev.efe_rankings : undefined,
          activePolicy: topPolicy ? topPolicy.action : undefined,
          incrementWalkingFriction: isAntiShortcut,
        });

        if (topPolicy?.action === 'EPISTEMIC_PROBE') {
          this._probeBaselineObsCount = this.ledger.getFreshObservationCount();
        }

        if (isAntiShortcut) {
          const alertMsg =
            ev.anti_shortcut_alert ??
            ev.detail ??
            'AntiShortcutViolation: illegal constraint relaxation blocked.';
          this._antiShortcutAlert = alertMsg;
          falsifyCurrentOnce(
            ev.core_hash ?? 'anti_shortcut_violation',
            alertMsg,
            ev.unsat_core ?? [],
          );
          this._appendStepCard({
            stepIndex,
            title: `FRICTION_WHY ${Math.max(1, this._whyDepth)}/${MAX_WHY_DEPTH}`,
            detail: alertMsg,
            policyBadge: desire.activePolicy,
            fsmState: ev.fsm_state,
            whyDepth: Math.max(1, this._whyDepth),
            status: 'conflict',
          });
        } else if (
          ev.event_type === 'probe_required' ||
          ev.fsm_state === 'COURAGE_PIVOT' ||
          Boolean(ev.courage_pivot) ||
          Boolean(ev.probe_request)
        ) {
          pivotedEvent = ev;
          falsifyCurrentOnce(
            ev.courage_pivot?.impasse_signature ?? ev.core_hash ?? 'courage_pivot_impasse',
            ev.courage_pivot?.impasse_reason ?? ev.detail ?? 'COURAGE_PIVOT impasse',
            ev.probe_request?.unsat_core ?? ev.unsat_core ?? [],
          );
          desire.update({
            activeState: 'COURAGE_PIVOT',
            activePolicy: 'COURAGE_PIVOT',
          });
          this._appendStepCard({
            stepIndex,
            title: `COURAGE_PIVOT (${ev.courage_pivot?.impasse_reason ?? 'IMPASSE'})`,
            detail: ev.probe_request?.query ?? ev.detail ?? 'Awaiting developer boundary fact',
            policyBadge: 'COURAGE_PIVOT',
            fsmState: 'COURAGE_PIVOT',
            status: 'blocked',
          });
        } else if (
          ev.verdict === 'UNSAT' ||
          ev.event_type === 'viability_violation' ||
          (ev.unsat_core && ev.unsat_core.length > 0)
        ) {
          falsifyCurrentOnce(
            ev.core_hash ?? sha256Hex((ev.unsat_core ?? ['unsat']).join(',')).slice(0, 16),
            ev.detail ?? `Z3 UNSAT [${(ev.unsat_core ?? []).join(', ')}]`,
            ev.unsat_core ?? [],
          );
          this._appendStepCard({
            stepIndex,
            title:
              ev.fsm_state === 'FRICTION_WHY'
                ? `FRICTION_WHY ${Math.max(1, this._whyDepth)}/${MAX_WHY_DEPTH}`
                : `Z3 ${ev.fsm_state}`,
            detail: ev.detail ?? `UNSAT core: ${(ev.unsat_core ?? []).join(', ')}`,
            policyBadge: desire.activePolicy,
            fsmState: ev.fsm_state,
            whyDepth: ev.fsm_state === 'FRICTION_WHY' ? Math.max(1, this._whyDepth) : undefined,
            status: 'conflict',
          });
        } else if (ev.sandbox && !ev.sandbox.passed) {
          falsifyCurrentOnce(
            ev.core_hash ?? 'sandbox_natural_exposure',
            ev.sandbox.residual_error ?? 'Natural Exposure: sandbox empirical check failed.',
          );
          this._appendStepCard({
            stepIndex,
            title: 'ACT_EXPRESS Sandbox Failed',
            detail: ev.sandbox.residual_error ?? `Exit code ${ev.sandbox.exit_code}`,
            policyBadge: desire.activePolicy,
            fsmState: ev.fsm_state,
            status: 'conflict',
          });
        } else if (ev.event_type === 'solver_verdict' && ev.verdict === 'SAT') {
          this._appendStepCard({
            stepIndex,
            title: `Z3 ${ev.fsm_state}`,
            detail: ev.detail ?? 'Symbolic & CBF checks SAT',
            policyBadge: desire.activePolicy,
            fsmState: ev.fsm_state,
            status: 'ok',
          });
        }

        if (ev.receipt) {
          latestReceipt = {
            ...ev.receipt,
            job_id: ev.job_id,
            workspace_id: this._workspaceId,
            patch_sha256: candidate.patchSha256,
            viability: ev.viability ?? jobResponse.viability,
            sandbox: ev.sandbox ?? jobResponse.sandbox,
          };
          this._appendStepCard({
            stepIndex,
            title: `Three-Key Receipt Ready (${ev.receipt.receipt_id})`,
            detail: `SAT • V(s)=${(latestReceipt.viability?.viability_v ?? 0).toFixed(2)} • D(c)=0.00`,
            policyBadge: 'SANDBOX_COMMIT',
            fsmState: ev.fsm_state,
            status: 'certified',
          });
        }

        if (
          ev.event_type === 'receipt_ready' ||
          ev.event_type === 'probe_required' ||
          ev.event_type === 'dormant' ||
          (targetEventCount > 0 && seenEvents >= targetEventCount)
        ) {
          break;
        }
      }
    }

    if (seenEvents === 0) {
      const topRespPolicy = selectTopAdmissiblePolicy(jobResponse.efe_rankings);
      desire.update({
        activeState: jobResponse.fsm_state as EngineState,
        eliminationTension: jobResponse.elimination_tension,
        viability: jobResponse.viability,
        policyRankings: jobResponse.efe_rankings,
        activePolicy: topRespPolicy ? topRespPolicy.action : undefined,
        incrementWalkingFriction: Boolean(jobResponse.anti_shortcut_alert),
      });
      if (jobResponse.anti_shortcut_alert) {
        this._antiShortcutAlert = jobResponse.anti_shortcut_alert;
        falsifyCurrentOnce(
          jobResponse.core_hash ?? 'anti_shortcut_violation',
          jobResponse.anti_shortcut_alert,
          jobResponse.unsat_core,
        );
      } else if (jobResponse.verdict === 'UNSAT') {
        falsifyCurrentOnce(
          jobResponse.core_hash ?? 'unsat_core',
          `UNSAT: ${jobResponse.unsat_core.join(', ')}`,
          jobResponse.unsat_core,
        );
      }
    }

    const isPivot =
      pivotedEvent !== null ||
      jobResponse.status === 'awaiting_probe' ||
      jobResponse.fsm_state === 'COURAGE_PIVOT' ||
      Boolean(jobResponse.courage_pivot) ||
      Boolean(jobResponse.probe_request);

    if (isPivot) {
      const pEv = pivotedEvent as CertifierStreamEvent | null;
      const reason =
        pEv?.courage_pivot?.impasse_reason ??
        jobResponse.courage_pivot?.impasse_reason ??
        null;
      this._pendingPivot = {
        workspaceId: this._workspaceId,
        jobId: jobResponse.job_id,
        hasServerJob: true,
        candidate,
        probeRequest: pEv?.probe_request ?? jobResponse.probe_request,
        couragePivot: pEv?.courage_pivot ?? jobResponse.courage_pivot,
        coreHash: pEv?.core_hash ?? jobResponse.core_hash,
        triggerReason: reason,
        lastSeenSeq: maxSeqSeen,
      };
      desire.update({
        activeState: 'COURAGE_PIVOT',
        activePolicy: 'COURAGE_PIVOT',
      });
      this._status = 'awaiting_pivot';
      this._appendThreadItem({
        kind: 'courage_pivot',
        role: 'assistant',
        mode: 'certify',
        content:
          this._pendingPivot.probeRequest?.query ??
          'Needs Clarification: supply boundary detail to resolve rule conflict.',
      });
      await this._persistSessionSafe();
      this._emitState();
      await this._triggerIdleSleepIfPermitted('paused');
      return;
    }

    if ((jobResponse.receipt_ready || latestReceipt !== null) && latestReceipt) {
      this._antiShortcutAlert = null;
      desire.update({
        activePolicy: 'SANDBOX_COMMIT',
      });

      const pending: PendingReceiptApprovalState = {
        workspaceId: this._workspaceId,
        jobId: jobResponse.job_id,
        candidate,
        candidateReceipt: latestReceipt,
        hypothesisId: hypothesis?.id ?? null,
      };

      if (desire.autonomyMode === 'manual') {
        this._resetConsecutiveRejections();
        this._pendingApproval = pending;
        this._status = 'awaiting_approval';
        this._appendThreadItem({
          kind: 'write_gate_receipt',
          role: 'assistant',
          mode: 'certify',
          content: `Verified Change Ready (${latestReceipt.receipt_id})`,
          receiptId: latestReceipt.receipt_id,
        });
        await this._persistSessionSafe();
        this._emitState();
        await this._triggerIdleSleepIfPermitted('paused');
        return;
      }

      try {
        await this._finalizeReceiptApprovalAndCommit(pending, {
          developerId: 'bdi_auto_certified',
          deferRecoveryToCaller: true,
        });
        this._resetConsecutiveRejections();
        return;
      } catch (err) {
        if (
          err instanceof WriteGateDiagnosticLockError ||
          err instanceof WriteGateResinPredicateError
        ) {
          this._activeCertifyJobId = null;
          this._pendingApproval = null;
          await this._handleRecoverableRejection({
            err,
            desire,
            hypothesis,
            stepIndex,
            toolName: 'apply_certified_patch',
          });
          return;
        }
        throw err;
      }
    }

    this._activeCertifyJobId = null;

    if (
      desire.activePolicy !== 'EPISTEMIC_PROBE' &&
      desire.activePolicy !== 'SYMBOLIC_REVISE'
    ) {
      desire.update({ activePolicy: 'SYMBOLIC_REVISE' });
    }
    await this._persistSessionSafe();
  }

  private async _finalizeReceiptApprovalAndCommit(
    pending: PendingReceiptApprovalState,
    options: { developerId?: string; note?: string; deferRecoveryToCaller?: boolean } = {},
  ): Promise<{
    approval: ApproveJobResponse;
    signedReceipt: WriteGateReceipt;
    receiptFilePath: string;
    checkpoint: WorkspaceCheckpointRecord;
  }> {
    const desire = this._desireFrame;
    const approval = await this._runtime.approveJob(pending.workspaceId, pending.jobId, {
      developer_id: options.developerId ?? 'developer',
      note: options.note ?? null,
      commit_invariant: desire?.lockAsInvariant ?? null,
    });

    const receiptRelPath = `.kytin/receipts/${approval.receipt.receipt_id}.json`;
    const receiptFilePath = `${this._workspaceRootPath}/${receiptRelPath}`;

    let checkpoint: WorkspaceCheckpointRecord;
    let signedReceipt: WriteGateReceipt;

    this._isApplyingCertifiedPatch = true;
    try {
      checkpoint = await this.checkpointService.createCheckpoint(
        this._workspaceRootPath,
        approval.receipt.receipt_id,
        pending.candidate.manifest,
        pending.candidate.originals,
      );

      signedReceipt = {
        ...approval.receipt,
        job_id: approval.job_id,
        workspace_id: approval.workspace_id,
        patch_sha256: pending.candidate.patchSha256,
        manifest_sha256: pending.candidate.manifestSha256,
        affected_paths: [...pending.candidate.affectedPaths],
        checkpoint_id: checkpoint.checkpointId,
        viability: pending.candidateReceipt.viability,
        sandbox: pending.candidateReceipt.sandbox,
        receipt_sha256: approval.receipt_sha256,
        approved_at: approval.approved_at,
        pr_badge_markdown: approval.pr_badge_markdown,
      };

      this._writeGate.releaseReceipt(signedReceipt);
      desire?.update({ activePolicy: 'SANDBOX_COMMIT' });

      try {
        await this.toolRegistry.dispatch({
          activePolicy: 'SANDBOX_COMMIT',
          toolCall: {
            name: 'apply_certified_patch',
            args: { path: pending.candidate.relPath },
          },
          workspaceId: pending.workspaceId,
          receipt: signedReceipt,
          applyOptions: {
            skipCheckpoint: true,
            skipReceiptSigning: true,
          },
        });
      } catch (err) {
        if (
          !options.deferRecoveryToCaller &&
          (err instanceof WriteGateDiagnosticLockError ||
            err instanceof WriteGateResinPredicateError)
        ) {
          const detailText =
            err instanceof WriteGateResinPredicateError
              ? `Pre-apply hard .resin invariant violation [${err.invariantId}] at ${err.filePath}:${err.line}: ${err.detail}`
              : `Pre-apply diagnostic lock detected ${err.newErrors.length} new error(s): ${err.newErrors
                  .map((e) => `${e.filePath}:${e.line}:${e.column} ${e.message}`)
                  .join('; ')}`;
          this.ledger.recordObservation({
            tool: 'read_diagnostics',
            summary: detailText,
            contentExcerpt: detailText,
            metadata: {
              preApplyGateBlocked: true,
              code: err.code,
              ...(err instanceof WriteGateResinPredicateError
                ? {
                    invariantId: err.invariantId,
                    filePath: err.filePath,
                    line: err.line,
                    detail: err.detail,
                  }
                : {
                    newErrors: err.newErrors,
                  }),
            },
          });
          if (pending.hypothesisId) {
            this.ledger.falsifyHypothesis(
              pending.hypothesisId,
              err instanceof WriteGateResinPredicateError
                ? `resin_predicate:${err.invariantId}:${err.filePath}`
                : `diagnostic_lock:${sha256Hex(detailText).slice(0, 12)}`,
              detailText,
            );
          }
          this._rejectionFeedback = `${detailText}. Fix all errors/invariant violations before resubmitting.`;
          desire?.update({
            activePolicy: 'SYMBOLIC_REVISE',
            activeState: 'FRICTION_WHY',
          });
          this._appendStepCard({
            stepIndex: this._stepCount,
            title:
              err instanceof WriteGateResinPredicateError
                ? `Blocked by .resin rule [${err.invariantId}]`
                : 'Blocked by Pre-Apply Diagnostic Gate',
            detail: detailText,
            policyBadge: 'SYMBOLIC_REVISE',
            fsmState: 'FRICTION_WHY',
            toolName: 'apply_certified_patch',
            status: 'conflict',
          });
        }
        throw err;
      }

      const signReceiptFn =
        typeof this._runtime.signAndAppendReceipt === 'function'
          ? this._runtime.signAndAppendReceipt.bind(this._runtime)
          : this._writeGate.receiptSigner
            ? this._writeGate.receiptSigner.signAndAppendReceipt.bind(this._writeGate.receiptSigner)
            : null;

      if (signReceiptFn) {
        const envelope: SignedReceiptEnvelope = await signReceiptFn(
          this._workspaceRootPath,
          {
            receiptId: approval.receipt.receipt_id,
            jobId: approval.job_id,
            workspaceId: approval.workspace_id,
            manifestSha256: pending.candidate.manifestSha256,
            patchSha256: pending.candidate.patchSha256,
            affectedPaths: [...pending.candidate.affectedPaths],
            checkpointId: checkpoint.checkpointId,
            symbolicVerdict: signedReceipt.solver_verdict,
            vScore: signedReceipt.viability?.viability_v ?? null,
            gPiAction: desire?.activePolicy ?? 'SANDBOX_COMMIT',
            empiricalVerified: signedReceipt.empirical_verified,
            residualTension: signedReceipt.residual_tension,
            tier2Approvals: [...this._tier2ApprovalAuditLog],
            approvedAt: signedReceipt.approved_at,
            receiptSha256: signedReceipt.receipt_sha256 ?? null,
            prBadgeMarkdown: signedReceipt.pr_badge_markdown,
            rawReceipt: signedReceipt,
          },
        );
        signedReceipt = {
          ...signedReceipt,
          ledger_sequence: envelope.ledgerSequence,
          prev_receipt_sha256: envelope.prevReceiptSha256,
          canonical_payload_sha256: envelope.canonicalPayloadSha256,
          ed25519_signature_base64: envelope.ed25519SignatureBase64,
          signer_key_fingerprint: envelope.signerKeyFingerprint,
          signedEnvelope: envelope,
        };
        const existsInFs = await this._fs.exists(receiptFilePath).catch(() => false);
        if (!existsInFs) {
          const {
            receiptFilePath: _omitFile,
            publicKeyPath: _omitPub,
            ...persistedEnvelope
          } = envelope;
          await this._fs.writeFile(
            receiptFilePath,
            `${JSON.stringify(persistedEnvelope, null, 2)}\n`,
          );
        }
      } else {
        await this._fs.writeFile(receiptFilePath, `${JSON.stringify(signedReceipt, null, 2)}\n`);
      }
    } finally {
      this._isApplyingCertifiedPatch = false;
    }

    if (approval.committed_invariant) {
      this.ledger.commitCertifiedInvariant(approval.committed_invariant, approval.receipt);
    }

    for (const op of pending.candidate.manifest.operations) {
      if (op.op === 'create' || op.op === 'modify') {
        this.ledger.markPathStale(op.path);
        this.ledger.recordFileObservation({
          path: op.path,
          content: op.content ?? '',
          summary: `Applied certified patch to ${op.path} (${approval.receipt.receipt_id})`,
        });
      } else if (op.op === 'rename') {
        this.ledger.markPathStale(op.path);
        if (op.newPath) {
          this.ledger.markPathStale(op.newPath);
          const finalContent =
            op.content !== undefined
              ? op.content
              : (pending.candidate.originals.get(op.path) ?? '');
          this.ledger.recordFileObservation({
            path: op.newPath,
            content: finalContent,
            summary: `Applied certified rename ${op.path} -> ${op.newPath} (${approval.receipt.receipt_id})`,
          });
        }
      } else if (op.op === 'delete') {
        this.ledger.markPathStale(op.path);
      }
    }

    const appliedEntry: AppliedReceiptSessionEntry = {
      receiptId: approval.receipt.receipt_id,
      jobId: approval.job_id,
      patchSha256: signedReceipt.patch_sha256,
      manifestSha256: pending.candidate.manifestSha256,
      affectedPaths: [...pending.candidate.affectedPaths],
      checkpointId: checkpoint.checkpointId,
      rolledBack: false,
      appliedAt: approval.approved_at || new Date().toISOString(),
      rolledBackAt: null,
      prBadgeMarkdown: approval.pr_badge_markdown,
      diffPreviews: pending.candidate.diffPreviews,
      ...(signedReceipt.ledger_sequence !== undefined
        ? { ledgerSequence: signedReceipt.ledger_sequence }
        : {}),
      ...(signedReceipt.ed25519_signature_base64
        ? { ed25519SignatureBase64: signedReceipt.ed25519_signature_base64 }
        : {}),
      ...(signedReceipt.signer_key_fingerprint
        ? { signerKeyFingerprint: signedReceipt.signer_key_fingerprint }
        : {}),
    };
    this._appliedReceipts = [...this._appliedReceipts, appliedEntry];
    this._tier2ApprovalAuditLog = [];

    desire?.markClosure();
    this._activeCertifyJobId = null;
    this._pendingApproval = null;
    this._lastApprovedReceipt = signedReceipt;
    this._lastReceiptFilePath = receiptFilePath;
    this._status = 'completed';

    this._appendThreadItem({
      kind: 'write_gate_receipt',
      role: 'assistant',
      mode: 'certify',
      content: `Applied Verified Change (${approval.receipt.receipt_id})`,
      receiptId: approval.receipt.receipt_id,
      checkpointId: checkpoint.checkpointId,
    });

    this._appendStepCard({
      stepIndex: this._stepCount,
      title: `Committed ${pending.candidate.relPath}`,
      detail: `Receipt ${approval.receipt.receipt_id} written to ${receiptRelPath} • Checkpoint ${checkpoint.checkpointId} • D(c)=0.00`,
      policyBadge: 'SANDBOX_COMMIT',
      fsmState: 'CERTIFY_SLEEP',
      toolName: 'apply_certified_patch',
      status: 'certified',
    });

    await this._persistSessionSafe();
    this._emitState();
    await this._triggerIdleSleepIfPermitted('completed');
    return { approval, signedReceipt, receiptFilePath, checkpoint };
  }

  /**
   * Resolves a paused `COURAGE_PIVOT` impasse (`SUPPLY_FACT`, `PIVOT_STRATEGY`, or `DEFER_REM`).
   */
  public async resolveCouragePivot(
    action: CouragePivotUserAction,
    fact?: string,
  ): Promise<BdiOrchestratorSnapshot> {
    const pivot = this._pendingPivot;
    if (!pivot || this._status !== 'awaiting_pivot') {
      throw new Error('Cannot resolve COURAGE_PIVOT: orchestrator is not awaiting a pivot.');
    }

    if (action === 'DEFER_REM') {
      this.ledger.recordPtsdAnchor({
        anchor_id: `anchor-${Date.now()}-${this._nextCardSeq}`,
        root_cause_id: pivot.probeRequest?.root_cause_id ?? 'rc_deferred',
        signature: pivot.couragePivot?.impasse_signature ?? pivot.coreHash ?? 'impasse_sig',
        raw_payload:
          pivot.probeRequest?.query ??
          fact ??
          pivot.couragePivot?.impasse_reason ??
          'Deferred COURAGE_PIVOT conflict',
        frame_id: pivot.probeRequest?.frame_id ?? pivot.couragePivot?.evicted_frame_id ?? null,
        created_at: new Date().toISOString(),
        resolved: false,
      });

      return this.stopAndSleep();
    }

    const trimmedFact = (fact ?? '').trim();
    if (action === 'SUPPLY_FACT' && !trimmedFact) {
      throw new Error('resolveCouragePivot("SUPPLY_FACT") requires a non-empty empirical fact.');
    }

    const effectiveFact =
      trimmedFact ||
      `Strategy pivoted (${action}) for [${(pivot.probeRequest?.missing_variables ?? []).join(', ')}]`;

    this.ledger.recordObservation({
      tool: 'read_file',
      summary: `Developer boundary fact (${action}): ${effectiveFact}`,
      metadata: {
        source: 'courage_pivot_resolution',
        action,
      },
    });

    this._pendingPivot = null;
    this._whyDepth = 0;
    this._resetConsecutiveRejections();

    const runController = new AbortController();
    this._abortController = runController;
    this._status = 'running';
    this._emitState();
    const lease = this._jobCoordinator?.acquire(this._instanceId) ?? null;

    try {
      if (pivot.hasServerJob === false) {
        this._desireFrame?.update({
          activeState: 'ACCEPT_VERIFY',
          activePolicy: 'SYMBOLIC_REVISE',
        });
        await this._runAutonomousLoop(runController);
        await this._persistSessionSafe();
        this._emitState();
        return this.getSnapshot();
      }

      const probeResp = await this._runtime.submitProbeAnswer(
        pivot.workspaceId,
        pivot.jobId,
        {
          empirical_fact: effectiveFact,
          request_id: pivot.probeRequest?.request_id ?? null,
          provider: this._provider,
          model_id: this._modelId,
        },
        { signal: runController.signal },
      );

      if (
        pivot.candidate &&
        (probeResp.receipt_ready || probeResp.event_count > pivot.lastSeenSeq)
      ) {
        await this._processCertifyJobAndStream({
          stepIndex: this._stepCount,
          hypothesis: null,
          candidate: pivot.candidate,
          jobResponse: probeResp,
          runController,
          sinceSeq: pivot.lastSeenSeq,
        });
      }

      if (this._status === 'running' && !runController.signal.aborted) {
        const topPolicy = selectTopAdmissiblePolicy(probeResp.efe_rankings);
        this._desireFrame?.update({
          activeState: (probeResp.fsm_state as EngineState) || 'ACCEPT_VERIFY',
          eliminationTension: probeResp.elimination_tension,
          viability: probeResp.viability,
          policyRankings: probeResp.efe_rankings,
          activePolicy:
            topPolicy &&
            topPolicy.action !== 'COURAGE_PIVOT' &&
            topPolicy.action !== 'DEFER_REM' &&
            topPolicy.action !== 'SANDBOX_COMMIT'
              ? topPolicy.action
              : 'SYMBOLIC_REVISE',
        });
        await this._runAutonomousLoop(runController);
      }

      await this._persistSessionSafe();
      this._emitState();
      return this.getSnapshot();
    } catch (err) {
      if (isAbortError(err) || (this._status as BdiOrchestratorStatus) === 'stopped') {
        return this.getSnapshot();
      }
      this._status = 'faulted';
      this._lastError = err instanceof Error ? err.message : String(err);
      this._emitState();
      throw err;
    } finally {
      lease?.dispose();
    }
  }

  public async approvePendingReceipt(options?: {
    developerId?: string;
    note?: string;
  }): Promise<{
    approval: ApproveJobResponse;
    signedReceipt: WriteGateReceipt;
    receiptFilePath: string;
    checkpoint: WorkspaceCheckpointRecord;
  }> {
    if (!this._pendingApproval || this._status !== 'awaiting_approval') {
      throw new Error('No pending certified receipt is awaiting approval.');
    }
    return this._finalizeReceiptApprovalAndCommit(this._pendingApproval, options);
  }

  public async rejectPendingReceipt(
    feedback?: string,
    options: { resume?: boolean } = {},
  ): Promise<BdiOrchestratorSnapshot> {
    const pending = this._pendingApproval;
    if (!pending) {
      return this.getSnapshot();
    }

    this._writeGate.revokeReceipt(pending.candidateReceipt.receipt_id);
    if (pending.hypothesisId) {
      this.ledger.falsifyHypothesis(
        pending.hypothesisId,
        `developer_rejected:${pending.candidateReceipt.receipt_id}`,
        feedback?.trim() || 'Developer rejected staged candidate patch.',
      );
    }

    this._activeCertifyJobId = null;
    this._pendingApproval = null;
    this._rejectionFeedback = feedback?.trim() || null;
    this._desireFrame?.update({
      activePolicy: 'SYMBOLIC_REVISE',
      eliminationTension: Math.max(1.0, this._desireFrame.eliminationTension || 1.0),
    });

    if (options.resume) {
      const runController = new AbortController();
      this._abortController = runController;
      this._status = 'running';
      this._emitState();
      const lease = this._jobCoordinator?.acquire(this._instanceId) ?? null;
      try {
        await this._runAutonomousLoop(runController);
      } finally {
        lease?.dispose();
      }
      await this._persistSessionSafe();
      this._emitState();
      return this.getSnapshot();
    }

    this._status = 'idle';
    await this._persistSessionSafe();
    this._emitState();
    return this.getSnapshot();
  }

  /**
   * Deterministic Stop & Multi-Job Safe Sleep.
   */
  public async stopAndSleep(): Promise<BdiOrchestratorSnapshot> {
    const activeJobId =
      this._activeCertifyJobId ??
      (this._pendingPivot && this._pendingPivot.hasServerJob !== false
        ? this._pendingPivot.jobId
        : null) ??
      this._pendingApproval?.jobId ??
      null;

    this._status = 'stopped';
    this._activeCertifyJobId = null;
    this._pendingPivot = null;
    this._pendingTier2Command = null;
    this._pendingTier2Action = null;
    this._pendingApproval = null;
    this._abortInFlightOnly();
    this.toolRegistry.clearVirtualBuffers();

    this._desireFrame?.update({
      activeState: 'CERTIFY_SLEEP',
    });

    if (this._discoveredCapabilities === null) {
      await this._discoverCapabilities();
    }

    const activeOtherJobs = this._countOtherActiveJobs();

    if (
      activeJobId &&
      this._hasCapability('job_cancel') &&
      typeof this._runtime.cancelJob === 'function'
    ) {
      await this._runtime.cancelJob(this._workspaceId, activeJobId, {
        reason: 'user_stop_and_sleep',
        enter_sleep: !this._sleepHook && activeOtherJobs === 0,
      });
    }

    if (this._sleepHook) {
      await this._sleepHook({
        workspaceId: this._workspaceId,
        reason: 'stopped',
        status: this._status,
        activeOtherJobs,
      });
    } else if (typeof this._runtime.enterSleep === 'function' && (!activeJobId || activeOtherJobs > 0 || !this._hasCapability('job_cancel'))) {
      await this._runtime.enterSleep({
        workspace_id: this._workspaceId,
        unload_local_vram: activeOtherJobs === 0,
        flush_wal: true,
      });
    }

    await this._persistSessionSafe();
    this._emitState();
    return this.getSnapshot();
  }

  private async _maybeYieldLocalVramBeforeHeavyBuild(
    command: string,
    signal?: AbortSignal,
  ): Promise<void> {
    if (!isHeavyLocalBuildCommand(command)) {
      return;
    }
    if (this._isAutoGpuSleepEnabled && !this._isAutoGpuSleepEnabled()) {
      return;
    }
    if (this._countOtherActiveJobs() > 0) {
      return;
    }
    if (
      typeof this._runtime.getHardwareTelemetry !== 'function' ||
      typeof this._runtime.enterSleep !== 'function'
    ) {
      return;
    }
    const telemetry = await this._runtime
      .getHardwareTelemetry({ forceRefresh: true, signal })
      .catch(() => null);
    if (
      !telemetry ||
      !telemetry.available ||
      telemetry.vramHeadroomMargin >= VRAM_AUTO_SLEEP_THRESHOLD
    ) {
      return;
    }

    await this._runtime
      .enterSleep(
        {
          workspace_id: this._workspaceId,
          unload_local_vram: true,
          flush_wal: true,
        },
        signal,
      )
      .catch(() => {});

    this.ledger.recordObservation({
      tool: 'run_terminal',
      summary: `Pre-build VRAM governance yielded local GPU weights before "${command}" (headroom ${(telemetry.vramHeadroomMargin * 100).toFixed(1)}% < 25%).`,
      metadata: {
        vramGovernanceAutoSleep: true,
        vramHeadroomMargin: telemetry.vramHeadroomMargin,
        backend: telemetry.backend,
      },
    });
  }

  public async listCheckpoints(): Promise<WorkspaceCheckpointRecord[]> {
    return this.checkpointService.listCheckpoints(this._workspaceRootPath);
  }

  public async rollbackAppliedReceipt(receiptId?: string): Promise<WorkspaceCheckpointRecord> {
    let targetId = receiptId?.trim() || null;
    if (!targetId) {
      const latestActive = [...this._appliedReceipts]
        .reverse()
        .find((entry) => !entry.rolledBack);
      if (latestActive) {
        targetId = latestActive.receiptId;
      } else {
        const diskCheckpoints = await this.listCheckpoints();
        const activeDisk = diskCheckpoints.find((cp) => cp.status === 'active');
        targetId = activeDisk?.receiptId ?? null;
      }
    }

    if (!targetId) {
      throw new Error('No active certified checkpoint is available to roll back.');
    }

    let rolledBackRecord: WorkspaceCheckpointRecord;
    this._isApplyingCertifiedPatch = true;
    try {
      rolledBackRecord = await this.checkpointService.rollbackCheckpoint(
        this._workspaceRootPath,
        targetId,
      );
    } finally {
      this._isApplyingCertifiedPatch = false;
    }

    for (const entry of rolledBackRecord.entries) {
      this.ledger.markPathStale(entry.path);
      if (entry.newPath) {
        this.ledger.markPathStale(entry.newPath);
      }
    }

    this._appliedReceipts = this._appliedReceipts.map((item) =>
      item.receiptId === rolledBackRecord.receiptId ||
      item.checkpointId === rolledBackRecord.checkpointId
        ? {
            ...item,
            rolledBack: true,
            rolledBackAt: rolledBackRecord.rolledBackAt ?? new Date().toISOString(),
          }
        : item,
    );

    const revokeReceiptFn =
      typeof this._runtime.revokeReceipt === 'function'
        ? this._runtime.revokeReceipt.bind(this._runtime)
        : this._writeGate.receiptSigner
          ? this._writeGate.receiptSigner.revokeReceipt.bind(this._writeGate.receiptSigner)
          : null;

    if (revokeReceiptFn) {
      await revokeReceiptFn(
        this._workspaceRootPath,
        rolledBackRecord.receiptId,
        `Checkpoint rolled back (${rolledBackRecord.checkpointId})`,
      ).catch(() => {});
    }

    this._appendStepCard({
      stepIndex: this._stepCount,
      title: `Rolled Back Checkpoint (${rolledBackRecord.checkpointId})`,
      detail: `Reverted ${rolledBackRecord.entries.length} file operation(s) for receipt ${rolledBackRecord.receiptId}`,
      policyBadge: this._desireFrame?.activePolicy ?? 'SANDBOX_COMMIT',
      fsmState: this._desireFrame?.activeState ?? 'CERTIFY_SLEEP',
      status: 'ok',
    });

    await this._persistSessionSafe();
    this._emitState();
    return rolledBackRecord;
  }

  // ---------------------------------------------------------------------------
  // Conversational `Ask` & `Plan` Modes
  // ---------------------------------------------------------------------------

  private _buildConversationHistory(): ChatConversationHistoryEntry[] {
    const history: ChatConversationHistoryEntry[] = [];
    for (const item of this._threadItems) {
      if (
        (item.kind === 'user_message' ||
          item.kind === 'assistant_markdown' ||
          item.kind === 'plan_artifact') &&
        (item.role === 'user' || item.role === 'assistant') &&
        item.content.trim().length > 0
      ) {
        history.push({
          role: item.role,
          mode: item.mode,
          content: item.content,
        });
      }
    }
    return history.slice(-12);
  }

  private async _runConversationalTurn(
    mode: 'ask' | 'plan',
    prompt: string,
    runController: AbortController,
    maxProbeRounds = 4,
  ): Promise<StreamChatTurnResult> {
    const boundedMaxRounds = Math.min(4, Math.max(0, maxProbeRounds));
    const historySnapshot = this._buildConversationHistory();
    const probeOutputs: ChatProbeToolOutput[] = [];
    const streamingMsg = this._appendThreadItem({
      kind: mode === 'plan' ? 'plan_artifact' : 'assistant_markdown',
      role: 'assistant',
      mode,
      content: '',
      streaming: true,
    });

    try {
      for (let roundIdx = 0; roundIdx <= boundedMaxRounds; roundIdx++) {
        if (runController.signal.aborted) {
          const abortErr = new Error('Aborted');
          abortErr.name = 'AbortError';
          throw abortErr;
        }

        const allowProbes = roundIdx < boundedMaxRounds;
        const streamId = `chat-${this._sessionId}-${streamingMsg.id}-r${roundIdx}`;
        this._streamingChat = {
          streamId,
          messageId: streamingMsg.id,
          mode,
          probeRoundIndex: roundIdx,
          text: '',
          accumulatedChars: 0,
        };
        this._emitState();

        let turnRes: StreamChatTurnResult;
        try {
          if (typeof this._runtime.streamChatTurn === 'function') {
            turnRes = await this._runtime.streamChatTurn(
              {
                workspaceId: this._workspaceId,
                mode,
                prompt,
                history: historySnapshot,
                beliefSummary: this.ledger.buildBeliefSummary(),
                recentObservations: this.ledger.getRecentObservationDigests(),
                probeOutputs,
                allowReadOnlyProbes: allowProbes,
                maxProbeRounds: boundedMaxRounds,
                probeRoundIndex: roundIdx,
                provider: this._provider,
                modelId: this._modelId,
                providerBaseUrl: this._providerBaseUrl,
                streamId,
              },
              {
                signal: runController.signal,
                onDelta: (delta) => {
                  if (!this._streamingChat || delta.streamId !== this._streamingChat.streamId) {
                    return;
                  }
                  if (!delta.done && delta.deltaText.length > 0) {
                    const nextText = `${this._streamingChat.text}${delta.deltaText}`;
                    this._streamingChat = {
                      ...this._streamingChat,
                      probeRoundIndex: delta.probeRoundIndex,
                      text: nextText,
                      accumulatedChars: delta.accumulatedChars,
                    };
                    this._updateThreadMessageContent(this._streamingChat.messageId, nextText, true);
                    this._emitState();
                  }
                },
              },
            );
          } else {
            turnRes = {
              markdown:
                mode === 'plan'
                  ? `# ${prompt}\n\n## Verification Steps\n1. Inspect workspace context.\n2. Verify locked rules.`
                  : `Read-only summary for **${prompt}** (${this.ledger.getTotalObservationCount()} workspace observation(s)).`,
              ...(mode === 'plan'
                ? { planDraft: { title: prompt, affectedPaths: [] } }
                : {}),
            };
          }
        } catch (err) {
          const deniedTool = (err as { deniedToolName?: string } | undefined)?.deniedToolName;
          const errText = err instanceof Error ? err.message : String(err);
          const msgMatch = /denied non-read-only tool "([^"]+)"/.exec(errText);
          const forbiddenName = deniedTool ?? msgMatch?.[1];
          if (forbiddenName) {
            throw new PolicyToolDeniedError(
              `EPISTEMIC_PROBE:${mode}`,
              forbiddenName,
              READ_ONLY_PROBE_TOOLS,
            );
          }
          throw err;
        } finally {
          this._streamingChat = null;
        }

        const requestedProbes = turnRes.probeRequests ?? [];
        if (requestedProbes.length === 0 || !allowProbes) {
          this._updateThreadMessageContent(streamingMsg.id, turnRes.markdown, false);
          return turnRes;
        }

        for (const probe of requestedProbes) {
          if (runController.signal.aborted) {
            const abortErr = new Error('Aborted');
            abortErr.name = 'AbortError';
            throw abortErr;
          }
          const dispatchRes = await this.toolRegistry.dispatchReadOnlyConversationalProbe({
            mode,
            toolCall: {
              name: probe.name as BdiToolName,
              args: { ...probe.args },
            },
            workspaceId: this._workspaceId,
            signal: runController.signal,
          });

          if (dispatchRes.kind === 'read_file') {
            probeOutputs.push({
              name: 'read_file',
              summary: dispatchRes.observation.summary,
              content: dispatchRes.content.slice(0, 4000),
            });
          } else if (dispatchRes.kind === 'list_dir') {
            probeOutputs.push({
              name: 'list_dir',
              summary: dispatchRes.observation.summary,
              content: dispatchRes.entries.join('\n'),
            });
          } else if (dispatchRes.kind === 'grep_search') {
            probeOutputs.push({
              name: 'grep_search',
              summary: dispatchRes.observation.summary,
              content: dispatchRes.matches
                .slice(0, 30)
                .map((m) => `${m.path}:${m.lineNumber}: ${m.lineText}`)
                .join('\n'),
            });
          } else if (dispatchRes.kind === 'read_diagnostics') {
            probeOutputs.push({
              name: 'read_diagnostics',
              summary: dispatchRes.observation.summary,
              content: dispatchRes.diagnostics
                .slice(0, 30)
                .map((d) => `[${d.severity}] ${d.path}:${d.startLineNumber} ${d.message}`)
                .join('\n'),
            });
          } else if (dispatchRes.kind === 'find_symbols') {
            probeOutputs.push({
              name: 'find_symbols',
              summary: dispatchRes.observation.summary,
              content: dispatchRes.symbols
                .slice(0, 30)
                .map((s) => `${s.kind} ${s.name} (${s.path}:${s.lineNumber})`)
                .join('\n'),
            });
          }
        }
      }

      this._updateThreadMessageContent(streamingMsg.id, '', false);
      return { markdown: '' };
    } catch (err) {
      this._threadItems = this._threadItems.filter(
        (m) => !(m.id === streamingMsg.id && m.content.trim().length === 0),
      );
      throw err;
    }
  }

  /**
   * Read-only `Ask` mode (`sendAskMessage`).
   */
  public async sendAskMessage(
    prompt: string,
    options: SendChatTurnOptions = {},
  ): Promise<BdiOrchestratorSnapshot> {
    const trimmed = prompt.trim();
    if (!trimmed) {
      throw new Error('Ask message must be non-empty.');
    }

    if (options.provider) {
      this._provider = options.provider;
    }
    if (options.modelId !== undefined) {
      this._modelId = options.modelId;
    }
    this._composerMode = 'ask';

    const mentions = parseContextMentions(trimmed, this._workspaceRootPath).map((m) => m.token);
    this._appendThreadItem({
      kind: 'user_message',
      role: 'user',
      mode: 'ask',
      content: trimmed,
      ...(mentions.length > 0 ? { mentions } : {}),
    });

    this._abortInFlightOnly();
    const runController = new AbortController();
    this._abortController = runController;
    this._status = 'running';
    this._lastError = null;
    this._emitState();

    try {
      try {
        const invList = await this._runtime.listInvariants(this._workspaceId, runController.signal);
        this.ledger.hydrateCertifiedU(invList.invariants);
      } catch {
        // Offline resilient
      }

      await this._preHydrateContextMentions(trimmed, runController.signal, {
        emitStepCards: false,
      });
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }

      await this._runConversationalTurn(
        'ask',
        trimmed,
        runController,
        options.maxProbeRounds ?? 4,
      );

      this._status = 'idle';
      await this._persistSessionSafe();
      this._emitState();
      return this.getSnapshot();
    } catch (err) {
      if (isAbortError(err) || (this._status as BdiOrchestratorStatus) === 'stopped') {
        await this._persistSessionSafe();
        this._emitState();
        return this.getSnapshot();
      }
      this._status = 'idle';
      this._lastError = err instanceof Error ? err.message : String(err);
      await this._persistSessionSafe();
      this._emitState();
      throw err;
    }
  }

  private _summarizeResinFormalRepr(block: ResinInvariantBlock): string | null {
    if (block.expr) {
      return block.expr;
    }
    const parts: string[] = [];
    if (block.forbidSecretLiteral) {
      parts.push('forbid_secret_literal: true');
    }
    if (block.forbidLayerImports.length > 0) {
      parts.push(`forbid_layer_import: [${block.forbidLayerImports.join(', ')}]`);
    }
    if (block.maxLines !== null) {
      parts.push(`max_lines: ${block.maxLines}`);
    }
    if (block.forbidImports.length > 0) {
      parts.push(`forbid_import: [${block.forbidImports.join(', ')}]`);
    }
    if (block.forbidPatterns.length > 0) {
      parts.push(`forbid_pattern: [${block.forbidPatterns.join(', ')}]`);
    }
    if (block.requirePatterns.length > 0) {
      parts.push(`require_pattern: [${block.requirePatterns.join(', ')}]`);
    }
    return parts.length > 0 ? parts.join('; ') : null;
  }

  private async _loadLocalResinInvariantsForPlan(): Promise<InvariantItem[]> {
    try {
      const resinPath = await resolveWorkspacePathWithFs(
        this._fs,
        '.kytin/invariants.resin',
        this._workspaceRootPath,
        { forbidGitInternal: true },
      );
      if (!(await this._fs.exists(resinPath))) {
        return [];
      }
      const raw = await this._fs.readFile(resinPath);
      const parsed = parseResinFile(raw, { expandIncludes: true });
      return parsed.blocks
        .filter((b) => !b.deprecated)
        .map((b) => ({
          invariant_id: b.id,
          root_cause_id: b.fromInclude ? `resin:${b.fromInclude}:${b.id}` : `resin:${b.id}`,
          statement: b.rule,
          formal_repr: this._summarizeResinFormalRepr(b),
          falsifiable: true,
          superseded_by: null,
          created_at: new Date().toISOString(),
        }));
    } catch {
      return [];
    }
  }

  private async _hydrateLocalResinIntoLedger(): Promise<InvariantItem[]> {
    const localItems = await this._loadLocalResinInvariantsForPlan();
    if (localItems.length === 0) {
      return [];
    }
    const existingIds = new Set(this.ledger.certifiedU.map((inv) => inv.invariant_id));
    const freshLocal = localItems.filter((item) => !existingIds.has(item.invariant_id));
    if (freshLocal.length > 0) {
      this.ledger.hydrateCertifiedU(freshLocal);
    }
    return localItems;
  }

  private async _evaluatePlanInvariantCrossCheck(
    prompt: string,
    markdown: string,
    checkedInvariants: readonly InvariantItem[],
    modelReportedConflicts: readonly string[],
  ): Promise<PlanInvariantConflictWarning[]> {
    const warnings: PlanInvariantConflictWarning[] = [];
    const seenKeys = new Set<string>();

    const addWarning = (invariantId: string, statement: string, reason: string): void => {
      const key = `${invariantId}:${reason}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        warnings.push({ invariantId, statement, reason });
      }
    };

    for (const reported of modelReportedConflicts) {
      const matched = checkedInvariants.find(
        (inv) =>
          reported.includes(inv.invariant_id) ||
          reported.toLowerCase().includes(inv.statement.toLowerCase()),
      );
      addWarning(
        matched?.invariant_id ?? 'plan_conflict',
        matched?.statement ?? reported,
        reported,
      );
    }

    try {
      const previewResp = await this._runtime.lockInvariant(this._workspaceId, {
        rule: prompt,
        statement: prompt,
        commit: false,
        provider: this._provider,
        model_id: this._modelId,
      });
      if (previewResp.preview.solver_verdict === 'UNSAT' || previewResp.verified === false) {
        const cores = previewResp.preview.unsat_core ?? [];
        if (cores.length > 0) {
          for (const coreId of cores) {
            const matched = checkedInvariants.find((i) => i.invariant_id === coreId);
            addWarning(
              coreId,
              matched?.statement ?? coreId,
              `Symbolic pre-check reported UNSAT conflict with ${coreId}.`,
            );
          }
        } else {
          addWarning(
            'symbolic_precheck',
            previewResp.preview.statement || prompt,
            'Symbolic pre-check detected an unsatisfiable constraint against locked rules.',
          );
        }
      }
    } catch {
      // Offline / mock engines without preview support degrade gracefully
    }

    const combinedLower = `${prompt}\n${markdown}`.toLowerCase();
    if (/\b(?:bypass|disable|ignore|remove|drop|allow\s+negative)\b/.test(combinedLower)) {
      for (const inv of checkedInvariants) {
        const tokens = inv.statement
          .toLowerCase()
          .split(/[^a-z0-9_]+/)
          .filter((w) => w.length >= 4);
        if (tokens.some((tok) => combinedLower.includes(tok))) {
          addWarning(
            inv.invariant_id,
            inv.statement,
            `Plan mentions bypassing or relaxing locked rule "${inv.statement}".`,
          );
        }
      }
    }

    return warnings;
  }

  /**
   * Read-only `Plan` mode (`sendPlanMessage`) with `Certified U` & `.resin` invariant pre-check.
   */
  public async sendPlanMessage(
    prompt: string,
    options: SendChatTurnOptions = {},
  ): Promise<BdiOrchestratorSnapshot> {
    const trimmed = prompt.trim();
    if (!trimmed) {
      throw new Error('Plan prompt must be non-empty.');
    }

    if (options.provider) {
      this._provider = options.provider;
    }
    if (options.modelId !== undefined) {
      this._modelId = options.modelId;
    }
    this._composerMode = 'plan';

    const mentions = parseContextMentions(trimmed, this._workspaceRootPath).map((m) => m.token);
    this._appendThreadItem({
      kind: 'user_message',
      role: 'user',
      mode: 'plan',
      content: trimmed,
      ...(mentions.length > 0 ? { mentions } : {}),
    });

    this._abortInFlightOnly();
    const runController = new AbortController();
    this._abortController = runController;
    this._status = 'running';
    this._lastError = null;
    this._emitState();

    try {
      let activeInvariants: InvariantItem[] = [];
      try {
        const invList = await this._runtime.listInvariants(this._workspaceId, runController.signal);
        this.ledger.hydrateCertifiedU(invList.invariants);
        activeInvariants = invList.invariants.filter((i) => i.superseded_by === null);
      } catch {
        activeInvariants = this.ledger.certifiedU.filter((i) => i.superseded_by === null);
      }

      const localResinRules = await this._loadLocalResinInvariantsForPlan();
      for (const localRule of localResinRules) {
        if (!activeInvariants.some((i) => i.invariant_id === localRule.invariant_id)) {
          activeInvariants.push(localRule);
        }
      }

      await this._preHydrateContextMentions(trimmed, runController.signal, {
        emitStepCards: false,
      });
      if (runController.signal.aborted) {
        return this.getSnapshot();
      }

      const turnRes = await this._runConversationalTurn(
        'plan',
        trimmed,
        runController,
        options.maxProbeRounds ?? 4,
      );

      const planTitle = turnRes.planDraft?.title?.trim() || trimmed;
      const observedPaths = this.ledger.observations
        .map((o) => o.path)
        .filter((p): p is string => Boolean(p && p !== '.'));
      const affectedPaths =
        turnRes.planDraft?.affectedPaths && turnRes.planDraft.affectedPaths.length > 0
          ? [...turnRes.planDraft.affectedPaths]
          : Array.from(new Set(observedPaths));

      const conflictWarnings = await this._evaluatePlanInvariantCrossCheck(
        trimmed,
        turnRes.markdown,
        activeInvariants,
        turnRes.planDraft?.potentialRuleConflicts ?? [],
      );

      const planArtifact: PlanArtifact = {
        planId: `plan-${Date.now()}-${this._nextPlanSeq++}`,
        title: planTitle,
        markdown: turnRes.markdown,
        affectedPaths,
        checkedInvariants: activeInvariants,
        conflictWarnings,
        createdAt: new Date().toISOString(),
      };
      this._planArtifacts = [...this._planArtifacts, planArtifact];

      const lastPlanMsg = [...this._threadItems]
        .reverse()
        .find((m) => m.kind === 'plan_artifact' && !m.plan);
      if (lastPlanMsg) {
        this._updateThreadMessageContent(lastPlanMsg.id, turnRes.markdown, false, {
          plan: planArtifact,
        });
      } else {
        this._appendThreadItem({
          kind: 'plan_artifact',
          role: 'assistant',
          mode: 'plan',
          content: turnRes.markdown,
          plan: planArtifact,
        });
      }

      this._status = 'idle';
      await this._persistSessionSafe();
      this._emitState();
      return this.getSnapshot();
    } catch (err) {
      if (isAbortError(err) || (this._status as BdiOrchestratorStatus) === 'stopped') {
        await this._persistSessionSafe();
        this._emitState();
        return this.getSnapshot();
      }
      this._status = 'idle';
      this._lastError = err instanceof Error ? err.message : String(err);
      await this._persistSessionSafe();
      this._emitState();
      throw err;
    }
  }

  public async executePlanInCertify(
    planIdOrArtifact?: string | PlanArtifact,
    options: {
      readonly lockAsInvariant?: boolean;
      readonly autonomyMode?: BdiAutonomyMode;
    } = {},
  ): Promise<BdiOrchestratorSnapshot> {
    let plan: PlanArtifact | undefined;
    if (planIdOrArtifact && typeof planIdOrArtifact === 'object') {
      plan = planIdOrArtifact;
    } else if (typeof planIdOrArtifact === 'string' && planIdOrArtifact.trim()) {
      plan = this._planArtifacts.find((p) => p.planId === planIdOrArtifact.trim());
      if (!plan) {
        throw new Error(`Plan "${planIdOrArtifact}" was not found in current session.`);
      }
    } else {
      plan = this._planArtifacts.at(-1);
    }
    if (!plan) {
      throw new Error('No drafted PlanArtifact is available to execute.');
    }

    this._composerMode = 'certify';
    this._appendThreadItem({
      kind: 'user_message',
      role: 'user',
      mode: 'certify',
      content: `Build & Verify: ${plan.title}`,
    });
    return this.startDesire({
      goal: plan.title,
      lockAsInvariant: options.lockAsInvariant,
      autonomyMode: options.autonomyMode,
      skipUserThreadEcho: true,
    });
  }

  // ---------------------------------------------------------------------------
  // Session Lifecycle & Cold-Restart SHA-256 Disk Re-Hashing
  // ---------------------------------------------------------------------------

  public async listSessions(): Promise<BdiSessionSummary[]> {
    const summaries = await this.sessionStore.listSessions(this._workspaceRootPath);
    this._sessionSummaries = summaries;
    return summaries;
  }

  public async startNewSession(): Promise<BdiOrchestratorSnapshot> {
    await this._persistSessionSafe();
    this._abortInFlightOnly();
    this.toolRegistry.clearVirtualBuffers();

    this._desireFrame?.dispose();
    this._desireFrame = null;
    this._sessionId = nextSessionId();
    this._sessionCreatedAt = new Date().toISOString();
    this._hasPersistedCurrentSession = false;

    this._status = 'idle';
    this._stepCount = 0;
    this._whyDepth = 0;
    this._steps = [];
    this._appliedReceipts = [];
    this._threadItems = [];
    this._planArtifacts = [];
    this._streamingProposal = null;
    this._streamingChat = null;
    this._antiShortcutAlert = null;
    this._pendingPivot = null;
    this._pendingTier2Command = null;
    this._pendingTier2Action = null;
    this._pendingApproval = null;
    this._lastApprovedReceipt = null;
    this._lastReceiptFilePath = null;
    this._lastError = null;
    this._rejectionFeedback = null;
    this._consecutiveRejectionCount = 0;
    this._consecutiveRejectionSummaries = [];
    this._preserveSymbolicRevisePolicyForNextStep = false;
    this._activeCertifyJobId = null;

    this.ledger.restoreFromSnapshot({
      schemaVersion: 1,
      observations: [],
      hypotheses: [],
      ptsdAnchors: [],
    });

    try {
      const invList = await this._runtime.listInvariants(this._workspaceId);
      this.ledger.hydrateCertifiedU(invList.invariants);
    } catch {
      // Offline resilient
    }
    await this._hydrateLocalResinIntoLedger();
    this._hydrateSharedBeliefsAndAnchors();

    this._sessionSummaries = await this.sessionStore.listSessions(this._workspaceRootPath);
    this._emitState();
    return this.getSnapshot();
  }

  private _hydrateSharedBeliefsAndAnchors(): void {
    if (!(this._fs instanceof NodeKytinFs)) {
      return;
    }
    try {
      const status = getSharedBeliefStatus(this._workspaceRootPath);
      const existingSignatures = new Set(this.ledger.ptsdAnchors.map((a) => a.signature));

      for (const anchor of status.ptsdAnchors) {
        if (!existingSignatures.has(anchor.coreKey)) {
          existingSignatures.add(anchor.coreKey);
          this.ledger.recordPtsdAnchor({
            anchor_id: `ptsd-${fnv1a32Hex(anchor.coreKey)}`,
            root_cause_id: anchor.invariantId,
            signature: anchor.coreKey,
            raw_payload: JSON.stringify({
              file: anchor.file,
              invariantId: anchor.invariantId,
              lesson: anchor.lesson,
              streakCount: anchor.streakCount,
              ruleFingerprint: anchor.ruleFingerprint,
              expiresAt: anchor.expiresAt,
            }),
            frame_id: null,
            created_at: anchor.timestamp,
            resolved: false,
          });
        }
      }

      for (const streak of status.activeStreaks) {
        if (this.ledger.getCoreRepeatCount(streak.coreKey) === 0) {
          const hyp = this.ledger.recordHypothesis({
            claim: `External ${streak.lastAgent ?? streak.lastSource} edit on ${streak.file}:${streak.line}`,
            rationale: 'Hydrated active shared workspace falsification streak.',
          });
          this.ledger.falsifyHypothesis(
            hyp.id,
            streak.coreKey,
            `${streak.streakCount}x external block on [${streak.invariantId}] at ${streak.file}:${streak.line}: ${streak.rule}`,
            [streak.invariantId, streak.coreKey],
          );
        }
      }
    } catch {
      // Offline / corrupted shared-beliefs ring degrades gracefully
    }
  }

  private _selectTopPtsdAnchorsForStep(desireGoal: string): ProposerPtsdAnchorDigest[] {
    if (!(this._fs instanceof NodeKytinFs)) {
      return [];
    }
    try {
      const targetFiles = new Set<string>();
      for (const obs of this.ledger.observations) {
        if (obs.status === 'FRESH' && obs.path && obs.path !== '.') {
          targetFiles.add(obs.path);
        }
      }
      try {
        for (const m of parseContextMentions(desireGoal, this._workspaceRootPath)) {
          if (m.kind === 'file' && m.path) {
            targetFiles.add(m.path);
          }
        }
      } catch {
        // Ignore mention parsing issues
      }

      const activeAnchors = readActiveRepoPtsdAnchors(this._workspaceRootPath, {
        targetFiles: Array.from(targetFiles),
        limit: 5,
      });
      return activeAnchors.map((a) => ({
        invariantId: a.invariantId,
        file: a.file,
        lesson: a.lesson,
        streakCount: a.streakCount,
      }));
    } catch {
      return [];
    }
  }

  public async resumeSession(sessionId: string): Promise<BdiOrchestratorSnapshot> {
    this._abortInFlightOnly();
    this.toolRegistry.clearVirtualBuffers();

    const persisted = await this.sessionStore.loadSession(this._workspaceRootPath, sessionId);
    if (!persisted) {
      throw new Error(`BDI session "${sessionId}" was not found in .kytin/sessions/.`);
    }

    this._sessionId = persisted.sessionId;
    this._sessionCreatedAt = persisted.createdAt;
    this._hasPersistedCurrentSession = true;
    this._workspaceId = persisted.workspaceId || this._workspaceId;
    this._autonomyMode = persisted.autonomyMode;
    this._composerMode = persisted.composerMode ?? 'certify';
    this._provider = persisted.provider;
    this._modelId = persisted.modelId;
    this._stepCount = persisted.stepCount;
    this._whyDepth = persisted.whyDepth;

    this._status =
      persisted.status === 'running' || persisted.status === 'awaiting_approval'
        ? 'idle'
        : persisted.status;

    this._steps = [...persisted.steps];
    let maxCardSeq = 0;
    for (const s of this._steps) {
      const m = /^bdi-step-(\d+)$/.exec(s.id);
      if (m) {
        maxCardSeq = Math.max(maxCardSeq, Number(m[1]));
      }
    }
    this._nextCardSeq = Math.max(this._nextCardSeq, maxCardSeq + 1);

    this._threadItems = (persisted.threadItems ?? []).map((item) =>
      item.streaming ? { ...item, streaming: false } : item,
    );
    let maxMsgSeq = 0;
    for (const msg of this._threadItems) {
      const m = /^turn-(\d+)$/.exec(msg.id);
      if (m) {
        maxMsgSeq = Math.max(maxMsgSeq, Number(m[1]));
      }
    }
    this._nextMsgSeq = Math.max(this._nextMsgSeq, maxMsgSeq + 1);

    this._planArtifacts = [...(persisted.planArtifacts ?? [])];
    this._appliedReceipts = [...(persisted.appliedReceipts ?? [])];
    this._lastApprovedReceipt = persisted.lastApprovedReceipt ?? null;
    this._lastReceiptFilePath = persisted.lastReceiptFilePath ?? null;
    this._streamingProposal = null;
    this._streamingChat = null;
    this._antiShortcutAlert = null;
    this._pendingApproval = null;
    this._activeCertifyJobId = null;
    this._lastError = null;
    this._rejectionFeedback = null;

    this._pendingPivot = persisted.pendingPivot
      ? {
          workspaceId: persisted.pendingPivot.workspaceId,
          jobId: persisted.pendingPivot.jobId,
          hasServerJob: persisted.pendingPivot.hasServerJob,
          candidate: null,
          probeRequest: persisted.pendingPivot.probeRequest,
          couragePivot: persisted.pendingPivot.couragePivot,
          coreHash: persisted.pendingPivot.coreHash,
          triggerReason: persisted.pendingPivot.triggerReason,
          lastSeenSeq: persisted.pendingPivot.lastSeenSeq,
        }
      : null;
    this._pendingTier2Command = persisted.pendingTier2Command
      ? { ...persisted.pendingTier2Command }
      : null;
    this._pendingTier2Action = persisted.pendingTier2Action
      ? { ...persisted.pendingTier2Action }
      : persisted.pendingTier2Command
        ? { kind: 'shell', ...persisted.pendingTier2Command }
        : null;

    this._desireFrame?.dispose();
    if (persisted.desireFrame) {
      this._desireFrame = DesireFrame.fromSnapshot(persisted.desireFrame);
      this._disposables.add(
        this._desireFrame.onDidChange(() => {
          this._emitState();
        }),
      );
    } else {
      this._desireFrame = null;
    }

    // 1. Restore empirical observations, hypotheses/falsifications (`coreHash`), and `PTSDAnchor`s
    this.ledger.restoreFromSnapshot(persisted.ledgerSnapshot);

    // 2. Best-effort re-hydration of authoritative `CERTIFIED_U` invariants from `kytin-certifier`
    try {
      const invResp = await this._runtime.listInvariants(this._workspaceId);
      this.ledger.hydrateCertifiedU(invResp.invariants);
    } catch {
      // Offline resilient
    }

    // 3. Cold-restart SHA-256 disk re-hashing of every restored FRESH file observation
    const checkedPaths = new Set<string>();
    for (const obs of this.ledger.observations) {
      if (obs.status !== 'FRESH' || !obs.path || !obs.sha256 || checkedPaths.has(obs.path)) {
        continue;
      }
      checkedPaths.add(obs.path);
      try {
        const absPath = await resolveWorkspacePathWithFs(
          this._fs,
          obs.path,
          this._workspaceRootPath,
          { context: `resume_rehash:${obs.path}` },
        );
        const exists = await this._fs.exists(absPath);
        if (!exists) {
          this.ledger.markPathStale(obs.path);
        } else {
          const liveContent = await this._fs.readFile(absPath);
          const liveSha = sha256Hex(liveContent);
          if (liveSha.toLowerCase() !== obs.sha256.toLowerCase()) {
            this.ledger.markPathStale(obs.path, liveSha);
          }
        }
      } catch {
        this.ledger.markPathStale(obs.path);
      }
    }

    await this._persistSessionSafe();
    this._sessionSummaries = await this.sessionStore.listSessions(this._workspaceRootPath);
    this._emitState();
    return this.getSnapshot();
  }

  public dispose(): void {
    this._abortInFlightOnly();
    this._desireFrame?.dispose();
    this._stateEmitter.dispose();
    this._disposables.dispose();
  }
}

export type { ContextMention };
export { parseContextMentions };
