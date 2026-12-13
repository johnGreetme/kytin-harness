/**
 * Authoritative `@kytin/core` <-> `kytin-certifier` v0.3.1+ Wire Contracts,
 * Multi-File `PatchManifest` Digesting, Model Routing, & Plain-English Glossary (`common/types.ts`).
 *
 * Every wire model matches `kytin-certifier/src/kytin_certifier/api/schemas.py`
 * (`ConfigDict(extra="forbid")`) 1:1.
 *
 * Zero VS Code coupling, zero OpenClaw-style Hands, and zero browser globals.
 */

import crypto from 'node:crypto';
import {
  buildManifestDiff,
  formatFileDiffToUnified,
  type FileDiffPreview,
  type PatchFileOpKind,
  type PatchManifest,
} from './diffHunks.js';
import { normalizePosixPath } from './fs.js';

// ---------------------------------------------------------------------------
// Brand Identity Constants
// ---------------------------------------------------------------------------

export const KYTIN_PRODUCT_NAME = 'Kytin Harness';
export const KYTIN_HERO_SLOGAN = 'Proof before disk.';
export const KYTIN_HERO_SUBHEADING =
  'Deterministic verification for AI coding agents—in any editor.';

// ---------------------------------------------------------------------------
// Providers, Engine FSM States, & Verdicts (`schemas.py`)
// ---------------------------------------------------------------------------

export type ProviderChoice =
  | 'llama_server'
  | 'vllm'
  | 'gemini'
  | 'claude'
  | 'grok'
  | 'mock';

export type KytinProviderId = ProviderChoice;

export type CloudBYOKProvider = 'gemini' | 'claude' | 'grok';

export const SUPPORTED_LLM_BACKENDS: readonly ProviderChoice[] = Object.freeze([
  'llama_server',
  'vllm',
  'gemini',
  'claude',
  'grok',
  'mock',
] as const);

export const CLOUD_BYOK_PROVIDERS: readonly CloudBYOKProvider[] = Object.freeze([
  'gemini',
  'claude',
  'grok',
] as const);

export function isCloudBYOKProvider(provider: string): provider is CloudBYOKProvider {
  return provider === 'gemini' || provider === 'claude' || provider === 'grok';
}

export type EngineState =
  | 'BOOT'
  | 'INTAKE_DAM'
  | 'ACCEPT_VERIFY'
  | 'FRICTION_WHY'
  | 'COURAGE_PIVOT'
  | 'ACT_EXPRESS'
  | 'DREAM_REM'
  | 'CERTIFY_SLEEP';

export type SolverVerdict = 'PENDING' | 'SAT' | 'UNSAT' | 'UNKNOWN';

export type PolicyAction =
  | 'EPISTEMIC_PROBE'
  | 'SYMBOLIC_REVISE'
  | 'SANDBOX_COMMIT'
  | 'COURAGE_PIVOT'
  | 'DEFER_REM'
  | (string & {});

export interface PTSDAnchor {
  readonly anchor_id: string;
  readonly root_cause_id: string;
  readonly signature: string;
  readonly raw_payload: string;
  readonly frame_id?: string | null;
  readonly created_at: string;
  readonly resolved: boolean;
}

// ---------------------------------------------------------------------------
// Exact `kytin-certifier` v0.3.1+ Pydantic Wire Contracts (`api/schemas.py`)
// ---------------------------------------------------------------------------

export interface TrackedPremiseInput {
  readonly premise_id: string;
  readonly description?: string;
  readonly smt2_assertion: string;
}

export type KytinServerCapability =
  | 'policy_evaluate'
  | 'job_cancel'
  | 'explicit_sleep';

export interface HealthResponse {
  readonly status: 'ok' | 'degraded';
  readonly version: string;
  readonly diana_os_core_online: boolean;
  readonly diana_os_core_status: 'online' | 'offline';
  readonly bwrap_available: boolean;
  readonly sandbox_backend: 'bwrap' | 'subprocess_rlimit';
  readonly supported_backends: string[];
  readonly capabilities?: readonly string[];
}

export interface InvariantItem {
  readonly invariant_id: string;
  readonly root_cause_id: string;
  readonly statement: string;
  readonly formal_repr: string | null;
  readonly falsifiable: boolean;
  readonly superseded_by: string | null;
  readonly created_at: string;
}

export type CertifiedInvariant = InvariantItem;

export interface InvariantListResponse {
  readonly workspace_id: string;
  readonly count: number;
  readonly invariants: InvariantItem[];
}

export interface WriteGateReceiptModel {
  readonly receipt_id: string;
  readonly frame_id: string;
  readonly root_cause_id: string;
  readonly solver_verdict: 'SAT';
  readonly empirical_verified: boolean;
  readonly residual_tension: number;
  readonly issued_at: string;
}

export interface ResinRulePreview {
  readonly statement: string;
  readonly declarations: string[];
  readonly tracked_premises: TrackedPremiseInput[];
  readonly target_state: string;
  readonly formal_repr: string;
  readonly resin_dsl: Record<string, unknown>;
  readonly solver_verdict: 'SAT' | 'UNSAT' | 'UNKNOWN';
  readonly unsat_core: string[];
  readonly core_hash: string | null;
}

export interface LockInvariantRequest {
  readonly rule?: string | null;
  readonly statement?: string | null;
  readonly invariant_id?: string | null;
  readonly root_cause_id?: string | null;
  readonly declarations?: string[];
  readonly formal_hint?: string | null;
  readonly commit?: boolean;
  readonly sandbox_code?: string | null;
  readonly provider?: ProviderChoice;
  readonly model_id?: string | null;
  readonly provider_base_url?: string | null;
  readonly auth_scheme?: string;
}

export interface LockInvariantResponse {
  readonly workspace_id: string;
  readonly verified: boolean;
  readonly committed: boolean;
  readonly preview: ResinRulePreview;
  readonly invariant: InvariantItem | null;
  readonly receipt: WriteGateReceiptModel | null;
}

export interface ViabilitySnapshotModel {
  readonly viability_v: number;
  readonly is_viable: boolean;
  readonly bottleneck_margin: string;
  readonly margins: Record<string, number>;
  readonly cbf_admissible: boolean;
  readonly cbf_unsat_core: string[];
}

export interface ScoredPolicySummary {
  readonly policy_id: string;
  readonly action: PolicyAction;
  readonly admissible: boolean;
  readonly v_current: number;
  readonly v_next: number;
  readonly pragmatic_risk: number;
  readonly epistemic_ambiguity: number;
  readonly post_elimination_tension: number;
  readonly efe_score: number;
  readonly probability: number;
}

export interface EmpiricalProbeModel {
  readonly request_id: string;
  readonly frame_id: string;
  readonly root_cause_id: string;
  readonly probe_kind: 'RETRIEVAL_QUERY' | 'SANDBOX_PROBE';
  readonly query: string;
  readonly missing_variables: string[];
  readonly unsat_core: string[];
}

export interface CouragePivotSummary {
  readonly evicted_frame_id: string;
  readonly pivoted_frame_id: string;
  readonly strategy: string;
  readonly impasse_reason: string;
  readonly impasse_signature: string | null;
}

export interface SandboxExecutionSummary {
  readonly passed: boolean;
  readonly exit_code: number;
  readonly backend: 'bwrap' | 'subprocess_rlimit' | 'analytical_exempt';
  readonly timed_out: boolean;
  readonly residual_error: string | null;
  readonly counterexamples: string[];
}

export type CertifierEventType =
  | 'fsm_transition'
  | 'solver_verdict'
  | 'anti_shortcut_violation'
  | 'viability_violation'
  | 'probe_required'
  | 'sandbox_result'
  | 'receipt_ready'
  | 'job_approved'
  | 'dormant';

export interface CertifierStreamEvent {
  readonly seq: number;
  readonly job_id: string;
  readonly workspace_id: string;
  readonly event_type: CertifierEventType;
  readonly fsm_state: EngineState;
  readonly previous_state?: string | null;
  readonly verdict?: SolverVerdict | null;
  readonly elimination_tension?: number | null;
  readonly viability?: ViabilitySnapshotModel | null;
  readonly efe_rankings?: ScoredPolicySummary[];
  readonly unsat_core?: string[];
  readonly core_hash?: string | null;
  readonly anti_shortcut_alert?: string | null;
  readonly probe_request?: EmpiricalProbeModel | null;
  readonly courage_pivot?: CouragePivotSummary | null;
  readonly sandbox?: SandboxExecutionSummary | null;
  readonly receipt_ready?: boolean;
  readonly receipt?: WriteGateReceiptModel | null;
  readonly detail?: string | null;
  readonly message?: string | null;
  readonly timestamp: string;
}

export interface CertifyJobRequest {
  readonly claims?: string[];
  readonly patch?: string | null;
  readonly target_state?: string | null;
  readonly target_assertions?: string[];
  readonly declarations?: string[];
  readonly tracked_premises?: TrackedPremiseInput[];
  readonly sandbox_code?: string | null;
  readonly syllogism?: [string, string, string] | null;
  readonly target_state_dict?: Record<string, unknown> | null;
  readonly current_state_dict?: Record<string, unknown> | null;
  readonly resin_dsl?: string | null;
  readonly custom_margins?: Record<string, number>;
  readonly vram_ratio?: number | null;
  readonly alpha_cbf?: number;
  readonly invariant_id?: string | null;
  readonly invariant_statement?: string | null;
  readonly invariant_formal_repr?: string | null;
  readonly commit_on_approve?: boolean;
  readonly provider?: ProviderChoice;
  readonly model_id?: string | null;
  readonly provider_base_url?: string | null;
  readonly auth_scheme?: string;
}

export type CertifyJobStatus =
  | 'ready_for_approval'
  | 'awaiting_probe'
  | 'blocked'
  | 'approved'
  | 'cancelled';

export interface CertifyJobResponse {
  readonly job_id: string;
  readonly workspace_id: string;
  readonly root_cause_id: string;
  readonly status: CertifyJobStatus;
  readonly fsm_state: EngineState | string;
  readonly verdict: SolverVerdict;
  readonly elimination_tension: number;
  readonly viability: ViabilitySnapshotModel | null;
  readonly efe_rankings: ScoredPolicySummary[];
  readonly unsat_core: string[];
  readonly core_hash: string | null;
  readonly anti_shortcut_alert: string | null;
  readonly probe_request: EmpiricalProbeModel | null;
  readonly courage_pivot: CouragePivotSummary | null;
  readonly sandbox: SandboxExecutionSummary | null;
  readonly receipt_ready: boolean;
  readonly receipt: WriteGateReceiptModel | null;
  readonly event_count: number;
}

export interface ProbeAnswerRequest {
  readonly empirical_fact: string;
  readonly request_id?: string | null;
  readonly updated_claims?: string[] | null;
  readonly updated_target_state?: string | null;
  readonly declarations?: string[] | null;
  readonly tracked_premises?: TrackedPremiseInput[] | null;
  readonly sandbox_code?: string | null;
  readonly custom_margins?: Record<string, number> | null;
  readonly provider?: ProviderChoice | null;
  readonly model_id?: string | null;
  readonly provider_base_url?: string | null;
  readonly auth_scheme?: string;
}

export interface ApproveJobRequest {
  readonly developer_id?: string;
  readonly note?: string | null;
  readonly commit_invariant?: boolean | null;
}

export interface ApproveJobResponse {
  readonly job_id: string;
  readonly workspace_id: string;
  readonly status: 'approved';
  readonly developer_id: string;
  readonly approved_at: string;
  readonly receipt: WriteGateReceiptModel;
  readonly receipt_sha256: string;
  readonly committed_invariant: InvariantItem | null;
  readonly pr_badge_markdown: string;
}

export interface EvaluatePolicyRequest {
  readonly desire_goal: string;
  readonly observation_count?: number;
  readonly stale_observation_count?: number;
  readonly failed_test_count?: number;
  readonly unresolved_core_hashes?: string[];
  readonly repeated_core_count?: number;
  readonly why_depth?: number;
  readonly has_candidate_patch?: boolean;
  readonly custom_margins?: Record<string, number>;
}

export type PolicyEvaluateRequest = EvaluatePolicyRequest;

export interface PolicyRankItem {
  readonly action: PolicyAction;
  readonly g_score: number;
  readonly probability: number;
  readonly cbf_admissible: boolean;
}

export interface PolicyViabilityModel {
  readonly v_score: number;
  readonly admissible: boolean;
  readonly cbf_forward_invariant: boolean;
  readonly margins: Record<string, number>;
  readonly vram_ratio: number;
}

export type RecommendedPolicyAction =
  | 'EPISTEMIC_PROBE'
  | 'SYMBOLIC_REVISE'
  | 'COURAGE_PIVOT'
  | 'DEFER_REM'
  | 'SANDBOX_COMMIT';

export interface EvaluatePolicyResponse {
  readonly workspace_id: string;
  readonly evaluated_at: string;
  readonly recommended_policy: RecommendedPolicyAction;
  readonly cbf_admissible: boolean;
  readonly viability: PolicyViabilityModel;
  readonly policy_ranking: PolicyRankItem[];
  readonly courage_pivot_triggered: boolean;
  readonly trigger_reason: string | null;
}

export type PolicyEvaluateResponse = EvaluatePolicyResponse;

export interface CancelJobRequest {
  readonly reason?: string;
  readonly enter_sleep?: boolean;
}

export interface CancelJobResponse {
  readonly job_id: string;
  readonly workspace_id: string;
  readonly cancelled: boolean;
  readonly previous_state: string;
  readonly terminal_state: string;
  readonly sandbox_terminated: boolean;
  readonly receipt_revoked: boolean;
}

export interface SleepRequest {
  readonly workspace_id?: string | null;
  readonly unload_local_vram?: boolean;
  readonly flush_wal?: boolean;
}

export interface SleepResponse {
  readonly state: string;
  readonly scope: 'workspace' | 'engine';
  readonly workspace_id: string | null;
  readonly wal_flushed: boolean;
  readonly vram_unloaded: boolean;
  readonly active_jobs_remaining: number;
  readonly vram_ratio: number;
}

export interface WriteGateReceipt extends WriteGateReceiptModel {
  readonly job_id: string;
  readonly workspace_id: string;
  readonly patch_sha256: string;
  readonly manifest_sha256?: string;
  readonly affected_paths?: readonly string[];
  readonly checkpoint_id?: string;
  readonly viability?: ViabilitySnapshotModel | null;
  readonly sandbox?: SandboxExecutionSummary | null;
  readonly receipt_sha256?: string;
  readonly approved_at?: string;
  readonly pr_badge_markdown?: string;
  readonly revoked?: boolean;
  readonly ledger_sequence?: number;
  readonly prev_receipt_sha256?: string;
  readonly canonical_payload_sha256?: string;
  readonly ed25519_signature_base64?: string;
  readonly signer_key_fingerprint?: string;
  readonly signedEnvelope?: SignedReceiptEnvelope;
}

// ---------------------------------------------------------------------------
// Workspace & Worker ID Validation
// ---------------------------------------------------------------------------

export const WORKSPACE_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;

export function assertValidWorkspaceId(workspaceId: string): string {
  if (
    typeof workspaceId !== 'string' ||
    !workspaceId ||
    workspaceId.includes('..') ||
    workspaceId.includes('/') ||
    workspaceId.includes('\\') ||
    workspaceId.includes('%') ||
    workspaceId.includes('\0') ||
    !WORKSPACE_ID_REGEX.test(workspaceId)
  ) {
    throw new Error(
      'Invalid workspace_id: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ with zero path separators.',
    );
  }
  return workspaceId;
}

export const WORKER_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;

export function assertValidWorkerId(workerId: string): string {
  if (
    typeof workerId !== 'string' ||
    !workerId ||
    workerId.includes('..') ||
    workerId.includes('/') ||
    workerId.includes('\\') ||
    workerId.includes('%') ||
    workerId.includes('\0') ||
    !WORKER_ID_REGEX.test(workerId)
  ) {
    throw new Error(
      'Invalid workerId: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$ with zero path or shell characters.',
    );
  }
  return workerId;
}

export function deriveWorktreeWorkspaceId(repoSlugOrName: string, workerId: string): string {
  const validWorker = assertValidWorkerId(workerId);
  const cleanedRepo = (repoSlugOrName || 'repo')
    .replace(/[^a-zA-Z0-9_-]+/g, '_')
    .replace(/^[^a-zA-Z0-9]+/, '')
    .replace(/[_-]+$/, '');
  const safeSlug = cleanedRepo || 'repo';
  const suffix = `--wt-${validWorker}`;
  const maxSlugLen = Math.max(1, 64 - suffix.length);
  const truncatedSlug = safeSlug.slice(0, maxSlugLen).replace(/[_-]+$/, '') || 'r';
  return assertValidWorkspaceId(`${truncatedSlug}${suffix}`);
}

// ---------------------------------------------------------------------------
// SHA-256, Canonical JSON, & Multi-File `PatchManifest` Digesting
// ---------------------------------------------------------------------------

export function sha256Hex(input: string | Uint8Array): string {
  const hash = crypto.createHash('sha256');
  if (typeof input === 'string') {
    hash.update(input, 'utf8');
  } else {
    hash.update(input);
  }
  return hash.digest('hex');
}

export function canonicalJsonStringify(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  const kind = typeof value;
  if (kind === 'number') {
    return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  }
  if (kind === 'boolean' || kind === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? 'null' : canonicalJsonStringify(item),
    );
    return `[${items.join(',')}]`;
  }
  if (kind === 'object') {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined)
      .sort();
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(rec[k])}`);
    return `{${pairs.join(',')}}`;
  }
  return 'null';
}

export interface CanonicalPatchOperation {
  readonly op: PatchFileOpKind;
  readonly path: string;
  readonly newPath: string | null;
  readonly content: string | null;
  readonly previousSha256: string | null;
}

function normalizeManifestRelativePath(raw: string): string {
  const trimmed = raw.trim().replace(/^\/+/, '');
  return normalizePosixPath(trimmed);
}

function normalizeLineEndings(content: string): string {
  return content.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function canonicalizePatchManifest(manifest: PatchManifest): {
  readonly version: 1;
  readonly operations: readonly CanonicalPatchOperation[];
} {
  if (!manifest || manifest.version !== 1 || !Array.isArray(manifest.operations)) {
    throw new Error('Invalid PatchManifest: expected { version: 1, operations: [...] }.');
  }
  if (manifest.operations.length === 0) {
    throw new Error('Invalid PatchManifest: operations[] must contain at least one operation.');
  }

  const normalizedOps: CanonicalPatchOperation[] = manifest.operations.map((item) => {
    if (!item || typeof item.path !== 'string' || !item.path.trim()) {
      throw new Error('Invalid PatchFileOperation: non-empty "path" is required.');
    }
    const normPath = normalizeManifestRelativePath(item.path);

    if (item.op === 'create' || item.op === 'modify') {
      if (item.newPath !== undefined) {
        throw new Error(`PatchFileOperation "${item.op}" on "${normPath}" cannot specify "newPath".`);
      }
      if (typeof item.content !== 'string') {
        throw new Error(
          `PatchFileOperation "${item.op}" on "${normPath}" requires UTF-8 string "content".`,
        );
      }
      return {
        op: item.op,
        path: normPath,
        newPath: null,
        content: normalizeLineEndings(item.content),
        previousSha256: item.previousSha256 ? item.previousSha256.toLowerCase() : null,
      };
    }

    if (item.op === 'rename') {
      if (typeof item.newPath !== 'string' || !item.newPath.trim()) {
        throw new Error(`PatchFileOperation "rename" on "${normPath}" requires non-empty "newPath".`);
      }
      const newPath = normalizeManifestRelativePath(item.newPath);
      return {
        op: 'rename',
        path: normPath,
        newPath,
        content: item.content !== undefined ? normalizeLineEndings(item.content) : null,
        previousSha256: item.previousSha256 ? item.previousSha256.toLowerCase() : null,
      };
    }

    if (item.op === 'delete') {
      if (item.newPath !== undefined) {
        throw new Error(`PatchFileOperation "delete" on "${normPath}" cannot specify "newPath".`);
      }
      if (item.content !== undefined) {
        throw new Error(`PatchFileOperation "delete" on "${normPath}" cannot specify "content".`);
      }
      return {
        op: 'delete',
        path: normPath,
        newPath: null,
        content: null,
        previousSha256: item.previousSha256 ? item.previousSha256.toLowerCase() : null,
      };
    }

    throw new Error(`Unsupported PatchFileOperation op "${String(item.op)}".`);
  });

  normalizedOps.sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.op.localeCompare(b.op) ||
      (a.newPath ?? '').localeCompare(b.newPath ?? ''),
  );

  return {
    version: 1,
    operations: normalizedOps,
  };
}

export function computeManifestSha256Sync(manifest: PatchManifest): string {
  const canonical = canonicalizePatchManifest(manifest);
  return sha256Hex(JSON.stringify(canonical));
}

export async function computeManifestSha256(manifest: PatchManifest): Promise<string> {
  return computeManifestSha256Sync(manifest);
}

export function renderManifestUnifiedDiff(
  manifest: PatchManifest,
  originals: ReadonlyMap<string, string | null>,
): string {
  const canonical = canonicalizePatchManifest(manifest);
  const sortedManifest: PatchManifest = {
    version: 1,
    operations: canonical.operations.map((op) => ({
      op: op.op,
      path: op.path,
      ...(op.newPath !== null ? { newPath: op.newPath } : {}),
      ...(op.content !== null ? { content: op.content } : {}),
      ...(op.previousSha256 !== null ? { previousSha256: op.previousSha256 } : {}),
    })),
  };
  const previews: FileDiffPreview[] = buildManifestDiff(sortedManifest, originals);
  return previews.map((p) => formatFileDiffToUnified(p)).join('\n');
}

// ---------------------------------------------------------------------------
// Headless BDI Tools & Ask / Plan / Certify Composer Modes (Zero Hands)
// ---------------------------------------------------------------------------

export type ComposerMode = 'ask' | 'plan' | 'certify';

export const COMPOSER_MODES: readonly ComposerMode[] = Object.freeze([
  'ask',
  'plan',
  'certify',
] as const);

export function cycleNextComposerMode(current: ComposerMode): ComposerMode {
  if (current === 'ask') {
    return 'plan';
  }
  if (current === 'plan') {
    return 'certify';
  }
  return 'ask';
}

export type BdiToolName =
  | 'read_file'
  | 'list_dir'
  | 'grep_search'
  | 'run_terminal'
  | 'read_diagnostics'
  | 'find_symbols'
  | 'draft_patch'
  | 'apply_certified_patch';

export const BDI_TOOL_NAMES: readonly BdiToolName[] = Object.freeze([
  'read_file',
  'list_dir',
  'grep_search',
  'run_terminal',
  'read_diagnostics',
  'find_symbols',
  'draft_patch',
  'apply_certified_patch',
] as const);

export function isBdiToolName(value: string): value is BdiToolName {
  return (BDI_TOOL_NAMES as readonly string[]).includes(value);
}

export type ReadOnlyProbeToolName =
  | 'read_file'
  | 'list_dir'
  | 'grep_search'
  | 'read_diagnostics'
  | 'find_symbols';

export const READ_ONLY_PROBE_TOOLS: readonly ReadOnlyProbeToolName[] = Object.freeze([
  'read_file',
  'list_dir',
  'grep_search',
  'read_diagnostics',
  'find_symbols',
] as const);

export function isReadOnlyProbeToolName(value: string): value is ReadOnlyProbeToolName {
  return (READ_ONLY_PROBE_TOOLS as readonly string[]).includes(value);
}

export type BdiAutonomyMode = 'manual' | 'auto_certified';
export type BeliefTier = 'CERTIFIED_U' | 'EMPIRICAL_OBSERVATION' | 'HYPOTHESIS';
export type ObservationFreshness = 'FRESH' | 'STALE';

export interface ProposerObservationDigest {
  readonly id: string;
  readonly tool: BdiToolName | string;
  readonly summary: string;
  readonly path?: string | null;
  readonly sha256?: string | null;
  readonly status?: ObservationFreshness;
}

export interface ProposerStepRequest {
  readonly workspaceId?: string;
  readonly desire: string;
  readonly activePolicy: PolicyAction;
  readonly allowedTools: readonly BdiToolName[];
  readonly beliefSummary: readonly string[];
  readonly recentObservations: readonly ProposerObservationDigest[];
  readonly falsifiedCoreHashes: readonly string[];
  readonly provider: ProviderChoice;
  readonly modelId?: string | null;
  readonly providerBaseUrl?: string | null;
  readonly customModelId?: string | null;
  readonly stepIndex?: number;
  readonly rejectionFeedback?: string | null;
  readonly streamId?: string | null;
}

export interface ProposerStreamDelta {
  readonly streamId: string;
  readonly stepIndex: number;
  readonly deltaText: string;
  readonly accumulatedChars: number;
  readonly done: boolean;
}

export interface ProposerToolCall {
  readonly name: BdiToolName;
  readonly args: Record<string, unknown>;
}

export interface ProposerStepOutput {
  readonly hypothesis: {
    readonly claim: string;
    readonly rationale: string;
  };
  readonly toolCall: ProposerToolCall;
}

export interface ChatProbeToolRequest {
  readonly name: ReadOnlyProbeToolName;
  readonly args: Readonly<Record<string, unknown>>;
}

export interface ChatProbeToolOutput {
  readonly name: ReadOnlyProbeToolName;
  readonly summary: string;
  readonly content: string;
}

export interface PlanInvariantConflictWarning {
  readonly invariantId: string;
  readonly statement: string;
  readonly reason: string;
}

export interface PlanArtifact {
  readonly planId: string;
  readonly title: string;
  readonly markdown: string;
  readonly affectedPaths: readonly string[];
  readonly checkedInvariants: readonly InvariantItem[];
  readonly conflictWarnings: readonly PlanInvariantConflictWarning[];
  readonly createdAt: string;
}

export type ChatTurnRole = 'user' | 'assistant' | 'system';

export type ChatThreadItemKind =
  | 'user_message'
  | 'assistant_markdown'
  | 'plan_artifact'
  | 'bdi_step'
  | 'tier2_approval'
  | 'courage_pivot'
  | 'write_gate_receipt';

export interface ChatTurnMessage {
  readonly id: string;
  readonly kind: ChatThreadItemKind;
  readonly role: ChatTurnRole;
  readonly mode: ComposerMode;
  readonly content: string;
  readonly createdAt: string;
  readonly streaming?: boolean;
  readonly mentions?: readonly string[];
  readonly plan?: PlanArtifact | null;
  readonly stepCardId?: string | null;
  readonly receiptId?: string | null;
  readonly checkpointId?: string | null;
}

export interface ChatConversationHistoryEntry {
  readonly role: 'user' | 'assistant';
  readonly mode?: ComposerMode;
  readonly content: string;
}

export interface StreamChatTurnRequest {
  readonly workspaceId?: string;
  readonly mode: 'ask' | 'plan';
  readonly prompt: string;
  readonly history?: readonly ChatConversationHistoryEntry[];
  readonly beliefSummary?: readonly string[];
  readonly recentObservations?: readonly ProposerObservationDigest[];
  readonly probeOutputs?: readonly ChatProbeToolOutput[];
  readonly allowReadOnlyProbes?: boolean;
  readonly maxProbeRounds?: number;
  readonly probeRoundIndex?: number;
  readonly provider: ProviderChoice;
  readonly modelId?: string | null;
  readonly providerBaseUrl?: string | null;
  readonly customModelId?: string | null;
  readonly streamId?: string | null;
}

export interface ChatStreamDelta {
  readonly streamId: string;
  readonly mode: 'ask' | 'plan';
  readonly probeRoundIndex: number;
  readonly deltaText: string;
  readonly accumulatedChars: number;
  readonly done: boolean;
}

export interface StreamChatTurnResult {
  readonly markdown: string;
  readonly probeRequests?: readonly ChatProbeToolRequest[];
  readonly planDraft?: {
    readonly title: string;
    readonly affectedPaths: readonly string[];
    readonly potentialRuleConflicts?: readonly string[];
  } | null;
  readonly roundsExecuted?: number;
}

// ---------------------------------------------------------------------------
// Model Catalog, Split Policy Routing, & Non-Secret Harness Configuration
// ---------------------------------------------------------------------------

export type KytinModelTierLabel = 'Local' | 'Fast' | 'Balanced' | 'Deep' | 'Custom';

export interface KytinModelBadge {
  readonly text: string;
  readonly infoText: string;
}

export interface KytinModelEntry {
  readonly id: string;
  readonly label: string;
  readonly provider: KytinProviderId;
  readonly modelId: string;
  readonly tierLabel: KytinModelTierLabel;
  readonly badge?: KytinModelBadge;
  readonly endpointUrl?: string;
  readonly requiresKey: boolean;
  readonly configured: boolean;
  readonly isCustom?: boolean;
}

export interface CustomModelInput {
  readonly id?: string;
  readonly label: string;
  readonly provider: KytinProviderId;
  readonly modelId: string;
  readonly tierLabel?: KytinModelTierLabel;
  readonly endpointUrl?: string;
  readonly requiresKey?: boolean;
}

export interface CustomModelConfigEntry {
  readonly id: string;
  readonly label: string;
  readonly provider: KytinProviderId;
  readonly modelId: string;
  readonly tierLabel: KytinModelTierLabel;
  readonly endpointUrl?: string;
  readonly requiresKey?: boolean;
}

export function buildDefaultModelCatalog(
  hasProviderKey: (providerOrId: string) => boolean,
  customModels: readonly CustomModelInput[] = [],
  localLlamaEndpointUrl = 'http://127.0.0.1:8080',
): KytinModelEntry[] {
  const byokBadge = (providerLabel: string, configured: boolean): KytinModelBadge =>
    configured
      ? {
          text: 'BYOK Ready',
          infoText: `Your ${providerLabel} API key is encrypted at rest inside KytinSecretVault.`,
        }
      : {
          text: 'Add Key',
          infoText: `Add an official ${providerLabel} developer API key in Kytin Settings to enable this model.`,
        };

  const geminiReady = Boolean(hasProviderKey('gemini'));
  const claudeReady = Boolean(hasProviderKey('claude'));
  const grokReady = Boolean(hasProviderKey('grok'));

  const catalog: KytinModelEntry[] = [
    {
      id: 'llama_server:local',
      label: 'Qwen 2.5 Coder (Local)',
      provider: 'llama_server',
      modelId: 'qwen2.5-coder-14b-instruct',
      tierLabel: 'Local',
      endpointUrl: localLlamaEndpointUrl,
      requiresKey: false,
      configured: true,
      badge: {
        text: 'Local $0',
        infoText:
          'Runs locally via llama-server on your machine with $0 token cost and zero external data transfer.',
      },
    },
    {
      id: 'vllm:local',
      label: 'DeepSeek Coder (vLLM)',
      provider: 'vllm',
      modelId: 'deepseek-coder-v2',
      tierLabel: 'Local',
      endpointUrl: 'http://127.0.0.1:8000',
      requiresKey: false,
      configured: true,
      badge: {
        text: 'Local $0',
        infoText:
          'Connects to a self-hosted vLLM endpoint on loopback or your private LAN at $0 API cost.',
      },
    },
    {
      id: 'claude:claude-sonnet-4',
      label: 'Claude Sonnet 4',
      provider: 'claude',
      modelId: 'claude-sonnet-4-20250514',
      tierLabel: 'Balanced',
      requiresKey: true,
      configured: claudeReady,
      badge: byokBadge('Claude', claudeReady),
    },
    {
      id: 'gemini:gemini-2.5-pro',
      label: 'Gemini 2.5 Pro',
      provider: 'gemini',
      modelId: 'gemini-2.5-pro',
      tierLabel: 'Deep',
      requiresKey: true,
      configured: geminiReady,
      badge: byokBadge('Gemini', geminiReady),
    },
    {
      id: 'gemini:gemini-2.5-flash',
      label: 'Gemini 2.5 Flash',
      provider: 'gemini',
      modelId: 'gemini-2.5-flash',
      tierLabel: 'Fast',
      requiresKey: true,
      configured: geminiReady,
      badge: byokBadge('Gemini', geminiReady),
    },
    {
      id: 'grok:grok-3',
      label: 'Grok 3',
      provider: 'grok',
      modelId: 'grok-3',
      tierLabel: 'Balanced',
      requiresKey: true,
      configured: grokReady,
      badge: byokBadge('Grok', grokReady),
    },
  ];

  for (const custom of customModels) {
    const id =
      custom.id?.trim() ||
      `custom:${custom.provider}:${custom.modelId.trim().replace(/[^a-zA-Z0-9._-]+/g, '-')}`;
    const needsKey = Boolean(custom.requiresKey) || isCloudBYOKProvider(custom.provider);
    const isConfigured = needsKey
      ? Boolean(hasProviderKey(id) || hasProviderKey(custom.provider))
      : true;
    catalog.push({
      id,
      label: custom.label.trim() || custom.modelId.trim(),
      provider: custom.provider,
      modelId: custom.modelId.trim(),
      tierLabel: custom.tierLabel ?? 'Custom',
      ...(custom.endpointUrl ? { endpointUrl: custom.endpointUrl.trim() } : {}),
      requiresKey: needsKey,
      configured: isConfigured,
      isCustom: true,
      badge: needsKey
        ? byokBadge(custom.label || custom.provider, isConfigured)
        : {
            text: 'Local $0',
            infoText: 'Custom local or private-network model endpoint with $0 cloud token fee.',
          },
    });
  }

  return catalog;
}

export type TerminalApprovalPolicy = 'tier1_auto_tier2_ask' | 'always_ask';

export interface PolicyModelRoute {
  readonly provider: KytinProviderId;
  readonly modelId: string | null;
  readonly endpointUrl?: string | null;
}

export interface SplitPolicyRoutingConfig {
  readonly enabled: boolean;
  readonly defaultRoute: PolicyModelRoute;
  readonly probeRoute: PolicyModelRoute;
  readonly reviseRoute: PolicyModelRoute;
}

export const DEFAULT_SPLIT_POLICY_ROUTING: SplitPolicyRoutingConfig = Object.freeze({
  enabled: false,
  defaultRoute: Object.freeze({
    provider: 'llama_server',
    modelId: 'qwen2.5-coder-14b-instruct',
    endpointUrl: 'http://127.0.0.1:8080',
  }),
  probeRoute: Object.freeze({
    provider: 'llama_server',
    modelId: 'qwen2.5-coder-7b-instruct',
    endpointUrl: 'http://127.0.0.1:8080',
  }),
  reviseRoute: Object.freeze({
    provider: 'claude',
    modelId: 'claude-sonnet-4-20250514',
    endpointUrl: null,
  }),
});

export function resolvePolicyRoute(
  config: SplitPolicyRoutingConfig | null | undefined,
  activePolicy: PolicyAction,
  fallbackRoute?: PolicyModelRoute,
): PolicyModelRoute {
  const effectiveFallback: PolicyModelRoute =
    fallbackRoute ?? config?.defaultRoute ?? DEFAULT_SPLIT_POLICY_ROUTING.defaultRoute;
  if (!config || !config.enabled) {
    return effectiveFallback;
  }
  if (activePolicy === 'EPISTEMIC_PROBE') {
    return config.probeRoute;
  }
  if (activePolicy === 'SYMBOLIC_REVISE') {
    return config.reviseRoute;
  }
  return effectiveFallback;
}

export interface KytinHarnessConfig {
  readonly defaultAutonomyMode: BdiAutonomyMode;
  readonly terminalApprovalPolicy: TerminalApprovalPolicy;
  readonly showTechnicalTelemetry: boolean;
  readonly customModels: readonly CustomModelConfigEntry[];
  readonly splitRouting: SplitPolicyRoutingConfig;
  readonly strictAirGapMode: boolean;
  readonly airGapAllowedLanCidrs: readonly string[];
  readonly customSidecarPath?: string;
  readonly onboardingCompleted: boolean;
  readonly autoGpuSleepEnabled: boolean;
  readonly preApplyDiagnosticGateEnabled: boolean;
}

export interface KytinHarnessConfigPatch {
  readonly defaultAutonomyMode?: BdiAutonomyMode;
  readonly terminalApprovalPolicy?: TerminalApprovalPolicy;
  readonly showTechnicalTelemetry?: boolean;
  readonly customModels?: readonly CustomModelConfigEntry[];
  readonly splitRouting?: Partial<SplitPolicyRoutingConfig>;
  readonly strictAirGapMode?: boolean;
  readonly airGapAllowedLanCidrs?: readonly string[];
  readonly customSidecarPath?: string | null;
  readonly onboardingCompleted?: boolean;
  readonly autoGpuSleepEnabled?: boolean;
  readonly preApplyDiagnosticGateEnabled?: boolean;
}

export const DEFAULT_KYTIN_HARNESS_CONFIG: KytinHarnessConfig = Object.freeze({
  defaultAutonomyMode: 'manual',
  terminalApprovalPolicy: 'tier1_auto_tier2_ask',
  showTechnicalTelemetry: false,
  customModels: Object.freeze([]),
  splitRouting: DEFAULT_SPLIT_POLICY_ROUTING,
  strictAirGapMode: false,
  airGapAllowedLanCidrs: Object.freeze([]),
  onboardingCompleted: false,
  autoGpuSleepEnabled: true,
  preApplyDiagnosticGateEnabled: true,
});

// ---------------------------------------------------------------------------
// Plain-English Glossary (`KYTIN_PLAIN_GLOSSARY`)
// ---------------------------------------------------------------------------

export interface KytinGlossaryEntry {
  readonly label: string;
  readonly plainText: string;
  readonly technicalNote: string;
}

export const KYTIN_PLAIN_GLOSSARY = Object.freeze({
  certified_u: {
    label: 'Locked Rules',
    plainText:
      'Project rules that Kytin checks mathematically before any AI edit is allowed to touch your files.',
    technicalNote: 'Certified U invariants & .resin predicates verified before WriteGate release.',
  },
  viability: {
    label: 'Safety Margin',
    plainText:
      'Shows how comfortably the agent is staying within your step, memory, and workspace rule limits.',
    technicalNote: 'Discrete-time Control Barrier Function margin V(s) >= 0.',
  },
  tension: {
    label: 'Checks Remaining',
    plainText:
      'How many open verification checks or rule conflicts still need to reach zero before a change is ready.',
    technicalNote: 'Elimination tension D(c) converging to 0.0.',
  },
  policy: {
    label: 'Next Step',
    plainText:
      'How Kytin chooses the safest next move—reading files first, refining a draft, or preparing a verified edit.',
    technicalNote: 'Expected Free Energy G(pi) policy ranking.',
  },
  edit_approval: {
    label: 'Edit Approval',
    plainText:
      'Choose whether verified changes wait for your sign-off (Review Every Edit) or apply automatically once all three checks pass.',
    technicalNote: 'Three-Key WriteGateReceipt + SHA-256 manifest digest lock.',
  },
  courage_pivot: {
    label: 'Needs Clarification',
    plainText:
      'Instead of guessing or faking a fix when rules conflict or a detail is missing, Kytin pauses to ask you directly.',
    technicalNote: 'COURAGE_PIVOT anti-hallucination halt.',
  },
  parallel_worktrees: {
    label: 'Isolated Worktrees',
    plainText:
      'Run tasks side-by-side in isolated Git worktrees and merge each one only after all four safety locks pass.',
    technicalNote: 'Isolated .kytin/worktrees/* workers + Four-Lock Merge Gate.',
  },
  gpu_sleep: {
    label: 'GPU Sleep',
    plainText:
      'Automatically flushes workspace state and unloads local model weights down to 0% VRAM when idle.',
    technicalNote: 'CERTIFY_SLEEP WAL flush + 0% local VRAM dormancy.',
  },
  air_gap_lock: {
    label: 'Air-Gap Lock',
    plainText:
      'Blocks all outbound public internet requests so verification and local AI stay 100% inside your machine or private LAN.',
    technicalNote: 'Strict zero-egress URL firewall allowing loopback & RFC1918/Tailscale CIDRs only.',
  },
  byok_models: {
    label: 'Your Models & API Keys',
    plainText:
      'Use $0 local models or connect your own Gemini, Claude, Grok, or OpenAI-compatible keys encrypted at rest.',
    technicalNote: 'AES-256-GCM / OS keychain vault; raw keys are stripped from all configs and logs.',
  },
  verification_engine: {
    label: 'Verification Engine',
    plainText:
      'Proves rules and runs isolated checks on every AI edit before files on disk can be modified.',
    technicalNote: 'Compiled native kytin-certifier loopback sidecar.',
  },
  audit_ledger: {
    label: 'Signed Audit Ledger',
    plainText:
      'Every verified edit writes a tamper-evident cryptographic receipt chained from the very first edit in your project.',
    technicalNote: 'Append-only Ed25519 hash-chained receipts in .kytin/receipts/.',
  },
} as const satisfies Record<string, KytinGlossaryEntry>);

export type KytinGlossaryKey = keyof typeof KYTIN_PLAIN_GLOSSARY;

// ---------------------------------------------------------------------------
// Sidecar, Guarded Shell, Worktrees, Receipt Ledger, VRAM & Air-Gap Contracts
// ---------------------------------------------------------------------------

export type SidecarLifecycleStatus =
  | 'stopped'
  | 'starting'
  | 'healthy'
  | 'stopping'
  | 'faulted';

export type SidecarResolutionSource =
  | 'env'
  | 'custom'
  | 'bundled'
  | 'managed'
  | 'path'
  | 'dev_sibling'
  | 'not_found';

export type SidecarCandidateTier = Exclude<SidecarResolutionSource, 'not_found'>;

export interface SidecarCandidateCheck {
  readonly tier: SidecarCandidateTier;
  readonly label: string;
  readonly candidatePath: string;
  readonly found: boolean;
  readonly reason: string;
}

export interface SidecarResolutionReport {
  readonly source: SidecarResolutionSource;
  readonly resolvedPath: string | null;
  readonly checkedCandidates: readonly SidecarCandidateCheck[];
  readonly platform: string;
  readonly arch: string;
  readonly status: SidecarLifecycleStatus;
  readonly version: string | null;
  readonly capabilities: readonly string[];
  readonly sandboxBackend: string | null;
}

export interface SidecarStatusSnapshot {
  readonly status: SidecarLifecycleStatus;
  readonly endpoint: string | null;
  readonly pid: number | null;
  readonly lastHealth: HealthResponse | null;
  readonly lastError: string | null;
}

export interface ProviderKeyStatus {
  readonly provider: string;
  readonly configured: boolean;
}

export interface GuardedShellRequest {
  readonly command: string;
  readonly workspaceRoot: string;
  readonly timeoutMs?: number;
  readonly tier2Approved?: boolean;
  readonly approvedCommand?: string;
  readonly workerId?: string;
}

export interface GuardedShellResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly durationMs: number;
  readonly truncated: boolean;
  readonly command: string;
}

export interface WorktreeRecord {
  readonly workerId: string;
  readonly repoRoot: string;
  readonly worktreePath: string;
  readonly branchName: string;
  readonly baseHeadSha: string;
  readonly workspaceId: string;
  readonly createdAt: string;
}

export interface WorktreeInspectionResult {
  readonly workerId: string;
  readonly worktreePath: string;
  readonly branchName: string;
  readonly baseHeadSha: string;
  readonly headSha: string;
  readonly hasChanges: boolean;
  readonly changedPaths: readonly string[];
  readonly manifest: PatchManifest;
  readonly manifestSha256: string;
}

export interface WorktreeMergeCheckResult {
  readonly mergeable: boolean;
  readonly conflicts: readonly string[];
  readonly dirtyPrimaryConflicts: readonly string[];
  readonly currentHeadSha: string;
  readonly branchHeadSha: string;
  readonly divergedFromBase: boolean;
}

export interface WorktreeMergeExecutionResult {
  readonly merged: true;
  readonly mergeCommitSha: string;
  readonly branchName: string;
  readonly mergedPaths: readonly string[];
}

export interface RemoveWorktreeOptions {
  readonly deleteBranch?: boolean;
}

export interface RemoveWorktreeResult {
  readonly removed: boolean;
  readonly workerId: string;
  readonly branchName: string;
  readonly branchDeleted: boolean;
}

export type Tier2ApprovalActionKind = 'shell';

export interface Tier2ApprovalAuditRecord {
  readonly actionKind: Tier2ApprovalActionKind;
  readonly commandOrAction: string;
  readonly approvedAt: string;
  readonly stepIndex?: number;
}

export type ReceiptLedgerEntryKind = 'receipt' | 'revocation_tombstone';

export interface ReceiptSignInput {
  readonly receiptId: string;
  readonly jobId: string;
  readonly workspaceId: string;
  readonly manifestSha256: string;
  readonly patchSha256?: string;
  readonly affectedPaths?: readonly string[];
  readonly checkpointId?: string | null;
  readonly symbolicVerdict: SolverVerdict | string;
  readonly vScore: number | null;
  readonly gPiAction: PolicyAction | string;
  readonly empiricalVerified: boolean;
  readonly residualTension: number;
  readonly tier2Approvals?: readonly Tier2ApprovalAuditRecord[];
  readonly approvedAt?: string;
  readonly receiptSha256?: string | null;
  readonly prBadgeMarkdown?: string;
  readonly rawReceipt?: WriteGateReceipt;
  readonly entryKind?: ReceiptLedgerEntryKind;
}

export interface SignedReceiptEnvelope {
  readonly schemaVersion: 1;
  readonly entryKind: ReceiptLedgerEntryKind;
  readonly receiptId: string;
  readonly jobId: string;
  readonly workspaceId: string;
  readonly ledgerSequence: number;
  readonly prevReceiptSha256: string;
  readonly manifestSha256: string;
  readonly patchSha256?: string;
  readonly affectedPaths?: readonly string[];
  readonly checkpointId?: string | null;
  readonly symbolicVerdict: string;
  readonly vScore: number | null;
  readonly gPiAction: string;
  readonly empiricalVerified: boolean;
  readonly residualTension: number;
  readonly tier2Approvals: readonly Tier2ApprovalAuditRecord[];
  readonly revoked: boolean;
  readonly revokedTargetReceiptId?: string | null;
  readonly revocationReason?: string | null;
  readonly signedAt: string;
  readonly canonicalPayloadSha256: string;
  readonly ed25519SignatureBase64: string;
  readonly signerKeyFingerprint: string;
  readonly receipt_id?: string;
  readonly job_id?: string;
  readonly workspace_id?: string;
  readonly patch_sha256?: string;
  readonly manifest_sha256?: string;
  readonly affected_paths?: readonly string[];
  readonly checkpoint_id?: string | null;
  readonly approved_at?: string;
  readonly receipt_sha256?: string | null;
  readonly pr_badge_markdown?: string;
  readonly viability?: ViabilitySnapshotModel | null;
  readonly sandbox?: SandboxExecutionSummary | null;
  readonly receiptFilePath?: string;
  readonly publicKeyPath?: string;
}

export type ReceiptLedgerTamperCode =
  | 'MISSING_PUBLIC_KEY'
  | 'INVALID_PUBLIC_KEY'
  | 'PRIVATE_KEY_LEAK_DETECTED'
  | 'INVALID_INDEX'
  | 'MISSING_RECEIPT'
  | 'UNINDEXED_RECEIPT'
  | 'INVALID_JSON'
  | 'SEQUENCE_GAP'
  | 'BROKEN_HASH_CHAIN'
  | 'KEY_FINGERPRINT_MISMATCH'
  | 'PAYLOAD_TAMPERED'
  | 'INVALID_SIGNATURE';

export interface ReceiptLedgerTamperDetail {
  readonly code: ReceiptLedgerTamperCode;
  readonly ledgerSequence: number;
  readonly receiptId: string | null;
  readonly fileName: string | null;
  readonly field: string;
  readonly expected?: string;
  readonly actual?: string;
  readonly message: string;
}

export interface ReceiptLedgerVerificationResult {
  readonly valid: boolean;
  readonly workspaceRoot: string;
  readonly receiptsDir: string;
  readonly publicKeyPath: string | null;
  readonly signerKeyFingerprint: string | null;
  readonly totalEntries: number;
  readonly verifiedCount: number;
  readonly revokedReceiptIds: readonly string[];
  readonly headSequence: number;
  readonly headSha256: string | null;
  readonly tamperDetail: ReceiptLedgerTamperDetail | null;
  readonly verifiedAt: string;
}

export type HardwareTelemetryBackend = 'nvidia_smi' | 'apple_unified' | 'unavailable';

export interface HardwareTelemetrySnapshot {
  readonly available: boolean;
  readonly backend: HardwareTelemetryBackend;
  readonly deviceName: string | null;
  readonly totalMemoryMb: number | null;
  readonly usedMemoryMb: number | null;
  readonly freeMemoryMb: number | null;
  readonly vramHeadroomMargin: number;
  readonly sampledAt: string;
  readonly errorMessage?: string | null;
}

export const VRAM_AUTO_SLEEP_THRESHOLD = 0.25;
export const HOST_VRAM_HEADROOM_MARGIN_KEY = 'host_vram_headroom_margin';

const HEAVY_LOCAL_BUILD_PATTERNS: readonly RegExp[] = [
  /(?:^|\s)cargo\s+(?:build|test|check|clippy|bench)\b/i,
  /(?:^|\s)xcodebuild\b/i,
  /(?:^|\s)docker\s+(?:compose\s+)?build\b/i,
  /(?:^|\s)cmake\b/i,
  /(?:^|\s)(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:compile|build)\b/i,
  /(?:^|\s)(?:pytest|python3?\s+-m\s+pytest)\b/i,
  /(?:^|\s)(?:swift\s+build|go\s+build|gradle|gradlew|mvn\s+(?:package|install|test)|ninja|make)\b/i,
];

export function isHeavyLocalBuildCommand(command: string): boolean {
  const normalized = (command ?? '').trim();
  if (!normalized) {
    return false;
  }
  return HEAVY_LOCAL_BUILD_PATTERNS.some((pat) => pat.test(normalized));
}

export interface AirGapConfigSnapshot {
  readonly strictAirGapMode: boolean;
  readonly airGapAllowedLanCidrs: readonly string[];
}
