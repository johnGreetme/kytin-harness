/**
 * Persistent Workspace BDI Session Store (`bdi/sessionStore.ts`).
 *
 * Persists versioned BDI session snapshots (`schemaVersion: 2`, backwards-compatible with `1`)
 * to `.kytin/sessions/<session_id>.json` and maintains `.kytin/sessions/index.json` sorted
 * by `updatedAt` descending.
 *
 * Abstracted behind `IKytinFs` and recursively scrubs any accidental BYOK API key,
 * bearer token, PEM private key, or secret-bearing property before writing JSON to disk.
 */

import type { FileDiffPreview } from '../common/diffHunks.js';
import {
  NodeKytinFs,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  type IKytinFs,
} from '../common/fs.js';
import type {
  BdiAutonomyMode,
  BdiToolName,
  ChatTurnMessage,
  ComposerMode,
  CouragePivotSummary,
  EmpiricalProbeModel,
  EngineState,
  PlanArtifact,
  PolicyAction,
  ProviderChoice,
  WriteGateReceipt,
} from '../common/types.js';
import { stripForbiddenSecretFields } from '../security/routingConfigStore.js';
import { ensureKytinGitignore } from '../workspace/kytinGitignore.js';
import type {
  DesireFrameSnapshot,
  SerializedBeliefLedgerSnapshot,
} from './bdiLedger.js';

export type BdiOrchestratorStatus =
  | 'idle'
  | 'running'
  | 'awaiting_pivot'
  | 'awaiting_tier2_approval'
  | 'awaiting_approval'
  | 'completed'
  | 'stopped'
  | 'faulted';

export interface BdiIntentionStepCard {
  readonly id: string;
  readonly stepIndex: number;
  readonly title: string;
  readonly detail: string;
  readonly policyBadge: PolicyAction;
  readonly fsmState: EngineState;
  readonly toolName?: BdiToolName;
  readonly whyDepth?: number;
  readonly routedProvider?: ProviderChoice;
  readonly routedModelId?: string | null;
  readonly status: 'running' | 'ok' | 'conflict' | 'blocked' | 'certified';
  readonly timestamp: string;
}

export interface PendingTier2CommandState {
  readonly command: string;
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly riskSummary: string;
  readonly stepIndex: number;
  readonly timeoutMs?: number;
  readonly hypothesisId: string | null;
}

export interface PendingTier2ShellActionState extends PendingTier2CommandState {
  readonly kind: 'shell';
}

export type PendingTier2ActionState = PendingTier2ShellActionState;

export interface PersistedPendingPivotState {
  readonly workspaceId: string;
  readonly jobId: string;
  readonly hasServerJob?: boolean;
  readonly probeRequest: EmpiricalProbeModel | null;
  readonly couragePivot: CouragePivotSummary | null;
  readonly coreHash: string | null;
  readonly triggerReason?: string | null;
  readonly lastSeenSeq: number;
}

export interface AppliedReceiptSessionEntry {
  readonly receiptId: string;
  readonly jobId: string;
  readonly patchSha256: string;
  readonly manifestSha256: string;
  readonly affectedPaths: readonly string[];
  readonly checkpointId: string;
  readonly rolledBack: boolean;
  readonly appliedAt: string;
  readonly rolledBackAt?: string | null;
  readonly prBadgeMarkdown?: string | null;
  readonly diffPreviews?: readonly FileDiffPreview[];
  readonly ledgerSequence?: number;
  readonly ed25519SignatureBase64?: string;
  readonly signerKeyFingerprint?: string;
}

export interface PersistedBdiSession {
  readonly schemaVersion: 1 | 2;
  readonly sessionId: string;
  readonly workspaceId: string;
  readonly title: string;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly status: BdiOrchestratorStatus;
  readonly composerMode?: ComposerMode;
  readonly threadItems?: readonly ChatTurnMessage[];
  readonly planArtifacts?: readonly PlanArtifact[];
  readonly stepCount: number;
  readonly whyDepth: number;
  readonly autonomyMode: BdiAutonomyMode;
  readonly provider: ProviderChoice;
  readonly modelId: string | null;
  readonly desireFrame: DesireFrameSnapshot | null;
  readonly steps: readonly BdiIntentionStepCard[];
  readonly ledgerSnapshot: SerializedBeliefLedgerSnapshot;
  readonly appliedReceipts: readonly AppliedReceiptSessionEntry[];
  readonly lastApprovedReceipt?: WriteGateReceipt | null;
  readonly lastReceiptFilePath?: string | null;
  readonly pendingPivot: PersistedPendingPivotState | null;
  readonly pendingTier2Command: PendingTier2CommandState | null;
  readonly pendingTier2Action?: PendingTier2ActionState | null;
}

export interface BdiSessionSummary {
  readonly sessionId: string;
  readonly workspaceId: string;
  readonly title: string;
  readonly status: BdiOrchestratorStatus;
  readonly composerMode?: ComposerMode;
  readonly turnCount?: number;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly appliedReceiptCount: number;
  readonly eliminationTension: number;
}

export interface BdiSessionIndex {
  readonly schemaVersion: 1 | 2;
  readonly sessions: readonly BdiSessionSummary[];
}

const FORBIDDEN_SECRET_PROP_NAMES = new Set([
  'apikey',
  'api_key',
  'bearertoken',
  'bearer_token',
  'authorization',
  'x-api-key',
  'x-goog-api-key',
  'x-kytin-provider-key',
  'privatekey',
  'private_key',
  'privatekeypem',
  'abortcontroller',
  'signal',
]);

const KNOWN_KEY_PATTERNS: readonly RegExp[] = [
  /sk-ant-[A-Za-z0-9_-]{8,}/g,
  /sk-[A-Za-z0-9_-]{16,}/g,
  /AIzaSy[A-Za-z0-9_-]{12,}/g,
  /xai-[A-Za-z0-9_-]{12,}/g,
  /Bearer\s+[A-Za-z0-9._-]{16,}/gi,
  /-----BEGIN(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----[\s\S]*?-----END(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----/g,
];

function scrubSessionString(value: string): string {
  let out = value;
  for (const pat of KNOWN_KEY_PATTERNS) {
    out = out.replace(pat, '[REDACTED_SECRET]');
  }
  return out;
}

export function sanitizeSessionPayload<T>(input: T): T {
  const clean = (val: unknown): unknown => {
    if (typeof val === 'string') {
      return scrubSessionString(val);
    }
    if (Array.isArray(val)) {
      return val.map((item) => clean(item));
    }
    if (val !== null && typeof val === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (FORBIDDEN_SECRET_PROP_NAMES.has(k.toLowerCase())) {
          continue;
        }
        if (typeof v === 'function') {
          continue;
        }
        out[k] = clean(v);
      }
      return out;
    }
    return val;
  };
  return stripForbiddenSecretFields(clean(input) as T);
}

function sanitizeSessionId(sessionId: string): string {
  if (
    !sessionId ||
    sessionId.includes('..') ||
    sessionId.includes('/') ||
    sessionId.includes('\\') ||
    sessionId.includes('\0')
  ) {
    throw new Error(`Invalid BDI sessionId "${sessionId}".`);
  }
  const cleaned = sessionId.trim().replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!cleaned || cleaned === 'index' || cleaned === '.' || cleaned === '..') {
    throw new Error(`Invalid BDI sessionId "${sessionId}".`);
  }
  return cleaned;
}

export interface KytinSessionStoreOptions {
  readonly fs?: IKytinFs;
}

export class KytinSessionStore {
  private readonly _fs: IKytinFs;

  public constructor(options: KytinSessionStoreOptions = {}) {
    this._fs = options.fs ?? new NodeKytinFs();
  }

  public get fs(): IKytinFs {
    return this._fs;
  }

  private async _sessionFilePath(workspaceRoot: string, sessionId: string): Promise<string> {
    const normRoot = normalizePosixPath(workspaceRoot || '/workspace');
    const safeId = sanitizeSessionId(sessionId);
    return resolveWorkspacePathWithFs(this._fs, `.kytin/sessions/${safeId}.json`, normRoot, {
      forbidGitInternal: true,
      context: `session:${safeId}`,
    });
  }

  private async _indexFilePath(workspaceRoot: string): Promise<string> {
    const normRoot = normalizePosixPath(workspaceRoot || '/workspace');
    return resolveWorkspacePathWithFs(this._fs, '.kytin/sessions/index.json', normRoot, {
      forbidGitInternal: true,
      context: 'session:index',
    });
  }

  public async listSessions(workspaceRoot: string): Promise<BdiSessionSummary[]> {
    const indexPath = await this._indexFilePath(workspaceRoot);
    if (!(await this._fs.exists(indexPath))) {
      return [];
    }
    try {
      const raw = await this._fs.readFile(indexPath);
      const parsed = JSON.parse(raw) as Partial<BdiSessionIndex>;
      if (
        (parsed.schemaVersion !== 1 && parsed.schemaVersion !== 2) ||
        !Array.isArray(parsed.sessions)
      ) {
        return [];
      }
      return [...parsed.sessions].sort(
        (a, b) => b.updatedAt.localeCompare(a.updatedAt) || b.sessionId.localeCompare(a.sessionId),
      );
    } catch {
      return [];
    }
  }

  public async loadSession(
    workspaceRoot: string,
    sessionId: string,
  ): Promise<PersistedBdiSession | null> {
    const filePath = await this._sessionFilePath(workspaceRoot, sessionId);
    if (!(await this._fs.exists(filePath))) {
      return null;
    }
    const raw = await this._fs.readFile(filePath);
    const parsed = JSON.parse(raw) as PersistedBdiSession;
    if (
      !parsed ||
      (parsed.schemaVersion !== 1 && parsed.schemaVersion !== 2) ||
      typeof parsed.sessionId !== 'string'
    ) {
      return null;
    }
    if (parsed.schemaVersion === 1) {
      return {
        ...parsed,
        composerMode: parsed.composerMode ?? 'certify',
        threadItems: Array.isArray(parsed.threadItems) ? parsed.threadItems : [],
        planArtifacts: Array.isArray(parsed.planArtifacts) ? parsed.planArtifacts : [],
      };
    }
    return parsed;
  }

  public async saveSession(
    workspaceRoot: string,
    session: PersistedBdiSession,
  ): Promise<BdiSessionSummary> {
    const safeSession = sanitizeSessionPayload(session);
    const sessionPath = await this._sessionFilePath(workspaceRoot, safeSession.sessionId);

    await ensureKytinGitignore(workspaceRoot, this._fs);
    await this._fs.writeFile(sessionPath, `${JSON.stringify(safeSession, null, 2)}\n`);

    const summary: BdiSessionSummary = {
      sessionId: safeSession.sessionId,
      workspaceId: safeSession.workspaceId,
      title: safeSession.title,
      status: safeSession.status,
      ...(safeSession.composerMode ? { composerMode: safeSession.composerMode } : {}),
      ...(Array.isArray(safeSession.threadItems)
        ? { turnCount: safeSession.threadItems.length }
        : {}),
      createdAt: safeSession.createdAt,
      updatedAt: safeSession.updatedAt,
      appliedReceiptCount: safeSession.appliedReceipts.filter((r) => !r.rolledBack).length,
      eliminationTension: safeSession.desireFrame?.eliminationTension ?? 0,
    };

    const existingSummaries = await this.listSessions(workspaceRoot);
    const merged = [
      summary,
      ...existingSummaries.filter((item) => item.sessionId !== summary.sessionId),
    ].sort(
      (a, b) => b.updatedAt.localeCompare(a.updatedAt) || b.sessionId.localeCompare(a.sessionId),
    );

    const indexPayload: BdiSessionIndex = {
      schemaVersion: 2,
      sessions: merged,
    };

    const indexPath = await this._indexFilePath(workspaceRoot);
    await this._fs.writeFile(indexPath, `${JSON.stringify(indexPayload, null, 2)}\n`);

    return summary;
  }
}
