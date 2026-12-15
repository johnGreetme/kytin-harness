/**
 * Tiered Epistemic `BeliefLedger`, Context Mention Parser, & `DesireFrame` (`bdi/bdiLedger.ts`).
 *
 * Enforces strict separation across three epistemic tiers:
 *   1. `CERTIFIED_U`: Hydrated from `GET /v1/workspaces/{workspace_id}/invariants`.
 *      Immutable except via formal supersession linked to a verified 3-Key `WriteGateReceipt`.
 *   2. `EMPIRICAL_OBSERVATION`: Grounded headless workspace observations (`read_file`, `list_dir`,
 *      `grep_search`, `run_terminal`, `read_diagnostics`, `find_symbols`) with SHA-256 file
 *      digests and `STALE` flipping on disk or Tier-2 shell mutations.
 *   3. `HYPOTHESIS` / `FALSIFIED`: Every System 1 claim enters strictly as `HYPOTHESIS` and
 *      transitions to `FALSIFIED` with its `coreHash` on Z3 `UNSAT`, `AntiShortcutViolation`,
 *      or failed empirical test, plus `PTSDAnchor` retention on `DEFER_REM`.
 *
 * Zero `vs/*` imports, zero browser globals, and zero OpenClaw-style Hands.
 */

import {
  KytinEmitter,
  normalizePosixPath,
  resolveWorkspacePath,
  toWorkspaceRelativePath,
  type IDisposable,
  type KytinEvent,
} from '../common/fs.js';
import {
  sha256Hex,
  type BdiAutonomyMode,
  type EngineState,
  type InvariantItem,
  type ObservationFreshness,
  type PolicyAction,
  type PolicyRankItem,
  type ProposerObservationDigest,
  type PTSDAnchor,
  type ScoredPolicySummary,
  type ViabilitySnapshotModel,
  type WriteGateReceipt,
  type WriteGateReceiptModel,
} from '../common/types.js';
import { redactSecretValue } from '../security/secretVault.js';

export const DEFAULT_READ_FILE_EXCERPT_MAX_CHARS = 5_000;
export const DEFAULT_GREP_EXCERPT_MAX_CHARS = 3_000;
export const DEFAULT_LIST_DIR_EXCERPT_MAX_CHARS = 2_000;
export const DEFAULT_TERMINAL_EXCERPT_MAX_CHARS = 3_500;
export const DEFAULT_DIAGNOSTICS_EXCERPT_MAX_CHARS = 2_500;
export const DEFAULT_OBSERVATION_EXCERPT_TOTAL_BUDGET_CHARS = 12_000;

/**
 * Formats file text into a line-numbered, secret-scrubbed bounded excerpt
 * suitable for inclusion in a `ProposerStepRequest`.
 */
export function formatNumberedFileExcerpt(
  text: string,
  options: {
    readonly startLine?: number;
    readonly totalFileLines?: number;
    readonly maxChars?: number;
    readonly secrets?: readonly (string | null | undefined)[];
  } = {},
): string {
  const maxChars = Math.max(256, options.maxChars ?? DEFAULT_READ_FILE_EXCERPT_MAX_CHARS);
  const startLine = Math.max(1, Math.trunc(options.startLine ?? 1));
  const scrubbed = redactSecretValue(text, ...(options.secrets ?? []));
  const lines = scrubbed.split(/\r?\n/);
  const totalLines = Math.max(options.totalFileLines ?? startLine + lines.length - 1, lines.length);

  const out: string[] = [];
  let usedChars = 0;
  let lastLineShown = startLine - 1;
  let clipped = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = startLine + i;
    const formatted = `${lineNum}: ${lines[i]!}`;
    const addition = (out.length > 0 ? 1 : 0) + formatted.length;
    if (usedChars + addition > maxChars - 120) {
      if (out.length === 0) {
        const room = Math.max(64, maxChars - 120);
        out.push(`${formatted.slice(0, room)}…`);
        lastLineShown = lineNum;
      }
      clipped = true;
      break;
    }
    out.push(formatted);
    usedChars += addition;
    lastLineShown = lineNum;
  }

  const endLineOfSlice = startLine + lines.length - 1;
  if (clipped || startLine > 1 || endLineOfSlice < totalLines) {
    out.push(
      `... [truncated: showed lines ${startLine}-${Math.max(startLine, lastLineShown)} of ${totalLines}; use read_file with startLine/endLine for more]`,
    );
  }
  return out.join('\n');
}

export type LedgerViolationCode =
  | 'SILENT_CERTIFIED_OVERWRITE'
  | 'MISSING_SUPERSESSION_RECEIPT'
  | 'INVALID_SUPERSESSION_RECEIPT'
  | 'UNKNOWN_INVARIANT'
  | 'CROSS_TIER_MUTATION'
  | 'UNKNOWN_HYPOTHESIS';

export class LedgerTierViolationError extends Error {
  public readonly code: LedgerViolationCode;

  public constructor(code: LedgerViolationCode, message: string) {
    super(message);
    this.name = 'LedgerTierViolationError';
    this.code = code;
  }
}

export interface CertifiedUBelief extends InvariantItem {
  readonly tier: 'CERTIFIED_U';
  readonly receiptId: string | null;
}

export type EmpiricalObservationTool =
  | 'read_file'
  | 'list_dir'
  | 'grep_search'
  | 'run_terminal'
  | 'read_diagnostics'
  | 'find_symbols';

export interface EmpiricalObservationBelief {
  readonly id: string;
  readonly tier: 'EMPIRICAL_OBSERVATION';
  readonly tool: EmpiricalObservationTool;
  readonly summary: string;
  readonly path: string | null;
  readonly sha256: string | null;
  readonly status: ObservationFreshness;
  readonly recordedAt: string;
  readonly contentExcerpt?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export type HypothesisStatus = 'ACTIVE' | 'FALSIFIED';

export interface HypothesisBelief {
  readonly id: string;
  readonly tier: 'HYPOTHESIS';
  readonly claim: string;
  readonly rationale: string;
  readonly status: HypothesisStatus;
  readonly coreHash: string | null;
  readonly falsifiedReason: string | null;
  readonly unsatCore: readonly string[];
  readonly createdAt: string;
  readonly falsifiedAt: string | null;
}

export interface BeliefLedgerSnapshot {
  readonly certifiedU: readonly CertifiedUBelief[];
  readonly observations: readonly EmpiricalObservationBelief[];
  readonly hypotheses: readonly HypothesisBelief[];
  readonly ptsdAnchors: readonly PTSDAnchor[];
}

export interface SerializedBeliefLedgerSnapshot {
  readonly schemaVersion: 1;
  readonly observations: readonly EmpiricalObservationBelief[];
  readonly hypotheses: readonly HypothesisBelief[];
  readonly ptsdAnchors: readonly PTSDAnchor[];
}

// ---------------------------------------------------------------------------
// `@file`, `@folder`, `@git`, `@diagnostics`, & `@invariants` Mention Parser
// ---------------------------------------------------------------------------

export type ContextMentionKind = 'file' | 'folder' | 'git' | 'diagnostics' | 'invariants';
export type GitMentionScope = 'all' | 'diff' | 'status';

export interface ContextMention {
  readonly kind: ContextMentionKind;
  readonly token: string;
  readonly path?: string;
  readonly gitScope?: GitMentionScope;
}

const CONTEXT_MENTION_RE =
  /(?:^|(?<=\s))(@(?:file|folder):[^\s]+|@git(?::(?:diff|status))?|@diagnostics|@invariants)(?=\s|$|[.,;:!?)}\]])/g;

function trimTrailingPunctuation(raw: string): string {
  let out = raw.replace(/[,;:!?)}\]"']+$/g, '');
  if (out.length > 1 && out.endsWith('.') && !out.endsWith('..')) {
    out = out.slice(0, -1);
  }
  return out;
}

export function parseContextMentions(
  goalText: string,
  workspaceRoot = '/workspace',
): ContextMention[] {
  if (!goalText || typeof goalText !== 'string') {
    return [];
  }

  const results: ContextMention[] = [];
  const seenTokens = new Set<string>();
  const normRoot = normalizePosixPath(workspaceRoot || '/workspace');

  for (const match of goalText.matchAll(CONTEXT_MENTION_RE)) {
    const rawCandidate = trimTrailingPunctuation(match[1] ?? '');
    if (!rawCandidate) {
      continue;
    }

    if (rawCandidate === '@diagnostics' || rawCandidate === '@invariants') {
      if (!seenTokens.has(rawCandidate)) {
        seenTokens.add(rawCandidate);
        results.push({
          kind: rawCandidate === '@diagnostics' ? 'diagnostics' : 'invariants',
          token: rawCandidate,
        });
      }
      continue;
    }

    if (
      rawCandidate === '@git' ||
      rawCandidate === '@git:diff' ||
      rawCandidate === '@git:status'
    ) {
      if (!seenTokens.has(rawCandidate)) {
        seenTokens.add(rawCandidate);
        const gitScope: GitMentionScope =
          rawCandidate === '@git:diff'
            ? 'diff'
            : rawCandidate === '@git:status'
              ? 'status'
              : 'all';
        results.push({
          kind: 'git',
          token: rawCandidate,
          gitScope,
        });
      }
      continue;
    }

    if (rawCandidate.startsWith('@file:') || rawCandidate.startsWith('@folder:')) {
      const isFile = rawCandidate.startsWith('@file:');
      const rawRel = rawCandidate.slice(isFile ? '@file:'.length : '@folder:'.length);
      if (!rawRel) {
        continue;
      }
      const resolvedAbs = resolveWorkspacePath(rawRel, normRoot, {
        checkDiskSymlinks: true,
        context: rawCandidate,
      });
      const relPath = toWorkspaceRelativePath(resolvedAbs, normRoot);
      const canonicalToken = `${isFile ? '@file:' : '@folder:'}${relPath}`;
      if (!seenTokens.has(canonicalToken)) {
        seenTokens.add(canonicalToken);
        results.push({
          kind: isFile ? 'file' : 'folder',
          token: canonicalToken,
          path: relPath,
        });
      }
    }
  }

  return results;
}

export function parseContextMentionsSafe(
  goalText: string,
  workspaceRoot = '/workspace',
): ContextMention[] {
  if (!goalText || typeof goalText !== 'string') {
    return [];
  }
  const results: ContextMention[] = [];
  const seen = new Set<string>();
  const normRoot = normalizePosixPath(workspaceRoot || '/workspace');

  for (const match of goalText.matchAll(CONTEXT_MENTION_RE)) {
    const rawCandidate = trimTrailingPunctuation(match[1] ?? '');
    if (!rawCandidate) {
      continue;
    }
    try {
      const single = parseContextMentions(rawCandidate, normRoot);
      for (const item of single) {
        if (!seen.has(item.token)) {
          seen.add(item.token);
          results.push(item);
        }
      }
    } catch {
      // Ignore malformed token during live typing
    }
  }
  return results;
}

export function removeContextMentionFromGoal(goalText: string, token: string): string {
  if (!goalText || !token) {
    return goalText;
  }
  const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`(?:^|\\s+)${escaped}(?=\\s|$|[.,;:!?)}\\]])`, 'g');
  return goalText.replace(pattern, ' ').replace(/\s{2,}/g, ' ').trim();
}

function normalizeObservationKeyPath(rawPath: string): string {
  const cleaned = rawPath.trim().replace(/^\/+/, '');
  return normalizePosixPath(cleaned || '.');
}

function assertValidCertifiedReceipt(
  receipt: WriteGateReceiptModel | WriteGateReceipt | undefined | null,
): asserts receipt is WriteGateReceiptModel | WriteGateReceipt {
  if (!receipt || typeof receipt !== 'object' || !receipt.receipt_id?.trim()) {
    throw new LedgerTierViolationError(
      'MISSING_SUPERSESSION_RECEIPT',
      'BeliefLedger denied Certified U mutation: missing approved WriteGateReceipt.',
    );
  }
  if (
    (receipt.solver_verdict as string) !== 'SAT' ||
    receipt.empirical_verified !== true ||
    typeof receipt.residual_tension !== 'number' ||
    receipt.residual_tension !== 0
  ) {
    throw new LedgerTierViolationError(
      'INVALID_SUPERSESSION_RECEIPT',
      `BeliefLedger denied Certified U mutation: receipt "${receipt.receipt_id}" fails Three-Key verification.`,
    );
  }
  if ('revoked' in receipt && receipt.revoked === true) {
    throw new LedgerTierViolationError(
      'INVALID_SUPERSESSION_RECEIPT',
      `BeliefLedger denied Certified U mutation: receipt "${receipt.receipt_id}" is revoked.`,
    );
  }
}

export class BeliefLedger implements IDisposable {
  private readonly _changeEmitter = new KytinEmitter<BeliefLedgerSnapshot>();
  public readonly onDidChange: KytinEvent<BeliefLedgerSnapshot> = this._changeEmitter.event;

  private readonly _certifiedById = new Map<string, CertifiedUBelief>();
  private _observations: EmpiricalObservationBelief[] = [];
  private _hypotheses: HypothesisBelief[] = [];
  private _ptsdAnchors: PTSDAnchor[] = [];
  private _nextObsSeq = 1;
  private _nextHypSeq = 1;

  public get certifiedU(): readonly CertifiedUBelief[] {
    return Array.from(this._certifiedById.values());
  }

  public get observations(): readonly EmpiricalObservationBelief[] {
    return [...this._observations];
  }

  public get hypotheses(): readonly HypothesisBelief[] {
    return [...this._hypotheses];
  }

  public get ptsdAnchors(): readonly PTSDAnchor[] {
    return [...this._ptsdAnchors];
  }

  public getSnapshot(): BeliefLedgerSnapshot {
    return {
      certifiedU: this.certifiedU,
      observations: this.observations,
      hypotheses: this.hypotheses,
      ptsdAnchors: this.ptsdAnchors,
    };
  }

  public toSnapshot(): SerializedBeliefLedgerSnapshot {
    return {
      schemaVersion: 1,
      observations: this._observations.map((obs) => ({
        ...obs,
        metadata: obs.metadata ? { ...obs.metadata } : undefined,
      })),
      hypotheses: this._hypotheses.map((hyp) => ({
        ...hyp,
        unsatCore: [...hyp.unsatCore],
      })),
      ptsdAnchors: this._ptsdAnchors.map((anchor) => ({ ...anchor })),
    };
  }

  public restoreFromSnapshot(snapshot: SerializedBeliefLedgerSnapshot): BeliefLedgerSnapshot {
    this._certifiedById.clear();

    let maxObs = 0;
    this._observations = (snapshot.observations ?? []).map((obs) => {
      const m = /^obs-(\d+)$/.exec(obs.id);
      if (m) {
        maxObs = Math.max(maxObs, Number(m[1]));
      }
      return Object.freeze({
        ...obs,
        tier: 'EMPIRICAL_OBSERVATION' as const,
        metadata: obs.metadata ? Object.freeze({ ...obs.metadata }) : undefined,
      });
    });
    this._nextObsSeq = Math.max(this._nextObsSeq, maxObs + 1);

    let maxHyp = 0;
    this._hypotheses = (snapshot.hypotheses ?? []).map((hyp) => {
      const m = /^hyp-(\d+)$/.exec(hyp.id);
      if (m) {
        maxHyp = Math.max(maxHyp, Number(m[1]));
      }
      return Object.freeze({
        ...hyp,
        tier: 'HYPOTHESIS' as const,
        unsatCore: Object.freeze([...(hyp.unsatCore ?? [])]),
      });
    });
    this._nextHypSeq = Math.max(this._nextHypSeq, maxHyp + 1);

    this._ptsdAnchors = (snapshot.ptsdAnchors ?? []).map((anchor) =>
      Object.freeze({ ...anchor }),
    );

    this._emit();
    return this.getSnapshot();
  }

  private _emit(): void {
    this._changeEmitter.fire(this.getSnapshot());
  }

  public hydrateCertifiedU(invariants: readonly InvariantItem[]): readonly CertifiedUBelief[] {
    let changed = false;
    for (const item of invariants) {
      const existing = this._certifiedById.get(item.invariant_id);
      if (existing) {
        if (
          existing.statement !== item.statement ||
          (existing.formal_repr ?? null) !== (item.formal_repr ?? null)
        ) {
          throw new LedgerTierViolationError(
            'SILENT_CERTIFIED_OVERWRITE',
            `Cannot silently overwrite CERTIFIED_U invariant "${item.invariant_id}"; formal supersession with a WriteGateReceipt is required.`,
          );
        }
        if (existing.superseded_by !== item.superseded_by && item.superseded_by !== null) {
          const updated: CertifiedUBelief = Object.freeze({
            ...existing,
            superseded_by: item.superseded_by,
          });
          this._certifiedById.set(item.invariant_id, updated);
          changed = true;
        }
        continue;
      }

      const frozen: CertifiedUBelief = Object.freeze({
        tier: 'CERTIFIED_U',
        invariant_id: item.invariant_id,
        root_cause_id: item.root_cause_id,
        statement: item.statement,
        formal_repr: item.formal_repr ?? null,
        falsifiable: item.falsifiable,
        superseded_by: item.superseded_by ?? null,
        created_at: item.created_at,
        receiptId: null,
      });
      this._certifiedById.set(item.invariant_id, frozen);
      changed = true;
    }

    if (changed) {
      this._emit();
    }
    return this.certifiedU;
  }

  public commitCertifiedInvariant(
    invariant: InvariantItem,
    receipt: WriteGateReceiptModel | WriteGateReceipt,
  ): CertifiedUBelief {
    assertValidCertifiedReceipt(receipt);
    const existing = this._certifiedById.get(invariant.invariant_id);
    if (existing) {
      if (
        existing.statement !== invariant.statement ||
        (existing.formal_repr ?? null) !== (invariant.formal_repr ?? null)
      ) {
        throw new LedgerTierViolationError(
          'SILENT_CERTIFIED_OVERWRITE',
          `Invariant "${invariant.invariant_id}" already exists in CERTIFIED_U; call supersedeCertifiedInvariant() with a new invariant_id.`,
        );
      }
      return existing;
    }

    const entry: CertifiedUBelief = Object.freeze({
      tier: 'CERTIFIED_U',
      invariant_id: invariant.invariant_id,
      root_cause_id: invariant.root_cause_id,
      statement: invariant.statement,
      formal_repr: invariant.formal_repr ?? null,
      falsifiable: invariant.falsifiable,
      superseded_by: invariant.superseded_by ?? null,
      created_at: invariant.created_at,
      receiptId: receipt.receipt_id,
    });
    this._certifiedById.set(entry.invariant_id, entry);
    this._emit();
    return entry;
  }

  public supersedeCertifiedInvariant(
    oldInvariantId: string,
    replacement: InvariantItem,
    receipt: WriteGateReceiptModel | WriteGateReceipt,
  ): CertifiedUBelief {
    assertValidCertifiedReceipt(receipt);
    const existing = this._certifiedById.get(oldInvariantId);
    if (!existing) {
      throw new LedgerTierViolationError(
        'UNKNOWN_INVARIANT',
        `Cannot supersede unknown CERTIFIED_U invariant "${oldInvariantId}".`,
      );
    }
    if (replacement.invariant_id === oldInvariantId) {
      throw new LedgerTierViolationError(
        'SILENT_CERTIFIED_OVERWRITE',
        `Superseding invariant must carry a distinct invariant_id (got "${oldInvariantId}").`,
      );
    }

    const markedOld: CertifiedUBelief = Object.freeze({
      ...existing,
      superseded_by: replacement.invariant_id,
    });
    const newEntry: CertifiedUBelief = Object.freeze({
      tier: 'CERTIFIED_U',
      invariant_id: replacement.invariant_id,
      root_cause_id: replacement.root_cause_id,
      statement: replacement.statement,
      formal_repr: replacement.formal_repr ?? null,
      falsifiable: replacement.falsifiable,
      superseded_by: replacement.superseded_by ?? null,
      created_at: replacement.created_at,
      receiptId: receipt.receipt_id,
    });

    this._certifiedById.set(oldInvariantId, markedOld);
    this._certifiedById.set(newEntry.invariant_id, newEntry);
    this._emit();
    return newEntry;
  }

  public recordObservation(params: {
    readonly tool: EmpiricalObservationTool;
    readonly summary: string;
    readonly path?: string | null;
    readonly content?: string;
    readonly sha256?: string | null;
    readonly contentExcerpt?: string | null;
    readonly metadata?: Readonly<Record<string, unknown>>;
  }): EmpiricalObservationBelief {
    const normalizedPath =
      params.path !== undefined && params.path !== null && params.path.trim().length > 0
        ? normalizeObservationKeyPath(params.path)
        : null;

    const computedSha =
      params.sha256 ?? (params.content !== undefined ? sha256Hex(params.content) : null);

    if (normalizedPath && computedSha) {
      this._observations = this._observations.map((obs) => {
        if (obs.path === normalizedPath && obs.sha256 !== computedSha) {
          if (obs.status === 'FRESH' || obs.contentExcerpt !== undefined) {
            const { contentExcerpt: _evicted, ...rest } = obs;
            return Object.freeze({ ...rest, status: 'STALE' as const });
          }
        }
        return obs;
      });
    }

    const cleanExcerpt =
      typeof params.contentExcerpt === 'string' && params.contentExcerpt.trim().length > 0
        ? redactSecretValue(params.contentExcerpt)
        : undefined;

    const entry: EmpiricalObservationBelief = Object.freeze({
      id: `obs-${this._nextObsSeq++}`,
      tier: 'EMPIRICAL_OBSERVATION',
      tool: params.tool,
      summary: redactSecretValue(params.summary),
      path: normalizedPath,
      sha256: computedSha,
      status: 'FRESH',
      recordedAt: new Date().toISOString(),
      ...(cleanExcerpt !== undefined ? { contentExcerpt: cleanExcerpt } : {}),
      metadata: params.metadata ? Object.freeze({ ...params.metadata }) : undefined,
    });

    this._observations.push(entry);
    this._emit();
    return entry;
  }

  public recordFileObservation(params: {
    readonly path: string;
    readonly content: string;
    readonly summary?: string;
    readonly contentExcerpt?: string | null;
  }): EmpiricalObservationBelief {
    const digest = sha256Hex(params.content);
    const normalizedPath = normalizeObservationKeyPath(params.path);
    const excerpt =
      params.contentExcerpt !== undefined
        ? params.contentExcerpt
        : params.content.length > 0
          ? formatNumberedFileExcerpt(params.content, {
              startLine: 1,
              maxChars: DEFAULT_READ_FILE_EXCERPT_MAX_CHARS,
            })
          : undefined;
    return this.recordObservation({
      tool: 'read_file',
      path: normalizedPath,
      sha256: digest,
      summary: params.summary ?? `Read ${normalizedPath} (sha256:${digest.slice(0, 12)})`,
      contentExcerpt: excerpt,
    });
  }

  public markPathStale(path: string, newSha256?: string): number {
    const normalizedPath = normalizeObservationKeyPath(path);
    const normalizedNewSha = newSha256?.toLowerCase();
    let flipped = 0;

    this._observations = this._observations.map((obs) => {
      if (obs.path !== normalizedPath) {
        return obs;
      }
      if (normalizedNewSha !== undefined && obs.sha256?.toLowerCase() === normalizedNewSha) {
        return obs;
      }
      if (obs.status === 'FRESH') {
        flipped += 1;
        const { contentExcerpt: _evicted, ...rest } = obs;
        return Object.freeze({ ...rest, status: 'STALE' as const });
      }
      if (obs.contentExcerpt !== undefined) {
        const { contentExcerpt: _evicted, ...rest } = obs;
        return Object.freeze({ ...rest, status: 'STALE' as const });
      }
      return obs;
    });

    if (flipped > 0) {
      this._emit();
    }
    return flipped;
  }

  public markAllFileObservationsStale(reason = 'tier2_shell_mutation'): number {
    let flipped = 0;
    this._observations = this._observations.map((obs) => {
      const isFileScoped =
        obs.path !== null ||
        obs.tool === 'read_file' ||
        obs.tool === 'list_dir' ||
        obs.tool === 'grep_search' ||
        obs.tool === 'find_symbols' ||
        obs.tool === 'read_diagnostics';
      if (!isFileScoped) {
        return obs;
      }
      if (obs.status === 'FRESH') {
        flipped += 1;
        const { contentExcerpt: _evicted, ...rest } = obs;
        return Object.freeze({
          ...rest,
          status: 'STALE' as const,
          metadata: Object.freeze({
            ...(obs.metadata ?? {}),
            staleReason: reason,
          }),
        });
      }
      if (obs.contentExcerpt !== undefined) {
        const { contentExcerpt: _evicted, ...rest } = obs;
        return Object.freeze({ ...rest, status: 'STALE' as const });
      }
      return obs;
    });

    if (flipped > 0) {
      this._emit();
    }
    return flipped;
  }

  public recordHypothesis(params: {
    readonly claim: string;
    readonly rationale: string;
  }): HypothesisBelief {
    const claim = params.claim.trim();
    if (!claim) {
      throw new LedgerTierViolationError(
        'CROSS_TIER_MUTATION',
        'Hypothesis claim must be a non-empty string.',
      );
    }

    const entry: HypothesisBelief = Object.freeze({
      id: `hyp-${this._nextHypSeq++}`,
      tier: 'HYPOTHESIS',
      claim,
      rationale: params.rationale.trim(),
      status: 'ACTIVE',
      coreHash: null,
      falsifiedReason: null,
      unsatCore: Object.freeze([]),
      createdAt: new Date().toISOString(),
      falsifiedAt: null,
    });
    this._hypotheses.push(entry);
    this._emit();
    return entry;
  }

  public falsifyHypothesis(
    id: string,
    coreHash: string,
    reason: string,
    unsatCore: readonly string[] = [],
  ): HypothesisBelief {
    const idx = this._hypotheses.findIndex((h) => h.id === id);
    if (idx === -1) {
      throw new LedgerTierViolationError(
        'UNKNOWN_HYPOTHESIS',
        `Cannot falsify unknown hypothesis "${id}".`,
      );
    }

    const existing = this._hypotheses[idx]!;
    const effectiveHash =
      coreHash.trim() || sha256Hex(`${existing.claim}:${reason}`).slice(0, 16);
    const updated: HypothesisBelief = Object.freeze({
      ...existing,
      status: 'FALSIFIED',
      coreHash: effectiveHash,
      falsifiedReason: reason,
      unsatCore: Object.freeze([...unsatCore]),
      falsifiedAt: new Date().toISOString(),
    });

    this._hypotheses = [
      ...this._hypotheses.slice(0, idx),
      updated,
      ...this._hypotheses.slice(idx + 1),
    ];
    this._emit();
    return updated;
  }

  public recordPtsdAnchor(anchor: PTSDAnchor): PTSDAnchor {
    const frozen = Object.freeze({ ...anchor });
    this._ptsdAnchors = [...this._ptsdAnchors, frozen];
    this._emit();
    return frozen;
  }

  public getFalsifiedCoreHashes(): string[] {
    const seen = new Set<string>();
    for (const h of this._hypotheses) {
      if (h.status === 'FALSIFIED' && h.coreHash) {
        seen.add(h.coreHash);
      }
    }
    return Array.from(seen);
  }

  public getCoreRepeatCount(coreHash: string): number {
    if (!coreHash) {
      return 0;
    }
    let count = 0;
    for (const h of this._hypotheses) {
      if (h.status === 'FALSIFIED' && h.coreHash === coreHash) {
        count += 1;
      }
    }
    return count;
  }

  public getRepeatedCoreCount(): number {
    const counts = new Map<string, number>();
    let maxRepeats = 0;
    for (const h of this._hypotheses) {
      if (h.status === 'FALSIFIED' && h.coreHash) {
        const next = (counts.get(h.coreHash) ?? 0) + 1;
        counts.set(h.coreHash, next);
        if (next > 1 && next > maxRepeats) {
          maxRepeats = next;
        }
      }
    }
    return maxRepeats;
  }

  public buildBeliefSummary(): string[] {
    const activeCertified = this.certifiedU
      .filter((inv) => inv.superseded_by === null)
      .map(
        (inv) =>
          `[CERTIFIED_U ${inv.invariant_id}] ${inv.statement}${inv.formal_repr ? ` :: ${inv.formal_repr}` : ''}`,
      );
    const activeHyps = this._hypotheses
      .filter((h) => h.status === 'ACTIVE')
      .slice(-3)
      .map((h) => `[HYPOTHESIS ${h.id}] ${h.claim}`);
    const falsifiedHyps = this._hypotheses
      .filter((h) => h.status === 'FALSIFIED')
      .slice(-5)
      .map(
        (h) =>
          `[FALSIFIED ${h.id} core=${h.coreHash ?? 'n/a'}] ${h.claim} (${h.falsifiedReason ?? 'falsified'})`,
      );
    return [...activeCertified, ...activeHyps, ...falsifiedHyps];
  }

  public getRecentObservationDigests(
    limit = 8,
    options?: { readonly maxTotalExcerptChars?: number },
  ): ProposerObservationDigest[] {
    const slice = this._observations.slice(-limit);
    const totalBudget = Math.max(
      0,
      options?.maxTotalExcerptChars ?? DEFAULT_OBSERVATION_EXCERPT_TOTAL_BUDGET_CHARS,
    );

    const priorityOf = (obs: EmpiricalObservationBelief): number => {
      if (obs.tool === 'run_terminal') {
        const exitCode = obs.metadata?.['exitCode'];
        if (typeof exitCode === 'number' && exitCode !== 0) {
          return 0; // Highest priority: failing terminal stderr/stdout
        }
      }
      if (obs.tool === 'read_diagnostics') {
        const errCount = obs.metadata?.['errorCount'];
        if (
          obs.metadata?.['preApplyGateBlocked'] === true ||
          (typeof errCount === 'number' && errCount > 0)
        ) {
          return 0; // Highest priority: blocking errors/diagnostics
        }
      }
      if (obs.tool === 'read_file') {
        return 1; // Second priority: newest target file slices
      }
      return 2; // Third priority: grep_search, list_dir, find_symbols, passing commands
    };

    const prioritizedIndices = slice
      .map((obs, idx) => ({ obs, idx, prio: priorityOf(obs) }))
      .filter(
        (item) =>
          item.obs.status === 'FRESH' &&
          typeof item.obs.contentExcerpt === 'string' &&
          item.obs.contentExcerpt.length > 0,
      )
      .sort((a, b) => {
        if (a.prio !== b.prio) {
          return a.prio - b.prio;
        }
        return b.idx - a.idx; // Newest first within the same priority tier
      });

    const allocatedExcerpts = new Map<number, string>();
    let remainingBudget = totalBudget;

    for (const item of prioritizedIndices) {
      if (remainingBudget <= 0) {
        break;
      }
      const rawExcerpt = item.obs.contentExcerpt!;
      if (rawExcerpt.length <= remainingBudget) {
        allocatedExcerpts.set(item.idx, rawExcerpt);
        remainingBudget -= rawExcerpt.length;
      } else if (remainingBudget >= 200) {
        const marker = '\n... [truncated to fit observation budget]';
        const room = Math.max(64, remainingBudget - marker.length);
        const isFailingTerminal = item.prio === 0 && item.obs.tool === 'run_terminal';
        const clipped = isFailingTerminal
          ? `... [earlier output omitted]\n${rawExcerpt.slice(-room)}`
          : `${rawExcerpt.slice(0, room)}${marker}`;
        allocatedExcerpts.set(item.idx, clipped);
        remainingBudget = 0;
      }
    }

    return slice.map((obs, idx) => {
      const excerpt = allocatedExcerpts.get(idx);
      return {
        id: obs.id,
        tool: obs.tool,
        summary: obs.summary,
        path: obs.path,
        sha256: obs.sha256,
        status: obs.status,
        ...(excerpt !== undefined ? { contentExcerpt: excerpt } : {}),
      };
    });
  }

  public getTotalObservationCount(): number {
    return this._observations.length;
  }

  public getFreshObservationCount(): number {
    return this._observations.filter((obs) => obs.status === 'FRESH').length;
  }

  public getStaleObservationCount(): number {
    return this._observations.filter((obs) => obs.status === 'STALE').length;
  }

  public getFailedTestCount(): number {
    let failedShellRuns = 0;
    for (const obs of this._observations) {
      if (obs.tool === 'run_terminal' && obs.metadata) {
        if (obs.metadata['denied'] === true || obs.metadata['source'] === 'mention') {
          continue;
        }
        const exitCode = obs.metadata['exitCode'];
        if (typeof exitCode === 'number') {
          if (exitCode !== 0) {
            failedShellRuns += 1;
          } else if (failedShellRuns > 0) {
            failedShellRuns = 0;
          }
        }
      }
    }

    let latestDiagnosticErrors = 0;
    for (let i = this._observations.length - 1; i >= 0; i--) {
      const obs = this._observations[i]!;
      if (obs.tool === 'read_diagnostics' && obs.metadata) {
        const errCount = obs.metadata['errorCount'];
        if (typeof errCount === 'number' && errCount >= 0) {
          latestDiagnosticErrors = errCount;
        }
        break;
      }
    }

    return failedShellRuns + latestDiagnosticErrors;
  }

  public dispose(): void {
    this._changeEmitter.dispose();
  }
}

// ---------------------------------------------------------------------------
// DesireFrame State Machine
// ---------------------------------------------------------------------------

export interface DesireFrameSnapshot {
  readonly desireId: string;
  readonly naturalLanguageGoal: string;
  readonly lockAsInvariant: boolean;
  readonly compiledInvariants: readonly InvariantItem[];
  readonly eliminationTension: number;
  readonly viabilityScore: number | null;
  readonly viability: ViabilitySnapshotModel | null;
  readonly activeState: EngineState;
  readonly activePolicy: PolicyAction;
  readonly policyRankings: readonly ScoredPolicySummary[];
  readonly policy_ranking: readonly PolicyRankItem[];
  readonly walkingFrictionViolations: number;
  readonly autonomyMode: BdiAutonomyMode;
}

export interface DesireFrameInit {
  readonly desireId: string;
  readonly naturalLanguageGoal: string;
  readonly lockAsInvariant?: boolean;
  readonly compiledInvariants?: readonly InvariantItem[];
  readonly eliminationTension?: number;
  readonly viability?: ViabilitySnapshotModel | null;
  readonly activeState?: EngineState;
  readonly activePolicy?: PolicyAction;
  readonly autonomyMode?: BdiAutonomyMode;
}

export class DesireFrame implements IDisposable {
  private readonly _changeEmitter = new KytinEmitter<DesireFrameSnapshot>();
  public readonly onDidChange: KytinEvent<DesireFrameSnapshot> = this._changeEmitter.event;

  private _desireId: string;
  private _naturalLanguageGoal: string;
  private _lockAsInvariant: boolean;
  private _compiledInvariants: InvariantItem[];
  private _eliminationTension: number;
  private _viability: ViabilitySnapshotModel | null;
  private _activeState: EngineState;
  private _activePolicy: PolicyAction;
  private _policyRankings: ScoredPolicySummary[] = [];
  private _policyRankingV031: PolicyRankItem[] = [];
  private _walkingFrictionViolations = 0;
  private _autonomyMode: BdiAutonomyMode;

  public constructor(init: DesireFrameInit) {
    this._desireId = init.desireId;
    this._naturalLanguageGoal = init.naturalLanguageGoal;
    this._lockAsInvariant = init.lockAsInvariant ?? false;
    this._compiledInvariants = [...(init.compiledInvariants ?? [])];
    const initialTension = init.eliminationTension ?? 1.0;
    this._eliminationTension = initialTension > 0 ? initialTension : 1.0;
    this._viability = init.viability ?? null;
    this._activeState = init.activeState ?? 'INTAKE_DAM';
    this._activePolicy = init.activePolicy ?? 'EPISTEMIC_PROBE';
    this._autonomyMode = init.autonomyMode ?? 'manual';
  }

  public static fromSnapshot(snapshot: DesireFrameSnapshot): DesireFrame {
    const frame = new DesireFrame({
      desireId: snapshot.desireId,
      naturalLanguageGoal: snapshot.naturalLanguageGoal,
      lockAsInvariant: snapshot.lockAsInvariant,
      compiledInvariants: snapshot.compiledInvariants,
      eliminationTension: 1.0,
      viability: snapshot.viability,
      activeState: snapshot.activeState,
      activePolicy: snapshot.activePolicy,
      autonomyMode: snapshot.autonomyMode,
    });
    frame._eliminationTension = Math.max(0, snapshot.eliminationTension);
    frame._policyRankings = [...(snapshot.policyRankings ?? [])];
    frame._policyRankingV031 = [...(snapshot.policy_ranking ?? [])];
    frame._walkingFrictionViolations = Math.max(0, snapshot.walkingFrictionViolations ?? 0);
    return frame;
  }

  public get desireId(): string {
    return this._desireId;
  }

  public get naturalLanguageGoal(): string {
    return this._naturalLanguageGoal;
  }

  public get lockAsInvariant(): boolean {
    return this._lockAsInvariant;
  }

  public get compiledInvariants(): readonly InvariantItem[] {
    return [...this._compiledInvariants];
  }

  public get eliminationTension(): number {
    return this._eliminationTension;
  }

  public get viabilityScore(): number | null {
    return this._viability ? this._viability.viability_v : null;
  }

  public get viability(): ViabilitySnapshotModel | null {
    return this._viability;
  }

  public get activeState(): EngineState {
    return this._activeState;
  }

  public get activePolicy(): PolicyAction {
    return this._activePolicy;
  }

  public get policyRankings(): readonly ScoredPolicySummary[] {
    return [...this._policyRankings];
  }

  public get policy_ranking(): readonly PolicyRankItem[] {
    return [...this._policyRankingV031];
  }

  public get walkingFrictionViolations(): number {
    return this._walkingFrictionViolations;
  }

  public get autonomyMode(): BdiAutonomyMode {
    return this._autonomyMode;
  }

  public toSnapshot(): DesireFrameSnapshot {
    return {
      desireId: this._desireId,
      naturalLanguageGoal: this._naturalLanguageGoal,
      lockAsInvariant: this._lockAsInvariant,
      compiledInvariants: [...this._compiledInvariants],
      eliminationTension: this._eliminationTension,
      viabilityScore: this.viabilityScore,
      viability: this._viability,
      activeState: this._activeState,
      activePolicy: this._activePolicy,
      policyRankings: [...this._policyRankings],
      policy_ranking: [...this._policyRankingV031],
      walkingFrictionViolations: this._walkingFrictionViolations,
      autonomyMode: this._autonomyMode,
    };
  }

  public setAutonomyMode(mode: BdiAutonomyMode): DesireFrameSnapshot {
    this._autonomyMode = mode;
    const snap = this.toSnapshot();
    this._changeEmitter.fire(snap);
    return snap;
  }

  public update(patch: {
    readonly compiledInvariants?: readonly InvariantItem[];
    readonly eliminationTension?: number;
    readonly viability?: ViabilitySnapshotModel | null;
    readonly activeState?: EngineState;
    readonly activePolicy?: PolicyAction;
    readonly policyRankings?: readonly ScoredPolicySummary[];
    readonly policy_ranking?: readonly PolicyRankItem[];
    readonly incrementWalkingFriction?: boolean;
  }): DesireFrameSnapshot {
    if (patch.compiledInvariants !== undefined) {
      this._compiledInvariants = [...patch.compiledInvariants];
    }
    if (
      typeof patch.eliminationTension === 'number' &&
      !Number.isNaN(patch.eliminationTension)
    ) {
      this._eliminationTension = Math.max(0, patch.eliminationTension);
    }
    if (patch.viability !== undefined) {
      this._viability = patch.viability;
    }
    if (patch.activeState !== undefined) {
      this._activeState = patch.activeState;
    }
    if (patch.activePolicy !== undefined) {
      this._activePolicy = patch.activePolicy;
    }
    if (patch.policyRankings !== undefined) {
      this._policyRankings = [...patch.policyRankings];
    }
    if (patch.policy_ranking !== undefined) {
      this._policyRankingV031 = [...patch.policy_ranking];
    }
    if (patch.incrementWalkingFriction) {
      this._walkingFrictionViolations += 1;
    }

    const snap = this.toSnapshot();
    this._changeEmitter.fire(snap);
    return snap;
  }

  public markClosure(): DesireFrameSnapshot {
    this._eliminationTension = 0.0;
    this._activeState = 'CERTIFY_SLEEP';
    const snap = this.toSnapshot();
    this._changeEmitter.fire(snap);
    return snap;
  }

  public dispose(): void {
    this._changeEmitter.dispose();
  }
}
