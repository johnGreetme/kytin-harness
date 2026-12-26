/**
 * Three-Key Write-Gate Atomic Multi-File Manifest Firewall (`writegate/writeGateInterceptor.ts`).
 *
 * Enforces `applyCertifiedManifest` in strict order:
 *   1. Three-Key `WriteGateReceipt` verification (`SAT` + `cbf_admissible` + `viability_v >= 0`,
 *      `empirical_verified`, `residual_tension === 0.0`, unrevoked).
 *   2. Deterministic `computeManifestSha256` tamper lock.
 *   3. Strict workspace, symlink, & `.git/` confinement (`resolveWorkspacePathWithFs`).
 *   4. Hard Pre-Apply `.resin` Predicate Lock (`evaluateResinPredicates` -> `WriteGateResinPredicateError`
 *      reporting `invariantId`, `file`, `filePath`, `line`, and `rule`) AND Hard Pre-Apply Diagnostic
 *      State-Lock (`IPreApplyDiagnosticChecker` -> `WriteGateDiagnosticLockError`) BEFORE mutating disk.
 *   5. Pre-flight byte snapshot + reverse-order all-or-nothing rollback on mid-apply failure.
 *   6. Pre-apply checkpoint persistence (`KytinCheckpointService`) & Ed25519 receipt signing
 *      (`KytinReceiptLedgerSigner`).
 *
 * Abstracted strictly behind `IKytinFs` (zero `vs/*` imports and zero browser globals).
 */

import type { PatchManifest } from '../common/diffHunks.js';
import { appendKytinLiveEvent } from '../common/liveEventBus.js';
import { recordSharedResolution } from '../common/sharedBeliefBus.js';
import {
  NodeKytinFs,
  WorkspaceConfinementError,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  toWorkspaceRelativePath,
  type IDisposable,
  type IKytinFs,
} from '../common/fs.js';
import {
  canonicalizePatchManifest,
  computeManifestSha256,
  sha256Hex,
  type PolicyAction,
  type SignedReceiptEnvelope,
  type Tier2ApprovalAuditRecord,
  type WriteGateReceipt,
} from '../common/types.js';
import {
  GovernanceSelfTamperingError,
  isProtectedGovernancePath,
} from '../security/governanceGuard.js';
import type { KytinReceiptLedgerSigner } from '../security/receiptLedgerSigner.js';
import {
  evaluateResinPredicates,
  parseResinFile,
  type ResinExprValue,
  type ResinPredicateViolation,
} from '../workspace/resinInvariants.js';
import type {
  KytinCheckpointService,
  WorkspaceCheckpointRecord,
} from './checkpointService.js';

export type EditOrigin = 'human' | 'ai_proposer' | (string & {});

export type WriteGateBlockCode =
  | 'MISSING_RECEIPT'
  | 'RECEIPT_REVOKED'
  | 'UNRELEASED_RECEIPT'
  | 'SYMBOLIC_UNSOUND'
  | 'CBF_VIABILITY_FAILED'
  | 'EMPIRICAL_UNGROUNDED'
  | 'NON_ZERO_TENSION'
  | 'DIGEST_MISMATCH'
  | 'WORKSPACE_ESCAPE'
  | 'GOVERNANCE_PATH_LOCKED'
  | 'INVALID_MANIFEST'
  | 'DIAGNOSTIC_LOCK'
  | 'RESIN_PREDICATE_VIOLATION';

export class WriteGateBlockedError extends Error {
  public readonly code: WriteGateBlockCode;
  public readonly receiptId?: string;

  public constructor(code: WriteGateBlockCode, message: string, receiptId?: string) {
    super(message);
    this.name = 'WriteGateBlockedError';
    this.code = code;
    this.receiptId = receiptId;
  }
}

export class WriteGateGovernanceLockError extends WriteGateBlockedError {
  public readonly targetPath: string;

  public constructor(targetPath: string, message?: string, receiptId?: string) {
    super(
      'GOVERNANCE_PATH_LOCKED',
      message ??
        `Write-Gate Self-Tampering Lock blocked manifest operation targeting protected governance path "${targetPath}".`,
      receiptId,
    );
    this.name = 'WriteGateGovernanceLockError';
    this.targetPath = targetPath;
  }
}

export type PreApplyDiagnosticSeverity = 'error' | 'warning' | 'info';

export interface PreApplyCandidateFile {
  readonly relPath: string;
  readonly absPath: string;
  readonly op: 'create' | 'modify' | 'rename';
  readonly content: string;
  readonly previousContent: string | null;
}

export interface PreApplyDiagnosticError {
  readonly filePath: string;
  readonly line: number;
  readonly column: number;
  readonly message: string;
  readonly severity?: PreApplyDiagnosticSeverity;
  readonly source?: string | null;
  readonly code?: string | null;
}

export interface PreApplyDiagnosticCheckRequest {
  readonly workspaceRoot: string;
  readonly candidates: readonly PreApplyCandidateFile[];
  readonly baselineErrorsByPath: ReadonlyMap<string, readonly PreApplyDiagnosticError[]>;
}

export interface IPreApplyDiagnosticChecker {
  checkCandidateDiagnostics(
    request: PreApplyDiagnosticCheckRequest,
  ): Promise<readonly PreApplyDiagnosticError[]> | readonly PreApplyDiagnosticError[];
}

export type BaselineDiagnosticsProvider = (
  workspaceRoot: string,
  candidateRelPaths: readonly string[],
) => Promise<readonly PreApplyDiagnosticError[]> | readonly PreApplyDiagnosticError[];

export class WriteGateDiagnosticLockError extends WriteGateBlockedError {
  public readonly newErrors: readonly PreApplyDiagnosticError[];
  public readonly affectedFiles: readonly string[];

  public constructor(newErrors: readonly PreApplyDiagnosticError[], receiptId?: string) {
    const affectedFiles = Array.from(new Set(newErrors.map((e) => e.filePath)));
    const first = newErrors[0];
    const summary = first
      ? `${first.filePath}:${first.line}:${first.column} ${first.message}`
      : 'Candidate patch introduces new LSP/typecheck error(s).';
    super(
      'DIAGNOSTIC_LOCK',
      `Write-Gate Pre-Apply Diagnostic Lock refused disk write: ${newErrors.length} new error(s) introduced (${summary}).`,
      receiptId,
    );
    this.name = 'WriteGateDiagnosticLockError';
    this.newErrors = [...newErrors];
    this.affectedFiles = affectedFiles;
  }
}

export class WriteGateResinPredicateError extends WriteGateBlockedError {
  public readonly violations: readonly ResinPredicateViolation[];
  public readonly invariantId: string;
  public readonly file: string;
  public readonly filePath: string;
  public readonly line: number;
  public readonly rule: string;
  public readonly detail: string;

  public constructor(violations: readonly ResinPredicateViolation[], receiptId?: string) {
    const first = violations[0];
    const invariantId = first?.invariantId ?? 'unknown_invariant';
    const filePath = first?.filePath ?? '';
    const line = first?.line ?? 1;
    const rule = first?.rule ?? 'Hard .resin invariant predicate violation.';
    const detail = first
      ? `${first.predicateKind} (${first.matchedText}) violated rule "${first.rule}"`
      : rule;
    super(
      'RESIN_PREDICATE_VIOLATION',
      `Write-Gate Hard .resin Predicate Lock refused disk write: [${invariantId}] at ${filePath}:${line} — ${detail}.`,
      receiptId,
    );
    this.name = 'WriteGateResinPredicateError';
    this.violations = [...violations];
    this.invariantId = invariantId;
    this.file = filePath;
    this.filePath = filePath;
    this.line = line;
    this.rule = rule;
    this.detail = detail;
  }
}

function isErrorSeverity(sev: PreApplyDiagnosticSeverity | undefined): boolean {
  return sev === undefined || sev === 'error';
}

function diagnosticErrorFingerprint(err: PreApplyDiagnosticError): string {
  const normPath = normalizePosixPath(err.filePath).replace(/^\/+/, '');
  const normMsg = err.message.trim();
  const normCode = err.code ? String(err.code).trim() : '';
  return `${normPath}|${normCode}|${normMsg}`;
}

/**
 * Computes strictly NET NEW error diagnostics introduced by a candidate diff compared
 * against the pre-apply baseline error multiset per affected file.
 */
export function computeIntroducedDiagnosticErrors(
  baselineErrorsByPath: ReadonlyMap<string, readonly PreApplyDiagnosticError[]>,
  candidateErrors: readonly PreApplyDiagnosticError[],
): PreApplyDiagnosticError[] {
  const baselineCounts = new Map<string, number>();
  for (const list of baselineErrorsByPath.values()) {
    for (const item of list) {
      if (!isErrorSeverity(item.severity)) {
        continue;
      }
      const fp = diagnosticErrorFingerprint(item);
      baselineCounts.set(fp, (baselineCounts.get(fp) ?? 0) + 1);
    }
  }

  const introduced: PreApplyDiagnosticError[] = [];
  for (const cand of candidateErrors) {
    if (!isErrorSeverity(cand.severity)) {
      continue;
    }
    const fp = diagnosticErrorFingerprint(cand);
    const remaining = baselineCounts.get(fp) ?? 0;
    if (remaining > 0) {
      baselineCounts.set(fp, remaining - 1);
      continue;
    }
    introduced.push({
      ...cand,
      severity: 'error',
    });
  }
  return introduced;
}

export interface ApplyCertifiedManifestOptions {
  readonly requireExplicitRelease?: boolean;
  readonly preApplyDiagnosticChecker?: IPreApplyDiagnosticChecker | null;
  readonly baselineDiagnosticsProvider?: BaselineDiagnosticsProvider | null;
  readonly preApplyDiagnosticGateEnabled?: boolean;
  readonly resinExprVarsByPath?: Readonly<Record<string, Readonly<Record<string, ResinExprValue>>>>;
  readonly skipCheckpoint?: boolean;
  readonly skipReceiptSigning?: boolean;
  readonly gPiAction?: PolicyAction | string;
  readonly tier2Approvals?: readonly Tier2ApprovalAuditRecord[];
}

export interface ApplyCertifiedManifestResult {
  readonly receiptId: string;
  readonly manifestSha256: string;
  readonly affectedPaths: readonly string[];
  readonly originals: ReadonlyMap<string, string | null>;
  readonly checkpoint: WorkspaceCheckpointRecord | null;
  readonly signedEnvelope: SignedReceiptEnvelope | null;
}

export interface KytinWriteGateInterceptorOptions {
  readonly fs?: IKytinFs;
  readonly checkpointService?: KytinCheckpointService | null;
  readonly receiptSigner?: KytinReceiptLedgerSigner | null;
  readonly preApplyDiagnosticChecker?: IPreApplyDiagnosticChecker | null;
  readonly baselineDiagnosticsProvider?: BaselineDiagnosticsProvider | null;
  readonly isPreApplyDiagnosticGateEnabled?: () => boolean;
  readonly requireExplicitRelease?: boolean;
  readonly confinedWorkspaceRoot?: string;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export class KytinWriteGateInterceptor implements IDisposable {
  private readonly _fs: IKytinFs;
  private _checkpointService: KytinCheckpointService | null;
  private _receiptSigner: KytinReceiptLedgerSigner | null;
  private _preApplyDiagnosticChecker: IPreApplyDiagnosticChecker | null;
  private _baselineDiagnosticsProvider: BaselineDiagnosticsProvider | null;
  private _isPreApplyDiagnosticGateEnabled: () => boolean;
  private readonly _requireExplicitRelease: boolean;
  private _confinedWorkspaceRoot: string | null;

  private readonly _revokedReceiptIds = new Set<string>();
  private readonly _releasedDigestsByReceiptId = new Map<string, Set<string>>();

  public constructor(options: KytinWriteGateInterceptorOptions = {}) {
    this._fs = options.fs ?? new NodeKytinFs();
    this._checkpointService = options.checkpointService ?? null;
    this._receiptSigner = options.receiptSigner ?? null;
    this._preApplyDiagnosticChecker = options.preApplyDiagnosticChecker ?? null;
    this._baselineDiagnosticsProvider = options.baselineDiagnosticsProvider ?? null;
    this._isPreApplyDiagnosticGateEnabled =
      options.isPreApplyDiagnosticGateEnabled ?? (() => true);
    this._requireExplicitRelease = options.requireExplicitRelease ?? false;
    this._confinedWorkspaceRoot = options.confinedWorkspaceRoot
      ? normalizePosixPath(options.confinedWorkspaceRoot)
      : null;
  }

  public get fs(): IKytinFs {
    return this._fs;
  }

  public get receiptSigner(): KytinReceiptLedgerSigner | null {
    return this._receiptSigner;
  }

  public setCheckpointService(service: KytinCheckpointService | null): void {
    this._checkpointService = service;
  }

  public setReceiptSigner(signer: KytinReceiptLedgerSigner | null): void {
    this._receiptSigner = signer;
  }

  public setPreApplyDiagnosticChecker(checker: IPreApplyDiagnosticChecker | null): void {
    this._preApplyDiagnosticChecker = checker;
  }

  public setBaselineDiagnosticsProvider(provider: BaselineDiagnosticsProvider | null): void {
    this._baselineDiagnosticsProvider = provider;
  }

  public setPreApplyDiagnosticGateEnabledProvider(fn: () => boolean): void {
    this._isPreApplyDiagnosticGateEnabled = fn;
  }

  public setConfinedWorkspaceRoot(rootPath: string | null): void {
    this._confinedWorkspaceRoot = rootPath ? normalizePosixPath(rootPath) : null;
  }

  public releaseReceipt(receipt: WriteGateReceipt): void {
    this.validateThreeKeys(receipt);
    const digests = new Set<string>([receipt.patch_sha256.toLowerCase()]);
    if (receipt.manifest_sha256 && SHA256_HEX_RE.test(receipt.manifest_sha256)) {
      digests.add(receipt.manifest_sha256.toLowerCase());
    }
    this._releasedDigestsByReceiptId.set(receipt.receipt_id, digests);
  }

  public revokeReceipt(receiptId: string): void {
    this._revokedReceiptIds.add(receiptId);
    this._releasedDigestsByReceiptId.delete(receiptId);
  }

  public isReceiptRevoked(receiptId: string): boolean {
    return this._revokedReceiptIds.has(receiptId);
  }

  public validateThreeKeys(
    receipt: WriteGateReceipt | undefined | null,
  ): asserts receipt is WriteGateReceipt {
    if (!receipt || typeof receipt !== 'object' || !receipt.receipt_id?.trim()) {
      throw new WriteGateBlockedError(
        'MISSING_RECEIPT',
        'Write-Gate blocked AI edit: missing Three-Key WriteGateReceipt.',
      );
    }

    if (receipt.revoked === true || this._revokedReceiptIds.has(receipt.receipt_id)) {
      throw new WriteGateBlockedError(
        'RECEIPT_REVOKED',
        `Write-Gate blocked AI edit: receipt "${receipt.receipt_id}" has been revoked.`,
        receipt.receipt_id,
      );
    }

    if ((receipt.solver_verdict as string) !== 'SAT') {
      throw new WriteGateBlockedError(
        'SYMBOLIC_UNSOUND',
        `Write-Gate Key 1 failed: solver_verdict must be "SAT", got "${String(receipt.solver_verdict)}".`,
        receipt.receipt_id,
      );
    }

    if (
      !receipt.viability ||
      receipt.viability.is_viable !== true ||
      receipt.viability.cbf_admissible !== true ||
      typeof receipt.viability.viability_v !== 'number' ||
      Number.isNaN(receipt.viability.viability_v) ||
      receipt.viability.viability_v < 0 ||
      (Array.isArray(receipt.viability.cbf_unsat_core) &&
        receipt.viability.cbf_unsat_core.length > 0)
    ) {
      throw new WriteGateBlockedError(
        'CBF_VIABILITY_FAILED',
        `Write-Gate Key 1 CBF check failed: viability V(s)=${String(receipt.viability?.viability_v)} violates safe set or forward invariance.`,
        receipt.receipt_id,
      );
    }

    if (receipt.empirical_verified !== true) {
      throw new WriteGateBlockedError(
        'EMPIRICAL_UNGROUNDED',
        'Write-Gate Key 2 failed: empirical_verified must be true.',
        receipt.receipt_id,
      );
    }
    if (receipt.sandbox) {
      if (
        receipt.sandbox.passed !== true ||
        receipt.sandbox.exit_code !== 0 ||
        receipt.sandbox.timed_out === true ||
        receipt.sandbox.counterexamples.length > 0
      ) {
        throw new WriteGateBlockedError(
          'EMPIRICAL_UNGROUNDED',
          `Write-Gate Key 2 failed: sandbox execution reported exit_code=${receipt.sandbox.exit_code}, counterexamples=${receipt.sandbox.counterexamples.length}.`,
          receipt.receipt_id,
        );
      }
    }

    if (
      typeof receipt.residual_tension !== 'number' ||
      Number.isNaN(receipt.residual_tension) ||
      receipt.residual_tension !== 0
    ) {
      throw new WriteGateBlockedError(
        'NON_ZERO_TENSION',
        `Write-Gate Key 3 failed: residual_tension D(c) must equal 0.0, got ${String(receipt.residual_tension)}.`,
        receipt.receipt_id,
      );
    }

    const primaryDigest = receipt.manifest_sha256 ?? receipt.patch_sha256;
    if (typeof primaryDigest !== 'string' || !SHA256_HEX_RE.test(primaryDigest)) {
      throw new WriteGateBlockedError(
        'DIGEST_MISMATCH',
        'Write-Gate Digest Lock failed: receipt lacks a valid 64-char SHA-256 hex digest.',
        receipt.receipt_id,
      );
    }
  }

  private async _assertSafeManifestWorkspacePath(
    candidatePath: string,
    workspaceRoot: string,
    receiptId?: string,
  ): Promise<{ absPath: string; relPath: string }> {
    const normRoot = normalizePosixPath(workspaceRoot);
    let absPath: string;
    try {
      absPath = await resolveWorkspacePathWithFs(this._fs, candidatePath, normRoot, {
        forbidGitInternal: false,
        context: `manifest:${candidatePath}`,
      });
    } catch (err) {
      if (err instanceof GovernanceSelfTamperingError) {
        throw new WriteGateGovernanceLockError(err.targetPath, err.message, receiptId);
      }
      const msg =
        err instanceof WorkspaceConfinementError || err instanceof Error
          ? err.message
          : String(err);
      throw new WriteGateBlockedError('WORKSPACE_ESCAPE', msg, receiptId);
    }

    const rootPrefix = normRoot === '/' ? '/' : `${normRoot}/`;
    if (absPath === normRoot || !absPath.startsWith(rootPrefix)) {
      throw new WriteGateBlockedError(
        'WORKSPACE_ESCAPE',
        `Manifest path "${candidatePath}" must resolve to a file inside workspace root.`,
        receiptId,
      );
    }

    const relPath = toWorkspaceRelativePath(absPath, normRoot);
    if (isProtectedGovernancePath(relPath)) {
      throw new WriteGateGovernanceLockError(
        relPath,
        `Write-Gate Self-Tampering Lock blocked manifest mutation of protected governance path "${relPath}".`,
        receiptId,
      );
    }

    return { absPath, relPath };
  }

  public async writeFileWithGate(
    filePath: string,
    content: string | Uint8Array,
    options?: {
      origin?: EditOrigin;
      receipt?: WriteGateReceipt;
      workspaceRoot?: string;
    },
  ): Promise<void> {
    if (!options || options.origin !== 'ai_proposer') {
      await this._fs.writeFile(filePath, content);
      return;
    }

    const checkRoot = options.workspaceRoot ?? this._confinedWorkspaceRoot;
    let targetPath = filePath;
    if (checkRoot) {
      const safe = await this._assertSafeManifestWorkspacePath(
        filePath,
        checkRoot,
        options.receipt?.receipt_id,
      );
      targetPath = safe.absPath;
    }

    this.validateThreeKeys(options.receipt);
    const bytes =
      typeof content === 'string' ? new TextEncoder().encode(content) : content;
    const actualDigest = sha256Hex(bytes).toLowerCase();
    const expectedDigest = options.receipt.patch_sha256.toLowerCase();
    if (actualDigest !== expectedDigest) {
      throw new WriteGateBlockedError(
        'DIGEST_MISMATCH',
        `Write-Gate Digest Lock failed on direct file write: actual SHA-256 (${actualDigest}) != certified (${expectedDigest}).`,
        options.receipt.receipt_id,
      );
    }
    if (this._requireExplicitRelease) {
      const releasedSet = this._releasedDigestsByReceiptId.get(options.receipt.receipt_id);
      if (!releasedSet || !releasedSet.has(expectedDigest)) {
        throw new WriteGateBlockedError(
          'UNRELEASED_RECEIPT',
          `Write-Gate blocked file write: receipt "${options.receipt.receipt_id}" has not been explicitly released.`,
          options.receipt.receipt_id,
        );
      }
    }

    await this._fs.writeFile(targetPath, content);
  }

  private async _readBytesAndText(
    absPath: string,
  ): Promise<{ bytes: Uint8Array; text: string }> {
    if (typeof this._fs.readFileBytes === 'function') {
      const bytes = await this._fs.readFileBytes(absPath);
      return {
        bytes,
        text: new TextDecoder('utf-8').decode(bytes),
      };
    }
    const text = await this._fs.readFile(absPath);
    return {
      bytes: new TextEncoder().encode(text),
      text,
    };
  }

  /**
   * Atomically verifies and executes a multi-file `PatchManifest` (`create`, `modify`, `rename`,
   * `delete`) with Three-Key verification, SHA-256 manifest digest lock, workspace & `.git/`
   * confinement, pre-apply `.resin` & diagnostic locks, reverse rollback on mid-apply failure,
   * pre-apply checkpointing, and Ed25519 receipt signing.
   */
  public async applyCertifiedManifest(
    manifest: PatchManifest,
    receipt: WriteGateReceipt | undefined,
    workspaceRoot: string,
    options?: ApplyCertifiedManifestOptions,
  ): Promise<ApplyCertifiedManifestResult> {
    const normRoot = normalizePosixPath(workspaceRoot);
    if (this._confinedWorkspaceRoot) {
      const rootPrefix =
        this._confinedWorkspaceRoot === '/' ? '/' : `${this._confinedWorkspaceRoot}/`;
      if (
        normRoot !== this._confinedWorkspaceRoot &&
        !normRoot.startsWith(rootPrefix)
      ) {
        throw new WriteGateBlockedError(
          'WORKSPACE_ESCAPE',
          `Write-Gate blocked manifest target root "${normRoot}" outside confined worktree "${this._confinedWorkspaceRoot}".`,
          receipt?.receipt_id,
        );
      }
    }

    // 1. Pre-Flight Governance & Workspace Confinement Lock (runs BEFORE receipt/checkpoint/disk)
    const resolvedOps: Array<{
      readonly rawOp: PatchManifest['operations'][number];
      readonly srcAbs: string;
      readonly srcRel: string;
      readonly dstAbs: string | null;
      readonly dstRel: string | null;
    }> = [];

    if (manifest && Array.isArray(manifest.operations)) {
      for (const rawOp of manifest.operations) {
        if (rawOp && typeof rawOp.path === 'string' && rawOp.path.trim().length > 0) {
          const src = await this._assertSafeManifestWorkspacePath(
            rawOp.path,
            normRoot,
            receipt?.receipt_id,
          );
          let dst: { absPath: string; relPath: string } | null = null;
          if (rawOp.op === 'rename') {
            if (typeof rawOp.newPath !== 'string' || !rawOp.newPath.trim()) {
              throw new WriteGateBlockedError(
                'INVALID_MANIFEST',
                `Write-Gate blocked rename on "${src.relPath}": missing "newPath".`,
                receipt?.receipt_id,
              );
            }
            dst = await this._assertSafeManifestWorkspacePath(
              rawOp.newPath,
              normRoot,
              receipt?.receipt_id,
            );
          } else if (rawOp.newPath !== undefined) {
            throw new WriteGateBlockedError(
              'INVALID_MANIFEST',
              `Write-Gate blocked "${rawOp.op}" on "${src.relPath}": unexpected "newPath".`,
              receipt?.receipt_id,
            );
          }
          resolvedOps.push({
            rawOp,
            srcAbs: src.absPath,
            srcRel: src.relPath,
            dstAbs: dst?.absPath ?? null,
            dstRel: dst?.relPath ?? null,
          });
        }
      }
    }

    // 2. Three-Key Receipt Verification
    this.validateThreeKeys(receipt);

    // 3. Validate Manifest Shape
    if (
      !manifest ||
      manifest.version !== 1 ||
      !Array.isArray(manifest.operations) ||
      manifest.operations.length === 0 ||
      resolvedOps.length !== manifest.operations.length
    ) {
      throw new WriteGateBlockedError(
        'INVALID_MANIFEST',
        'Write-Gate blocked manifest: expected non-empty { version: 1, operations: [...] }.',
        receipt.receipt_id,
      );
    }

    // 3. Deterministic Manifest SHA-256 Tamper Lock
    let actualManifestSha: string;
    try {
      canonicalizePatchManifest(manifest);
      actualManifestSha = (await computeManifestSha256(manifest)).toLowerCase();
    } catch (err) {
      throw new WriteGateBlockedError(
        'INVALID_MANIFEST',
        err instanceof Error ? err.message : String(err),
        receipt.receipt_id,
      );
    }

    const expectedManifestSha = (receipt.manifest_sha256 ?? receipt.patch_sha256).toLowerCase();
    if (!SHA256_HEX_RE.test(expectedManifestSha) || actualManifestSha !== expectedManifestSha) {
      throw new WriteGateBlockedError(
        'DIGEST_MISMATCH',
        `Write-Gate Manifest Digest Lock failed: actual manifest SHA-256 (${actualManifestSha}) != certified digest (${expectedManifestSha}).`,
        receipt.receipt_id,
      );
    }

    const mustBeReleased = options?.requireExplicitRelease ?? this._requireExplicitRelease;
    if (mustBeReleased) {
      const releasedSet = this._releasedDigestsByReceiptId.get(receipt.receipt_id);
      if (!releasedSet || !releasedSet.has(expectedManifestSha)) {
        throw new WriteGateBlockedError(
          'UNRELEASED_RECEIPT',
          `Write-Gate blocked manifest apply: receipt "${receipt.receipt_id}" has not been explicitly released for digest ${expectedManifestSha}.`,
          receipt.receipt_id,
        );
      }
    }

    // 4. Pre-Flight Byte Snapshot & Optimistic Concurrency (`previousSha256`) Check
    const preSnapshots = new Map<
      string,
      {
        readonly absPath: string;
        readonly existed: boolean;
        readonly bytes: Uint8Array | null;
        readonly text: string | null;
      }
    >();

    const snapshotPath = async (relPath: string, absPath: string): Promise<void> => {
      if (preSnapshots.has(relPath)) {
        return;
      }
      const existed = await this._fs.exists(absPath);
      if (existed) {
        const read = await this._readBytesAndText(absPath);
        preSnapshots.set(relPath, {
          absPath,
          existed: true,
          bytes: read.bytes,
          text: read.text,
        });
      } else {
        preSnapshots.set(relPath, {
          absPath,
          existed: false,
          bytes: null,
          text: null,
        });
      }
    };

    for (const item of resolvedOps) {
      await snapshotPath(item.srcRel, item.srcAbs);
      if (item.dstRel && item.dstAbs) {
        await snapshotPath(item.dstRel, item.dstAbs);
      }
    }

    for (const item of resolvedOps) {
      if (item.rawOp.previousSha256) {
        const snap = preSnapshots.get(item.srcRel);
        const currentSha =
          snap?.text !== null && snap?.text !== undefined
            ? sha256Hex(snap.text).toLowerCase()
            : null;
        if (currentSha !== item.rawOp.previousSha256.toLowerCase()) {
          throw new WriteGateBlockedError(
            'DIGEST_MISMATCH',
            `Write-Gate optimistic concurrency check failed on "${item.srcRel}": expected previousSha256=${item.rawOp.previousSha256}, found ${currentSha ?? 'missing'}.`,
            receipt.receipt_id,
          );
        }
      }
    }

    // 4.5 Hard Pre-Apply `.resin` Predicate Lock & Pre-Apply Diagnostic State-Lock (BEFORE mutating disk!)
    const candidateFiles: PreApplyCandidateFile[] = [];
    for (const item of resolvedOps) {
      if (item.rawOp.op === 'create' || item.rawOp.op === 'modify') {
        const snap = preSnapshots.get(item.srcRel);
        candidateFiles.push({
          relPath: item.srcRel,
          absPath: item.srcAbs,
          op: item.rawOp.op,
          content: item.rawOp.content ?? '',
          previousContent: snap?.text ?? null,
        });
      } else if (item.rawOp.op === 'rename' && item.dstRel && item.dstAbs) {
        const srcSnap = preSnapshots.get(item.srcRel);
        const dstSnap = preSnapshots.get(item.dstRel);
        candidateFiles.push({
          relPath: item.dstRel,
          absPath: item.dstAbs,
          op: 'rename',
          content:
            item.rawOp.content !== undefined ? item.rawOp.content : (srcSnap?.text ?? ''),
          previousContent: dstSnap?.text ?? srcSnap?.text ?? null,
        });
      }
    }

    if (candidateFiles.length > 0) {
      // 4.5a Hard `.kytin/invariants.resin` Predicate Lock
      const resinAbsPath = await resolveWorkspacePathWithFs(
        this._fs,
        '.kytin/invariants.resin',
        normRoot,
        { forbidGitInternal: true, context: 'write_gate:invariants.resin' },
      );
      let resinText: string | null = null;
      try {
        if (await this._fs.exists(resinAbsPath)) {
          resinText = await this._fs.readFile(resinAbsPath);
        }
      } catch {
        resinText = null;
      }

      if (resinText && resinText.trim().length > 0) {
        const parsedResin = parseResinFile(resinText);
        const hardBlocks = parsedResin.blocks.filter(
          (block) => !block.deprecated && block.severity === 'hard',
        );
        if (hardBlocks.length > 0) {
          const predicateViolations = evaluateResinPredicates(
            hardBlocks,
            candidateFiles.map((c) => ({
              path: c.relPath,
              content: c.content,
              ...(options?.resinExprVarsByPath?.[c.relPath]
                ? { vars: options.resinExprVarsByPath[c.relPath] }
                : {}),
            })),
            { workspaceRoot: normRoot },
          );
          if (predicateViolations.length > 0) {
            const firstV = predicateViolations[0]!;
            if (this._fs instanceof NodeKytinFs) {
              appendKytinLiveEvent(normRoot, {
                source: 'extension',
                engineState: 'blocked',
                failingJaw: 1,
                summary: `Blocked [${firstV.invariantId}] at ${firstV.filePath}:${firstV.line}`,
                violation: {
                  invariantId: firstV.invariantId,
                  file: firstV.filePath,
                  line: firstV.line,
                  rule: firstV.rule,
                  predicateKind: firstV.predicateKind,
                  matchedText: firstV.matchedText,
                },
              });
            }
            throw new WriteGateResinPredicateError(predicateViolations, receipt.receipt_id);
          }
        }
      }

      // 4.5b Hard Pre-Apply Diagnostic State-Lock
      const diagnosticGateEnabled =
        options?.preApplyDiagnosticGateEnabled ?? this._isPreApplyDiagnosticGateEnabled();
      const diagnosticChecker =
        options?.preApplyDiagnosticChecker !== undefined
          ? options.preApplyDiagnosticChecker
          : this._preApplyDiagnosticChecker;
      const baselineProvider =
        options?.baselineDiagnosticsProvider !== undefined
          ? options.baselineDiagnosticsProvider
          : this._baselineDiagnosticsProvider;

      if (diagnosticGateEnabled && diagnosticChecker) {
        const baselineErrorsByPath = new Map<string, PreApplyDiagnosticError[]>();
        for (const cand of candidateFiles) {
          baselineErrorsByPath.set(cand.relPath, []);
        }

        if (baselineProvider) {
          const baselineList = await baselineProvider(
            normRoot,
            candidateFiles.map((c) => c.relPath),
          );
          for (const err of baselineList) {
            if (!isErrorSeverity(err.severity)) {
              continue;
            }
            const rel = normalizePosixPath(err.filePath).replace(/^\/+/, '');
            const bucket = baselineErrorsByPath.get(rel);
            if (bucket) {
              bucket.push(err);
            } else {
              baselineErrorsByPath.set(rel, [err]);
            }
          }
        }

        const candidateErrors = await diagnosticChecker.checkCandidateDiagnostics({
          workspaceRoot: normRoot,
          candidates: candidateFiles,
          baselineErrorsByPath,
        });

        const introducedErrors = computeIntroducedDiagnosticErrors(
          baselineErrorsByPath,
          candidateErrors,
        );
        if (introducedErrors.length > 0) {
          throw new WriteGateDiagnosticLockError(introducedErrors, receipt.receipt_id);
        }
      }
    }

    const originals = new Map<string, string | null>();
    for (const [rel, snap] of preSnapshots.entries()) {
      originals.set(rel, snap.text);
    }

    // Capture pre-apply checkpoint before mutating workspace files when `checkpointService` is attached
    let checkpoint: WorkspaceCheckpointRecord | null = null;
    if (this._checkpointService && !options?.skipCheckpoint) {
      checkpoint = await this._checkpointService.createCheckpoint(
        normRoot,
        receipt.receipt_id,
        manifest,
        originals,
      );
    }

    // 5. Execute Operations Sequentially with Reverse-Order All-or-Nothing Rollback on Mid-Apply Failure
    const touchedRelPaths: string[] = [];
    const affectedOrdered = new Set<string>();

    const recordTouched = (relPath: string): void => {
      touchedRelPaths.push(relPath);
      affectedOrdered.add(relPath);
    };

    try {
      for (const item of resolvedOps) {
        const opKind = item.rawOp.op;

        if (opKind === 'create' || opKind === 'modify') {
          recordTouched(item.srcRel);
          await this._fs.writeFile(item.srcAbs, item.rawOp.content ?? '');
          continue;
        }

        if (opKind === 'rename') {
          const dstAbs = item.dstAbs!;
          recordTouched(item.srcRel);
          recordTouched(item.dstRel!);

          await this._fs.renameFile(item.srcAbs, dstAbs);
          if (item.rawOp.content !== undefined) {
            await this._fs.writeFile(dstAbs, item.rawOp.content);
          }
          continue;
        }

        if (opKind === 'delete') {
          recordTouched(item.srcRel);
          await this._fs.deleteFile(item.srcAbs, { recursive: false, force: false });
          continue;
        }
      }
    } catch (applyErr) {
      const reverseUnique: string[] = [];
      const seenRollback = new Set<string>();
      for (let i = touchedRelPaths.length - 1; i >= 0; i--) {
        const rel = touchedRelPaths[i]!;
        if (!seenRollback.has(rel)) {
          seenRollback.add(rel);
          reverseUnique.push(rel);
        }
      }

      // Pass 1: Delete newly created / renamed-into paths that did not exist prior to execution
      for (const rel of reverseUnique) {
        const snap = preSnapshots.get(rel);
        if (snap && !snap.existed) {
          try {
            if (await this._fs.exists(snap.absPath)) {
              await this._fs.deleteFile(snap.absPath, { recursive: false, force: true });
            }
          } catch {
            // Best-effort cleanup of newly created path during rollback
          }
        }
      }

      // Pass 2: Restore exact pre-flight bytes for every path that existed prior to execution
      for (const rel of reverseUnique) {
        const snap = preSnapshots.get(rel);
        if (snap && snap.existed && snap.bytes !== null) {
          try {
            await this._fs.writeFile(snap.absPath, snap.bytes);
          } catch {
            // Preserve primary applyErr
          }
        }
      }

      // Remove pre-created checkpoint file if apply rolled back completely
      if (checkpoint) {
        try {
          const cpPath = await resolveWorkspacePathWithFs(
            this._fs,
            `.kytin/checkpoints/${checkpoint.receiptId}.json`,
            normRoot,
            { forbidGitInternal: true },
          );
          if (await this._fs.exists(cpPath)) {
            await this._fs.deleteFile(cpPath, { recursive: false, force: true });
          }
        } catch {
          // Best-effort checkpoint cleanup
        }
      }

      throw applyErr;
    }

    const affectedPaths = Array.from(affectedOrdered);

    // 6. Ed25519 Cryptographic Receipt Signing (`ReceiptLedgerSigner`)
    let signedEnvelope: SignedReceiptEnvelope | null = null;
    if (this._receiptSigner && !options?.skipReceiptSigning) {
      signedEnvelope = await this._receiptSigner.signAndAppendReceipt(normRoot, {
        receiptId: receipt.receipt_id,
        jobId: receipt.job_id,
        workspaceId: receipt.workspace_id,
        manifestSha256: actualManifestSha,
        patchSha256: receipt.patch_sha256,
        affectedPaths,
        checkpointId: checkpoint?.checkpointId ?? receipt.checkpoint_id ?? null,
        symbolicVerdict: receipt.solver_verdict,
        vScore: receipt.viability?.viability_v ?? null,
        gPiAction: options?.gPiAction ?? 'SANDBOX_COMMIT',
        empiricalVerified: receipt.empirical_verified,
        residualTension: receipt.residual_tension,
        tier2Approvals: options?.tier2Approvals,
        approvedAt: receipt.approved_at,
        receiptSha256: receipt.receipt_sha256 ?? null,
        prBadgeMarkdown: receipt.pr_badge_markdown,
        rawReceipt: {
          ...receipt,
          manifest_sha256: actualManifestSha,
          affected_paths: affectedPaths,
          ...(checkpoint ? { checkpoint_id: checkpoint.checkpointId } : {}),
        },
      });

      const safeReceiptName = receipt.receipt_id.replace(/[^a-zA-Z0-9._-]+/g, '_');
      const virtualReceiptPath = await resolveWorkspacePathWithFs(
        this._fs,
        `.kytin/receipts/${safeReceiptName}.json`,
        normRoot,
        { forbidGitInternal: true },
      );
      if (!(await this._fs.exists(virtualReceiptPath))) {
        const {
          receiptFilePath: _omitFile,
          publicKeyPath: _omitPub,
          ...persistedEnvelope
        } = signedEnvelope;
        await this._fs.writeFile(
          virtualReceiptPath,
          `${JSON.stringify(persistedEnvelope, null, 2)}\n`,
        );
      }
    }

    if (this._fs instanceof NodeKytinFs) {
      for (const rel of affectedPaths) {
        try {
          recordSharedResolution(normRoot, {
            file: rel,
            source: 'extension',
            summary: `Certified WriteGate commit (${receipt.receipt_id}) resolved active belief streaks on ${rel}`,
          });
        } catch {
          // Non-fatal
        }
      }
      appendKytinLiveEvent(normRoot, {
        source: 'extension',
        eventKind: 'resolution',
        engineState: 'certified',
        summary: `Verified & saved ${affectedPaths.length} file(s) (${receipt.receipt_id})`,
        receiptId: receipt.receipt_id,
        ledgerSequence: signedEnvelope?.ledgerSequence ?? null,
      });
    }

    return {
      receiptId: receipt.receipt_id,
      manifestSha256: actualManifestSha,
      affectedPaths,
      originals,
      checkpoint,
      signedEnvelope,
    };
  }

  public dispose(): void {
    this._revokedReceiptIds.clear();
    this._releasedDigestsByReceiptId.clear();
  }
}

export { KytinWriteGateInterceptor as WriteGateInterceptor };

export interface WriteGateAcpRequest {
  readonly workspaceRoot: string;
  readonly agentId: string;
  readonly sessionId: string;
  readonly relPath: string;
  readonly content: string;
  readonly manifest: PatchManifest;
  readonly manifestSha256: string;
  readonly unifiedDiff: string;
}

export interface WriteGateAcpOutcome {
  readonly certified: boolean;
  readonly applied: boolean;
  readonly receipt?: WriteGateReceipt | null;
  readonly signedEnvelope?: SignedReceiptEnvelope | null;
  readonly checkpointId?: string | null;
  readonly rejectionReason?: string | null;
}

export function createWriteGateInterceptorAcpApplier(params: {
  readonly writeGate: KytinWriteGateInterceptor;
  readonly resolveReceipt: (
    request: WriteGateAcpRequest,
  ) => Promise<WriteGateReceipt | undefined | null>;
}): {
  certifyAndApplyAcpWrite(request: WriteGateAcpRequest): Promise<WriteGateAcpOutcome>;
} {
  return {
    async certifyAndApplyAcpWrite(request: WriteGateAcpRequest): Promise<WriteGateAcpOutcome> {
      const candidateReceipt = await params.resolveReceipt(request);
      const res = await params.writeGate.applyCertifiedManifest(
        request.manifest,
        candidateReceipt ?? undefined,
        request.workspaceRoot,
      );
      return {
        certified: true,
        applied: true,
        receipt: candidateReceipt ?? null,
        signedEnvelope: res.signedEnvelope,
        checkpointId: res.checkpoint?.checkpointId ?? null,
        rejectionReason: null,
      };
    },
  };
}
