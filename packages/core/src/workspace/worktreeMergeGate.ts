/**
 * Four-Lock Certified Worktree Merge Gate (`workspace/worktreeMergeGate.ts`).
 *
 * Enforces FOUR mandatory locks in strict order before any isolated `.kytin/worktrees/<workerId>`
 * branch can merge into the primary repository `HEAD`:
 *   1. Three-Key Receipt Verification (`SAT` + `V(s) >= 0` & `cbf_admissible`, `empirical_verified`, `D(c) === 0.0`).
 *   2. Live Worktree Manifest Tamper Lock (`inspectWorktreeChanges` SHA-256 & touched-paths check).
 *   3. Non-Destructive Zero-Conflict Dry-Run Gate (`checkWorktreeMerge` — zero conflicts & zero dirty primary collisions).
 *   4. Pre-Merge Checkpoint (`.kytin/checkpoints/<receipt_id>.json`), `--no-ff` Merge, Ed25519 Signed
 *      Receipt Ledger Append (`.kytin/receipts/<receipt_id>.json`), Worktree Cleanup, & Primary
 *      `BeliefLedger` Staleness Notification.
 *
 * Zero `vs/*` imports and zero browser globals.
 */

import type { PatchManifest } from '../common/diffHunks.js';
import {
  NodeKytinFs,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  type IKytinFs,
} from '../common/fs.js';
import {
  assertValidWorkerId,
  computeManifestSha256,
  sha256Hex,
  type RemoveWorktreeOptions,
  type RemoveWorktreeResult,
  type SignedReceiptEnvelope,
  type WorktreeInspectionResult,
  type WorktreeMergeCheckResult,
  type WorktreeMergeExecutionResult,
  type WriteGateReceipt,
} from '../common/types.js';
import type { KytinReceiptLedgerSigner } from '../security/receiptLedgerSigner.js';
import {
  KytinCheckpointService,
  type ICheckpointStalenessTarget,
} from '../writegate/checkpointService.js';
import type { KytinWriteGateInterceptor } from '../writegate/writeGateInterceptor.js';

export type WorktreeMergeBlockCode =
  | 'MISSING_RECEIPT'
  | 'RECEIPT_REVOKED'
  | 'UNAPPROVED_RECEIPT'
  | 'SYMBOLIC_UNSOUND'
  | 'CBF_VIABILITY_FAILED'
  | 'EMPIRICAL_UNGROUNDED'
  | 'NON_ZERO_TENSION'
  | 'INVALID_DIGEST'
  | 'EMPTY_WORKTREE_CHANGES'
  | 'MANIFEST_TAMPERED'
  | 'PATHS_MISMATCH';

export class WorktreeMergeBlockedError extends Error {
  public readonly code: WorktreeMergeBlockCode;
  public readonly workerId: string;
  public readonly receiptId?: string;

  public constructor(
    code: WorktreeMergeBlockCode,
    workerId: string,
    message: string,
    receiptId?: string,
  ) {
    super(message);
    this.name = 'WorktreeMergeBlockedError';
    this.code = code;
    this.workerId = workerId;
    this.receiptId = receiptId;
  }
}

export class WorktreeMergeConflictError extends Error {
  public readonly workerId: string;
  public readonly conflicts: readonly string[];
  public readonly dirtyPrimaryConflicts: readonly string[];
  public readonly currentHeadSha: string;
  public readonly branchHeadSha: string;
  public readonly divergedFromBase: boolean;
  public readonly checkResult: WorktreeMergeCheckResult;

  public constructor(workerId: string, checkResult: WorktreeMergeCheckResult) {
    const parts: string[] = [];
    if (checkResult.conflicts.length > 0) {
      parts.push(`git conflicts on [${checkResult.conflicts.join(', ')}]`);
    }
    if (checkResult.dirtyPrimaryConflicts.length > 0) {
      parts.push(
        `dirty primary workspace files on [${checkResult.dirtyPrimaryConflicts.join(', ')}]`,
      );
    }
    super(
      `WorktreeMergeGate blocked merge for "${workerId}": ${parts.join(' and ') || 'non-mergeable state'}.`,
    );
    this.name = 'WorktreeMergeConflictError';
    this.workerId = workerId;
    this.conflicts = checkResult.conflicts;
    this.dirtyPrimaryConflicts = checkResult.dirtyPrimaryConflicts;
    this.currentHeadSha = checkResult.currentHeadSha;
    this.branchHeadSha = checkResult.branchHeadSha;
    this.divergedFromBase = checkResult.divergedFromBase;
    this.checkResult = checkResult;
  }
}

export interface IWorktreeMergeProvider {
  inspectWorktreeChanges(
    repoRoot: string,
    workerId: string,
    signal?: AbortSignal,
  ): Promise<WorktreeInspectionResult>;
  checkWorktreeMerge(
    repoRoot: string,
    workerId: string,
    signal?: AbortSignal,
  ): Promise<WorktreeMergeCheckResult>;
  mergeWorktree(
    repoRoot: string,
    workerId: string,
    commitMessage: string,
    signal?: AbortSignal,
  ): Promise<WorktreeMergeExecutionResult>;
  removeWorktree(
    repoRoot: string,
    workerId: string,
    options?: RemoveWorktreeOptions,
    signal?: AbortSignal,
  ): Promise<RemoveWorktreeResult>;
}

export interface MergeCertifiedWorktreeRequest {
  readonly repoRoot: string;
  readonly workerId: string;
  readonly receipt: WriteGateReceipt | null | undefined;
  readonly commitMessage?: string;
  readonly certifiedManifest?: PatchManifest | null;
}

export interface MergeCertifiedWorktreeResult {
  readonly merged: true;
  readonly mergeCommitSha: string;
  readonly branchName: string;
  readonly checkpointId: string;
  readonly receiptPath: string;
  readonly signedEnvelope: SignedReceiptEnvelope | null;
  readonly mergedPaths: readonly string[];
}

export interface WorktreeMergeGateOptions {
  readonly worktreeSupervisor: IWorktreeMergeProvider;
  readonly fs?: IKytinFs;
  readonly checkpointService?: KytinCheckpointService;
  readonly receiptSigner?: KytinReceiptLedgerSigner | null;
  readonly primaryLedger?: ICheckpointStalenessTarget | null;
  readonly primaryWriteGate?: KytinWriteGateInterceptor | null;
  readonly isReceiptRevoked?: (receiptId: string) => boolean;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function sanitizeReceiptFileStem(receiptId: string): string {
  const safe = receiptId.replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!safe) {
    throw new Error('Invalid receipt_id for archiving.');
  }
  return safe;
}

function reduceManifestNetState(
  manifest: PatchManifest,
): Map<
  string,
  { readonly kind: 'present'; readonly content: string | null } | { readonly kind: 'deleted' }
> {
  const state = new Map<
    string,
    { readonly kind: 'present'; readonly content: string | null } | { readonly kind: 'deleted' }
  >();

  for (const op of manifest.operations) {
    const normPath = normalizePosixPath(op.path.replace(/^\/+/, ''));
    if (op.op === 'create' || op.op === 'modify') {
      state.set(normPath, {
        kind: 'present',
        content: (op.content ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n'),
      });
    } else if (op.op === 'delete') {
      state.set(normPath, { kind: 'deleted' });
    } else if (op.op === 'rename' && op.newPath) {
      const normDst = normalizePosixPath(op.newPath.replace(/^\/+/, ''));
      if (normDst !== normPath) {
        state.set(normPath, { kind: 'deleted' });
      }
      state.set(normDst, {
        kind: 'present',
        content:
          op.content !== undefined ? op.content.replace(/\r\n/g, '\n').replace(/\r/g, '\n') : null,
      });
    }
  }

  return state;
}

function areManifestNetStatesEquivalent(a: PatchManifest, b: PatchManifest): boolean {
  const stateA = reduceManifestNetState(a);
  const stateB = reduceManifestNetState(b);
  if (stateA.size !== stateB.size) {
    return false;
  }
  for (const [relPath, entryA] of stateA.entries()) {
    const entryB = stateB.get(relPath);
    if (!entryB || entryA.kind !== entryB.kind) {
      return false;
    }
    if (entryA.kind === 'present' && entryB.kind === 'present') {
      if (
        entryA.content !== null &&
        entryB.content !== null &&
        entryA.content !== entryB.content
      ) {
        return false;
      }
    }
  }
  return true;
}

export class WorktreeMergeGate {
  private readonly _worktreeSupervisor: IWorktreeMergeProvider;
  private readonly _fs: IKytinFs;
  private readonly _checkpointService: KytinCheckpointService;
  private readonly _receiptSigner: KytinReceiptLedgerSigner | null;
  private readonly _primaryLedger: ICheckpointStalenessTarget | null;
  private readonly _primaryWriteGate: KytinWriteGateInterceptor | null;
  private readonly _isReceiptRevoked?: (receiptId: string) => boolean;
  private readonly _revokedReceiptIds = new Set<string>();

  public constructor(options: WorktreeMergeGateOptions) {
    this._worktreeSupervisor = options.worktreeSupervisor;
    this._fs = options.fs ?? new NodeKytinFs();
    this._receiptSigner = options.receiptSigner ?? null;
    this._primaryLedger = options.primaryLedger ?? null;
    this._primaryWriteGate = options.primaryWriteGate ?? null;
    this._isReceiptRevoked = options.isReceiptRevoked;
    this._checkpointService =
      options.checkpointService ??
      new KytinCheckpointService({
        fs: this._fs,
        ledger: this._primaryLedger,
      });
  }

  public get checkpointService(): KytinCheckpointService {
    return this._checkpointService;
  }

  public revokeReceipt(receiptId: string): void {
    this._revokedReceiptIds.add(receiptId);
  }

  private _verifyThreeKeyReceipt(
    workerId: string,
    receipt: WriteGateReceipt | null | undefined,
  ): asserts receipt is WriteGateReceipt {
    if (!receipt || typeof receipt !== 'object' || !receipt.receipt_id?.trim()) {
      throw new WorktreeMergeBlockedError(
        'MISSING_RECEIPT',
        workerId,
        `WorktreeMergeGate blocked merge for "${workerId}": missing Three-Key WriteGateReceipt.`,
      );
    }

    const receiptId = receipt.receipt_id;

    if (
      receipt.revoked === true ||
      this._revokedReceiptIds.has(receiptId) ||
      this._primaryWriteGate?.isReceiptRevoked(receiptId) === true ||
      this._isReceiptRevoked?.(receiptId) === true
    ) {
      throw new WorktreeMergeBlockedError(
        'RECEIPT_REVOKED',
        workerId,
        `WorktreeMergeGate blocked merge for "${workerId}": receipt "${receiptId}" has been revoked.`,
        receiptId,
      );
    }

    const rawRecord = receipt as unknown as Record<string, unknown>;
    if (rawRecord['approved'] === false) {
      throw new WorktreeMergeBlockedError(
        'UNAPPROVED_RECEIPT',
        workerId,
        `WorktreeMergeGate blocked merge for "${workerId}": receipt "${receiptId}" has not been approved.`,
        receiptId,
      );
    }

    const symbolicVerdict =
      typeof rawRecord['symbolic_verdict'] === 'string'
        ? rawRecord['symbolic_verdict']
        : receipt.solver_verdict;
    if ((receipt.solver_verdict as string) !== 'SAT' || symbolicVerdict !== 'SAT') {
      throw new WorktreeMergeBlockedError(
        'SYMBOLIC_UNSOUND',
        workerId,
        `WorktreeMergeGate Key 1 failed for "${workerId}": symbolic verdict must be "SAT", got "${String(symbolicVerdict)}".`,
        receiptId,
      );
    }

    const viability = receipt.viability;
    const rawViability = (viability ?? {}) as unknown as Record<string, unknown>;
    const vScore =
      typeof rawViability['v_score'] === 'number'
        ? (rawViability['v_score'] as number)
        : viability?.viability_v;

    if (
      !viability ||
      viability.cbf_admissible !== true ||
      viability.is_viable === false ||
      typeof vScore !== 'number' ||
      Number.isNaN(vScore) ||
      vScore < 0 ||
      (Array.isArray(viability.cbf_unsat_core) && viability.cbf_unsat_core.length > 0)
    ) {
      throw new WorktreeMergeBlockedError(
        'CBF_VIABILITY_FAILED',
        workerId,
        `WorktreeMergeGate Key 1 CBF check failed for "${workerId}": V(s)=${String(vScore)}, cbf_admissible=${String(viability?.cbf_admissible)}.`,
        receiptId,
      );
    }

    if (receipt.empirical_verified !== true) {
      throw new WorktreeMergeBlockedError(
        'EMPIRICAL_UNGROUNDED',
        workerId,
        `WorktreeMergeGate Key 2 failed for "${workerId}": empirical_verified must be true.`,
        receiptId,
      );
    }
    if (receipt.sandbox) {
      if (
        receipt.sandbox.passed !== true ||
        receipt.sandbox.exit_code !== 0 ||
        receipt.sandbox.timed_out === true ||
        receipt.sandbox.counterexamples.length > 0
      ) {
        throw new WorktreeMergeBlockedError(
          'EMPIRICAL_UNGROUNDED',
          workerId,
          `WorktreeMergeGate Key 2 failed for "${workerId}": sandbox exit_code=${receipt.sandbox.exit_code}, counterexamples=${receipt.sandbox.counterexamples.length}.`,
          receiptId,
        );
      }
    }

    if (
      typeof receipt.residual_tension !== 'number' ||
      Number.isNaN(receipt.residual_tension) ||
      receipt.residual_tension !== 0.0
    ) {
      throw new WorktreeMergeBlockedError(
        'NON_ZERO_TENSION',
        workerId,
        `WorktreeMergeGate Key 3 failed for "${workerId}": residual_tension D(c) must equal 0.0, got ${String(receipt.residual_tension)}.`,
        receiptId,
      );
    }

    const boundDigest = receipt.manifest_sha256 ?? receipt.patch_sha256;
    if (typeof boundDigest !== 'string' || !SHA256_HEX_RE.test(boundDigest)) {
      throw new WorktreeMergeBlockedError(
        'INVALID_DIGEST',
        workerId,
        `WorktreeMergeGate blocked merge for "${workerId}": receipt lacks a valid 64-char SHA-256 digest.`,
        receiptId,
      );
    }
  }

  public async mergeCertifiedWorktree(
    request: MergeCertifiedWorktreeRequest,
  ): Promise<MergeCertifiedWorktreeResult> {
    const validWorkerId = assertValidWorkerId(request.workerId);
    const normRepoRoot = normalizePosixPath(request.repoRoot);

    // Lock 1: Three-Key Receipt Verification
    this._verifyThreeKeyReceipt(validWorkerId, request.receipt);
    const receipt = request.receipt;

    // Lock 2: Live Worktree Manifest Tamper Lock
    const inspection = await this._worktreeSupervisor.inspectWorktreeChanges(
      normRepoRoot,
      validWorkerId,
    );
    if (!inspection.hasChanges || inspection.manifest.operations.length === 0) {
      throw new WorktreeMergeBlockedError(
        'EMPTY_WORKTREE_CHANGES',
        validWorkerId,
        `WorktreeMergeGate blocked merge for "${validWorkerId}": worktree contains zero file changes.`,
        receipt.receipt_id,
      );
    }

    const liveManifestSha = inspection.manifestSha256.toLowerCase();
    let digestVerified = false;

    if (receipt.manifest_sha256 && SHA256_HEX_RE.test(receipt.manifest_sha256)) {
      const expectedManifestSha = receipt.manifest_sha256.toLowerCase();
      if (liveManifestSha === expectedManifestSha) {
        digestVerified = true;
      } else if (request.certifiedManifest) {
        const certifiedSha = (await computeManifestSha256(request.certifiedManifest)).toLowerCase();
        if (
          certifiedSha === expectedManifestSha &&
          areManifestNetStatesEquivalent(request.certifiedManifest, inspection.manifest)
        ) {
          digestVerified = true;
        }
      }
    } else {
      const expectedPatchSha = receipt.patch_sha256.toLowerCase();
      if (liveManifestSha === expectedPatchSha) {
        digestVerified = true;
      } else if (inspection.manifest.operations.length === 1) {
        const singleOp = inspection.manifest.operations[0]!;
        if (
          (singleOp.op === 'create' || singleOp.op === 'modify') &&
          typeof singleOp.content === 'string' &&
          sha256Hex(singleOp.content).toLowerCase() === expectedPatchSha
        ) {
          digestVerified = true;
        }
      }
    }

    if (!digestVerified) {
      throw new WorktreeMergeBlockedError(
        'MANIFEST_TAMPERED',
        validWorkerId,
        `WorktreeMergeGate Tamper Lock failed for "${validWorkerId}": live worktree manifest SHA-256 (${liveManifestSha}) does not match certified receipt digest (${(receipt.manifest_sha256 ?? receipt.patch_sha256).toLowerCase()}).`,
        receipt.receipt_id,
      );
    }

    if (receipt.affected_paths && receipt.affected_paths.length > 0) {
      const expectedPaths = Array.from(
        new Set(receipt.affected_paths.map((p) => normalizePosixPath(p.replace(/^\/+/, '')))),
      ).sort((a, b) => a.localeCompare(b));
      const actualPaths = [...inspection.changedPaths].sort((a, b) => a.localeCompare(b));

      if (
        expectedPaths.length !== actualPaths.length ||
        expectedPaths.some((p, idx) => p !== actualPaths[idx])
      ) {
        throw new WorktreeMergeBlockedError(
          'PATHS_MISMATCH',
          validWorkerId,
          `WorktreeMergeGate Tamper Lock failed for "${validWorkerId}": live changed paths [${actualPaths.join(', ')}] != certified paths [${expectedPaths.join(', ')}].`,
          receipt.receipt_id,
        );
      }
    }

    // Lock 3: Non-Destructive Zero-Conflict Dry-Run Gate
    const mergeCheck = await this._worktreeSupervisor.checkWorktreeMerge(
      normRepoRoot,
      validWorkerId,
    );
    if (!mergeCheck.mergeable) {
      throw new WorktreeMergeConflictError(validWorkerId, mergeCheck);
    }

    // Lock 4: Pre-Merge Checkpoint, `--no-ff` Merge, Ed25519 Signed Receipt, & Worktree Cleanup
    const primaryOriginals = new Map<string, string | null>();
    const snapshotPrimaryRelPath = async (relPath: string): Promise<void> => {
      if (primaryOriginals.has(relPath)) {
        return;
      }
      const absPrimaryPath = await resolveWorkspacePathWithFs(this._fs, relPath, normRepoRoot, {
        forbidGitInternal: true,
        context: `merge_checkpoint:${relPath}`,
      });
      if (await this._fs.exists(absPrimaryPath)) {
        primaryOriginals.set(relPath, await this._fs.readFile(absPrimaryPath));
      } else {
        primaryOriginals.set(relPath, null);
      }
    };

    for (const op of inspection.manifest.operations) {
      await snapshotPrimaryRelPath(op.path);
      if (op.op === 'rename' && op.newPath) {
        await snapshotPrimaryRelPath(op.newPath);
      }
    }

    const checkpoint = await this._checkpointService.createCheckpoint(
      normRepoRoot,
      receipt.receipt_id,
      inspection.manifest,
      primaryOriginals,
    );

    const commitMsg =
      request.commitMessage?.trim() ||
      `Kytin Certified Merge [${validWorkerId}] (${receipt.receipt_id})`;

    const mergeResult = await this._worktreeSupervisor.mergeWorktree(
      normRepoRoot,
      validWorkerId,
      commitMsg,
    );

    const safeStem = sanitizeReceiptFileStem(receipt.receipt_id);
    const receiptAbsPath = await resolveWorkspacePathWithFs(
      this._fs,
      `.kytin/receipts/${safeStem}.json`,
      normRepoRoot,
      { forbidGitInternal: true, context: `merge_receipt:${safeStem}` },
    );

    let signedEnvelope: SignedReceiptEnvelope | null = null;
    if (this._receiptSigner) {
      signedEnvelope = await this._receiptSigner.signAndAppendReceipt(normRepoRoot, {
        receiptId: receipt.receipt_id,
        jobId: receipt.job_id,
        workspaceId: receipt.workspace_id,
        manifestSha256: inspection.manifestSha256,
        patchSha256: receipt.patch_sha256,
        affectedPaths: [...mergeResult.mergedPaths],
        checkpointId: checkpoint.checkpointId,
        symbolicVerdict: receipt.solver_verdict,
        vScore: receipt.viability?.viability_v ?? null,
        gPiAction: 'SANDBOX_COMMIT',
        empiricalVerified: receipt.empirical_verified,
        residualTension: receipt.residual_tension,
        approvedAt: receipt.approved_at,
        receiptSha256: receipt.receipt_sha256 ?? null,
        prBadgeMarkdown: receipt.pr_badge_markdown,
        rawReceipt: {
          ...receipt,
          checkpoint_id: checkpoint.checkpointId,
          manifest_sha256: inspection.manifestSha256,
          affected_paths: [...mergeResult.mergedPaths],
        },
      });
      if (!(await this._fs.exists(receiptAbsPath))) {
        const {
          receiptFilePath: _omitFile,
          publicKeyPath: _omitPub,
          ...persistedEnvelope
        } = signedEnvelope;
        await this._fs.writeFile(
          receiptAbsPath,
          `${JSON.stringify(persistedEnvelope, null, 2)}\n`,
        );
      }
    } else {
      const archivedPayload = {
        ...receipt,
        workerId: validWorkerId,
        branchName: mergeResult.branchName,
        mergeCommitSha: mergeResult.mergeCommitSha,
        checkpointId: checkpoint.checkpointId,
        checkpoint_id: checkpoint.checkpointId,
        manifestSha256: inspection.manifestSha256,
        manifest_sha256: inspection.manifestSha256,
        mergedPaths: [...mergeResult.mergedPaths],
        mergedAt: new Date().toISOString(),
      };
      await this._fs.writeFile(receiptAbsPath, `${JSON.stringify(archivedPayload, null, 2)}\n`);
    }

    await this._worktreeSupervisor.removeWorktree(normRepoRoot, validWorkerId, {
      deleteBranch: true,
    });

    if (this._primaryLedger) {
      const stalePaths = new Set<string>([
        ...mergeResult.mergedPaths,
        ...inspection.changedPaths,
      ]);
      for (const rel of stalePaths) {
        this._primaryLedger.markPathStale(rel);
      }
    }

    return {
      merged: true,
      mergeCommitSha: mergeResult.mergeCommitSha,
      branchName: mergeResult.branchName,
      checkpointId: checkpoint.checkpointId,
      receiptPath: receiptAbsPath,
      signedEnvelope,
      mergedPaths: [...mergeResult.mergedPaths],
    };
  }
}

export { WorktreeMergeGate as KytinWorktreeMergeGate };
