/**
 * 1-Click Workspace Checkpoint & Rollback Service (`writegate/checkpointService.ts`).
 *
 * Captures pre-apply workspace snapshots to `.kytin/checkpoints/<receipt_id>.json` before
 * any certified patch manifest hits disk, and restores files in strict reverse order
 * (`create` -> delete, `modify` -> restore, `rename` -> move back + restore, `delete` -> recreate)
 * while notifying any attached `BeliefLedger` to mark restored paths `STALE`.
 *
 * Abstracted strictly behind `IKytinFs` (zero `vs/*` imports).
 */

import type { PatchFileOpKind, PatchManifest } from '../common/diffHunks.js';
import {
  NodeKytinFs,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  toWorkspaceRelativePath,
  type IKytinFs,
} from '../common/fs.js';
import { computeManifestSha256, sha256Hex } from '../common/types.js';
import { ensureKytinGitignore } from '../workspace/kytinGitignore.js';

export type CheckpointStatus = 'active' | 'rolled_back';

export interface CheckpointFileEntry {
  readonly path: string;
  readonly newPath?: string;
  readonly appliedOp: PatchFileOpKind;
  readonly existedBefore: boolean;
  readonly originalContent: string | null;
  readonly originalSha256: string | null;
  readonly newPathExistedBefore?: boolean;
  readonly newPathOriginalContent?: string | null;
}

export interface WorkspaceCheckpointRecord {
  readonly checkpointId: string;
  readonly receiptId: string;
  readonly createdAt: string;
  readonly rolledBackAt?: string | null;
  readonly gitHeadSha: string | null;
  readonly manifestSha256: string;
  readonly status: CheckpointStatus;
  readonly entries: readonly CheckpointFileEntry[];
}

export interface ICheckpointStalenessTarget {
  markPathStale(relPath: string): void;
}

export interface KytinCheckpointServiceOptions {
  readonly fs?: IKytinFs;
  readonly ledger?: ICheckpointStalenessTarget | null;
  readonly resolveGitHeadSha?: (workspaceRoot: string) => Promise<string | null>;
}

const GIT_SHA_RE = /^[0-9a-f]{7,40}$/i;

function sanitizeCheckpointFileStem(id: string): string {
  const stripped = id.startsWith('cp_') ? id.slice(3) : id;
  if (
    !stripped ||
    stripped.includes('..') ||
    stripped.includes('/') ||
    stripped.includes('\\') ||
    stripped.includes('\0')
  ) {
    throw new Error(`Invalid checkpoint or receipt identifier "${id}".`);
  }
  const safe = stripped.replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!safe || safe === '.' || safe === '..') {
    throw new Error('Invalid checkpoint or receipt identifier.');
  }
  return safe;
}

export class KytinCheckpointService {
  private readonly _fs: IKytinFs;
  private readonly _ledger: ICheckpointStalenessTarget | null;
  private readonly _resolveGitHeadSha?: (workspaceRoot: string) => Promise<string | null>;

  public constructor(options: KytinCheckpointServiceOptions = {}) {
    this._fs = options.fs ?? new NodeKytinFs();
    this._ledger = options.ledger ?? null;
    this._resolveGitHeadSha = options.resolveGitHeadSha;
  }

  public get fs(): IKytinFs {
    return this._fs;
  }

  private async _checkpointPath(
    workspaceRoot: string,
    receiptOrCheckpointId: string,
  ): Promise<string> {
    const normRoot = normalizePosixPath(workspaceRoot || '/workspace');
    const stem = sanitizeCheckpointFileStem(receiptOrCheckpointId);
    return resolveWorkspacePathWithFs(this._fs, `.kytin/checkpoints/${stem}.json`, normRoot, {
      forbidGitInternal: true,
      context: `checkpoint:${stem}`,
    });
  }

  private async _readOptionalText(absPath: string): Promise<{
    readonly existed: boolean;
    readonly content: string | null;
  }> {
    const existed = await this._fs.exists(absPath);
    if (!existed) {
      return { existed: false, content: null };
    }
    const content = await this._fs.readFile(absPath);
    return { existed: true, content };
  }

  private async _resolveGitHeadShaBestEffort(workspaceRoot: string): Promise<string | null> {
    if (!this._resolveGitHeadSha) {
      return null;
    }
    try {
      const candidate = (await this._resolveGitHeadSha(workspaceRoot))?.trim() ?? '';
      return GIT_SHA_RE.test(candidate) ? candidate : null;
    } catch {
      return null;
    }
  }

  /**
   * Captures a pre-apply workspace checkpoint to `.kytin/checkpoints/<receipt_id>.json`.
   */
  public async createCheckpoint(
    workspaceRoot: string,
    receiptId: string,
    manifest: PatchManifest,
    originals?: ReadonlyMap<string, string | null>,
  ): Promise<WorkspaceCheckpointRecord> {
    const normRoot = normalizePosixPath(workspaceRoot || '/workspace');
    const manifestSha256 = await computeManifestSha256(manifest);
    const gitHeadSha = await this._resolveGitHeadShaBestEffort(normRoot);

    const entries: CheckpointFileEntry[] = [];

    for (const op of manifest.operations) {
      const absSrc = await resolveWorkspacePathWithFs(this._fs, op.path, normRoot, {
        forbidGitInternal: true,
        context: `checkpoint:${op.path}`,
      });
      const relSrc = toWorkspaceRelativePath(absSrc, normRoot);

      let existedBefore: boolean;
      let originalContent: string | null;

      if (originals && originals.has(relSrc)) {
        const fromMap = originals.get(relSrc) ?? null;
        existedBefore = fromMap !== null;
        originalContent = fromMap;
      } else {
        const disk = await this._readOptionalText(absSrc);
        existedBefore = disk.existed;
        originalContent = disk.content;
      }

      let relNewPath: string | undefined;
      let newPathExistedBefore: boolean | undefined;
      let newPathOriginalContent: string | null | undefined;

      if (op.op === 'rename' && op.newPath) {
        const absDst = await resolveWorkspacePathWithFs(this._fs, op.newPath, normRoot, {
          forbidGitInternal: true,
          context: `checkpoint:${op.newPath}`,
        });
        relNewPath = toWorkspaceRelativePath(absDst, normRoot);

        if (originals && originals.has(relNewPath)) {
          const dstVal = originals.get(relNewPath) ?? null;
          newPathExistedBefore = dstVal !== null;
          newPathOriginalContent = dstVal;
        } else {
          const dstDisk = await this._readOptionalText(absDst);
          newPathExistedBefore = dstDisk.existed;
          newPathOriginalContent = dstDisk.content;
        }
      }

      entries.push({
        path: relSrc,
        ...(relNewPath ? { newPath: relNewPath } : {}),
        appliedOp: op.op,
        existedBefore,
        originalContent,
        originalSha256: originalContent !== null ? sha256Hex(originalContent) : null,
        ...(newPathExistedBefore !== undefined ? { newPathExistedBefore } : {}),
        ...(newPathOriginalContent !== undefined ? { newPathOriginalContent } : {}),
      });
    }

    const stem = sanitizeCheckpointFileStem(receiptId);
    const record: WorkspaceCheckpointRecord = {
      checkpointId: `cp_${stem}`,
      receiptId: stem,
      createdAt: new Date().toISOString(),
      rolledBackAt: null,
      gitHeadSha,
      manifestSha256,
      status: 'active',
      entries,
    };

    const filePath = await this._checkpointPath(normRoot, stem);
    await ensureKytinGitignore(normRoot, this._fs);
    await this._fs.writeFile(filePath, `${JSON.stringify(record, null, 2)}\n`);

    return record;
  }

  public async loadCheckpoint(
    workspaceRoot: string,
    checkpointIdOrReceiptId: string,
  ): Promise<WorkspaceCheckpointRecord | null> {
    const filePath = await this._checkpointPath(workspaceRoot, checkpointIdOrReceiptId);
    if (!(await this._fs.exists(filePath))) {
      return null;
    }
    const raw = await this._fs.readFile(filePath);
    return JSON.parse(raw) as WorkspaceCheckpointRecord;
  }

  public async listCheckpoints(workspaceRoot: string): Promise<WorkspaceCheckpointRecord[]> {
    const normRoot = normalizePosixPath(workspaceRoot || '/workspace');
    const dirPath = await resolveWorkspacePathWithFs(this._fs, '.kytin/checkpoints', normRoot, {
      forbidGitInternal: true,
    });
    if (!(await this._fs.exists(dirPath))) {
      return [];
    }

    let entries;
    try {
      entries = await this._fs.readDir(dirPath);
    } catch {
      return [];
    }

    const records: WorkspaceCheckpointRecord[] = [];
    for (const child of entries) {
      if (!child.isFile || !child.name.endsWith('.json')) {
        continue;
      }
      try {
        const raw = await this._fs.readFile(`${dirPath}/${child.name}`);
        records.push(JSON.parse(raw) as WorkspaceCheckpointRecord);
      } catch {
        // Ignore malformed checkpoint file
      }
    }

    records.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return records;
  }

  /**
   * Reverts a saved checkpoint in strict reverse operation order, marks the checkpoint JSON
   * `'rolled_back'`, and flips all restored workspace paths to `STALE` in `BeliefLedger`.
   */
  public async rollbackCheckpoint(
    workspaceRoot: string,
    checkpointIdOrReceiptId: string,
  ): Promise<WorkspaceCheckpointRecord> {
    const normRoot = normalizePosixPath(workspaceRoot || '/workspace');
    const existing = await this.loadCheckpoint(normRoot, checkpointIdOrReceiptId);
    if (!existing) {
      throw new Error(
        `Checkpoint "${checkpointIdOrReceiptId}" was not found in .kytin/checkpoints/.`,
      );
    }
    if (existing.status === 'rolled_back') {
      throw new Error(`Checkpoint "${existing.checkpointId}" has already been rolled back.`);
    }

    const stalePaths = new Set<string>();

    for (let idx = existing.entries.length - 1; idx >= 0; idx--) {
      const entry = existing.entries[idx]!;
      const srcAbs = await resolveWorkspacePathWithFs(this._fs, entry.path, normRoot, {
        forbidGitInternal: true,
        context: `rollback:${entry.path}`,
      });
      stalePaths.add(entry.path);

      if (entry.appliedOp === 'create') {
        if (entry.existedBefore && entry.originalContent !== null) {
          await this._fs.writeFile(srcAbs, entry.originalContent);
        } else if (await this._fs.exists(srcAbs)) {
          await this._fs.deleteFile(srcAbs, { recursive: false, force: true });
        }
        continue;
      }

      if (entry.appliedOp === 'modify') {
        if (entry.existedBefore && entry.originalContent !== null) {
          await this._fs.writeFile(srcAbs, entry.originalContent);
        } else if (await this._fs.exists(srcAbs)) {
          await this._fs.deleteFile(srcAbs, { recursive: false, force: true });
        }
        continue;
      }

      if (entry.appliedOp === 'rename') {
        if (!entry.newPath) {
          throw new Error(`Malformed rename checkpoint entry on "${entry.path}": missing newPath.`);
        }
        stalePaths.add(entry.newPath);
        const dstAbs = await resolveWorkspacePathWithFs(this._fs, entry.newPath, normRoot, {
          forbidGitInternal: true,
          context: `rollback:${entry.newPath}`,
        });

        if (await this._fs.exists(dstAbs)) {
          await this._fs.renameFile(dstAbs, srcAbs);
        }

        if (entry.existedBefore && entry.originalContent !== null) {
          await this._fs.writeFile(srcAbs, entry.originalContent);
        }
        if (
          entry.newPathExistedBefore &&
          entry.newPathOriginalContent !== null &&
          entry.newPathOriginalContent !== undefined
        ) {
          await this._fs.writeFile(dstAbs, entry.newPathOriginalContent);
        }
        continue;
      }

      if (entry.appliedOp === 'delete') {
        if (entry.existedBefore && entry.originalContent !== null) {
          await this._fs.writeFile(srcAbs, entry.originalContent);
        }
      }
    }

    const updated: WorkspaceCheckpointRecord = {
      ...existing,
      status: 'rolled_back',
      rolledBackAt: new Date().toISOString(),
    };

    const filePath = await this._checkpointPath(normRoot, existing.receiptId);
    await this._fs.writeFile(filePath, `${JSON.stringify(updated, null, 2)}\n`);

    if (this._ledger) {
      for (const rel of stalePaths) {
        this._ledger.markPathStale(rel);
      }
    }

    return updated;
  }
}

export { KytinCheckpointService as CheckpointService };
