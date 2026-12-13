/**
 * Isolated Parallel Git Worktree Supervisor (`workspace/worktreeSupervisor.ts`).
 *
 * Isolates concurrent BDI workers inside `<repoRoot>/.kytin/worktrees/<workerId>`
 * on dedicated branches (`kytin/desire-<workerId>`):
 *   1. Strict `workerId` regex validation (`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`).
 *   2. Exclusive `spawn('git', argv, { shell: false, cwd })` execution with bounded timeouts
 *      (`30000ms`), `AbortSignal` cancellation, and zero browser-only globals.
 *   3. `fs.realpath` confinement across `<repoRoot>/.kytin/worktrees/<workerId>` (zero symlink escape).
 *   4. Non-destructive `inspectWorktreeChanges` and `checkWorktreeMerge` (ephemeral `GIT_INDEX_FILE`
 *      + `git merge-tree --write-tree` with 3-arg fallback + dirty primary collision detection).
 *   5. Defense-in-depth `mergeWorktree` (`--no-ff`) and `cleanupAll()` on shutdown.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PatchFileOperation, PatchManifest } from '../common/diffHunks.js';
import {
  createAbortError,
  normalizePosixPath,
  type IDisposable,
} from '../common/fs.js';
import {
  assertValidWorkerId,
  canonicalizePatchManifest,
  computeManifestSha256,
  deriveWorktreeWorkspaceId,
  sha256Hex,
  type RemoveWorktreeOptions,
  type RemoveWorktreeResult,
  type WorktreeInspectionResult,
  type WorktreeMergeCheckResult,
  type WorktreeMergeExecutionResult,
  type WorktreeRecord,
} from '../common/types.js';

export const DEFAULT_WORKTREE_GIT_TIMEOUT_MS = 30_000;
export const MAX_GIT_OUTPUT_BYTES = 8 * 1024 * 1024;

export type WorktreeSupervisorErrorCode =
  | 'INVALID_WORKER_ID'
  | 'INVALID_REPO_ROOT'
  | 'SYMLINK_ESCAPE'
  | 'WORKTREE_ALREADY_EXISTS'
  | 'WORKTREE_NOT_FOUND'
  | 'GIT_COMMAND_FAILED'
  | 'MERGE_CONFLICT'
  | 'EMPTY_MERGE';

export class WorktreeSupervisorError extends Error {
  public readonly code: WorktreeSupervisorErrorCode;
  public readonly workerId?: string;
  public readonly conflicts?: readonly string[];
  public readonly dirtyPrimaryConflicts?: readonly string[];

  public constructor(
    code: WorktreeSupervisorErrorCode,
    message: string,
    details?: {
      readonly workerId?: string;
      readonly conflicts?: readonly string[];
      readonly dirtyPrimaryConflicts?: readonly string[];
    },
  ) {
    super(message);
    this.name = 'WorktreeSupervisorError';
    this.code = code;
    this.workerId = details?.workerId;
    this.conflicts = details?.conflicts;
    this.dirtyPrimaryConflicts = details?.dirtyPrimaryConflicts;
  }
}

interface RawGitExecResult {
  readonly exitCode: number;
  readonly stdoutBuffer: Buffer;
  readonly stdout: string;
  readonly stderr: string;
}

interface GitExecOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly allowExitCodes?: readonly number[];
  readonly timeoutMs?: number;
}

export interface WorktreeSupervisorOptions {
  readonly defaultTimeoutMs?: number;
  readonly env?: NodeJS.ProcessEnv;
}

function pathsCollide(pathA: string, pathB: string): boolean {
  if (pathA === pathB) {
    return true;
  }
  return pathA.startsWith(`${pathB}/`) || pathB.startsWith(`${pathA}/`);
}

function isInternalKytinRelPath(relPosix: string): boolean {
  return relPosix === '.kytin' || relPosix.startsWith('.kytin/');
}

function parseClassicThreeWayMergeTreeConflicts(output: string): string[] {
  const conflicts = new Set<string>();
  const lines = output.split(/\r?\n/);
  let inConflictBlock = false;

  for (const line of lines) {
    if (
      /^(changed in both|added in both|removed in (both|local|remote)|merged)$/i.test(line.trim())
    ) {
      inConflictBlock = !/^merged$/i.test(line.trim());
      continue;
    }
    if (inConflictBlock) {
      const stageMatch = /^\s+(?:base|our|their)\s+\d+\s+[0-9a-f]+\s+(.+)$/.exec(line);
      if (stageMatch?.[1]) {
        conflicts.add(normalizePosixPath(stageMatch[1].trim()));
      } else if (line.startsWith('<<<<<<<') || line.trim() === '') {
        inConflictBlock = false;
      }
    }
  }

  return Array.from(conflicts).sort((a, b) => a.localeCompare(b));
}

export class WorktreeSupervisor implements IDisposable {
  private readonly _defaultTimeoutMs: number;
  private readonly _env?: NodeJS.ProcessEnv;
  private readonly _activeWorktrees = new Map<string, WorktreeRecord>();

  public constructor(options: WorktreeSupervisorOptions = {}) {
    this._defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_WORKTREE_GIT_TIMEOUT_MS;
    this._env = options.env;
  }

  public get activeWorktrees(): readonly WorktreeRecord[] {
    return Array.from(this._activeWorktrees.values());
  }

  public getTrackedWorktree(repoRoot: string, workerId: string): WorktreeRecord | undefined {
    try {
      const validId = assertValidWorkerId(workerId);
      const realRepo = fs.existsSync(repoRoot)
        ? fs.realpathSync(path.resolve(repoRoot))
        : path.resolve(repoRoot);
      return this._activeWorktrees.get(`${realRepo}::${validId}`);
    } catch {
      return undefined;
    }
  }

  public assertWorkerShellConfinement(workspaceRoot: string, workerId: string): string {
    const validId = this._validateWorkerId(workerId);
    if (!fs.existsSync(workspaceRoot)) {
      throw new WorktreeSupervisorError(
        'WORKTREE_NOT_FOUND',
        `Worker "${validId}" worktree path does not exist: "${workspaceRoot}".`,
        { workerId: validId },
      );
    }
    const realTarget = fs.realpathSync(path.resolve(workspaceRoot));
    for (const rec of this._activeWorktrees.values()) {
      if (rec.workerId === validId) {
        const expectedReal = fs.existsSync(rec.worktreePath)
          ? fs.realpathSync(rec.worktreePath)
          : path.resolve(rec.worktreePath);
        if (realTarget !== expectedReal && !realTarget.startsWith(`${expectedReal}${path.sep}`)) {
          throw new WorktreeSupervisorError(
            'SYMLINK_ESCAPE',
            `Worker "${validId}" attempted shell execution outside its confined worktree ("${realTarget}").`,
            { workerId: validId },
          );
        }
        return realTarget;
      }
    }
    throw new WorktreeSupervisorError(
      'WORKTREE_NOT_FOUND',
      `Worker "${validId}" has no active registered worktree.`,
      { workerId: validId },
    );
  }

  private _validateWorkerId(workerId: string): string {
    try {
      return assertValidWorkerId(workerId);
    } catch (err) {
      throw new WorktreeSupervisorError(
        'INVALID_WORKER_ID',
        err instanceof Error ? err.message : String(err),
        { workerId: String(workerId ?? '') },
      );
    }
  }

  private async _resolveRepoAndWorktreesDir(
    repoRoot: string,
    workerId: string,
    options: { createDir: boolean },
  ): Promise<{
    readonly realRepoRoot: string;
    readonly realWorktreesRoot: string;
  }> {
    if (typeof repoRoot !== 'string' || !repoRoot.trim()) {
      throw new WorktreeSupervisorError(
        'INVALID_REPO_ROOT',
        'Repository root must be a non-empty directory path.',
        { workerId },
      );
    }

    const resolvedRepo = path.resolve(repoRoot.trim());
    let repoStat: fs.Stats;
    try {
      repoStat = await fs.promises.stat(resolvedRepo);
    } catch {
      throw new WorktreeSupervisorError(
        'INVALID_REPO_ROOT',
        `Repository root does not exist: "${resolvedRepo}".`,
        { workerId },
      );
    }
    if (!repoStat.isDirectory()) {
      throw new WorktreeSupervisorError(
        'INVALID_REPO_ROOT',
        `Repository root is not a directory: "${resolvedRepo}".`,
        { workerId },
      );
    }

    const realRepoRoot = await fs.promises.realpath(resolvedRepo);
    const kytinDir = path.join(realRepoRoot, '.kytin');
    const worktreesDir = path.join(kytinDir, 'worktrees');

    for (const candidateDir of [kytinDir, worktreesDir]) {
      let lstat: fs.Stats | null = null;
      try {
        lstat = await fs.promises.lstat(candidateDir);
      } catch {
        lstat = null;
      }
      if (lstat) {
        if (lstat.isSymbolicLink()) {
          throw new WorktreeSupervisorError(
            'SYMLINK_ESCAPE',
            `Refusing symlinked worktree container "${candidateDir}".`,
            { workerId },
          );
        }
        if (!lstat.isDirectory()) {
          throw new WorktreeSupervisorError(
            'INVALID_REPO_ROOT',
            `Expected directory at "${candidateDir}".`,
            { workerId },
          );
        }
        const realCandidate = await fs.promises.realpath(candidateDir);
        if (!realCandidate.startsWith(`${realRepoRoot}${path.sep}`)) {
          throw new WorktreeSupervisorError(
            'SYMLINK_ESCAPE',
            `Worktree container "${candidateDir}" resolves outside repository root.`,
            { workerId },
          );
        }
      }
    }

    if (options.createDir) {
      await fs.promises.mkdir(worktreesDir, { recursive: true });
    }

    if (!fs.existsSync(worktreesDir)) {
      return { realRepoRoot, realWorktreesRoot: worktreesDir };
    }

    const realWorktreesRoot = await fs.promises.realpath(worktreesDir);
    if (
      realWorktreesRoot !== path.join(realRepoRoot, '.kytin', 'worktrees') ||
      !realWorktreesRoot.startsWith(`${realRepoRoot}${path.sep}`)
    ) {
      throw new WorktreeSupervisorError(
        'SYMLINK_ESCAPE',
        `Worktrees directory "${realWorktreesRoot}" escaped repository root "${realRepoRoot}".`,
        { workerId },
      );
    }

    return { realRepoRoot, realWorktreesRoot };
  }

  private async _assertExistingWorktreeConfinement(
    realWorktreesRoot: string,
    workerId: string,
  ): Promise<string> {
    const expectedPath = path.join(realWorktreesRoot, workerId);
    let lstat: fs.Stats;
    try {
      lstat = await fs.promises.lstat(expectedPath);
    } catch {
      throw new WorktreeSupervisorError(
        'WORKTREE_NOT_FOUND',
        `Managed worktree directory not found for worker "${workerId}".`,
        { workerId },
      );
    }

    if (lstat.isSymbolicLink()) {
      throw new WorktreeSupervisorError(
        'SYMLINK_ESCAPE',
        `Symlink escape blocked on worktree "${expectedPath}".`,
        { workerId },
      );
    }
    if (!lstat.isDirectory()) {
      throw new WorktreeSupervisorError(
        'WORKTREE_NOT_FOUND',
        `Worktree path "${expectedPath}" is not a directory.`,
        { workerId },
      );
    }

    const realWorktreePath = await fs.promises.realpath(expectedPath);
    if (
      realWorktreePath !== expectedPath ||
      !realWorktreePath.startsWith(`${realWorktreesRoot}${path.sep}`)
    ) {
      throw new WorktreeSupervisorError(
        'SYMLINK_ESCAPE',
        `Worktree "${realWorktreePath}" resolves outside "${realWorktreesRoot}".`,
        { workerId },
      );
    }

    return realWorktreePath;
  }

  private async _assertFileInsideWorktree(
    realWorktreePath: string,
    relPosixPath: string,
    workerId: string,
  ): Promise<string> {
    const segments = relPosixPath.split('/').filter(Boolean);
    if (segments.length === 0 || segments.includes('..') || segments.includes('.git')) {
      throw new WorktreeSupervisorError(
        'SYMLINK_ESCAPE',
        `Forbidden relative path "${relPosixPath}" inside worktree "${workerId}".`,
        { workerId },
      );
    }

    let cursor = realWorktreePath;
    for (const seg of segments) {
      cursor = path.join(cursor, seg);
      let lstat: fs.Stats | null = null;
      try {
        lstat = await fs.promises.lstat(cursor);
      } catch {
        lstat = null;
      }
      if (lstat) {
        if (lstat.isSymbolicLink()) {
          const targetReal = await fs.promises.realpath(cursor).catch(() => '');
          if (
            !targetReal ||
            (targetReal !== realWorktreePath &&
              !targetReal.startsWith(`${realWorktreePath}${path.sep}`))
          ) {
            throw new WorktreeSupervisorError(
              'SYMLINK_ESCAPE',
              `Symlink escape detected inside worktree "${workerId}" at "${relPosixPath}".`,
              { workerId },
            );
          }
        } else {
          const realCursor = await fs.promises.realpath(cursor);
          if (
            realCursor !== realWorktreePath &&
            !realCursor.startsWith(`${realWorktreePath}${path.sep}`)
          ) {
            throw new WorktreeSupervisorError(
              'SYMLINK_ESCAPE',
              `Path "${relPosixPath}" escaped worktree "${workerId}".`,
              { workerId },
            );
          }
        }
      }
    }

    return cursor;
  }

  private _runGit(
    args: readonly string[],
    cwd: string,
    signal?: AbortSignal,
    options?: GitExecOptions,
  ): Promise<RawGitExecResult> {
    if (signal?.aborted) {
      return Promise.reject(createAbortError('Git worktree operation was aborted.'));
    }

    const timeoutMs = options?.timeoutMs ?? this._defaultTimeoutMs;
    const allowedCodes = options?.allowExitCodes ?? [0];

    return new Promise<RawGitExecResult>((resolve, reject) => {
      if (signal?.aborted) {
        reject(createAbortError('Git worktree operation was aborted.'));
        return;
      }

      const child = spawn('git', [...args], {
        cwd,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          ...this._env,
          ...options?.env,
          GIT_TERMINAL_PROMPT: '0',
          LC_ALL: 'C',
        },
      });

      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let timedOut = false;
      let settled = false;

      const appendChunk = (
        chunk: Buffer | string,
        target: Buffer[],
        current: number,
      ): number => {
        const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
        if (current >= MAX_GIT_OUTPUT_BYTES) {
          return current;
        }
        const rem = MAX_GIT_OUTPUT_BYTES - current;
        if (buf.length > rem) {
          target.push(buf.subarray(0, rem));
          return MAX_GIT_OUTPUT_BYTES;
        }
        target.push(buf);
        return current + buf.length;
      };

      child.stdout?.on('data', (chunk: Buffer | string) => {
        stdoutBytes = appendChunk(chunk, stdoutChunks, stdoutBytes);
      });

      child.stderr?.on('data', (chunk: Buffer | string) => {
        stderrBytes = appendChunk(chunk, stderrChunks, stderrBytes);
      });

      const killChild = (): void => {
        try {
          child.kill('SIGTERM');
        } catch {
          // Process already exited
        }
        setTimeout(() => {
          if (child.exitCode === null && child.signalCode === null) {
            try {
              child.kill('SIGKILL');
            } catch {
              // Process already exited
            }
          }
        }, 250).unref();
      };

      const onAbort = (): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        killChild();
        reject(createAbortError('Git worktree operation was aborted.'));
      };

      signal?.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(() => {
        timedOut = true;
        killChild();
      }, timeoutMs);

      const cleanup = (): void => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
      };

      child.on('error', (err) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        reject(
          new WorktreeSupervisorError(
            'GIT_COMMAND_FAILED',
            `Failed to spawn git (${args[0] ?? ''}): ${err.message}`,
          ),
        );
      });

      child.on('close', (code) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();

        const stdoutBuffer = Buffer.concat(stdoutChunks);
        const stdout = stdoutBuffer.toString('utf8');
        const stderr = Buffer.concat(stderrChunks).toString('utf8');
        const exitCode = timedOut ? 124 : (code ?? 1);

        if (timedOut) {
          reject(
            new WorktreeSupervisorError(
              'GIT_COMMAND_FAILED',
              `git ${args[0] ?? ''} timed out after ${timeoutMs}ms.`,
            ),
          );
          return;
        }

        if (!allowedCodes.includes(exitCode)) {
          reject(
            new WorktreeSupervisorError(
              'GIT_COMMAND_FAILED',
              `git ${args.join(' ')} exited with code ${exitCode}: ${(stderr || stdout).trim()}`,
            ),
          );
          return;
        }

        resolve({ exitCode, stdoutBuffer, stdout, stderr });
      });
    });
  }

  private async _resolveCommitIdentityArgs(cwd: string, signal?: AbortSignal): Promise<string[]> {
    const nameRes = await this._runGit(['config', '--get', 'user.name'], cwd, signal, {
      allowExitCodes: [0, 1],
    });
    const emailRes = await this._runGit(['config', '--get', 'user.email'], cwd, signal, {
      allowExitCodes: [0, 1],
    });

    const args: string[] = [];
    if (nameRes.exitCode !== 0 || !nameRes.stdout.trim()) {
      args.push('-c', 'user.name=Kytin Harness');
    }
    if (emailRes.exitCode !== 0 || !emailRes.stdout.trim()) {
      args.push('-c', 'user.email=kytin-harness@local');
    }
    return args;
  }

  public async createWorktree(
    repoRoot: string,
    workerId: string,
    baseRef?: string,
    signal?: AbortSignal,
  ): Promise<WorktreeRecord> {
    const validWorkerId = this._validateWorkerId(workerId);
    const { realRepoRoot, realWorktreesRoot } = await this._resolveRepoAndWorktreesDir(
      repoRoot,
      validWorkerId,
      { createDir: true },
    );

    const insideRes = await this._runGit(
      ['rev-parse', '--is-inside-work-tree'],
      realRepoRoot,
      signal,
      { allowExitCodes: [0, 128] },
    );
    if (insideRes.exitCode !== 0 || insideRes.stdout.trim() !== 'true') {
      throw new WorktreeSupervisorError(
        'INVALID_REPO_ROOT',
        `Directory "${realRepoRoot}" is not a valid Git repository.`,
        { workerId: validWorkerId },
      );
    }

    const effectiveRef = baseRef?.trim() || 'HEAD';
    const headRes = await this._runGit(
      ['rev-parse', '--verify', `${effectiveRef}^{commit}`],
      realRepoRoot,
      signal,
      { allowExitCodes: [0, 128] },
    );
    if (headRes.exitCode !== 0 || !headRes.stdout.trim()) {
      throw new WorktreeSupervisorError(
        'INVALID_REPO_ROOT',
        `Repository "${realRepoRoot}" does not have a resolvable commit for "${effectiveRef}".`,
        { workerId: validWorkerId },
      );
    }
    const baseHeadSha = headRes.stdout.trim();

    const targetWorktreePath = path.join(realWorktreesRoot, validWorkerId);
    let existingLstat: fs.Stats | null = null;
    try {
      existingLstat = await fs.promises.lstat(targetWorktreePath);
    } catch {
      existingLstat = null;
    }
    if (existingLstat) {
      if (existingLstat.isSymbolicLink()) {
        throw new WorktreeSupervisorError(
          'SYMLINK_ESCAPE',
          `Refusing to create worktree over pre-existing symlink "${targetWorktreePath}".`,
          { workerId: validWorkerId },
        );
      }
      throw new WorktreeSupervisorError(
        'WORKTREE_ALREADY_EXISTS',
        `Worktree directory already exists for worker "${validWorkerId}".`,
        { workerId: validWorkerId },
      );
    }

    await this._runGit(['worktree', 'prune'], realRepoRoot, signal);

    const branchName = `kytin/desire-${validWorkerId}`;
    const workspaceId = deriveWorktreeWorkspaceId(path.basename(realRepoRoot), validWorkerId);

    await this._runGit(
      ['worktree', 'add', '-b', branchName, targetWorktreePath, effectiveRef],
      realRepoRoot,
      signal,
    );

    const verifiedWorktreePath = await this._assertExistingWorktreeConfinement(
      realWorktreesRoot,
      validWorkerId,
    );

    const record: WorktreeRecord = {
      workerId: validWorkerId,
      repoRoot: realRepoRoot,
      worktreePath: verifiedWorktreePath,
      branchName,
      baseHeadSha,
      workspaceId,
      createdAt: new Date().toISOString(),
    };

    this._activeWorktrees.set(`${realRepoRoot}::${validWorkerId}`, record);
    return record;
  }

  public async inspectWorktreeChanges(
    repoRoot: string,
    workerId: string,
    signal?: AbortSignal,
  ): Promise<WorktreeInspectionResult> {
    const validWorkerId = this._validateWorkerId(workerId);
    const { realRepoRoot, realWorktreesRoot } = await this._resolveRepoAndWorktreesDir(
      repoRoot,
      validWorkerId,
      { createDir: false },
    );
    const realWorktreePath = await this._assertExistingWorktreeConfinement(
      realWorktreesRoot,
      validWorkerId,
    );

    const tracked = this._activeWorktrees.get(`${realRepoRoot}::${validWorkerId}`);
    const branchName = tracked?.branchName ?? `kytin/desire-${validWorkerId}`;
    const headSha = (
      await this._runGit(['rev-parse', 'HEAD'], realWorktreePath, signal)
    ).stdout.trim();

    let baseHeadSha = tracked?.baseHeadSha ?? '';
    if (!baseHeadSha) {
      baseHeadSha = (
        await this._runGit(['merge-base', 'HEAD', branchName], realRepoRoot, signal)
      ).stdout.trim();
    }

    const tmpIndexDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'kytin-wt-idx-'));
    const tmpIndexPath = path.join(tmpIndexDir, 'index');

    try {
      const idxEnv: NodeJS.ProcessEnv = { GIT_INDEX_FILE: tmpIndexPath };
      await this._runGit(['read-tree', headSha], realWorktreePath, signal, { env: idxEnv });
      await this._runGit(
        ['add', '-A', '--', '.', ':(exclude).kytin', ':(exclude).kytin/**'],
        realWorktreePath,
        signal,
        { env: idxEnv },
      );

      const diffRes = await this._runGit(
        [
          'diff',
          '--cached',
          '-M',
          '-z',
          '--name-status',
          baseHeadSha,
          '--',
          '.',
          ':(exclude).kytin',
          ':(exclude).kytin/**',
        ],
        realWorktreePath,
        signal,
        { env: idxEnv },
      );

      const rawTokens = diffRes.stdoutBuffer
        .toString('utf8')
        .split('\0')
        .filter((tok) => tok.length > 0);

      const operations: PatchFileOperation[] = [];
      const changedSet = new Set<string>();

      let cursor = 0;
      while (cursor < rawTokens.length) {
        const statusToken = rawTokens[cursor++]!;
        const statusKind = statusToken[0]!;

        if (statusKind === 'R' || statusKind === 'C') {
          const rawOld = rawTokens[cursor++] ?? '';
          const rawNew = rawTokens[cursor++] ?? '';
          const oldRel = normalizePosixPath(rawOld);
          const newRel = normalizePosixPath(rawNew);

          if (isInternalKytinRelPath(oldRel) || isInternalKytinRelPath(newRel)) {
            continue;
          }

          const absNew = await this._assertFileInsideWorktree(
            realWorktreePath,
            newRel,
            validWorkerId,
          );
          const newContent = await fs.promises.readFile(absNew, 'utf8');

          if (statusKind === 'C') {
            changedSet.add(newRel);
            operations.push({
              op: 'create',
              path: newRel,
              content: newContent,
            });
            continue;
          }

          changedSet.add(oldRel);
          changedSet.add(newRel);

          let includeContent = statusToken !== 'R100';
          if (!includeContent) {
            const oldBlob = await this._runGit(
              ['show', `${baseHeadSha}:${oldRel}`],
              realWorktreePath,
              signal,
              { allowExitCodes: [0, 128] },
            );
            if (oldBlob.exitCode !== 0 || oldBlob.stdout !== newContent) {
              includeContent = true;
            }
          }

          operations.push({
            op: 'rename',
            path: oldRel,
            newPath: newRel,
            ...(includeContent ? { content: newContent } : {}),
          });
          continue;
        }

        const rawPath = rawTokens[cursor++] ?? '';
        const relPath = normalizePosixPath(rawPath);
        if (!relPath || isInternalKytinRelPath(relPath)) {
          continue;
        }

        changedSet.add(relPath);

        if (statusKind === 'A') {
          const absFile = await this._assertFileInsideWorktree(
            realWorktreePath,
            relPath,
            validWorkerId,
          );
          const content = await fs.promises.readFile(absFile, 'utf8');
          operations.push({
            op: 'create',
            path: relPath,
            content,
          });
        } else if (statusKind === 'D') {
          operations.push({
            op: 'delete',
            path: relPath,
          });
        } else {
          const absFile = await this._assertFileInsideWorktree(
            realWorktreePath,
            relPath,
            validWorkerId,
          );
          const content = await fs.promises.readFile(absFile, 'utf8');
          operations.push({
            op: 'modify',
            path: relPath,
            content,
          });
        }
      }

      const changedPaths = Array.from(changedSet).sort((a, b) => a.localeCompare(b));
      if (operations.length === 0) {
        const emptyManifest: PatchManifest = { version: 1, operations: [] };
        return {
          workerId: validWorkerId,
          worktreePath: realWorktreePath,
          branchName,
          baseHeadSha,
          headSha,
          hasChanges: false,
          changedPaths: [],
          manifest: emptyManifest,
          manifestSha256: sha256Hex(JSON.stringify(emptyManifest)),
        };
      }

      const canonical = canonicalizePatchManifest({ version: 1, operations });
      const canonicalManifest: PatchManifest = {
        version: 1,
        operations: canonical.operations.map((op) => ({
          op: op.op,
          path: op.path,
          ...(op.newPath !== null ? { newPath: op.newPath } : {}),
          ...(op.content !== null ? { content: op.content } : {}),
          ...(op.previousSha256 !== null ? { previousSha256: op.previousSha256 } : {}),
        })),
      };
      const manifestSha256 = await computeManifestSha256(canonicalManifest);

      return {
        workerId: validWorkerId,
        worktreePath: realWorktreePath,
        branchName,
        baseHeadSha,
        headSha,
        hasChanges: true,
        changedPaths,
        manifest: canonicalManifest,
        manifestSha256,
      };
    } finally {
      await fs.promises.rm(tmpIndexDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  private async _createEphemeralWorktreeCommitIfNeeded(
    realWorktreePath: string,
    branchHeadSha: string,
    signal?: AbortSignal,
  ): Promise<string> {
    const tmpIndexDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'kytin-wt-tree-'));
    const tmpIndexPath = path.join(tmpIndexDir, 'index');

    try {
      const idxEnv: NodeJS.ProcessEnv = { GIT_INDEX_FILE: tmpIndexPath };
      await this._runGit(['read-tree', branchHeadSha], realWorktreePath, signal, { env: idxEnv });
      await this._runGit(
        ['add', '-A', '--', '.', ':(exclude).kytin', ':(exclude).kytin/**'],
        realWorktreePath,
        signal,
        { env: idxEnv },
      );

      const diffCheck = await this._runGit(
        ['diff', '--cached', '--quiet', branchHeadSha],
        realWorktreePath,
        signal,
        { env: idxEnv, allowExitCodes: [0, 1] },
      );
      if (diffCheck.exitCode === 0) {
        return branchHeadSha;
      }

      const treeRes = await this._runGit(['write-tree'], realWorktreePath, signal, {
        env: idxEnv,
      });
      const treeSha = treeRes.stdout.trim();
      const commitRes = await this._runGit(
        [
          '-c',
          'user.name=Kytin Harness',
          '-c',
          'user.email=kytin-harness@local',
          'commit-tree',
          treeSha,
          '-p',
          branchHeadSha,
          '-m',
          'kytin-dry-run-merge-check',
        ],
        realWorktreePath,
        signal,
        { env: idxEnv },
      );
      return commitRes.stdout.trim();
    } finally {
      await fs.promises.rm(tmpIndexDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  private async _listDirtyPrimaryPaths(
    realRepoRoot: string,
    signal?: AbortSignal,
  ): Promise<string[]> {
    const statusRes = await this._runGit(
      [
        'status',
        '--porcelain',
        '-z',
        '--untracked-files=all',
        '--',
        '.',
        ':(exclude).kytin',
        ':(exclude).kytin/**',
      ],
      realRepoRoot,
      signal,
    );

    const raw = statusRes.stdoutBuffer.toString('utf8');
    if (!raw) {
      return [];
    }

    const entries = raw.split('\0').filter((part) => part.length > 0);
    const dirty = new Set<string>();

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]!;
      if (entry.length < 4) {
        continue;
      }
      const xy = entry.slice(0, 2);
      const firstPath = normalizePosixPath(entry.slice(3));
      if (firstPath && !isInternalKytinRelPath(firstPath)) {
        dirty.add(firstPath);
      }
      if (xy.includes('R') || xy.includes('C')) {
        const secondPath = entries[++i];
        if (secondPath) {
          const normSecond = normalizePosixPath(secondPath);
          if (normSecond && !isInternalKytinRelPath(normSecond)) {
            dirty.add(normSecond);
          }
        }
      }
    }

    return Array.from(dirty).sort((a, b) => a.localeCompare(b));
  }

  public async checkWorktreeMerge(
    repoRoot: string,
    workerId: string,
    signal?: AbortSignal,
  ): Promise<WorktreeMergeCheckResult> {
    const validWorkerId = this._validateWorkerId(workerId);
    const { realRepoRoot, realWorktreesRoot } = await this._resolveRepoAndWorktreesDir(
      repoRoot,
      validWorkerId,
      { createDir: false },
    );
    const realWorktreePath = await this._assertExistingWorktreeConfinement(
      realWorktreesRoot,
      validWorkerId,
    );

    const inspection = await this.inspectWorktreeChanges(realRepoRoot, validWorkerId, signal);
    const currentHeadSha = (
      await this._runGit(['rev-parse', 'HEAD'], realRepoRoot, signal)
    ).stdout.trim();
    const branchHeadSha = (
      await this._runGit(['rev-parse', inspection.branchName], realRepoRoot, signal)
    ).stdout.trim();
    const divergedFromBase = currentHeadSha !== inspection.baseHeadSha;

    const effectiveCommitSha = await this._createEphemeralWorktreeCommitIfNeeded(
      realWorktreePath,
      branchHeadSha,
      signal,
    );

    let conflicts: string[] = [];
    const writeTreeRes = await this._runGit(
      [
        'merge-tree',
        '--write-tree',
        '--name-only',
        '--no-messages',
        '-z',
        currentHeadSha,
        effectiveCommitSha,
      ],
      realRepoRoot,
      signal,
      { allowExitCodes: [0, 1, 128, 129] },
    );

    if (writeTreeRes.exitCode === 0) {
      conflicts = [];
    } else if (writeTreeRes.exitCode === 1) {
      const nulParts = writeTreeRes.stdoutBuffer
        .toString('utf8')
        .split('\0')
        .filter((s) => s.length > 0);
      const conflictPaths = nulParts
        .slice(1)
        .map((p) => normalizePosixPath(p))
        .filter((p) => p.length > 0 && !isInternalKytinRelPath(p));
      conflicts = Array.from(new Set(conflictPaths)).sort((a, b) => a.localeCompare(b));
    } else {
      const mergeBase = (
        await this._runGit(['merge-base', currentHeadSha, effectiveCommitSha], realRepoRoot, signal)
      ).stdout.trim();
      const classicRes = await this._runGit(
        ['merge-tree', mergeBase, currentHeadSha, effectiveCommitSha],
        realRepoRoot,
        signal,
      );
      if (classicRes.stdout.includes('<<<<<<<')) {
        conflicts = parseClassicThreeWayMergeTreeConflicts(classicRes.stdout);
      }
    }

    const dirtyPrimary = await this._listDirtyPrimaryPaths(realRepoRoot, signal);
    const dirtyPrimaryConflicts = dirtyPrimary.filter((dirtyRel) =>
      inspection.changedPaths.some((wtPath) => pathsCollide(dirtyRel, wtPath)),
    );

    const mergeable = conflicts.length === 0 && dirtyPrimaryConflicts.length === 0;

    return {
      mergeable,
      conflicts,
      dirtyPrimaryConflicts,
      currentHeadSha,
      branchHeadSha,
      divergedFromBase,
    };
  }

  public async mergeWorktree(
    repoRoot: string,
    workerId: string,
    commitMessage: string,
    signal?: AbortSignal,
  ): Promise<WorktreeMergeExecutionResult> {
    const validWorkerId = this._validateWorkerId(workerId);
    const { realRepoRoot, realWorktreesRoot } = await this._resolveRepoAndWorktreesDir(
      repoRoot,
      validWorkerId,
      { createDir: false },
    );
    const realWorktreePath = await this._assertExistingWorktreeConfinement(
      realWorktreesRoot,
      validWorkerId,
    );

    const inspection = await this.inspectWorktreeChanges(realRepoRoot, validWorkerId, signal);
    if (!inspection.hasChanges) {
      throw new WorktreeSupervisorError(
        'EMPTY_MERGE',
        `Worktree "${validWorkerId}" has zero file changes relative to base commit.`,
        { workerId: validWorkerId },
      );
    }

    const preMergeCheck = await this.checkWorktreeMerge(realRepoRoot, validWorkerId, signal);
    if (!preMergeCheck.mergeable) {
      throw new WorktreeSupervisorError(
        'MERGE_CONFLICT',
        `Refusing merge for "${validWorkerId}": conflicts=[${preMergeCheck.conflicts.join(', ')}], dirtyPrimary=[${preMergeCheck.dirtyPrimaryConflicts.join(', ')}].`,
        {
          workerId: validWorkerId,
          conflicts: preMergeCheck.conflicts,
          dirtyPrimaryConflicts: preMergeCheck.dirtyPrimaryConflicts,
        },
      );
    }

    const cleanMessage =
      commitMessage.trim() || `Kytin Certified Merge (${inspection.branchName})`;

    await this._runGit(
      ['add', '-A', '--', '.', ':(exclude).kytin', ':(exclude).kytin/**'],
      realWorktreePath,
      signal,
    );

    const stagedDiff = await this._runGit(
      ['diff', '--cached', '--quiet'],
      realWorktreePath,
      signal,
      { allowExitCodes: [0, 1] },
    );
    if (stagedDiff.exitCode === 1) {
      const wtIdentityArgs = await this._resolveCommitIdentityArgs(realWorktreePath, signal);
      await this._runGit(
        [...wtIdentityArgs, 'commit', '-m', cleanMessage],
        realWorktreePath,
        signal,
      );
    }

    const primaryIdentityArgs = await this._resolveCommitIdentityArgs(realRepoRoot, signal);
    try {
      await this._runGit(
        [...primaryIdentityArgs, 'merge', '--no-ff', '-m', cleanMessage, inspection.branchName],
        realRepoRoot,
        signal,
      );
    } catch (err) {
      await this._runGit(['merge', '--abort'], realRepoRoot, undefined, {
        allowExitCodes: [0, 128],
      }).catch(() => {});
      throw err;
    }

    const mergeCommitSha = (
      await this._runGit(['rev-parse', 'HEAD'], realRepoRoot, signal)
    ).stdout.trim();

    return {
      merged: true,
      mergeCommitSha,
      branchName: inspection.branchName,
      mergedPaths: [...inspection.changedPaths],
    };
  }

  public async removeWorktree(
    repoRoot: string,
    workerId: string,
    options?: RemoveWorktreeOptions,
    signal?: AbortSignal,
  ): Promise<RemoveWorktreeResult> {
    const validWorkerId = this._validateWorkerId(workerId);
    const { realRepoRoot, realWorktreesRoot } = await this._resolveRepoAndWorktreesDir(
      repoRoot,
      validWorkerId,
      { createDir: false },
    );

    const key = `${realRepoRoot}::${validWorkerId}`;
    const tracked = this._activeWorktrees.get(key);
    const branchName = tracked?.branchName ?? `kytin/desire-${validWorkerId}`;
    const expectedWorktreePath = path.join(realWorktreesRoot, validWorkerId);

    let existingLstat: fs.Stats | null = null;
    try {
      existingLstat = await fs.promises.lstat(expectedWorktreePath);
    } catch {
      existingLstat = null;
    }

    if (existingLstat?.isSymbolicLink()) {
      throw new WorktreeSupervisorError(
        'SYMLINK_ESCAPE',
        `Refusing to remove symlinked worktree path "${expectedWorktreePath}".`,
        { workerId: validWorkerId },
      );
    }

    let removed = false;
    if (existingLstat) {
      const removeRes = await this._runGit(
        ['worktree', 'remove', '--force', expectedWorktreePath],
        realRepoRoot,
        signal,
        { allowExitCodes: [0, 128] },
      );
      removed = removeRes.exitCode === 0;
      if (fs.existsSync(expectedWorktreePath)) {
        await fs.promises.rm(expectedWorktreePath, { recursive: true, force: true });
        removed = true;
      }
    }

    await this._runGit(['worktree', 'prune'], realRepoRoot, signal, {
      allowExitCodes: [0, 128],
    });

    let branchDeleted = false;
    if (options?.deleteBranch === true) {
      const refCheck = await this._runGit(
        ['show-ref', '--verify', '--quiet', `refs/heads/${branchName}`],
        realRepoRoot,
        signal,
        { allowExitCodes: [0, 1] },
      );
      if (refCheck.exitCode === 0) {
        const delRes = await this._runGit(['branch', '-D', branchName], realRepoRoot, signal, {
          allowExitCodes: [0, 1, 128],
        });
        branchDeleted = delRes.exitCode === 0;
      }
    }

    this._activeWorktrees.delete(key);

    return {
      removed,
      workerId: validWorkerId,
      branchName,
      branchDeleted,
    };
  }

  public async cleanupAll(): Promise<void> {
    const records = Array.from(this._activeWorktrees.values());
    this._activeWorktrees.clear();

    for (const rec of records) {
      try {
        await this.removeWorktree(rec.repoRoot, rec.workerId, { deleteBranch: true });
      } catch {
        // Continue pruning remaining worktrees
      }
    }
  }

  public dispose(): void {
    void this.cleanupAll();
  }
}
