/**
 * Guarded Shell Executor (`security/guardedShellExecutor.ts`).
 *
 * Defense-in-depth enforcement of `classifyShellCommand`:
 *   1. Re-validates command classification and Tier-2 explicit approval token.
 *   2. Verifies symlink & `--flag=path` worktree confinement via `fs.realpathSync`.
 *   3. Executes strictly via `spawn(cmd, args, { shell: false, cwd: realRoot })`.
 *   4. Enforces bounded execution timeout, `AbortSignal`, and 64 KB stdout/stderr output caps.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createAbortError } from '../common/fs.js';
import type { GuardedShellRequest, GuardedShellResult } from '../common/types.js';
import { classifyShellCommand, ShellWriteGateBypassError } from './shellGuard.js';

export const DEFAULT_SHELL_TIMEOUT_MS = 30_000;
export const MAX_SHELL_TIMEOUT_MS = 120_000;
export const MAX_SHELL_OUTPUT_BYTES = 64 * 1024;

export interface GuardedShellExecutorOptions {
  readonly defaultTimeoutMs?: number;
  readonly maxOutputBytes?: number;
  readonly env?: NodeJS.ProcessEnv;
  readonly verifyWorkerConfinement?: (workspaceRoot: string, workerId: string) => string;
}

function assertRealPathWithinRoot(
  candidateArg: string,
  realRoot: string,
  fullCommand: string,
): void {
  const candidateOnDisk = path.resolve(realRoot, candidateArg);
  let probe = candidateOnDisk;
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) {
      return;
    }
    probe = parent;
  }

  const realCandidate = fs.realpathSync(probe);
  if (realCandidate !== realRoot && !realCandidate.startsWith(`${realRoot}${path.sep}`)) {
    throw new ShellWriteGateBypassError(
      'WORKSPACE_ESCAPE',
      `Symlink path "${candidateArg}" resolves outside workspace root.`,
      fullCommand,
      candidateArg,
    );
  }
}

export class GuardedShellExecutor {
  private readonly _defaultTimeoutMs: number;
  private readonly _maxOutputBytes: number;
  private readonly _env?: NodeJS.ProcessEnv;
  private readonly _verifyWorkerConfinement?: (workspaceRoot: string, workerId: string) => string;

  public constructor(options: GuardedShellExecutorOptions = {}) {
    this._defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_SHELL_TIMEOUT_MS;
    this._maxOutputBytes = options.maxOutputBytes ?? MAX_SHELL_OUTPUT_BYTES;
    this._env = options.env;
    this._verifyWorkerConfinement = options.verifyWorkerConfinement;
  }

  public async execute(
    request: GuardedShellRequest,
    signal?: AbortSignal,
  ): Promise<GuardedShellResult> {
    if (signal?.aborted) {
      throw createAbortError('Guarded shell command was aborted.');
    }

    const resolvedRoot = path.resolve(request.workspaceRoot);
    const classification = classifyShellCommand(request.command, resolvedRoot);

    if (classification.tier === 'tier2_approval') {
      if (
        request.tier2Approved !== true ||
        typeof request.approvedCommand !== 'string' ||
        request.approvedCommand !== request.command
      ) {
        throw new ShellWriteGateBypassError(
          'TIER2_APPROVAL_REQUIRED',
          `GuardedShellExecutor blocked unapproved Tier-2 command "${request.command}" (${classification.riskSummary}).`,
          request.command,
          classification.executable,
        );
      }
    }

    if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
      throw new ShellWriteGateBypassError(
        'INVALID_WORKSPACE_ROOT',
        `Workspace root directory does not exist: "${resolvedRoot}".`,
        request.command,
      );
    }

    if (request.workerId && this._verifyWorkerConfinement) {
      try {
        this._verifyWorkerConfinement(resolvedRoot, request.workerId);
      } catch (err) {
        throw new ShellWriteGateBypassError(
          'WORKSPACE_ESCAPE',
          err instanceof Error ? err.message : String(err),
          request.command,
          request.workspaceRoot,
        );
      }
    }

    const realRoot = fs.realpathSync(resolvedRoot);
    for (const arg of classification.args) {
      if (!arg.startsWith('-')) {
        assertRealPathWithinRoot(arg, realRoot, request.command);
      } else {
        const eqIdx = arg.indexOf('=');
        if (eqIdx > 0) {
          const rhs = arg.slice(eqIdx + 1);
          if (rhs) {
            assertRealPathWithinRoot(rhs, realRoot, request.command);
          }
        }
      }
    }

    const executableToSpawn = classification.executable.startsWith('.venv/')
      ? path.join(realRoot, classification.executable)
      : classification.executable;

    const requestedTimeout = request.timeoutMs ?? this._defaultTimeoutMs;
    const timeoutMs = Math.min(Math.max(50, requestedTimeout), MAX_SHELL_TIMEOUT_MS);
    const maxBytes = this._maxOutputBytes;
    const startMs = Date.now();

    return new Promise<GuardedShellResult>((resolve, reject) => {
      if (signal?.aborted) {
        reject(createAbortError('Guarded shell command was aborted.'));
        return;
      }

      const child = spawn(executableToSpawn, [...classification.args], {
        cwd: realRoot,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          ...this._env,
          CI: '1',
        },
      });

      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let truncated = false;
      let timedOut = false;
      let settled = false;

      const appendBounded = (
        chunk: Buffer | string,
        target: Buffer[],
        currentBytes: number,
      ): number => {
        const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
        if (currentBytes >= maxBytes) {
          truncated = true;
          return currentBytes;
        }
        const remaining = maxBytes - currentBytes;
        if (buf.length > remaining) {
          target.push(buf.subarray(0, remaining));
          truncated = true;
          return maxBytes;
        }
        target.push(buf);
        return currentBytes + buf.length;
      };

      child.stdout?.on('data', (chunk: Buffer | string) => {
        stdoutBytes = appendBounded(chunk, stdoutChunks, stdoutBytes);
      });

      child.stderr?.on('data', (chunk: Buffer | string) => {
        stderrBytes = appendBounded(chunk, stderrChunks, stderrBytes);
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
        clearTimeout(timeoutTimer);
        killChild();
        reject(createAbortError('Guarded shell command was aborted.'));
      };

      signal?.addEventListener('abort', onAbort, { once: true });

      const timeoutTimer = setTimeout(() => {
        timedOut = true;
        killChild();
      }, timeoutMs);

      const cleanup = (): void => {
        clearTimeout(timeoutTimer);
        signal?.removeEventListener('abort', onAbort);
      };

      child.on('error', (err) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        reject(err);
      });

      child.on('close', (code) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        const durationMs = Math.max(0, Date.now() - startMs);
        const stdout = Buffer.concat(stdoutChunks).toString('utf8');
        let stderr = Buffer.concat(stderrChunks).toString('utf8');
        if (timedOut) {
          const timeoutMsg = `[GuardedShellExecutor] Command timed out after ${timeoutMs}ms.`;
          stderr = stderr ? `${stderr}\n${timeoutMsg}` : timeoutMsg;
        }
        resolve({
          exitCode: timedOut ? 124 : (code ?? 1),
          stdout,
          stderr,
          durationMs,
          truncated,
          command: classification.normalizedCommand,
        });
      });
    });
  }
}
