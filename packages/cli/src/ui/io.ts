/**
 * Injectable Terminal I/O, Interactive Readline Prompts, and Argv Parser (`ui/io.ts`).
 *
 * Designed so every interactive CLI command (`kytin init`, `kytin chat`, Tier-2 shell approval,
 * `COURAGE_PIVOT`, and per-hunk diff review) runs deterministically both in a live terminal
 * and under offline `node:test` suites with buffered inputs.
 */

import os from 'node:os';
import readline from 'node:readline/promises';
import type { ProposerFetchInit, ProposerHttpResponse } from '@kytin/core';

export interface CliHttpResponse extends ProposerHttpResponse {
  arrayBuffer?(): Promise<ArrayBuffer>;
}

export type CliFetchFn = (
  url: string,
  init: ProposerFetchInit,
) => Promise<CliHttpResponse>;

export interface CliIo {
  readonly cwd: string;
  readonly homedir: string;
  readonly platform: NodeJS.Platform;
  readonly arch: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly isTTY: boolean;
  readonly colorEnabled: boolean;
  readonly fetchImpl: CliFetchFn;
  stdout(text: string): void;
  stderr(text: string): void;
  promptLine(question: string, defaultValue?: string): Promise<string>;
  promptSecret(question: string): Promise<string>;
  close?(): void;
}

export interface CreateProcessCliIoOptions {
  readonly cwd?: string;
  readonly homedir?: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly isTTY?: boolean;
  readonly colorEnabled?: boolean;
  readonly fetchImpl?: CliFetchFn;
}

export function createProcessCliIo(options: CreateProcessCliIoOptions = {}): CliIo {
  const env = options.env ?? process.env;
  const isTTY = options.isTTY ?? Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const noColor = env['NO_COLOR'] !== undefined || env['TERM'] === 'dumb';
  const colorEnabled = options.colorEnabled ?? (isTTY && !noColor);

  let rl: readline.Interface | null = null;
  const ensureRl = (): readline.Interface => {
    if (!rl) {
      rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
        terminal: isTTY,
      });
    }
    return rl;
  };

  return {
    cwd: options.cwd ?? process.cwd(),
    homedir: options.homedir ?? os.homedir(),
    platform: options.platform ?? process.platform,
    arch: options.arch ?? process.arch,
    env,
    isTTY,
    colorEnabled,
    fetchImpl: options.fetchImpl ?? ((url, init) => fetch(url, init)),

    stdout(text: string): void {
      process.stdout.write(text);
    },

    stderr(text: string): void {
      process.stderr.write(text);
    },

    async promptLine(question: string, defaultValue = ''): Promise<string> {
      try {
        const answer = await ensureRl().question(question);
        const trimmed = answer.trim();
        return trimmed.length > 0 ? trimmed : defaultValue;
      } catch {
        return defaultValue;
      }
    },

    async promptSecret(question: string): Promise<string> {
      try {
        const answer = await ensureRl().question(question);
        return answer.trim();
      } catch {
        return '';
      }
    },

    close(): void {
      if (rl) {
        rl.close();
        rl = null;
      }
    },
  };
}

export interface BufferedCliIo extends CliIo {
  readonly stdoutBuffer: string[];
  readonly stderrBuffer: string[];
  getStdout(): string;
  getStderr(): string;
}

export interface CreateBufferedCliIoOptions extends CreateProcessCliIoOptions {
  readonly inputs?: readonly string[];
}

export function createBufferedCliIo(options: CreateBufferedCliIoOptions = {}): BufferedCliIo {
  const queue = [...(options.inputs ?? [])];
  const stdoutBuffer: string[] = [];
  const stderrBuffer: string[] = [];
  const env = options.env ?? {};

  return {
    cwd: options.cwd ?? process.cwd(),
    homedir: options.homedir ?? os.homedir(),
    platform: options.platform ?? process.platform,
    arch: options.arch ?? process.arch,
    env,
    isTTY: options.isTTY ?? false,
    colorEnabled: options.colorEnabled ?? false,
    fetchImpl: options.fetchImpl ?? ((url, init) => fetch(url, init)),
    stdoutBuffer,
    stderrBuffer,

    stdout(text: string): void {
      stdoutBuffer.push(text);
    },

    stderr(text: string): void {
      stderrBuffer.push(text);
    },

    async promptLine(question: string, defaultValue = ''): Promise<string> {
      stdoutBuffer.push(question);
      if (queue.length === 0) {
        return defaultValue;
      }
      const next = queue.shift() ?? '';
      const trimmed = next.trim();
      return trimmed.length > 0 ? trimmed : defaultValue;
    },

    async promptSecret(question: string): Promise<string> {
      stdoutBuffer.push(question);
      if (queue.length === 0) {
        return '';
      }
      return (queue.shift() ?? '').trim();
    },

    getStdout(): string {
      return stdoutBuffer.join('');
    },

    getStderr(): string {
      return stderrBuffer.join('');
    },
  };
}

export interface ParsedCliArgs {
  readonly positionals: string[];
  readonly flags: Map<string, string | boolean>;
}

const BOOLEAN_FLAGS = new Set([
  'help',
  'h',
  'version',
  'v',
  'json',
  'technical',
  'air-gap',
  'require-signed-receipts',
  'markdown-summary',
  'all',
  'yes',
  'y',
  'keep-temp',
  'no-color',
  'write',
  'no-live-events',
  'worktree',
]);

export function parseCliArgv(argv: readonly string[]): ParsedCliArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  let i = 0;
  while (i < argv.length) {
    const token = argv[i]!;
    if (token === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }

    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx > 2) {
        const key = token.slice(2, eqIdx);
        const val = token.slice(eqIdx + 1);
        flags.set(key, val);
        i += 1;
        continue;
      }
      const key = token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags.set(key, true);
        i += 1;
        continue;
      }
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        flags.set(key, next);
        i += 2;
        continue;
      }
      flags.set(key, true);
      i += 1;
      continue;
    }

    if (token === '-h') {
      flags.set('help', true);
      i += 1;
      continue;
    }
    if (token === '-v') {
      flags.set('version', true);
      i += 1;
      continue;
    }
    if (token === '-y') {
      flags.set('yes', true);
      i += 1;
      continue;
    }

    positionals.push(token);
    i += 1;
  }

  return { positionals, flags };
}

export function getStringFlag(
  flags: ReadonlyMap<string, string | boolean>,
  ...names: string[]
): string | undefined {
  for (const name of names) {
    const val = flags.get(name);
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

export function getBooleanFlag(
  flags: ReadonlyMap<string, string | boolean>,
  ...names: string[]
): boolean {
  for (const name of names) {
    const val = flags.get(name);
    if (val === true || val === 'true' || val === '1') {
      return true;
    }
  }
  return false;
}
