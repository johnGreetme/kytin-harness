/**
 * Concurrent-Safe Real-Time Verification Event Ring (`common/liveEventBus.ts`).
 *
 * Streams live verification states from external processes (`kytin hook-eval`,
 * `kytin mcp`, `kytin ci-gate`) to the IDE's Tri-Lock Sidebar via
 * `.kytin/runtime/live-events.jsonl`:
 *   - Secret-scrubbed prior to serialization (`redactSecretValue`)
 *   - Single-write POSIX `O_APPEND` (`fs.appendFileSync(..., { flag: 'a' })`)
 *   - Atomic temp-file + `fs.renameSync` rotation at `128 KB` so concurrent
 *     worktree agents never corrupt JSONL frames.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ensureKytinGitignoreSync } from '../workspace/kytinGitignore.js';

const INLINE_PEM_BLOCK_RE =
  /-----BEGIN(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----[\s\S]*?(?:-----END(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----|$)/g;

const INLINE_SECRET_TOKEN_PATTERNS: readonly RegExp[] = [
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
  /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
];

const INLINE_BEARER_TOKEN_RE = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{20,}\b/gi;

/**
 * Pure zero-crypto inline secret scrubber used on hot paths (`liveEventBus`, `hook-eval`).
 */
export function scrubInlineSecretTokens(text: string): string {
  if (!text) {
    return text;
  }
  let cleaned = text.replace(INLINE_PEM_BLOCK_RE, '[REDACTED_PRIVATE_KEY]');
  for (const re of INLINE_SECRET_TOKEN_PATTERNS) {
    cleaned = cleaned.replace(re, '[REDACTED_API_KEY]');
  }
  cleaned = cleaned.replace(INLINE_BEARER_TOKEN_RE, '$1[REDACTED_API_KEY]');
  return cleaned;
}

export const LIVE_EVENTS_REL_PATH = '.kytin/runtime/live-events.jsonl';
export const LIVE_EVENTS_MAX_BYTES = 128 * 1024;
export const LIVE_EVENTS_KEEP_LINES = 100;

export type KytinLiveEngineState =
  | 'idle'
  | 'verifying_rules'
  | 'checking_lsp'
  | 'awaiting_approval'
  | 'blocked'
  | 'certified'
  | 'vram_sleep'
  | 'air_gap_locked';

export type KytinLiveEventSource = 'hook' | 'mcp' | 'cli' | 'extension' | 'bdi';

export type KytinLiveEventKind = 'status' | 'violation' | 'courage_pivot' | 'resolution';

export interface KytinLiveEventViolation {
  readonly invariantId: string;
  readonly file: string;
  readonly line: number;
  readonly column?: number;
  readonly rule: string;
  readonly predicateKind?: string;
  readonly matchedText?: string;
  readonly streakCount?: number;
  readonly pivotTriggered?: boolean;
}

export interface KytinLiveEvent {
  readonly timestamp: string;
  readonly source: KytinLiveEventSource;
  readonly eventKind?: KytinLiveEventKind;
  readonly agent?: string | null;
  readonly engineState: KytinLiveEngineState;
  readonly failingJaw?: 1 | 2 | 3;
  readonly summary: string;
  readonly violation?: KytinLiveEventViolation | null;
  readonly receiptId?: string | null;
  readonly ledgerSequence?: number | null;
}

export type KytinLiveEventInput = Omit<KytinLiveEvent, 'timestamp'> & {
  readonly timestamp?: string;
};

function sanitizeLiveString(raw: string | undefined | null, maxLen = 400): string {
  if (!raw) {
    return '';
  }
  const scrubbed = scrubInlineSecretTokens(raw).replace(/[\r\n]+/g, ' ').trim();
  return scrubbed.length > maxLen ? `${scrubbed.slice(0, maxLen - 1)}…` : scrubbed;
}

function sanitizeLiveEvent(input: KytinLiveEventInput): KytinLiveEvent {
  const violation = input.violation
    ? {
        invariantId: sanitizeLiveString(input.violation.invariantId, 120) || 'policy_gate',
        file: sanitizeLiveString(input.violation.file, 260),
        line:
          typeof input.violation.line === 'number' &&
          Number.isFinite(input.violation.line) &&
          input.violation.line >= 1
            ? Math.floor(input.violation.line)
            : 1,
        ...(typeof input.violation.column === 'number' && input.violation.column >= 1
          ? { column: Math.floor(input.violation.column) }
          : {}),
        rule: sanitizeLiveString(input.violation.rule, 320),
        ...(input.violation.predicateKind
          ? { predicateKind: sanitizeLiveString(input.violation.predicateKind, 64) }
          : {}),
        ...(input.violation.matchedText
          ? { matchedText: sanitizeLiveString(input.violation.matchedText, 120) }
          : {}),
        ...(typeof input.violation.streakCount === 'number' &&
        Number.isFinite(input.violation.streakCount) &&
        input.violation.streakCount >= 1
          ? { streakCount: Math.floor(input.violation.streakCount) }
          : {}),
        ...(typeof input.violation.pivotTriggered === 'boolean'
          ? { pivotTriggered: input.violation.pivotTriggered }
          : {}),
      }
    : null;

  return {
    timestamp: input.timestamp ?? new Date().toISOString(),
    source: input.source,
    ...(input.eventKind ? { eventKind: input.eventKind } : {}),
    ...(input.agent ? { agent: sanitizeLiveString(input.agent, 48) } : {}),
    engineState: input.engineState,
    ...(input.failingJaw ? { failingJaw: input.failingJaw } : {}),
    summary: sanitizeLiveString(input.summary, 360),
    ...(violation ? { violation } : {}),
    ...(input.receiptId ? { receiptId: sanitizeLiveString(input.receiptId, 120) } : {}),
    ...(typeof input.ledgerSequence === 'number'
      ? { ledgerSequence: input.ledgerSequence }
      : {}),
  };
}

export function resolveLiveEventsFilePath(workspaceRoot: string): string {
  return path.join(path.resolve(workspaceRoot), '.kytin', 'runtime', 'live-events.jsonl');
}

/**
 * Appends a secret-scrubbed `KytinLiveEvent` JSONL frame atomically and rotates via
 * temp-file rename when `.kytin/runtime/live-events.jsonl` exceeds `maxBytes` (`128 KB`).
 */
export function appendKytinLiveEvent(
  workspaceRoot: string,
  input: KytinLiveEventInput,
  options?: {
    readonly maxBytes?: number;
    readonly keepLines?: number;
  },
): KytinLiveEvent | null {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return null;
  }
  const event = sanitizeLiveEvent(input);
  try {
    ensureKytinGitignoreSync(workspaceRoot);
    const eventsPath = resolveLiveEventsFilePath(workspaceRoot);
    const runtimeDir = path.dirname(eventsPath);
    fs.mkdirSync(runtimeDir, { recursive: true });

    const serializedLine = `${JSON.stringify(event)}\n`;
    fs.appendFileSync(eventsPath, serializedLine, { encoding: 'utf8', flag: 'a' });

    const maxBytes = options?.maxBytes ?? LIVE_EVENTS_MAX_BYTES;
    const keepLines = Math.max(1, options?.keepLines ?? LIVE_EVENTS_KEEP_LINES);
    const stat = fs.statSync(eventsPath);
    if (stat.size > maxBytes) {
      const raw = fs.readFileSync(eventsPath, 'utf8');
      const validLines = raw
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l.startsWith('{') && l.endsWith('}'));
      const retained = validLines.slice(-keepLines);
      const nextPayload = retained.length > 0 ? `${retained.join('\n')}\n` : '';
      const tmpPath = `${eventsPath}.rot-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
      fs.writeFileSync(tmpPath, nextPayload, 'utf8');
      fs.renameSync(tmpPath, eventsPath);
    }
    return event;
  } catch {
    return null;
  }
}

function isValidLiveEventObject(raw: unknown): raw is KytinLiveEvent {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return false;
  }
  const rec = raw as Record<string, unknown>;
  return (
    typeof rec['timestamp'] === 'string' &&
    typeof rec['source'] === 'string' &&
    typeof rec['engineState'] === 'string' &&
    typeof rec['summary'] === 'string'
  );
}

/**
 * Reads up to the `limit` most recent valid `KytinLiveEvent` frames from
 * `.kytin/runtime/live-events.jsonl` in chronological order.
 */
export function readRecentKytinLiveEvents(
  workspaceRoot: string,
  limit = 25,
): KytinLiveEvent[] {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return [];
  }
  try {
    const eventsPath = resolveLiveEventsFilePath(workspaceRoot);
    if (!fs.existsSync(eventsPath)) {
      return [];
    }
    const raw = fs.readFileSync(eventsPath, 'utf8');
    const lines = raw
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    const tail = limit > 0 ? lines.slice(-Math.max(limit * 2, limit)) : lines;
    const parsed: KytinLiveEvent[] = [];
    for (const line of tail) {
      try {
        const obj = JSON.parse(line) as unknown;
        if (isValidLiveEventObject(obj)) {
          parsed.push(obj);
        }
      } catch {
        // Ignore any partial/corrupted line
      }
    }
    return limit > 0 ? parsed.slice(-limit) : parsed;
  } catch {
    return [];
  }
}

export function readLatestKytinLiveEvent(workspaceRoot: string): KytinLiveEvent | null {
  const recent = readRecentKytinLiveEvents(workspaceRoot, 5);
  return recent.length > 0 ? recent[recent.length - 1]! : null;
}
