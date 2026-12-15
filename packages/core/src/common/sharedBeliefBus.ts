/**
 * Zero-Crypto Concurrent-Safe Shared Workspace Belief Ring & Expiring `PTSDAnchor` Memory
 * (`common/sharedBeliefBus.ts`).
 *
 * Designed specifically so `kytin hook-eval` (~63 ms cold start), `kytin mcp`, `BdiOrchestrator`,
 * and `kytin fix` share a single cross-process cognitive belief ledger WITHOUT importing
 * `node:crypto`, MCP, ACP, or BDI orchestrator modules on the `PreToolUse` hot path:
 *   - `.kytin/runtime/shared-beliefs.jsonl` (`O_APPEND` + `128 KB` atomic `.tmp` + `renameSync` rotation)
 *   - `.kytin/runtime/ptsd-anchors.jsonl` (14-day TTL + FNV-1a `ruleFingerprint` + disk-file staleness guard)
 *   - Inline secret scrubbing (`scrubInlineSecretTokens`) before every write.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ensureKytinGitignoreSync } from '../workspace/kytinGitignore.js';
import { parseResinFile, type ResinInvariantBlock } from '../workspace/resinInvariants.js';
import { normalizePosixPath } from './fs.js';
import { scrubInlineSecretTokens, type KytinLiveEventSource } from './liveEventBus.js';
import type { PolicyAction } from './types.js';

export const SHARED_BELIEFS_REL_PATH = '.kytin/runtime/shared-beliefs.jsonl';
export const PTSD_ANCHORS_REL_PATH = '.kytin/runtime/ptsd-anchors.jsonl';
export const SHARED_BELIEFS_MAX_BYTES = 128 * 1024;
export const SHARED_BELIEFS_KEEP_LINES = 120;
export const PTSD_ANCHORS_MAX_ENTRIES = 64;
export const PTSD_ANCHOR_DEFAULT_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 days

export type SharedBeliefFrameKind =
  | 'falsification'
  | 'resolution'
  | 'pivot_triggered'
  | 'ptsd_anchor';

export interface SharedFalsificationFrame {
  readonly kind: 'falsification';
  readonly coreKey: string;
  readonly coreFingerprint: string;
  readonly source: KytinLiveEventSource;
  readonly agent?: string | null;
  readonly invariantId: string;
  readonly file: string;
  readonly line: number;
  readonly predicateKind: string;
  readonly rule: string;
  readonly matchedText?: string;
  readonly summary: string;
  readonly timestamp: string;
}

export interface SharedResolutionFrame {
  readonly kind: 'resolution';
  readonly file: string;
  readonly coreKey?: string | null;
  readonly source: KytinLiveEventSource;
  readonly agent?: string | null;
  readonly summary: string;
  readonly timestamp: string;
}

export interface SharedPivotTriggeredFrame {
  readonly kind: 'pivot_triggered';
  readonly coreKey: string;
  readonly streakCount: number;
  readonly source: KytinLiveEventSource;
  readonly agent?: string | null;
  readonly file: string;
  readonly invariantId: string;
  readonly directive: string;
  readonly timestamp: string;
}

export interface SharedPtsdAnchorFrame {
  readonly kind: 'ptsd_anchor';
  readonly coreKey: string;
  readonly invariantId: string;
  readonly file: string;
  readonly ruleFingerprint: string;
  readonly lesson: string;
  readonly streakCount: number;
  readonly timestamp: string;
  readonly expiresAt: string;
}

export type SharedBeliefFrame =
  | SharedFalsificationFrame
  | SharedResolutionFrame
  | SharedPivotTriggeredFrame
  | SharedPtsdAnchorFrame;

export interface ActiveSharedBeliefStreak {
  readonly coreKey: string;
  readonly coreFingerprint: string;
  readonly invariantId: string;
  readonly file: string;
  readonly line: number;
  readonly predicateKind: string;
  readonly rule: string;
  readonly matchedText?: string;
  readonly streakCount: number;
  readonly pivotTriggered: boolean;
  readonly hardImpasse: boolean;
  readonly lastAgent: string | null;
  readonly lastSource: KytinLiveEventSource;
  readonly lastSummary: string;
  readonly lastTimestamp: string;
}

export interface SharedBeliefStatusSnapshot {
  readonly workspaceRoot: string;
  readonly activeStreaks: readonly ActiveSharedBeliefStreak[];
  readonly ptsdAnchors: readonly SharedPtsdAnchorFrame[];
  readonly maxStreakCount: number;
  readonly pivotActive: boolean;
  readonly hardImpasseActive: boolean;
  readonly recommendedPolicy: PolicyAction;
  readonly steeringDirective: string;
}

export interface RecordSharedFalsificationInput {
  readonly source: KytinLiveEventSource;
  readonly agent?: string | null;
  readonly invariantId: string;
  readonly file: string;
  readonly line?: number;
  readonly predicateKind?: string;
  readonly rule: string;
  readonly matchedText?: string;
  readonly ruleFingerprint?: string;
  readonly summary?: string;
  readonly timestamp?: string;
  readonly ttlMs?: number;
}

export interface RecordSharedFalsificationResult {
  readonly coreKey: string;
  readonly coreFingerprint: string;
  readonly streakCount: number;
  readonly pivotTriggered: boolean;
  readonly hardImpasse: boolean;
  readonly directive: string;
  readonly frame: SharedFalsificationFrame;
}

export interface SharedRingRotationOptions {
  readonly maxBytes?: number;
  readonly keepLines?: number;
}

/**
 * Pure zero-crypto FNV-1a 32-bit hex digest (8 lowercase hex characters).
 */
export function fnv1a32Hex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

function cleanRelFile(file: string): string {
  const norm = normalizePosixPath(file ?? '').replace(/^\/+/, '').trim();
  return norm || 'workspace';
}

function cleanText(raw: string | undefined | null, maxLen = 400): string {
  if (!raw) {
    return '';
  }
  const scrubbed = scrubInlineSecretTokens(raw).replace(/[\r\n]+/g, ' ').trim();
  return scrubbed.length > maxLen ? `${scrubbed.slice(0, maxLen - 1)}…` : scrubbed;
}

export function buildSharedBeliefCoreKey(
  predicateKind: string,
  invariantId: string,
  file: string,
): string {
  const kindPart = cleanText(predicateKind, 64) || 'resin';
  const idPart = cleanText(invariantId, 120) || 'policy_gate';
  const filePart = cleanRelFile(file);
  return `${kindPart}:${idPart}:${filePart}`;
}

export interface ResinRuleFingerprintLike {
  readonly id: string;
  readonly rule: string;
  readonly scope?: string | null;
  readonly severity?: string;
  readonly ignoreComments?: boolean;
  readonly forbidSecretLiteral?: boolean;
  readonly maxLines?: number | null;
  readonly forbidPatterns?: readonly string[];
  readonly requirePatterns?: readonly string[];
  readonly forbidImports?: readonly string[];
  readonly forbidLayerImports?: readonly string[];
  readonly expr?: string | null;
}

/**
 * Computes a deterministic zero-crypto FNV-1a `ruleFingerprint` over a `.resin` rule's
 * full semantic definition so editing or deleting the rule invalidates old `PTSDAnchor` entries.
 */
export function computeResinRuleFingerprint(block: ResinRuleFingerprintLike): string {
  const canonical = JSON.stringify({
    id: block.id,
    rule: block.rule,
    scope: block.scope ?? null,
    severity: block.severity ?? 'hard',
    ignoreComments: Boolean(block.ignoreComments),
    forbidSecretLiteral: Boolean(block.forbidSecretLiteral),
    maxLines: typeof block.maxLines === 'number' ? block.maxLines : null,
    forbidPatterns: [...(block.forbidPatterns ?? [])],
    requirePatterns: [...(block.requirePatterns ?? [])],
    forbidImports: [...(block.forbidImports ?? [])],
    forbidLayerImports: [...(block.forbidLayerImports ?? [])],
    expr: block.expr ?? null,
  });
  return fnv1a32Hex(canonical);
}

export function resolveSharedBeliefsFilePath(workspaceRoot: string): string {
  return path.join(path.resolve(workspaceRoot), '.kytin', 'runtime', 'shared-beliefs.jsonl');
}

export function resolvePtsdAnchorsFilePath(workspaceRoot: string): string {
  return path.join(path.resolve(workspaceRoot), '.kytin', 'runtime', 'ptsd-anchors.jsonl');
}

function appendJsonlWithAtomicRotation(
  filePath: string,
  workspaceRoot: string,
  frame: unknown,
  options?: SharedRingRotationOptions,
): void {
  ensureKytinGitignoreSync(workspaceRoot);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const serialized = `${JSON.stringify(frame)}\n`;
  fs.appendFileSync(filePath, serialized, { encoding: 'utf8', flag: 'a' });

  const maxBytes = options?.maxBytes ?? SHARED_BELIEFS_MAX_BYTES;
  const keepLines = Math.max(1, options?.keepLines ?? SHARED_BELIEFS_KEEP_LINES);
  const stat = fs.statSync(filePath);
  if (stat.size > maxBytes) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const validLines = raw
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => {
        if (!l.startsWith('{') || !l.endsWith('}')) {
          return false;
        }
        try {
          JSON.parse(l);
          return true;
        } catch {
          return false;
        }
      });
    const retained = validLines.slice(-keepLines);
    const payload = retained.length > 0 ? `${retained.join('\n')}\n` : '';
    const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    fs.writeFileSync(tmpPath, payload, 'utf8');
    fs.renameSync(tmpPath, filePath);
  }
}

function isSharedBeliefFrame(raw: unknown): raw is SharedBeliefFrame {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return false;
  }
  const rec = raw as Record<string, unknown>;
  const kind = rec['kind'];
  if (typeof rec['timestamp'] !== 'string') {
    return false;
  }
  if (kind === 'falsification') {
    return (
      typeof rec['coreKey'] === 'string' &&
      typeof rec['invariantId'] === 'string' &&
      typeof rec['file'] === 'string'
    );
  }
  if (kind === 'resolution') {
    return typeof rec['file'] === 'string';
  }
  if (kind === 'pivot_triggered') {
    return (
      typeof rec['coreKey'] === 'string' &&
      typeof rec['streakCount'] === 'number' &&
      typeof rec['file'] === 'string'
    );
  }
  if (kind === 'ptsd_anchor') {
    return (
      typeof rec['coreKey'] === 'string' &&
      typeof rec['invariantId'] === 'string' &&
      typeof rec['file'] === 'string' &&
      typeof rec['ruleFingerprint'] === 'string' &&
      typeof rec['expiresAt'] === 'string'
    );
  }
  return false;
}

export function readSharedBeliefFrames(
  workspaceRoot: string,
  limit = 250,
): SharedBeliefFrame[] {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return [];
  }
  const filePath = resolveSharedBeliefsFilePath(workspaceRoot);
  if (!fs.existsSync(filePath)) {
    return [];
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const tail = limit > 0 ? lines.slice(-Math.max(limit * 2, limit)) : lines;
  const parsed: SharedBeliefFrame[] = [];
  for (const line of tail) {
    try {
      const obj = JSON.parse(line) as unknown;
      if (isSharedBeliefFrame(obj)) {
        parsed.push(obj);
      }
    } catch {
      // Skip malformed/corrupted lines without failing open
    }
  }
  return limit > 0 ? parsed.slice(-limit) : parsed;
}

function computeActiveStreaksFromFrames(
  frames: readonly SharedBeliefFrame[],
): Map<string, ActiveSharedBeliefStreak> {
  const active = new Map<string, ActiveSharedBeliefStreak>();
  for (const frame of frames) {
    if (frame.kind === 'falsification') {
      const prev = active.get(frame.coreKey);
      const streakCount = (prev?.streakCount ?? 0) + 1;
      active.set(frame.coreKey, {
        coreKey: frame.coreKey,
        coreFingerprint: frame.coreFingerprint || fnv1a32Hex(frame.coreKey),
        invariantId: frame.invariantId,
        file: cleanRelFile(frame.file),
        line: typeof frame.line === 'number' && frame.line >= 1 ? Math.floor(frame.line) : 1,
        predicateKind: frame.predicateKind || 'resin',
        rule: frame.rule || '',
        ...(frame.matchedText ? { matchedText: frame.matchedText } : {}),
        streakCount,
        pivotTriggered: streakCount >= 2,
        hardImpasse: streakCount >= 3,
        lastAgent: frame.agent ?? null,
        lastSource: frame.source,
        lastSummary: frame.summary,
        lastTimestamp: frame.timestamp,
      });
    } else if (frame.kind === 'resolution') {
      if (frame.file === '*') {
        active.clear();
        continue;
      }
      if (frame.coreKey) {
        active.delete(frame.coreKey);
        continue;
      }
      const targetFile = cleanRelFile(frame.file);
      for (const [key, entry] of active.entries()) {
        if (entry.file === targetFile) {
          active.delete(key);
        }
      }
    }
  }
  return active;
}

export function buildCouragePivotDirective(params: {
  readonly streakCount: number;
  readonly invariantId: string;
  readonly file: string;
  readonly line: number;
  readonly predicateKind: string;
  readonly rule: string;
  readonly matchedText?: string;
}): string {
  const matchInfo = params.matchedText
    ? `${params.predicateKind} (${params.matchedText})`
    : params.predicateKind;

  if (params.streakCount <= 1) {
    return `Kytin WriteGate blocked edit before disk: [${params.invariantId}] at ${params.file}:${params.line} — ${matchInfo} violated rule "${params.rule}". Update your edit to satisfy .kytin/invariants.resin.`;
  }

  if (params.streakCount === 2) {
    return [
      `Kytin BDI COURAGE_PIVOT (2x consecutive block on [${params.invariantId}] in ${params.file}:${params.line}):`,
      `${matchInfo} violated locked rule "${params.rule}".`,
      'STOP retrying the same edit pattern. Read .kytin/invariants.resin and the surrounding module architecture, refactor to satisfy the boundary cleanly, or ask the developer for clarification before editing this file again.',
    ].join(' ');
  }

  return [
    `Kytin BDI HARD COURAGE_PIVOT IMPASSE (${params.streakCount}x consecutive block on [${params.invariantId}] in ${params.file}:${params.line}):`,
    `${matchInfo} repeatedly violated locked rule "${params.rule}".`,
    'This edit strategy is falsified and flagged in the IDE Tri-Lock Sidebar. Do NOT retry incremental variations of the blocked pattern—either switch to a clean architecture with 0 rule violations or pause and ask the developer.',
  ].join(' ');
}

function loadActiveResinBlockMap(
  workspaceRoot: string,
  explicitBlocks?: readonly ResinInvariantBlock[],
): Map<string, ResinInvariantBlock> {
  const map = new Map<string, ResinInvariantBlock>();
  if (explicitBlocks) {
    for (const block of explicitBlocks) {
      if (!block.deprecated) {
        map.set(block.id, block);
      }
    }
    return map;
  }

  const resinPath = path.join(path.resolve(workspaceRoot), '.kytin', 'invariants.resin');
  if (!fs.existsSync(resinPath)) {
    return map;
  }
  try {
    const parsed = parseResinFile(fs.readFileSync(resinPath, 'utf8'), { expandIncludes: true });
    for (const block of parsed.blocks) {
      if (!block.deprecated) {
        map.set(block.id, block);
      }
    }
  } catch {
    // Return empty map on unreadable/corrupt .resin
  }
  return map;
}

/**
 * Upserts a deduplicated, secret-scrubbed `SharedPtsdAnchorFrame` into
 * `.kytin/runtime/ptsd-anchors.jsonl` with a 14-day `expiresAt` TTL and `ruleFingerprint`.
 */
export function upsertRepoPtsdAnchor(
  workspaceRoot: string,
  input: {
    readonly coreKey: string;
    readonly invariantId: string;
    readonly file: string;
    readonly ruleFingerprint: string;
    readonly lesson: string;
    readonly streakCount?: number;
    readonly timestamp?: string;
    readonly ttlMs?: number;
  },
): SharedPtsdAnchorFrame | null {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return null;
  }
  ensureKytinGitignoreSync(workspaceRoot);
  const anchorsPath = resolvePtsdAnchorsFilePath(workspaceRoot);
  fs.mkdirSync(path.dirname(anchorsPath), { recursive: true });

  const nowIso = input.timestamp ?? new Date().toISOString();
  const baseMs = Number.isFinite(Date.parse(nowIso)) ? Date.parse(nowIso) : Date.now();
  const ttlMs =
    typeof input.ttlMs === 'number' && Number.isFinite(input.ttlMs)
      ? input.ttlMs
      : PTSD_ANCHOR_DEFAULT_TTL_MS;
  const expiresAt = new Date(baseMs + ttlMs).toISOString();

  const nextAnchor: SharedPtsdAnchorFrame = {
    kind: 'ptsd_anchor',
    coreKey: cleanText(input.coreKey, 220) || 'resin:rule:workspace',
    invariantId: cleanText(input.invariantId, 120) || 'policy_gate',
    file: cleanRelFile(input.file),
    ruleFingerprint: cleanText(input.ruleFingerprint, 32) || '00000000',
    lesson: cleanText(input.lesson, 360),
    streakCount:
      typeof input.streakCount === 'number' && input.streakCount >= 1
        ? Math.floor(input.streakCount)
        : 2,
    timestamp: nowIso,
    expiresAt,
  };

  const byCore = new Map<string, SharedPtsdAnchorFrame>();
  if (fs.existsSync(anchorsPath)) {
    const raw = fs.readFileSync(anchorsPath, 'utf8');
    for (const rawLine of raw.split('\n')) {
      const line = rawLine.trim();
      if (!line) {
        continue;
      }
      try {
        const parsed = JSON.parse(line) as unknown;
        if (isSharedBeliefFrame(parsed) && parsed.kind === 'ptsd_anchor') {
          byCore.set(parsed.coreKey, parsed);
        }
      } catch {
        // Ignore malformed lines
      }
    }
  }

  const prev = byCore.get(nextAnchor.coreKey);
  byCore.set(nextAnchor.coreKey, {
    ...nextAnchor,
    streakCount: Math.max(prev?.streakCount ?? 0, nextAnchor.streakCount),
  });

  const retained = Array.from(byCore.values()).slice(-PTSD_ANCHORS_MAX_ENTRIES);
  const payload = retained.map((item) => JSON.stringify(item)).join('\n') + '\n';
  const tmpPath = `${anchorsPath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, payload, 'utf8');
  fs.renameSync(tmpPath, anchorsPath);
  return byCore.get(nextAnchor.coreKey) ?? nextAnchor;
}

export interface ReadActiveRepoPtsdAnchorsOptions {
  readonly nowMs?: number;
  readonly targetFiles?: readonly string[];
  readonly limit?: number;
  readonly resinBlocks?: readonly ResinInvariantBlock[];
}

/**
 * Reads active repo-wide `PTSDAnchor` records while enforcing the 3-way staleness guard:
 *   1. Drops expired anchors (`nowMs > Date.parse(expiresAt)`).
 *   2. Drops anchors whose `invariantId` no longer exists or whose `ruleFingerprint` changed
 *      in `.kytin/invariants.resin` (including expanded `@kytin/*` packs).
 *   3. Drops anchors whose target `file` no longer exists on disk inside `workspaceRoot`.
 *
 * Prioritizes anchors matching `targetFiles` first, then by `streakCount` and recency.
 */
export function readActiveRepoPtsdAnchors(
  workspaceRoot: string,
  options: ReadActiveRepoPtsdAnchorsOptions = {},
): SharedPtsdAnchorFrame[] {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return [];
  }
  const resolvedRoot = path.resolve(workspaceRoot);
  const anchorsPath = resolvePtsdAnchorsFilePath(resolvedRoot);
  if (!fs.existsSync(anchorsPath)) {
    return [];
  }

  const nowMs = options.nowMs ?? Date.now();
  const activeResinById = loadActiveResinBlockMap(resolvedRoot, options.resinBlocks);
  const byCore = new Map<string, SharedPtsdAnchorFrame>();

  const raw = fs.readFileSync(anchorsPath, 'utf8');
  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }
    try {
      const parsed = JSON.parse(line) as unknown;
      if (isSharedBeliefFrame(parsed) && parsed.kind === 'ptsd_anchor') {
        byCore.set(parsed.coreKey, parsed);
      }
    } catch {
      // Skip malformed line
    }
  }

  const valid: SharedPtsdAnchorFrame[] = [];
  for (const anchor of byCore.values()) {
    const expMs = Date.parse(anchor.expiresAt);
    if (!Number.isFinite(expMs) || nowMs > expMs) {
      continue;
    }

    const activeRule = activeResinById.get(anchor.invariantId);
    if (!activeRule) {
      continue;
    }
    const currentFp = computeResinRuleFingerprint(activeRule);
    if (currentFp !== anchor.ruleFingerprint) {
      continue;
    }

    const cleanFile = cleanRelFile(anchor.file);
    const absTarget = path.resolve(resolvedRoot, cleanFile);
    const relCheck = path.relative(resolvedRoot, absTarget);
    if (relCheck.startsWith('..') || path.isAbsolute(relCheck) || !fs.existsSync(absTarget)) {
      continue;
    }
    try {
      if (!fs.statSync(absTarget).isFile()) {
        continue;
      }
    } catch {
      continue;
    }

    valid.push(anchor);
  }

  const targetSet = new Set((options.targetFiles ?? []).map((f) => cleanRelFile(f)));
  valid.sort((a, b) => {
    const aHit = targetSet.has(cleanRelFile(a.file)) ? 1 : 0;
    const bHit = targetSet.has(cleanRelFile(b.file)) ? 1 : 0;
    if (aHit !== bHit) {
      return bHit - aHit;
    }
    if (a.streakCount !== b.streakCount) {
      return b.streakCount - a.streakCount;
    }
    return Date.parse(b.timestamp) - Date.parse(a.timestamp);
  });

  const limit = options.limit ?? PTSD_ANCHORS_MAX_ENTRIES;
  return limit > 0 ? valid.slice(0, limit) : valid;
}

/**
 * Appends a secret-scrubbed `falsification` frame, computes the consecutive streak count,
 * and on `streakCount >= 2` emits `pivot_triggered` + persists an expiring `ptsd_anchor`.
 */
export function recordSharedFalsification(
  workspaceRoot: string,
  input: RecordSharedFalsificationInput,
  rotation?: SharedRingRotationOptions,
): RecordSharedFalsificationResult {
  const resolvedRoot = path.resolve(workspaceRoot);
  const beliefsPath = resolveSharedBeliefsFilePath(resolvedRoot);
  const relFile = cleanRelFile(input.file);
  const predKind = cleanText(input.predicateKind ?? 'resin', 64) || 'resin';
  const invId = cleanText(input.invariantId, 120) || 'policy_gate';
  const ruleText = cleanText(input.rule, 320);
  const matched = input.matchedText ? cleanText(input.matchedText, 120) : undefined;
  const lineNum =
    typeof input.line === 'number' && Number.isFinite(input.line) && input.line >= 1
      ? Math.floor(input.line)
      : 1;
  const nowIso = input.timestamp ?? new Date().toISOString();

  const coreKey = buildSharedBeliefCoreKey(predKind, invId, relFile);
  const coreFingerprint = fnv1a32Hex(coreKey);

  const priorFrames = readSharedBeliefFrames(resolvedRoot, 300);
  const priorStreaks = computeActiveStreaksFromFrames(priorFrames);
  const streakCount = (priorStreaks.get(coreKey)?.streakCount ?? 0) + 1;
  const pivotTriggered = streakCount >= 2;
  const hardImpasse = streakCount >= 3;

  const directive = buildCouragePivotDirective({
    streakCount,
    invariantId: invId,
    file: relFile,
    line: lineNum,
    predicateKind: predKind,
    rule: ruleText,
    ...(matched ? { matchedText: matched } : {}),
  });

  const frame: SharedFalsificationFrame = {
    kind: 'falsification',
    coreKey,
    coreFingerprint,
    source: input.source,
    ...(input.agent ? { agent: cleanText(input.agent, 48) } : {}),
    invariantId: invId,
    file: relFile,
    line: lineNum,
    predicateKind: predKind,
    rule: ruleText,
    ...(matched ? { matchedText: matched } : {}),
    summary: cleanText(
      input.summary ?? `Blocked [${invId}] at ${relFile}:${lineNum} (strike ${streakCount})`,
      360,
    ),
    timestamp: nowIso,
  };

  appendJsonlWithAtomicRotation(beliefsPath, resolvedRoot, frame, rotation);

  if (pivotTriggered) {
    const pivotFrame: SharedPivotTriggeredFrame = {
      kind: 'pivot_triggered',
      coreKey,
      streakCount,
      source: input.source,
      ...(input.agent ? { agent: cleanText(input.agent, 48) } : {}),
      file: relFile,
      invariantId: invId,
      directive: cleanText(directive, 400),
      timestamp: nowIso,
    };
    appendJsonlWithAtomicRotation(beliefsPath, resolvedRoot, pivotFrame, rotation);

    let ruleFp = input.ruleFingerprint;
    if (!ruleFp) {
      const activeBlocks = loadActiveResinBlockMap(resolvedRoot);
      const matchedBlock = activeBlocks.get(invId);
      ruleFp = matchedBlock ? computeResinRuleFingerprint(matchedBlock) : fnv1a32Hex(`${invId}:${ruleText}`);
    }

    const anchor = upsertRepoPtsdAnchor(resolvedRoot, {
      coreKey,
      invariantId: invId,
      file: relFile,
      ruleFingerprint: ruleFp,
      lesson: `Avoid repeating [${invId}] violation in ${relFile}: ${ruleText}`,
      streakCount,
      timestamp: nowIso,
      ...(input.ttlMs !== undefined ? { ttlMs: input.ttlMs } : {}),
    });
    if (anchor) {
      appendJsonlWithAtomicRotation(beliefsPath, resolvedRoot, anchor, rotation);
    }
  }

  return {
    coreKey,
    coreFingerprint,
    streakCount,
    pivotTriggered,
    hardImpasse,
    directive,
    frame,
  };
}

/**
 * Appends a `resolution` frame clearing active falsification streaks for `file` (or `coreKey`).
 */
export function recordSharedResolution(
  workspaceRoot: string,
  input: {
    readonly file: string;
    readonly coreKey?: string | null;
    readonly source: KytinLiveEventSource;
    readonly agent?: string | null;
    readonly summary?: string;
    readonly timestamp?: string;
  },
  rotation?: SharedRingRotationOptions,
): SharedResolutionFrame | null {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return null;
  }
  const resolvedRoot = path.resolve(workspaceRoot);
  const relFile = input.file === '*' ? '*' : cleanRelFile(input.file);
  const priorStreaks = computeActiveStreaksFromFrames(readSharedBeliefFrames(resolvedRoot, 300));
  const hasMatchingStreak =
    relFile === '*'
      ? priorStreaks.size > 0
      : input.coreKey
        ? priorStreaks.has(input.coreKey)
        : Array.from(priorStreaks.values()).some((s) => s.file === relFile);

  if (!hasMatchingStreak) {
    return null;
  }

  const frame: SharedResolutionFrame = {
    kind: 'resolution',
    file: relFile,
    ...(input.coreKey ? { coreKey: cleanText(input.coreKey, 220) } : {}),
    source: input.source,
    ...(input.agent ? { agent: cleanText(input.agent, 48) } : {}),
    summary: cleanText(input.summary ?? `Resolved active belief streak on ${relFile}`, 320),
    timestamp: input.timestamp ?? new Date().toISOString(),
  };

  appendJsonlWithAtomicRotation(
    resolveSharedBeliefsFilePath(resolvedRoot),
    resolvedRoot,
    frame,
    rotation,
  );
  return frame;
}

/**
 * Developer action (`kytin bdi clear-pivot` / Sidebar `Clear Pivot`) clearing active
 * falsification streaks for a specific `file` or `--all` across the workspace.
 */
export function clearSharedBeliefPivots(
  workspaceRoot: string,
  options: {
    readonly file?: string | null;
    readonly all?: boolean;
    readonly source?: KytinLiveEventSource;
  } = {},
): { readonly clearedCount: number; readonly target: string } {
  const resolvedRoot = path.resolve(workspaceRoot);
  const prior = computeActiveStreaksFromFrames(readSharedBeliefFrames(resolvedRoot, 300));
  if (prior.size === 0) {
    return { clearedCount: 0, target: options.all ? '*' : cleanRelFile(options.file ?? '*') };
  }

  const clearAll = options.all === true || !options.file;
  const targetFile = clearAll ? '*' : cleanRelFile(options.file!);
  const clearedCount = clearAll
    ? prior.size
    : Array.from(prior.values()).filter((s) => s.file === targetFile).length;

  if (clearedCount > 0) {
    const frame: SharedResolutionFrame = {
      kind: 'resolution',
      file: targetFile,
      source: options.source ?? 'cli',
      summary: clearAll
        ? `Developer cleared all ${clearedCount} active COURAGE_PIVOT / falsification streak(s)`
        : `Developer cleared ${clearedCount} active streak(s) on ${targetFile}`,
      timestamp: new Date().toISOString(),
    };
    appendJsonlWithAtomicRotation(resolveSharedBeliefsFilePath(resolvedRoot), resolvedRoot, frame);
  }

  return { clearedCount, target: targetFile };
}

/**
 * Computes a complete read-only cognitive status snapshot over `.kytin/runtime/shared-beliefs.jsonl`
 * and `.kytin/runtime/ptsd-anchors.jsonl`.
 */
export function getSharedBeliefStatus(
  workspaceRoot: string,
  options: ReadActiveRepoPtsdAnchorsOptions = {},
): SharedBeliefStatusSnapshot {
  const resolvedRoot = path.resolve(workspaceRoot);
  const frames = readSharedBeliefFrames(resolvedRoot, 300);
  const activeStreaks = Array.from(computeActiveStreaksFromFrames(frames).values()).sort((a, b) =>
    b.streakCount !== a.streakCount
      ? b.streakCount - a.streakCount
      : Date.parse(b.lastTimestamp) - Date.parse(a.lastTimestamp),
  );
  const ptsdAnchors = readActiveRepoPtsdAnchors(resolvedRoot, options);

  const maxStreakCount = activeStreaks.reduce((acc, s) => Math.max(acc, s.streakCount), 0);
  const pivotActive = maxStreakCount >= 2;
  const hardImpasseActive = maxStreakCount >= 3;

  let recommendedPolicy: PolicyAction = 'EPISTEMIC_PROBE';
  let steeringDirective =
    'Workspace belief ledger is clear. Probe target files and check .kytin/invariants.resin before proposing edits.';

  if (hardImpasseActive) {
    const top = activeStreaks[0]!;
    recommendedPolicy = 'COURAGE_PIVOT';
    steeringDirective = `HARD COURAGE_PIVOT IMPASSE (${top.streakCount}x consecutive block on [${top.invariantId}] in ${top.file}:${top.line}): Stop retrying incremental edits on ${top.file}. Re-architect to satisfy "${top.rule}" or ask the developer.`;
  } else if (pivotActive) {
    const top = activeStreaks[0]!;
    recommendedPolicy = 'COURAGE_PIVOT';
    steeringDirective = `COURAGE_PIVOT (${top.streakCount}x repeat on [${top.invariantId}] in ${top.file}:${top.line}): Inspect .kytin/invariants.resin and change implementation strategy before editing ${top.file} again.`;
  } else if (activeStreaks.length > 0) {
    const top = activeStreaks[0]!;
    recommendedPolicy = 'SYMBOLIC_REVISE';
    steeringDirective = `Active falsification on [${top.invariantId}] in ${top.file}:${top.line} ("${top.rule}"). Revise candidate patch to eliminate the rule violation.`;
  }

  return {
    workspaceRoot: resolvedRoot,
    activeStreaks,
    ptsdAnchors,
    maxStreakCount,
    pivotActive,
    hardImpasseActive,
    recommendedPolicy,
    steeringDirective,
  };
}
