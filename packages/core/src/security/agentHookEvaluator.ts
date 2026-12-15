/**
 * Multi-Agent `PreToolUse` Hook Evaluator & Self-Tampering Governance Lock
 * (`security/agentHookEvaluator.ts`).
 *
 * Intercepts native file writes, edits, and shell commands BEFORE disk across:
 *   1. Google Antigravity (`.agents/hooks.json` — `write_file`, `write_to_file`,
 *      `edit_file`, `replace_file_content`, `multi_replace_file_content`, `run_command`)
 *   2. Claude Code (`.claude/settings.json` & `.claude/settings.local.json` —
 *      `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash`)
 *   3. Cursor (`.cursor/hooks.json` with `failClosed: true` — `preToolUse`,
 *      `beforeShellExecution`)
 *
 * Guarantees:
 *   - Hard-blocks self-tampering against `.kytin/invariants.resin`, `.kytin/receipts/**`,
 *     `.git/hooks/**`, and agent hook configs (`.agents/hooks.json`, `.claude/settings*.json`,
 *     `.cursor/hooks.json`).
 *   - Simulates exact post-edit file buffers purely in memory (zero disk mutation).
 *   - Evaluates active `.kytin/invariants.resin` predicates + `ShellGuard` tiers.
 *   - Streams secret-scrubbed live frames to `.kytin/runtime/live-events.jsonl`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  normalizePosixPath,
  resolveWorkspacePath,
  toWorkspaceRelativePath,
  WorkspaceConfinementError,
} from '../common/fs.js';
import { appendKytinLiveEvent } from '../common/liveEventBus.js';
import {
  buildCouragePivotDirective,
  computeResinRuleFingerprint,
  recordSharedFalsification,
  recordSharedResolution,
} from '../common/sharedBeliefBus.js';
import {
  evaluateResinPredicates,
  parseResinFile,
  type ResinPredicateViolation,
} from '../workspace/resinInvariants.js';
import { classifyShellCommand, ShellWriteGateBypassError } from './shellGuard.js';

export type HookAgentFlavor = 'antigravity' | 'claude' | 'cursor';

export type NormalizedHookDecision = 'allow' | 'deny' | 'ask' | 'force_ask';

export interface AgentHookEvaluationResult {
  readonly agent: HookAgentFlavor;
  readonly decision: NormalizedHookDecision;
  readonly reason?: string;
  readonly stdoutJson: Record<string, unknown>;
  readonly exitCode: 0;
  readonly violation?: ResinPredicateViolation | null;
  readonly governanceBlocked?: boolean;
  readonly streakCount?: number;
  readonly pivotTriggered?: boolean;
  readonly hardImpasse?: boolean;
}

export interface EvaluateAgentHookOptions {
  readonly agent?: HookAgentFlavor | 'auto';
  readonly workspaceRoot?: string;
  readonly emitLiveEvents?: boolean;
  readonly recordSharedBeliefs?: boolean;
}

const PROTECTED_GOVERNANCE_EXACT_PATHS = new Set([
  '.kytin/invariants.resin',
  '.kytin/runtime/shared-beliefs.jsonl',
  '.kytin/runtime/ptsd-anchors.jsonl',
  '.kytin/runtime/live-events.jsonl',
  '.agents/hooks.json',
  '.agent/hooks.json',
  '_agents/hooks.json',
  '_agent/hooks.json',
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.cursor/hooks.json',
]);

const PROTECTED_GOVERNANCE_PREFIXES = [
  '.kytin/receipts/',
  '.kytin/runtime/',
  '.git/',
] as const;

const PROTECTED_SHELL_GOVERNANCE_PATTERNS: readonly RegExp[] = [
  /(?:^|[\s"'`=/])\.kytin\/invariants\.resin\b/,
  /(?:^|[\s"'`=/])\.kytin\/[^/\s"'`]*\.resin\b/,
  /(?:^|[\s"'`=/])\.kytin\/receipts(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.kytin\/runtime(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.kytin(?=\s|$|["'`])/,
  /(?:^|[\s"'`=/])\.git\/hooks(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.git\/info\/exclude\b/,
  /(?:^|[\s"'`=/])\.agents?\/hooks\.json\b/,
  /(?:^|[\s"'`=/])_agents?\/hooks\.json\b/,
  /(?:^|[\s"'`=/])\.claude\/settings(?:\.local)?\.json\b/,
  /(?:^|[\s"'`=/])\.cursor\/hooks\.json\b/,
];

/**
 * Returns `true` when `relPath` targets a protected governance, runtime belief ledger,
 * or cryptographic audit artifact that coding agents must never modify or delete autonomously.
 */
export function isProtectedGovernancePath(relPath: string): boolean {
  const clean = normalizePosixPath(relPath).replace(/^\/+/, '').replace(/\/+$/, '');
  if (!clean) {
    return false;
  }
  if (PROTECTED_GOVERNANCE_EXACT_PATHS.has(clean)) {
    return true;
  }
  if (
    clean === '.kytin' ||
    clean === '.kytin/receipts' ||
    clean === '.kytin/runtime' ||
    clean === '.git'
  ) {
    return true;
  }
  if (clean.startsWith('.kytin/') && clean.endsWith('.resin')) {
    return true;
  }
  for (const prefix of PROTECTED_GOVERNANCE_PREFIXES) {
    if (clean.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

function detectShellGovernanceTampering(commandLine: string): string | null {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    return null;
  }
  // Hard-block any agent attempt to clear its own COURAGE_PIVOT streak regardless of wrapper
  if (/\bbdi\s+clear-pivot\b/i.test(trimmed)) {
    return 'bdi clear-pivot';
  }
  // Allow read-only `kytin verify-ledger` / `kytin rules check` / `kytin doctor` / `kytin bdi status`
  if (
    !/[>|;&`$()]/.test(trimmed) &&
    /^(?:npx\s+(?:--yes\s+)?(?:@kytin\/cli|kytin)\s+|node\s+\S*kytin(?:-cli\.mjs|\/dist\/bin\.js)\s+|kytin\s+)(?:verify-ledger|rules\s+check|doctor|bdi\s+status)\b/.test(
      trimmed,
    )
  ) {
    return null;
  }
  for (const re of PROTECTED_SHELL_GOVERNANCE_PATTERNS) {
    const m = re.exec(trimmed);
    if (m) {
      // Allow pure `cat` / `git diff` / `git status` read-only inspection ONLY if tier1_autonomous AND no redirect
      const isReadOnlyInspect =
        /^(?:cat|head|tail|git\s+(?:diff|status|log|show))\b/.test(trimmed) &&
        !/[>|;&`$()]/.test(trimmed);
      if (!isReadOnlyInspect) {
        return m[0].trim();
      }
    }
  }
  return null;
}

export function detectHookAgentFlavor(
  payload: Readonly<Record<string, unknown>>,
  explicit?: HookAgentFlavor | 'auto',
): HookAgentFlavor {
  if (explicit && explicit !== 'auto') {
    return explicit;
  }
  if (
    payload['toolCall'] &&
    typeof payload['toolCall'] === 'object' &&
    !Array.isArray(payload['toolCall'])
  ) {
    return 'antigravity';
  }
  const hookEvent = String(payload['hook_event_name'] ?? payload['hookEventName'] ?? '');
  if (hookEvent === 'beforeShellExecution' || hookEvent === 'afterFileEdit' || hookEvent === 'preToolUse') {
    return 'cursor';
  }
  if (typeof payload['tool_name'] === 'string' && payload['tool_input'] !== undefined) {
    return 'claude';
  }
  if (typeof payload['hookEventName'] === 'string') {
    return 'antigravity';
  }
  return 'claude';
}

interface AgentStdoutFormattingExtras {
  readonly additionalContext?: string;
  readonly userMessage?: string;
  readonly agentMessage?: string;
}

function formatAgentStdoutJson(
  agent: HookAgentFlavor,
  decision: NormalizedHookDecision,
  reason?: string,
  extras?: AgentStdoutFormattingExtras,
): Record<string, unknown> {
  if (agent === 'antigravity') {
    return {
      decision,
      ...(reason ? { reason } : {}),
    };
  }

  if (agent === 'cursor') {
    const cursorPerm = decision === 'force_ask' || decision === 'ask' ? 'ask' : decision;
    return {
      permission: cursorPerm,
      ...(reason
        ? {
            user_message: extras?.userMessage ?? reason,
            agent_message: extras?.agentMessage ?? reason,
          }
        : {}),
    };
  }

  // Claude Code PreToolUse `hookSpecificOutput` contract
  const claudeDecision = decision === 'force_ask' || decision === 'ask' ? 'ask' : decision;
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: claudeDecision,
      ...(reason ? { permissionDecisionReason: reason } : {}),
      ...(extras?.additionalContext ? { additionalContext: extras.additionalContext } : {}),
    },
  };
}

function replaceAllOccurrences(haystack: string, target: string, replacement: string): string {
  if (!target) {
    return haystack;
  }
  return haystack.split(target).join(replacement);
}

function replaceFirstOccurrence(haystack: string, target: string, replacement: string): string {
  if (!target) {
    return haystack;
  }
  const idx = haystack.indexOf(target);
  if (idx === -1) {
    return haystack;
  }
  return `${haystack.slice(0, idx)}${replacement}${haystack.slice(idx + target.length)}`;
}

interface ExtractedToolAction {
  readonly kind: 'file_edit' | 'shell' | 'passthrough';
  readonly toolName: string;
  readonly targetPath?: string;
  readonly simulateContent?: (baselineContent: string, existed: boolean) => string;
  readonly commandLine?: string;
}

function extractNormalizedToolAction(
  agent: HookAgentFlavor,
  payload: Readonly<Record<string, unknown>>,
): ExtractedToolAction {
  if (agent === 'antigravity') {
    const toolCall =
      payload['toolCall'] && typeof payload['toolCall'] === 'object'
        ? (payload['toolCall'] as Record<string, unknown>)
        : {};
    const toolName = String(toolCall['name'] ?? '');
    const args =
      toolCall['args'] && typeof toolCall['args'] === 'object'
        ? (toolCall['args'] as Record<string, unknown>)
        : {};

    if (toolName === 'run_command') {
      return {
        kind: 'shell',
        toolName,
        commandLine: String(args['CommandLine'] ?? args['command'] ?? ''),
      };
    }

    if (toolName === 'write_file' || toolName === 'write_to_file') {
      const targetPath = String(
        args['Path'] ?? args['TargetFile'] ?? args['file_path'] ?? args['path'] ?? '',
      );
      const nextContent = String(
        args['Content'] ?? args['CodeContent'] ?? args['content'] ?? '',
      );
      const isAppend = args['Append'] === true;
      return {
        kind: 'file_edit',
        toolName,
        targetPath,
        simulateContent: (baseline, existed) =>
          isAppend && existed ? `${baseline}${nextContent}` : nextContent,
      };
    }

    if (toolName === 'edit_file') {
      const targetPath = String(
        args['Path'] ?? args['TargetFile'] ?? args['file_path'] ?? args['path'] ?? '',
      );
      return {
        kind: 'file_edit',
        toolName,
        targetPath,
        simulateContent: (baseline) => {
          let buf = baseline;
          if (Array.isArray(args['Edits'])) {
            for (const edit of args['Edits']) {
              if (edit && typeof edit === 'object') {
                const rec = edit as Record<string, unknown>;
                const t = typeof rec['Target'] === 'string' ? rec['Target'] : '';
                const r = typeof rec['Replacement'] === 'string' ? rec['Replacement'] : '';
                if (t) {
                  buf = replaceAllOccurrences(buf, t, r);
                }
              }
            }
            return buf;
          }
          const target = typeof args['Target'] === 'string' ? args['Target'] : '';
          const replacement = typeof args['Replacement'] === 'string' ? args['Replacement'] : '';
          return target ? replaceAllOccurrences(buf, target, replacement) : buf;
        },
      };
    }

    if (toolName === 'replace_file_content' || toolName === 'multi_replace_file_content') {
      const targetPath = String(
        args['TargetFile'] ?? args['Path'] ?? args['file_path'] ?? args['path'] ?? '',
      );
      return {
        kind: 'file_edit',
        toolName,
        targetPath,
        simulateContent: (baseline) => {
          let buf = baseline;
          if (Array.isArray(args['ReplacementChunks'])) {
            for (const chunk of args['ReplacementChunks']) {
              if (chunk && typeof chunk === 'object') {
                const rec = chunk as Record<string, unknown>;
                const t =
                  typeof rec['TargetContent'] === 'string' ? rec['TargetContent'] : '';
                const r =
                  typeof rec['ReplacementContent'] === 'string'
                    ? rec['ReplacementContent']
                    : '';
                const allowMultiple = rec['AllowMultiple'] === true;
                if (t) {
                  buf = allowMultiple
                    ? replaceAllOccurrences(buf, t, r)
                    : replaceFirstOccurrence(buf, t, r);
                }
              }
            }
            return buf;
          }
          const t = typeof args['TargetContent'] === 'string' ? args['TargetContent'] : '';
          const r =
            typeof args['ReplacementContent'] === 'string' ? args['ReplacementContent'] : '';
          const allowMultiple = args['AllowMultiple'] === true;
          return t
            ? allowMultiple
              ? replaceAllOccurrences(buf, t, r)
              : replaceFirstOccurrence(buf, t, r)
            : buf;
        },
      };
    }

    return { kind: 'passthrough', toolName };
  }

  if (agent === 'cursor' && payload['hook_event_name'] === 'beforeShellExecution') {
    return {
      kind: 'shell',
      toolName: 'beforeShellExecution',
      commandLine: String(payload['command'] ?? ''),
    };
  }

  // Claude Code & Cursor `preToolUse` (`tool_name` + `tool_input`)
  const toolName = String(payload['tool_name'] ?? payload['toolName'] ?? '');
  const input =
    payload['tool_input'] && typeof payload['tool_input'] === 'object'
      ? (payload['tool_input'] as Record<string, unknown>)
      : payload;

  const lowerTool = toolName.toLowerCase();

  if (lowerTool === 'bash' || lowerTool === 'shell' || lowerTool === 'run_terminal_cmd') {
    return {
      kind: 'shell',
      toolName,
      commandLine: String(input['command'] ?? input['CommandLine'] ?? ''),
    };
  }

  if (lowerTool === 'write' || lowerTool === 'write_file' || lowerTool === 'create_file') {
    const targetPath = String(
      input['file_path'] ?? input['path'] ?? input['TargetFile'] ?? input['Path'] ?? '',
    );
    const content = String(input['content'] ?? input['Content'] ?? '');
    return {
      kind: 'file_edit',
      toolName,
      targetPath,
      simulateContent: () => content,
    };
  }

  if (lowerTool === 'edit' || lowerTool === 'edit_file' || lowerTool === 'str_replace_editor') {
    const targetPath = String(
      input['file_path'] ?? input['path'] ?? input['Path'] ?? '',
    );
    const oldStr = typeof input['old_string'] === 'string' ? input['old_string'] : '';
    const newStr = typeof input['new_string'] === 'string' ? input['new_string'] : '';
    const replaceAll = input['replace_all'] === true;
    return {
      kind: 'file_edit',
      toolName,
      targetPath,
      simulateContent: (baseline) =>
        oldStr
          ? replaceAll
            ? replaceAllOccurrences(baseline, oldStr, newStr)
            : replaceFirstOccurrence(baseline, oldStr, newStr)
          : typeof input['content'] === 'string'
            ? input['content']
            : baseline,
    };
  }

  if (lowerTool === 'multiedit') {
    const targetPath = String(input['file_path'] ?? input['path'] ?? '');
    const edits = Array.isArray(input['edits']) ? input['edits'] : [];
    return {
      kind: 'file_edit',
      toolName,
      targetPath,
      simulateContent: (baseline) => {
        let buf = baseline;
        for (const item of edits) {
          if (item && typeof item === 'object') {
            const rec = item as Record<string, unknown>;
            const o = typeof rec['old_string'] === 'string' ? rec['old_string'] : '';
            const n = typeof rec['new_string'] === 'string' ? rec['new_string'] : '';
            const all = rec['replace_all'] === true;
            if (o) {
              buf = all ? replaceAllOccurrences(buf, o, n) : replaceFirstOccurrence(buf, o, n);
            }
          }
        }
        return buf;
      },
    };
  }

  if (lowerTool === 'notebookedit') {
    const targetPath = String(input['notebook_path'] ?? input['file_path'] ?? '');
    const newSource = String(input['new_source'] ?? '');
    return {
      kind: 'file_edit',
      toolName,
      targetPath,
      simulateContent: () => newSource,
    };
  }

  return { kind: 'passthrough', toolName };
}

function resolvePayloadWorkspaceRoot(
  payload: Readonly<Record<string, unknown>>,
  explicitWorkspaceRoot?: string,
): string {
  if (explicitWorkspaceRoot && explicitWorkspaceRoot.trim()) {
    return path.resolve(explicitWorkspaceRoot);
  }
  if (Array.isArray(payload['workspacePaths']) && typeof payload['workspacePaths'][0] === 'string') {
    return path.resolve(payload['workspacePaths'][0]);
  }
  if (
    Array.isArray(payload['workspace_roots']) &&
    typeof payload['workspace_roots'][0] === 'string'
  ) {
    return path.resolve(payload['workspace_roots'][0]);
  }
  if (typeof payload['cwd'] === 'string' && payload['cwd'].trim()) {
    return path.resolve(payload['cwd']);
  }
  return process.cwd();
}

/**
 * Evaluates a `PreToolUse` hook payload synchronously in `<15ms` and returns the
 * agent-specific stdout JSON decision (`allow`, `deny`, `ask`, or `force_ask`).
 */
export function evaluateAgentPreToolUse(
  rawPayload: unknown,
  options: EvaluateAgentHookOptions = {},
): AgentHookEvaluationResult {
  const payload: Record<string, unknown> =
    rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)
      ? (rawPayload as Record<string, unknown>)
      : {};
  const agent = detectHookAgentFlavor(payload, options.agent);
  const workspaceRoot = resolvePayloadWorkspaceRoot(payload, options.workspaceRoot);
  const emitEvents = options.emitLiveEvents !== false;
  const trackSharedBeliefs = options.recordSharedBeliefs ?? emitEvents;

  const makeResult = (
    decision: NormalizedHookDecision,
    reason?: string,
    extra?: {
      readonly violation?: ResinPredicateViolation | null;
      readonly governanceBlocked?: boolean;
      readonly streakCount?: number;
      readonly pivotTriggered?: boolean;
      readonly hardImpasse?: boolean;
      readonly stdoutExtras?: AgentStdoutFormattingExtras;
    },
  ): AgentHookEvaluationResult => ({
    agent,
    decision,
    ...(reason ? { reason } : {}),
    stdoutJson: formatAgentStdoutJson(agent, decision, reason, extra?.stdoutExtras),
    exitCode: 0,
    ...(extra?.violation ? { violation: extra.violation } : {}),
    ...(extra?.governanceBlocked ? { governanceBlocked: true } : {}),
    ...(typeof extra?.streakCount === 'number' ? { streakCount: extra.streakCount } : {}),
    ...(typeof extra?.pivotTriggered === 'boolean' ? { pivotTriggered: extra.pivotTriggered } : {}),
    ...(typeof extra?.hardImpasse === 'boolean' ? { hardImpasse: extra.hardImpasse } : {}),
  });

  const action = extractNormalizedToolAction(agent, payload);
  if (action.kind === 'passthrough') {
    return makeResult('allow');
  }

  // -------------------------------------------------------------------------
  // A. Shell Command Interception (`run_command`, `Bash`, `beforeShellExecution`)
  // -------------------------------------------------------------------------
  if (action.kind === 'shell') {
    const cmd = (action.commandLine ?? '').trim();
    if (!cmd) {
      return makeResult('allow');
    }

    const tamperedTarget = detectShellGovernanceTampering(cmd);
    if (tamperedTarget) {
      const reason = `Kytin Self-Tampering Lock blocked shell command targeting protected governance path "${tamperedTarget}". Governance rules, receipts, and hook configurations can only be modified directly by a human.`;
      if (emitEvents) {
        appendKytinLiveEvent(workspaceRoot, {
          source: 'hook',
          agent,
          engineState: 'blocked',
          failingJaw: 3,
          summary: `Self-Tampering Lock blocked shell mutation of ${tamperedTarget}`,
          violation: {
            invariantId: 'kytin_governance_lock',
            file: tamperedTarget,
            line: 1,
            rule: reason,
            predicateKind: 'governance_lock',
          },
        });
      }
      return makeResult('deny', reason, { governanceBlocked: true });
    }

    try {
      const classified = classifyShellCommand(cmd, workspaceRoot);
      if (classified.tier === 'tier1_autonomous') {
        return makeResult('allow');
      }
      const askDecision: NormalizedHookDecision =
        agent === 'antigravity' ? 'force_ask' : 'ask';
      const askReason = `Kytin Tier-2 Shell Guard: ${classified.riskSummary}`;
      if (emitEvents) {
        appendKytinLiveEvent(workspaceRoot, {
          source: 'hook',
          agent,
          engineState: 'awaiting_approval',
          summary: askReason,
        });
      }
      return makeResult(askDecision, askReason);
    } catch (err) {
      const msg =
        err instanceof ShellWriteGateBypassError
          ? `Kytin Tier-3 Shell Guard blocked command [${err.code}]: ${err.message}`
          : `Kytin Shell Guard blocked command: ${err instanceof Error ? err.message : String(err)}`;
      if (emitEvents) {
        appendKytinLiveEvent(workspaceRoot, {
          source: 'hook',
          agent,
          engineState: 'blocked',
          failingJaw: 3,
          summary: msg,
        });
      }
      return makeResult('deny', msg);
    }
  }

  // -------------------------------------------------------------------------
  // B. Native File Write / Edit Interception
  // -------------------------------------------------------------------------
  const rawTarget = (action.targetPath ?? '').trim();
  if (!rawTarget) {
    return makeResult('allow');
  }

  let absTarget: string;
  let relTarget: string;
  try {
    absTarget = resolveWorkspacePath(rawTarget, workspaceRoot, `hook:${action.toolName}`);
    relTarget = toWorkspaceRelativePath(absTarget, normalizePosixPath(workspaceRoot));
  } catch (err) {
    const msg =
      err instanceof WorkspaceConfinementError
        ? `Kytin Workspace Confinement Lock blocked "${rawTarget}": ${err.message}`
        : `Kytin blocked unsafe file target "${rawTarget}": ${err instanceof Error ? err.message : String(err)}`;
    if (emitEvents) {
      appendKytinLiveEvent(workspaceRoot, {
        source: 'hook',
        agent,
        engineState: 'blocked',
        failingJaw: 3,
        summary: msg,
      });
    }
    return makeResult('deny', msg, { governanceBlocked: true });
  }

  // 1. Self-Tampering Governance-Path Lock
  if (isProtectedGovernancePath(relTarget)) {
    const reason = `Kytin Self-Tampering Lock blocked agent modification of protected governance path "${relTarget}". Only a human developer may edit .kytin/invariants.resin, signed receipts, or hook configurations.`;
    if (emitEvents) {
      appendKytinLiveEvent(workspaceRoot, {
        source: 'hook',
        agent,
        engineState: 'blocked',
        failingJaw: 3,
        summary: `Self-Tampering Lock blocked edit to ${relTarget}`,
        violation: {
          invariantId: 'kytin_governance_lock',
          file: relTarget,
          line: 1,
          rule: reason,
          predicateKind: 'governance_lock',
        },
      });
    }
    return makeResult('deny', reason, { governanceBlocked: true });
  }

  // 2. Simulate exact post-edit buffer in memory & run `.kytin/invariants.resin`
  const resinPath = path.join(workspaceRoot, '.kytin', 'invariants.resin');
  if (!fs.existsSync(resinPath)) {
    return makeResult('allow');
  }

  if (emitEvents) {
    appendKytinLiveEvent(workspaceRoot, {
      source: 'hook',
      agent,
      engineState: 'verifying_rules',
      summary: `Checking .resin invariants on ${relTarget}...`,
    });
  }

  const resinSource = fs.readFileSync(resinPath, 'utf8');
  const parsedResin = parseResinFile(resinSource);
  const parseErrors = parsedResin.diagnostics.filter((d) => d.severity === 'error');
  if (parseErrors.length > 0) {
    const firstDiag = parseErrors[0]!;
    const reason = `Kytin WriteGate fail-closed: .kytin/invariants.resin has syntax error [${firstDiag.code}] at line ${firstDiag.startLineNumber}:${firstDiag.startColumn} (${firstDiag.message}).`;
    if (emitEvents) {
      appendKytinLiveEvent(workspaceRoot, {
        source: 'hook',
        agent,
        engineState: 'blocked',
        failingJaw: 1,
        summary: reason,
      });
    }
    return makeResult('deny', reason);
  }

  const hardBlocks = parsedResin.blocks.filter((b) => !b.deprecated && b.severity === 'hard');
  if (hardBlocks.length === 0) {
    return makeResult('allow');
  }

  const existed = fs.existsSync(absTarget) && fs.statSync(absTarget).isFile();
  const baseline = existed ? fs.readFileSync(absTarget, 'utf8') : '';
  const simulatedContent = action.simulateContent
    ? action.simulateContent(baseline, existed)
    : baseline;

  const violations = evaluateResinPredicates(
    hardBlocks,
    [{ path: relTarget, content: simulatedContent }],
    { workspaceRoot },
  );

  if (violations.length > 0) {
    const v = violations[0]!;
    const matchedBlock = hardBlocks.find((b) => b.id === v.invariantId);
    let streakCount = 1;
    let pivotTriggered = false;
    let hardImpasse = false;
    let reason = buildCouragePivotDirective({
      streakCount: 1,
      invariantId: v.invariantId,
      file: v.filePath,
      line: v.line,
      predicateKind: v.predicateKind,
      rule: v.rule,
      matchedText: v.matchedText,
    });

    // Fail-closed bus isolation: even if shared-beliefs.jsonl is corrupted or mid-rotation,
    // degrade gracefully to streak = 1 and still return a valid JSON deny (exit 0).
    if (trackSharedBeliefs) {
      try {
        const ruleFp = matchedBlock ? computeResinRuleFingerprint(matchedBlock) : undefined;
        const recorded = recordSharedFalsification(workspaceRoot, {
          source: 'hook',
          agent,
          invariantId: v.invariantId,
          file: v.filePath,
          line: v.line,
          predicateKind: v.predicateKind,
          rule: v.rule,
          matchedText: v.matchedText,
          ...(ruleFp ? { ruleFingerprint: ruleFp } : {}),
        });
        streakCount = recorded.streakCount;
        pivotTriggered = recorded.pivotTriggered;
        hardImpasse = recorded.hardImpasse;
        reason = recorded.directive;
      } catch {
        streakCount = 1;
        pivotTriggered = false;
        hardImpasse = false;
      }
    }

    if (emitEvents) {
      try {
        appendKytinLiveEvent(workspaceRoot, {
          source: 'hook',
          eventKind: pivotTriggered ? 'courage_pivot' : 'violation',
          agent,
          engineState: 'blocked',
          failingJaw: 1,
          summary: hardImpasse
            ? `COURAGE PIVOT IMPASSE (${streakCount}x) [${v.invariantId}] at ${v.filePath}:${v.line}`
            : pivotTriggered
              ? `COURAGE PIVOT (${streakCount}x) [${v.invariantId}] at ${v.filePath}:${v.line}`
              : `Blocked [${v.invariantId}] at ${v.filePath}:${v.line}`,
          violation: {
            invariantId: v.invariantId,
            file: v.filePath,
            line: v.line,
            rule: v.rule,
            predicateKind: v.predicateKind,
            matchedText: v.matchedText,
            streakCount,
            pivotTriggered,
          },
        });
      } catch {
        // Never allow live event telemetry failure to disrupt fail-closed JSON deny
      }
    }

    const conciseCursorUserMsg = pivotTriggered
      ? `Kytin COURAGE_PIVOT (${streakCount}x): Blocked [${v.invariantId}] at ${v.filePath}:${v.line}`
      : `Kytin WriteGate: Blocked [${v.invariantId}] at ${v.filePath}:${v.line}`;

    return makeResult('deny', reason, {
      violation: v,
      streakCount,
      pivotTriggered,
      hardImpasse,
      stdoutExtras: {
        ...(pivotTriggered ? { additionalContext: reason } : {}),
        userMessage: conciseCursorUserMsg,
        agentMessage: reason,
      },
    });
  }

  // Deadlock-free recovery: clean edit with 0 .resin violations clears any active streak
  if (trackSharedBeliefs) {
    try {
      recordSharedResolution(workspaceRoot, {
        file: relTarget,
        source: 'hook',
        agent,
        summary: `Clean pre-write edit on ${relTarget} resolved active belief streak`,
      });
    } catch {
      // Ignore resolution ring errors on clean edits
    }
  }

  if (emitEvents) {
    appendKytinLiveEvent(workspaceRoot, {
      source: 'hook',
      eventKind: 'resolution',
      agent,
      engineState: 'certified',
      summary: `Verified pre-write rules on ${relTarget}`,
    });
  }
  return makeResult('allow');
}
