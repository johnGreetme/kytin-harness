/**
 * Non-Destructive Multi-Agent `PreToolUse` Hook Installer & Uninstaller
 * (`commands/agentHooks.ts`).
 *
 * Manages pre-write enforcement hooks across:
 *   1. Google Antigravity (`.agents/hooks.json` — `kytin-writegate` entry)
 *   2. Claude Code (`.claude/settings.local.json` for `--scope local`,
 *      `.claude/settings.json` for `--scope project`)
 *   3. Cursor (`.cursor/hooks.json` with `"failClosed": true`)
 *
 * Preserves all existing user hooks and, when `--scope local` is selected inside a
 * Git repository, registers local hook config paths in `.git/info/exclude` so
 * machine-specific paths never pollute team `git status`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ensureKytinGitignoreSync, type HookAgentFlavor } from '@kytin/core';

export type HookInstallScope = 'local' | 'project';

export const ALL_HOOK_AGENTS: readonly HookAgentFlavor[] = [
  'antigravity',
  'claude',
  'cursor',
] as const;

export const ANTIGRAVITY_PRE_TOOL_MATCHER =
  'write_file|write_to_file|edit_file|replace_file_content|multi_replace_file_content|run_command';

export const CLAUDE_PRE_TOOL_MATCHER = 'Write|Edit|MultiEdit|NotebookEdit|Bash';

const KYTIN_HOOK_COMMAND_MARKER = 'hook-eval --agent';

export interface InstallAgentHooksOptions {
  readonly workspaceRoot: string;
  readonly agents: readonly HookAgentFlavor[];
  readonly scope?: HookInstallScope;
  readonly cliScriptPath?: string | null;
  readonly nodeExecPath?: string | null;
}

export interface InstalledAgentHookRecord {
  readonly agent: HookAgentFlavor;
  readonly configPath: string;
  readonly command: string;
  readonly scope: HookInstallScope;
}

export interface UninstallAgentHooksResult {
  readonly removedRecords: ReadonlyArray<{
    readonly agent: HookAgentFlavor;
    readonly configPath: string;
    readonly removed: boolean;
  }>;
}

export function parseHookAgentsFlag(rawFlag: string | undefined): HookAgentFlavor[] {
  if (!rawFlag || !rawFlag.trim()) {
    return [];
  }
  const normalized = rawFlag.trim().toLowerCase();
  if (normalized === 'all' || normalized === 'true') {
    return [...ALL_HOOK_AGENTS];
  }
  const selected = new Set<HookAgentFlavor>();
  for (const part of normalized.split(',')) {
    const item = part.trim();
    if (item === 'antigravity' || item === 'agy') {
      selected.add('antigravity');
    } else if (item === 'claude' || item === 'claude-code') {
      selected.add('claude');
    } else if (item === 'cursor') {
      selected.add('cursor');
    } else if (item === 'all') {
      for (const a of ALL_HOOK_AGENTS) {
        selected.add(a);
      }
    } else if (item) {
      throw new Error(
        `Unknown agent "${item}" in --agents. Expected all | antigravity | claude | cursor.`,
      );
    }
  }
  return Array.from(selected);
}

function shellQuote(arg: string): string {
  if (/^[A-Za-z0-9_./:@=-]+$/.test(arg)) {
    return arg;
  }
  return `"${arg.replace(/(["\\$`])/g, '\\$1')}"`;
}

export function buildHookEvalShellCommand(options: {
  readonly agent: HookAgentFlavor;
  readonly scope: HookInstallScope;
  readonly cliScriptPath?: string | null;
  readonly nodeExecPath?: string | null;
}): string {
  if (options.scope === 'local' && options.cliScriptPath && fs.existsSync(options.cliScriptPath)) {
    const nodeBin = options.nodeExecPath || process.execPath;
    return `${shellQuote(nodeBin)} ${shellQuote(path.resolve(options.cliScriptPath))} hook-eval --agent ${options.agent}`;
  }
  return `kytin hook-eval --agent ${options.agent}`;
}

function readJsonObjectOrDefault(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ...(parsed as Record<string, unknown>) };
    }
  } catch {
    // Replace unreadable malformed JSON cleanly
  }
  return {};
}

function writeJsonAtomic(filePath: string, obj: Record<string, unknown>): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, filePath);
}

function ensureLocalGitExclude(workspaceRoot: string, relFilePaths: readonly string[]): void {
  const gitDir = path.join(workspaceRoot, '.git');
  if (!fs.existsSync(gitDir) || !fs.statSync(gitDir).isDirectory()) {
    return;
  }
  const infoDir = path.join(gitDir, 'info');
  const excludePath = path.join(infoDir, 'exclude');
  try {
    fs.mkdirSync(infoDir, { recursive: true });
    const existing = fs.existsSync(excludePath) ? fs.readFileSync(excludePath, 'utf8') : '';
    const existingLines = new Set(
      existing
        .replace(/\r\n/g, '\n')
        .split('\n')
        .map((l) => l.trim()),
    );
    const toAppend: string[] = [];
    for (const rel of relFilePaths) {
      const cleanRel = rel.replace(/\\/g, '/').replace(/^\/+/, '');
      if (!existingLines.has(cleanRel) && !existingLines.has(`/${cleanRel}`)) {
        toAppend.push(cleanRel);
      }
    }
    if (toAppend.length > 0) {
      const base = existing.replace(/\n+$/, '');
      const next = base
        ? `${base}\n# Kytin Harness local agent hooks\n${toAppend.join('\n')}\n`
        : `# Kytin Harness local agent hooks\n${toAppend.join('\n')}\n`;
      fs.writeFileSync(excludePath, next, 'utf8');
    }
  } catch {
    // Non-fatal if .git/info/exclude cannot be updated
  }
}

function isKytinHookCommandString(cmd: unknown): boolean {
  return typeof cmd === 'string' && cmd.includes(KYTIN_HOOK_COMMAND_MARKER);
}

export function installAgentHooks(
  options: InstallAgentHooksOptions,
): readonly InstalledAgentHookRecord[] {
  const workspaceRoot = path.resolve(options.workspaceRoot);
  const scope: HookInstallScope = options.scope ?? 'local';
  ensureKytinGitignoreSync(workspaceRoot);

  const installed: InstalledAgentHookRecord[] = [];
  const localExcludes: string[] = [];

  for (const agent of options.agents) {
    const command = buildHookEvalShellCommand({
      agent,
      scope,
      cliScriptPath: options.cliScriptPath,
      nodeExecPath: options.nodeExecPath,
    });

    if (agent === 'antigravity') {
      const configPath = path.join(workspaceRoot, '.agents', 'hooks.json');
      const rootObj = readJsonObjectOrDefault(configPath);
      rootObj['kytin-writegate'] = {
        enabled: true,
        PreToolUse: [
          {
            matcher: ANTIGRAVITY_PRE_TOOL_MATCHER,
            hooks: [
              {
                type: 'command',
                command,
                timeout: 15,
              },
            ],
          },
        ],
      };
      writeJsonAtomic(configPath, rootObj);
      if (scope === 'local') {
        localExcludes.push('.agents/hooks.json');
      }
      installed.push({ agent, configPath, command, scope });
      continue;
    }

    if (agent === 'claude') {
      const relFile =
        scope === 'local' ? '.claude/settings.local.json' : '.claude/settings.json';
      const configPath = path.join(workspaceRoot, relFile);
      const rootObj = readJsonObjectOrDefault(configPath);
      const hooksObj =
        rootObj['hooks'] && typeof rootObj['hooks'] === 'object' && !Array.isArray(rootObj['hooks'])
          ? { ...(rootObj['hooks'] as Record<string, unknown>) }
          : {};
      const existingPre = Array.isArray(hooksObj['PreToolUse']) ? hooksObj['PreToolUse'] : [];
      const filteredPre = existingPre.filter((group) => {
        if (!group || typeof group !== 'object') {
          return true;
        }
        const rec = group as Record<string, unknown>;
        const innerHooks = Array.isArray(rec['hooks']) ? rec['hooks'] : [];
        return !innerHooks.some(
          (h) => h && typeof h === 'object' && isKytinHookCommandString((h as Record<string, unknown>)['command']),
        );
      });

      filteredPre.push({
        matcher: CLAUDE_PRE_TOOL_MATCHER,
        hooks: [
          {
            type: 'command',
            command,
            timeout: 15,
          },
        ],
      });

      hooksObj['PreToolUse'] = filteredPre;
      rootObj['hooks'] = hooksObj;
      writeJsonAtomic(configPath, rootObj);
      if (scope === 'local') {
        localExcludes.push(relFile);
      }
      installed.push({ agent, configPath, command, scope });
      continue;
    }

    if (agent === 'cursor') {
      const configPath = path.join(workspaceRoot, '.cursor', 'hooks.json');
      const rootObj = readJsonObjectOrDefault(configPath);
      if (typeof rootObj['version'] !== 'number') {
        rootObj['version'] = 1;
      }
      rootObj['failClosed'] = true;

      const hooksObj =
        rootObj['hooks'] && typeof rootObj['hooks'] === 'object' && !Array.isArray(rootObj['hooks'])
          ? { ...(rootObj['hooks'] as Record<string, unknown>) }
          : {};

      for (const eventKey of ['preToolUse', 'beforeShellExecution'] as const) {
        const existingArr = Array.isArray(hooksObj[eventKey]) ? hooksObj[eventKey] : [];
        const cleanedArr = existingArr.filter(
          (entry) =>
            !(
              entry &&
              typeof entry === 'object' &&
              isKytinHookCommandString((entry as Record<string, unknown>)['command'])
            ),
        );
        cleanedArr.push({
          command,
          failClosed: true,
        });
        hooksObj[eventKey] = cleanedArr;
      }

      rootObj['hooks'] = hooksObj;
      writeJsonAtomic(configPath, rootObj);
      if (scope === 'local') {
        localExcludes.push('.cursor/hooks.json');
      }
      installed.push({ agent, configPath, command, scope });
    }
  }

  if (scope === 'local' && localExcludes.length > 0) {
    ensureLocalGitExclude(workspaceRoot, localExcludes);
  }

  return installed;
}

export function uninstallAgentHooks(options: {
  readonly workspaceRoot: string;
  readonly agents?: readonly HookAgentFlavor[];
}): UninstallAgentHooksResult {
  const workspaceRoot = path.resolve(options.workspaceRoot);
  const targets = options.agents && options.agents.length > 0 ? options.agents : ALL_HOOK_AGENTS;
  const removedRecords: Array<{
    readonly agent: HookAgentFlavor;
    readonly configPath: string;
    readonly removed: boolean;
  }> = [];

  for (const agent of targets) {
    if (agent === 'antigravity') {
      const configPath = path.join(workspaceRoot, '.agents', 'hooks.json');
      if (!fs.existsSync(configPath)) {
        removedRecords.push({ agent, configPath, removed: false });
        continue;
      }
      const rootObj = readJsonObjectOrDefault(configPath);
      const had = Object.prototype.hasOwnProperty.call(rootObj, 'kytin-writegate');
      if (had) {
        delete rootObj['kytin-writegate'];
        if (Object.keys(rootObj).length === 0) {
          fs.unlinkSync(configPath);
        } else {
          writeJsonAtomic(configPath, rootObj);
        }
      }
      removedRecords.push({ agent, configPath, removed: had });
      continue;
    }

    if (agent === 'claude') {
      for (const relFile of ['.claude/settings.local.json', '.claude/settings.json']) {
        const configPath = path.join(workspaceRoot, relFile);
        if (!fs.existsSync(configPath)) {
          continue;
        }
        const rootObj = readJsonObjectOrDefault(configPath);
        const hooksObj =
          rootObj['hooks'] &&
          typeof rootObj['hooks'] === 'object' &&
          !Array.isArray(rootObj['hooks'])
            ? { ...(rootObj['hooks'] as Record<string, unknown>) }
            : null;
        if (!hooksObj || !Array.isArray(hooksObj['PreToolUse'])) {
          removedRecords.push({ agent, configPath, removed: false });
          continue;
        }
        const beforeLen = hooksObj['PreToolUse'].length;
        const nextPre = hooksObj['PreToolUse'].filter((group) => {
          if (!group || typeof group !== 'object') {
            return true;
          }
          const rec = group as Record<string, unknown>;
          const innerHooks = Array.isArray(rec['hooks']) ? rec['hooks'] : [];
          return !innerHooks.some(
            (h) =>
              h &&
              typeof h === 'object' &&
              isKytinHookCommandString((h as Record<string, unknown>)['command']),
          );
        });
        const removed = nextPre.length !== beforeLen;
        if (removed) {
          if (nextPre.length === 0) {
            delete hooksObj['PreToolUse'];
          } else {
            hooksObj['PreToolUse'] = nextPre;
          }
          if (Object.keys(hooksObj).length === 0) {
            delete rootObj['hooks'];
          } else {
            rootObj['hooks'] = hooksObj;
          }
          if (Object.keys(rootObj).length === 0) {
            fs.unlinkSync(configPath);
          } else {
            writeJsonAtomic(configPath, rootObj);
          }
        }
        removedRecords.push({ agent, configPath, removed });
      }
      continue;
    }

    if (agent === 'cursor') {
      const configPath = path.join(workspaceRoot, '.cursor', 'hooks.json');
      if (!fs.existsSync(configPath)) {
        removedRecords.push({ agent, configPath, removed: false });
        continue;
      }
      const rootObj = readJsonObjectOrDefault(configPath);
      const hooksObj =
        rootObj['hooks'] && typeof rootObj['hooks'] === 'object' && !Array.isArray(rootObj['hooks'])
          ? { ...(rootObj['hooks'] as Record<string, unknown>) }
          : null;
      let removed = false;
      if (hooksObj) {
        for (const eventKey of ['preToolUse', 'beforeShellExecution'] as const) {
          if (!Array.isArray(hooksObj[eventKey])) {
            continue;
          }
          const before = hooksObj[eventKey].length;
          const after = hooksObj[eventKey].filter(
            (entry) =>
              !(
                entry &&
                typeof entry === 'object' &&
                isKytinHookCommandString((entry as Record<string, unknown>)['command'])
              ),
          );
          if (after.length !== before) {
            removed = true;
            if (after.length === 0) {
              delete hooksObj[eventKey];
            } else {
              hooksObj[eventKey] = after;
            }
          }
        }
        if (removed) {
          if (Object.keys(hooksObj).length === 0) {
            fs.unlinkSync(configPath);
          } else {
            rootObj['hooks'] = hooksObj;
            writeJsonAtomic(configPath, rootObj);
          }
        }
      }
      removedRecords.push({ agent, configPath, removed });
    }
  }

  return { removedRecords };
}
