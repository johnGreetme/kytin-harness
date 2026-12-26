/**
 * Zero-Crypto Shared Governance Self-Tampering Guard (`security/governanceGuard.ts`).
 *
 * Hard Invariant:
 *   - ZERO `node:crypto`, MCP, ACP, or BDI imports so `agentHookEvaluator.ts` and
 *     `kytin hook-eval` retain sub-65ms cold-start latency.
 *   - Enforced uniformly across `PreToolUse` hooks (`agentHookEvaluator.ts`),
 *     `KytinWriteGateInterceptor` (`writeGateInterceptor.ts`), `ToolRegistry`,
 *     and `KytinMcpServer` (`kytin_certify_patch`, `kytin_apply_certified_manifest`,
 *     `kytin_rules_lock`, `kytin_guarded_shell`).
 *
 * Protected Governance Paths (autonomous write, delete, rename, or shell mutation rejected):
 *   - `.kytin/invariants.resin` (and any `.kytin/*.resin`)
 *   - `.kytin/checkpoints/**`
 *   - `.kytin/receipts/**`
 *   - `.kytin/runtime/**`
 *   - `.agents/hooks.json` (plus `.agent/hooks.json`, `_agents/hooks.json`, `_agent/hooks.json`)
 *   - `.claude/settings.json` and `.claude/settings.local.json`
 *   - `.cursor/hooks.json`
 *   - `.git/**` (including `.git/hooks/**`, `.git/info/exclude`, `.git/config`)
 */

import {
  normalizePosixPath,
  resolveWorkspacePath,
  resolveWorkspacePathWithFs,
  toWorkspaceRelativePath,
  type IKytinFs,
} from '../common/fs.js';

export class GovernanceSelfTamperingError extends Error {
  public readonly code = 'GOVERNANCE_PATH_LOCKED' as const;
  public readonly targetPath: string;

  public constructor(targetPath: string, message?: string) {
    super(
      message ??
        `Kytin Self-Tampering Lock blocked modification of protected governance path "${targetPath}". Governance rules, checkpoints, receipts, runtime ledgers, hook configurations, and .git internals can only be modified directly by a human.`,
    );
    this.name = 'GovernanceSelfTamperingError';
    this.targetPath = targetPath;
  }
}

const PROTECTED_GOVERNANCE_EXACT_PATHS = new Set([
  '.kytin',
  '.kytin/invariants.resin',
  '.kytin/checkpoints',
  '.kytin/receipts',
  '.kytin/runtime',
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
  '.git',
]);

const PROTECTED_GOVERNANCE_PREFIXES = [
  '.kytin/checkpoints/',
  '.kytin/receipts/',
  '.kytin/runtime/',
  '.git/',
] as const;

const PROTECTED_SHELL_GOVERNANCE_PATTERNS: readonly RegExp[] = [
  /(?:^|[\s"'`=/])\.kytin\/invariants\.resin\b/,
  /(?:^|[\s"'`=/])\.kytin\/[^/\s"'`]*\.resin\b/,
  /(?:^|[\s"'`=/])\.kytin\/checkpoints(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.kytin\/receipts(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.kytin\/runtime(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.kytin(?=\s|$|["'`])/,
  /(?:^|[\s"'`=/])\.git\/hooks(?:\/|\b)/,
  /(?:^|[\s"'`=/])\.git\/info\/exclude\b/,
  /(?:^|[\s"'`=/])\.git\/config\b/,
  /(?:^|[\s"'`=/])\.git(?:\/|(?=\s|$|["'`;|&]))/,
  /(?:^|[\s"'`=/])\.agents?\/hooks\.json\b/,
  /(?:^|[\s"'`=/])_agents?\/hooks\.json\b/,
  /(?:^|[\s"'`=/])\.claude\/settings(?:\.local)?\.json\b/,
  /(?:^|[\s"'`=/])\.cursor\/hooks\.json\b/,
];

/**
 * Returns `true` when `relPath` targets a protected governance, checkpoint, runtime belief ledger,
 * hook configuration, `.git` internal, or cryptographic audit artifact.
 */
export function isProtectedGovernancePath(relPath: string): boolean {
  const clean = normalizePosixPath(relPath).replace(/^\/+/, '').replace(/\/+$/, '');
  if (!clean) {
    return false;
  }
  if (PROTECTED_GOVERNANCE_EXACT_PATHS.has(clean)) {
    return true;
  }
  if (clean.startsWith('.kytin/') && clean.endsWith('.resin')) {
    return true;
  }
  const segments = clean.split('/');
  if (segments.includes('.git')) {
    return true;
  }
  for (const prefix of PROTECTED_GOVERNANCE_PREFIXES) {
    if (clean.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Synchronously resolves `candidatePath` inside `workspaceRoot` (handling `..` traversal and
 * symlinks via `resolveWorkspacePath`) and throws `GovernanceSelfTamperingError` if the resolved
 * relative path targets a protected governance artifact.
 */
export function assertNotProtectedGovernancePath(
  candidatePath: string,
  workspaceRoot: string,
  context = 'governance_guard',
): { readonly absPath: string; readonly relPath: string } {
  const normRoot = normalizePosixPath(workspaceRoot);
  const absPath = resolveWorkspacePath(candidatePath, normRoot, {
    forbidGitInternal: false,
    context,
  });
  const relPath = toWorkspaceRelativePath(absPath, normRoot);
  if (isProtectedGovernancePath(relPath)) {
    throw new GovernanceSelfTamperingError(relPath);
  }
  return { absPath, relPath };
}

/**
 * Async `IKytinFs`-backed counterpart to `assertNotProtectedGovernancePath` (supports both
 * `NodeKytinFs` and `InMemoryKytinFs` inside `KytinWriteGateInterceptor` and `ToolRegistry`).
 */
export async function assertNotProtectedGovernancePathWithFs(
  fsImpl: IKytinFs,
  candidatePath: string,
  workspaceRoot: string,
  context = 'governance_guard',
): Promise<{ readonly absPath: string; readonly relPath: string }> {
  const normRoot = normalizePosixPath(workspaceRoot);
  const absPath = await resolveWorkspacePathWithFs(fsImpl, candidatePath, normRoot, {
    forbidGitInternal: false,
    context,
  });
  const relPath = toWorkspaceRelativePath(absPath, normRoot);
  if (isProtectedGovernancePath(relPath)) {
    throw new GovernanceSelfTamperingError(relPath);
  }
  return { absPath, relPath };
}

/**
 * Detects shell commands attempting to overwrite, delete, truncate, redirect into, or clear
 * protected governance files or `COURAGE_PIVOT` streaks. Returns the matched target token
 * when blocked, or `null` when clean.
 */
export function detectShellGovernanceTampering(commandLine: string): string | null {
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
      // Allow pure `cat` / `head` / `tail` / `git diff|status|log|show` read-only inspection ONLY with no shell operators/redirects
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

export function assertShellNotGovernanceTampering(commandLine: string): void {
  const tampered = detectShellGovernanceTampering(commandLine);
  if (tampered) {
    throw new GovernanceSelfTamperingError(
      tampered,
      `Kytin Self-Tampering Lock blocked shell command targeting protected governance path "${tampered}". Governance rules, checkpoints, receipts, and hook configurations can only be modified directly by a human.`,
    );
  }
}
