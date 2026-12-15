/**
 * Automatic `.kytin/.gitignore` Hygiene (`workspace/kytinGitignore.ts`).
 *
 * Ensures `.kytin/invariants.resin` and signed Ed25519 receipts (`.kytin/receipts/`)
 * stay tracked cleanly in Git while ephemeral local directories (`checkpoints/`,
 * `worktrees/`, `sessions/`, `runtime/`) are ignored automatically.
 *
 * Zero `vs/*` imports and zero browser globals.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  NodeKytinFs,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  type IKytinFs,
} from '../common/fs.js';

export const KYTIN_MANAGED_GITIGNORE_HEADER =
  '# Managed by Kytin Harness — keep invariants.resin & signed receipts in Git, ignore local snapshots';

export const KYTIN_MANAGED_GITIGNORE_ENTRIES = [
  'checkpoints/',
  'worktrees/',
  'sessions/',
  'runtime/',
] as const;

export const KYTIN_DEFAULT_GITIGNORE_CONTENT = `${[
  KYTIN_MANAGED_GITIGNORE_HEADER,
  ...KYTIN_MANAGED_GITIGNORE_ENTRIES,
].join('\n')}\n`;

function mergeKytinGitignoreContent(existingText: string | null): {
  readonly nextText: string;
  readonly changed: boolean;
} {
  if (existingText === null || existingText.trim().length === 0) {
    return {
      nextText: KYTIN_DEFAULT_GITIGNORE_CONTENT,
      changed: existingText !== KYTIN_DEFAULT_GITIGNORE_CONTENT,
    };
  }

  const normalized = existingText.replace(/\r\n/g, '\n');
  const existingLines = normalized
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const existingSet = new Set(existingLines);

  const missing: string[] = [];
  for (const entry of KYTIN_MANAGED_GITIGNORE_ENTRIES) {
    const bare = entry.replace(/\/+$/, '');
    if (!existingSet.has(entry) && !existingSet.has(bare) && !existingSet.has(`/${entry}`)) {
      missing.push(entry);
    }
  }

  if (missing.length === 0) {
    return { nextText: existingText, changed: false };
  }

  const base = normalized.replace(/\n+$/, '');
  const hasHeader = normalized.includes('Managed by Kytin Harness');
  const appended = hasHeader
    ? `${base}\n${missing.join('\n')}\n`
    : `${base}\n\n${KYTIN_MANAGED_GITIGNORE_HEADER}\n${missing.join('\n')}\n`;
  return { nextText: appended, changed: true };
}

/**
 * Idempotently ensures `<workspaceRoot>/.kytin/.gitignore` exists and ignores
 * `checkpoints/`, `worktrees/`, `sessions/`, and `runtime/` via `IKytinFs`.
 */
export async function ensureKytinGitignore(
  workspaceRoot: string,
  fsImpl: IKytinFs = new NodeKytinFs(),
): Promise<void> {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return;
  }
  const normRoot = normalizePosixPath(workspaceRoot);
  const kytinDir = await resolveWorkspacePathWithFs(fsImpl, '.kytin', normRoot, {
    forbidGitInternal: true,
    context: 'kytin_gitignore:dir',
  });
  const gitignorePath = await resolveWorkspacePathWithFs(fsImpl, '.kytin/.gitignore', normRoot, {
    forbidGitInternal: true,
    context: 'kytin_gitignore:file',
  });

  await fsImpl.mkdir(kytinDir, { recursive: true });
  let existing: string | null = null;
  try {
    if (await fsImpl.exists(gitignorePath)) {
      existing = await fsImpl.readFile(gitignorePath);
    }
  } catch {
    existing = null;
  }

  const merged = mergeKytinGitignoreContent(existing);
  if (merged.changed) {
    await fsImpl.writeFile(gitignorePath, merged.nextText);
  }
}

/**
 * Synchronous Node filesystem variant of `ensureKytinGitignore` for fast-path
 * hooks, receipt signing, and concurrent event logging.
 */
export function ensureKytinGitignoreSync(workspaceRoot: string): void {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return;
  }
  const resolvedRoot = path.resolve(workspaceRoot);
  const kytinDir = path.join(resolvedRoot, '.kytin');
  const gitignorePath = path.join(kytinDir, '.gitignore');

  fs.mkdirSync(kytinDir, { recursive: true });
  let existing: string | null = null;
  try {
    if (fs.existsSync(gitignorePath)) {
      existing = fs.readFileSync(gitignorePath, 'utf8');
    }
  } catch {
    existing = null;
  }

  const merged = mergeKytinGitignoreContent(existing);
  if (merged.changed) {
    const tmpPath = `${gitignorePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    fs.writeFileSync(tmpPath, merged.nextText, 'utf8');
    fs.renameSync(tmpPath, gitignorePath);
  }
}
