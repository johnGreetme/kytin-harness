/**
 * Pure, Zero-Dependency Line Diff & Per-Hunk Builder (`common/diffHunks.ts`).
 *
 * Computes structured per-hunk diffs (`FileDiffPreview[]`), unified Git patches, and
 * unified-diff parsing (`parseUnifiedDiffToHunks`) across `create`, `modify`, `rename`, and `delete`.
 */

export type PatchFileOpKind = 'create' | 'modify' | 'rename' | 'delete';

export interface PatchFileOperation {
  readonly op: PatchFileOpKind;
  readonly path: string;
  readonly newPath?: string;
  readonly content?: string;
  readonly previousSha256?: string;
}

export interface PatchManifest {
  readonly version: 1;
  readonly operations: readonly PatchFileOperation[];
}

export type DiffLineKind = 'context' | 'add' | 'del';

export interface DiffLine {
  readonly kind: DiffLineKind;
  readonly oldLineNumber: number | null;
  readonly newLineNumber: number | null;
  readonly text: string;
}

export interface DiffHunk {
  readonly id: string;
  readonly oldStart: number;
  readonly oldLines: number;
  readonly newStart: number;
  readonly newLines: number;
  readonly header: string;
  readonly lines: readonly DiffLine[];
}

export interface FileDiffPreview {
  readonly path: string;
  readonly newPath?: string;
  readonly op: PatchFileOpKind;
  readonly additions: number;
  readonly deletions: number;
  readonly hunks: readonly DiffHunk[];
}

const DEFAULT_CONTEXT_LINES = 3;
const MAX_LCS_MATRIX_CELLS = 1_000_000;

function splitNormalizedLines(text: string | null | undefined): string[] {
  if (text === null || text === undefined || text.length === 0) {
    return [];
  }
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const parts = normalized.split('\n');
  if (parts.length > 0 && parts[parts.length - 1] === '') {
    parts.pop();
  }
  return parts;
}

function computeRawEditScript(oldLines: readonly string[], newLines: readonly string[]): DiffLine[] {
  const m = oldLines.length;
  const n = newLines.length;

  let prefix = 0;
  while (prefix < m && prefix < n && oldLines[prefix] === newLines[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < m - prefix &&
    suffix < n - prefix &&
    oldLines[m - 1 - suffix] === newLines[n - 1 - suffix]
  ) {
    suffix += 1;
  }

  const out: DiffLine[] = [];
  for (let i = 0; i < prefix; i++) {
    out.push({
      kind: 'context',
      oldLineNumber: i + 1,
      newLineNumber: i + 1,
      text: oldLines[i]!,
    });
  }

  const midOld = oldLines.slice(prefix, m - suffix);
  const midNew = newLines.slice(prefix, n - suffix);
  const mm = midOld.length;
  const nn = midNew.length;

  if (mm === 0 && nn > 0) {
    for (let j = 0; j < nn; j++) {
      out.push({
        kind: 'add',
        oldLineNumber: null,
        newLineNumber: prefix + j + 1,
        text: midNew[j]!,
      });
    }
  } else if (nn === 0 && mm > 0) {
    for (let i = 0; i < mm; i++) {
      out.push({
        kind: 'del',
        oldLineNumber: prefix + i + 1,
        newLineNumber: null,
        text: midOld[i]!,
      });
    }
  } else if (mm > 0 && nn > 0) {
    if (mm * nn <= MAX_LCS_MATRIX_CELLS) {
      const cols = nn + 1;
      const dp = new Int32Array((mm + 1) * cols);
      for (let i = mm - 1; i >= 0; i--) {
        const oldLine = midOld[i]!;
        for (let j = nn - 1; j >= 0; j--) {
          if (oldLine === midNew[j]!) {
            dp[i * cols + j] = dp[(i + 1) * cols + (j + 1)]! + 1;
          } else {
            const down = dp[(i + 1) * cols + j]!;
            const right = dp[i * cols + (j + 1)]!;
            dp[i * cols + j] = down >= right ? down : right;
          }
        }
      }

      let i = 0;
      let j = 0;
      while (i < mm && j < nn) {
        if (midOld[i] === midNew[j]) {
          out.push({
            kind: 'context',
            oldLineNumber: prefix + i + 1,
            newLineNumber: prefix + j + 1,
            text: midOld[i]!,
          });
          i += 1;
          j += 1;
        } else if (dp[(i + 1) * cols + j]! >= dp[i * cols + (j + 1)]!) {
          out.push({
            kind: 'del',
            oldLineNumber: prefix + i + 1,
            newLineNumber: null,
            text: midOld[i]!,
          });
          i += 1;
        } else {
          out.push({
            kind: 'add',
            oldLineNumber: null,
            newLineNumber: prefix + j + 1,
            text: midNew[j]!,
          });
          j += 1;
        }
      }
      while (i < mm) {
        out.push({
          kind: 'del',
          oldLineNumber: prefix + i + 1,
          newLineNumber: null,
          text: midOld[i]!,
        });
        i += 1;
      }
      while (j < nn) {
        out.push({
          kind: 'add',
          oldLineNumber: null,
          newLineNumber: prefix + j + 1,
          text: midNew[j]!,
        });
        j += 1;
      }
    } else {
      for (let i = 0; i < mm; i++) {
        out.push({
          kind: 'del',
          oldLineNumber: prefix + i + 1,
          newLineNumber: null,
          text: midOld[i]!,
        });
      }
      for (let j = 0; j < nn; j++) {
        out.push({
          kind: 'add',
          oldLineNumber: null,
          newLineNumber: prefix + j + 1,
          text: midNew[j]!,
        });
      }
    }
  }

  for (let k = 0; k < suffix; k++) {
    const oldIdx = m - suffix + k;
    const newIdx = n - suffix + k;
    out.push({
      kind: 'context',
      oldLineNumber: oldIdx + 1,
      newLineNumber: newIdx + 1,
      text: oldLines[oldIdx]!,
    });
  }

  return out;
}

function groupEditScriptIntoHunks(
  pathKey: string,
  editLines: readonly DiffLine[],
  contextRadius = DEFAULT_CONTEXT_LINES,
): DiffHunk[] {
  const changeIndices: number[] = [];
  for (let idx = 0; idx < editLines.length; idx++) {
    if (editLines[idx]!.kind !== 'context') {
      changeIndices.push(idx);
    }
  }
  if (changeIndices.length === 0) {
    return [];
  }

  const ranges: Array<{ start: number; end: number }> = [];
  for (const chIdx of changeIndices) {
    const winStart = Math.max(0, chIdx - contextRadius);
    const winEnd = Math.min(editLines.length - 1, chIdx + contextRadius);
    const prev = ranges[ranges.length - 1];
    if (prev && winStart <= prev.end + 1) {
      prev.end = Math.max(prev.end, winEnd);
    } else {
      ranges.push({ start: winStart, end: winEnd });
    }
  }

  const hunks: DiffHunk[] = [];
  for (let hIdx = 0; hIdx < ranges.length; hIdx++) {
    const range = ranges[hIdx]!;
    const slice = editLines.slice(range.start, range.end + 1);

    let oldLinesCount = 0;
    let newLinesCount = 0;
    let firstOld: number | null = null;
    let firstNew: number | null = null;

    for (const ln of slice) {
      if (ln.kind === 'context' || ln.kind === 'del') {
        oldLinesCount += 1;
        if (firstOld === null && ln.oldLineNumber !== null) {
          firstOld = ln.oldLineNumber;
        }
      }
      if (ln.kind === 'context' || ln.kind === 'add') {
        newLinesCount += 1;
        if (firstNew === null && ln.newLineNumber !== null) {
          firstNew = ln.newLineNumber;
        }
      }
    }

    const oldStart = oldLinesCount === 0 ? 0 : (firstOld ?? 1);
    const newStart = newLinesCount === 0 ? 0 : (firstNew ?? 1);
    const header = `@@ -${oldStart},${oldLinesCount} +${newStart},${newLinesCount} @@`;

    hunks.push({
      id: `${pathKey}::hunk-${hIdx + 1}`,
      oldStart,
      oldLines: oldLinesCount,
      newStart,
      newLines: newLinesCount,
      header,
      lines: slice,
    });
  }

  return hunks;
}

export function buildFileDiffHunks(
  filePath: string,
  op: PatchFileOpKind,
  beforeText: string | null | undefined,
  afterText: string | null | undefined,
  newPath?: string,
): FileDiffPreview {
  const effectiveBefore = op === 'create' ? '' : (beforeText ?? '');
  const effectiveAfter =
    op === 'delete'
      ? ''
      : op === 'rename' && afterText === undefined
        ? effectiveBefore
        : (afterText ?? '');

  const oldArr = op === 'create' ? [] : splitNormalizedLines(effectiveBefore);
  const newArr = op === 'delete' ? [] : splitNormalizedLines(effectiveAfter);

  const editLines = computeRawEditScript(oldArr, newArr);
  let additions = 0;
  let deletions = 0;
  for (const ln of editLines) {
    if (ln.kind === 'add') {
      additions += 1;
    } else if (ln.kind === 'del') {
      deletions += 1;
    }
  }

  const hunks = groupEditScriptIntoHunks(newPath ? `${filePath}->${newPath}` : filePath, editLines);

  return {
    path: filePath,
    ...(newPath ? { newPath } : {}),
    op,
    additions,
    deletions,
    hunks,
  };
}

export function buildManifestDiff(
  manifest: PatchManifest,
  originals: ReadonlyMap<string, string | null>,
): FileDiffPreview[] {
  return manifest.operations.map((op) => {
    const before = originals.get(op.path) ?? null;
    const after =
      op.op === 'delete'
        ? null
        : op.op === 'rename' && op.content === undefined
          ? before
          : (op.content ?? '');
    return buildFileDiffHunks(op.path, op.op, before, after, op.newPath);
  });
}

export function formatFileDiffToUnified(preview: FileDiffPreview): string {
  const dstPath = preview.newPath ?? preview.path;
  const headerLines: string[] = [`diff --git a/${preview.path} b/${dstPath}`];

  if (preview.op === 'rename') {
    headerLines.push(`rename from ${preview.path}`);
    headerLines.push(`rename to ${dstPath}`);
  }

  if (preview.op === 'create') {
    headerLines.push('--- /dev/null');
    headerLines.push(`+++ b/${dstPath}`);
  } else if (preview.op === 'delete') {
    headerLines.push(`--- a/${preview.path}`);
    headerLines.push('+++ /dev/null');
  } else if (preview.hunks.length > 0) {
    headerLines.push(`--- a/${preview.path}`);
    headerLines.push(`+++ b/${dstPath}`);
  }

  for (const hunk of preview.hunks) {
    headerLines.push(hunk.header);
    for (const ln of hunk.lines) {
      const prefix = ln.kind === 'add' ? '+' : ln.kind === 'del' ? '-' : ' ';
      headerLines.push(`${prefix}${ln.text}`);
    }
  }

  return `${headerLines.join('\n')}\n`;
}

export function parseUnifiedDiffToHunks(unifiedDiff: string): FileDiffPreview[] {
  if (!unifiedDiff || !unifiedDiff.trim()) {
    return [];
  }

  const lines = unifiedDiff.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const files: FileDiffPreview[] = [];

  let currentPath: string | null = null;
  let currentNewPath: string | undefined;
  let currentOp: PatchFileOpKind = 'modify';
  let currentHunks: DiffHunk[] = [];
  let currentAdditions = 0;
  let currentDeletions = 0;

  let activeHeader: string | null = null;
  let activeOldStart = 0;
  let activeOldLines = 0;
  let activeNewStart = 0;
  let activeNewLines = 0;
  let oldCursor = 0;
  let newCursor = 0;
  let activeLines: DiffLine[] = [];

  const flushHunk = (): void => {
    if (!activeHeader || !currentPath) {
      return;
    }
    currentHunks.push({
      id: `${currentNewPath ? `${currentPath}->${currentNewPath}` : currentPath}::hunk-${currentHunks.length + 1}`,
      oldStart: activeOldStart,
      oldLines: activeOldLines,
      newStart: activeNewStart,
      newLines: activeNewLines,
      header: activeHeader,
      lines: activeLines,
    });
    activeHeader = null;
    activeLines = [];
  };

  const flushFile = (): void => {
    flushHunk();
    if (!currentPath) {
      return;
    }
    files.push({
      path: currentPath,
      ...(currentNewPath && currentNewPath !== currentPath ? { newPath: currentNewPath } : {}),
      op: currentOp,
      additions: currentAdditions,
      deletions: currentDeletions,
      hunks: currentHunks,
    });
    currentPath = null;
    currentNewPath = undefined;
    currentOp = 'modify';
    currentHunks = [];
    currentAdditions = 0;
    currentDeletions = 0;
  };

  const hunkHeaderRe = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      flushFile();
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      if (m) {
        currentPath = m[1]!;
        currentNewPath = m[2]!;
        currentOp = currentPath !== currentNewPath ? 'rename' : 'modify';
      }
      continue;
    }

    if (line.startsWith('rename from ')) {
      currentPath = line.slice('rename from '.length).trim();
      currentOp = 'rename';
      continue;
    }

    if (line.startsWith('rename to ')) {
      currentNewPath = line.slice('rename to '.length).trim();
      currentOp = 'rename';
      continue;
    }

    if (line.startsWith('--- ')) {
      const src = line.slice(4).trim();
      if (src === '/dev/null') {
        currentOp = 'create';
      } else {
        const stripped = src.startsWith('a/') ? src.slice(2) : src;
        if (!currentPath) {
          currentPath = stripped;
        }
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      const dst = line.slice(4).trim();
      if (dst === '/dev/null') {
        currentOp = 'delete';
      } else {
        const stripped = dst.startsWith('b/') ? dst.slice(2) : dst;
        if (!currentPath) {
          currentPath = stripped;
        } else if (currentOp === 'rename') {
          currentNewPath = stripped;
        }
      }
      continue;
    }

    const hMatch = hunkHeaderRe.exec(line);
    if (hMatch) {
      flushHunk();
      activeHeader = line;
      activeOldStart = Number(hMatch[1] ?? 0);
      activeOldLines = hMatch[2] !== undefined ? Number(hMatch[2]) : 1;
      activeNewStart = Number(hMatch[3] ?? 0);
      activeNewLines = hMatch[4] !== undefined ? Number(hMatch[4]) : 1;
      oldCursor = activeOldStart;
      newCursor = activeNewStart;
      activeLines = [];
      continue;
    }

    if (activeHeader !== null) {
      if (line.startsWith('+')) {
        currentAdditions += 1;
        activeLines.push({
          kind: 'add',
          oldLineNumber: null,
          newLineNumber: newCursor++,
          text: line.slice(1),
        });
      } else if (line.startsWith('-')) {
        currentDeletions += 1;
        activeLines.push({
          kind: 'del',
          oldLineNumber: oldCursor++,
          newLineNumber: null,
          text: line.slice(1),
        });
      } else if (line.startsWith(' ')) {
        activeLines.push({
          kind: 'context',
          oldLineNumber: oldCursor++,
          newLineNumber: newCursor++,
          text: line.slice(1),
        });
      }
    }
  }

  flushFile();
  return files;
}
