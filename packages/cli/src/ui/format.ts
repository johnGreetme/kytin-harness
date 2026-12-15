/**
 * Plain-English CLI Formatting, ANSI Styling, Per-Hunk Colored Diff Renderer,
 * and Locked Brand Banner (`ui/format.ts`).
 */

import {
  buildManifestDiff,
  KYTIN_PLAIN_GLOSSARY,
  parseUnifiedDiffToHunks,
  type DiffHunk,
  type FileDiffPreview,
  type PatchManifest,
  type ViabilitySnapshotModel,
  type WriteGateReceipt,
} from '@kytin/core';

export const KYTIN_CLI_VERSION = '0.3.0';
export const KYTIN_HERO_SLOGAN = 'Proof before disk.';
export const KYTIN_HERO_SUBHEADING =
  'Deterministic verification for AI coding agents—in any editor.';

export interface AnsiPalette {
  bold(text: string): string;
  dim(text: string): string;
  green(text: string): string;
  red(text: string): string;
  yellow(text: string): string;
  cyan(text: string): string;
  magenta(text: string): string;
}

export function createAnsiPalette(enabled: boolean): AnsiPalette {
  const wrap = (open: string, close: string) => (text: string): string =>
    enabled ? `\x1b[${open}m${text}\x1b[${close}m` : text;

  return {
    bold: wrap('1', '22'),
    dim: wrap('2', '22'),
    green: wrap('32', '39'),
    red: wrap('31', '39'),
    yellow: wrap('33', '39'),
    cyan: wrap('36', '39'),
    magenta: wrap('35', '39'),
  };
}

export function renderHeroBanner(colorEnabled: boolean): string {
  const c = createAnsiPalette(colorEnabled);
  return [
    `${c.bold('Kytin Harness')} ${c.dim(`v${KYTIN_CLI_VERSION}`)} — ${c.cyan(KYTIN_HERO_SLOGAN)}`,
    c.dim(KYTIN_HERO_SUBHEADING),
  ].join('\n');
}

export function renderCliHelp(colorEnabled: boolean): string {
  const c = createAnsiPalette(colorEnabled);
  return [
    renderHeroBanner(colorEnabled),
    '',
    c.bold('USAGE'),
    '  kytin [command] [options]',
    '',
    c.bold('CORE COMMANDS'),
    '  kytin [chat]                  Interactive Ask / Plan / Certify verification REPL',
    '  kytin init                    4-step plain-English setup wizard',
    '  kytin demo                    10-second offline walkthrough of "Proof before disk."',
    '  kytin ci-gate                 Headless pull-request verification & .resin gate',
    '  kytin mcp                     Start MCP server (--transport stdio|http --port <n>)',
    '  kytin acp                     Start ACP v1 stdio agent (Zed, JetBrains, Cursor, Neovim)',
    '',
    c.bold('WORKSPACE & GOVERNANCE'),
    '  kytin rules check|sync|export Validate, sync, or export .kytin/invariants.resin',
    '  kytin rules infer [--write]   Compile CLAUDE.md / .cursorrules / GEMINI.md into .resin',
    '  kytin rules add <pack>        Add @kytin/zero-secrets | ts-strict-safety | web-security | clean-layers',
    '  kytin hooks install|uninstall Enforce PreToolUse agent hooks (--agents all --scope local|project)',
    '  kytin hook-eval               Fast PreToolUse stdin/stdout evaluator (--agent antigravity|claude|cursor)',
    '  kytin bdi status|clear-pivot  Inspect shared belief streaks, PTSD traps & clear COURAGE_PIVOT locks',
    '  kytin fix                     Auto-fix latest blocked .resin violation with Kytin BDI (--worktree)',
    '  kytin worktree launch|list|merge|stop  Manage isolated parallel Git worktrees',
    '  kytin rollback [receiptId]    1-click rollback of a verified checkpoint',
    '  kytin verify-ledger           Offline Ed25519 signature & hash-chain audit verifier',
    '  kytin sleep                   Flush WAL and return local GPU memory to 0% VRAM',
    '  kytin doctor                  Inspect engine discovery, VRAM, Air-Gap, models & ledger',
    '  kytin engine install          Install SHA-256 verified kytin-certifier binary',
    '  kytin recommend-extension     Add kytin.kytin-harness to .vscode/extensions.json',
    '',
    c.bold('GLOBAL OPTIONS'),
    '  --workspace <dir>             Target workspace directory (defaults to current folder)',
    '  --technical                   Show raw V(s) / D(c) / G(pi) verification telemetry',
    '  --json                        Emit machine-readable JSON output on automation commands',
    '  --air-gap                     Enforce Strict Zero-Egress Air-Gap Mode for this run',
    '  -h, --help                    Display this help output',
    '  -v, --version                 Print Kytin CLI version',
    '',
  ].join('\n');
}

export function formatSafetyMarginStatus(
  viability: ViabilitySnapshotModel | null | undefined,
  technical: boolean,
): string {
  const label = KYTIN_PLAIN_GLOSSARY.viability.label;
  if (!viability) {
    return `${label}: Ready`;
  }
  const plainStatus = viability.is_viable && viability.cbf_admissible ? 'Healthy' : 'At Limit';
  if (!technical) {
    return `${label}: ${plainStatus}`;
  }
  return `${label}: ${plainStatus} (V(s)=${viability.viability_v.toFixed(3)}, cbf=${String(viability.cbf_admissible)}, bottleneck=${viability.bottleneck_margin})`;
}

export function formatTensionStatus(tension: number | null | undefined, technical: boolean): string {
  const label = KYTIN_PLAIN_GLOSSARY.tension.label;
  const val = typeof tension === 'number' && Number.isFinite(tension) ? tension : 0;
  const plain = val === 0 ? 'All checks clear' : 'Open checks remaining';
  if (!technical) {
    return `${label}: ${plain}`;
  }
  return `${label}: ${plain} (D(c)=${val.toFixed(3)})`;
}

export function formatReceiptSummary(
  receipt: WriteGateReceipt,
  technical: boolean,
  colorEnabled: boolean,
): string {
  const c = createAnsiPalette(colorEnabled);
  const lines = [
    `${c.green('✓')} ${c.bold('Three-Key Verification Passed')} (${receipt.receipt_id})`,
    `  • ${KYTIN_PLAIN_GLOSSARY.certified_u.label}: Verified (${receipt.solver_verdict})`,
    `  • ${formatSafetyMarginStatus(receipt.viability, technical)}`,
    `  • Empirical Sandbox: ${receipt.empirical_verified ? 'Verified' : 'Unverified'}`,
    `  • ${formatTensionStatus(receipt.residual_tension, technical)}`,
  ];
  if (technical) {
    lines.push(`  • Manifest SHA-256: ${receipt.manifest_sha256 ?? receipt.patch_sha256}`);
  }
  return lines.join('\n');
}

export function renderColoredHunks(hunks: readonly DiffHunk[], colorEnabled: boolean): string {
  const c = createAnsiPalette(colorEnabled);
  const out: string[] = [];
  for (const hunk of hunks) {
    out.push(c.cyan(hunk.header));
    for (const line of hunk.lines) {
      if (line.kind === 'add') {
        out.push(c.green(`+${line.text}`));
      } else if (line.kind === 'del') {
        out.push(c.red(`-${line.text}`));
      } else {
        out.push(c.dim(` ${line.text}`));
      }
    }
  }
  return out.join('\n');
}

export function renderColoredFileDiffPreviews(
  previews: readonly FileDiffPreview[],
  colorEnabled: boolean,
): string {
  const c = createAnsiPalette(colorEnabled);
  const blocks: string[] = [];
  for (const file of previews) {
    const opBadge =
      file.op === 'create'
        ? c.green('[CREATE]')
        : file.op === 'delete'
          ? c.red('[DELETE]')
          : file.op === 'rename'
            ? c.yellow(`[RENAME -> ${file.newPath ?? file.path}]`)
            : c.cyan('[MODIFY]');
    blocks.push(
      `${opBadge} ${c.bold(file.path)} (${c.green(`+${file.additions}`)} / ${c.red(`-${file.deletions}`)})`,
    );
    if (file.hunks.length > 0) {
      blocks.push(renderColoredHunks(file.hunks, colorEnabled));
    }
  }
  return blocks.join('\n');
}

export function renderColoredManifestDiff(
  manifest: PatchManifest,
  originals: ReadonlyMap<string, string | null>,
  colorEnabled: boolean,
): string {
  const previews = buildManifestDiff(manifest, originals);
  return renderColoredFileDiffPreviews(previews, colorEnabled);
}

export function renderColoredUnifiedDiffString(unifiedDiff: string, colorEnabled: boolean): string {
  const previews = parseUnifiedDiffToHunks(unifiedDiff);
  if (previews.length > 0) {
    return renderColoredFileDiffPreviews(previews, colorEnabled);
  }
  return unifiedDiff;
}
