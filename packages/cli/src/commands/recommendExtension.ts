/**
 * Non-Destructive `.vscode/extensions.json` Team Recommendation Helper
 * (`commands/recommendExtension.ts`).
 */

import fs from 'node:fs';
import path from 'node:path';
import type { ResolvedCliServices } from '../context.js';
import { createAnsiPalette } from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';

export const KYTIN_VSCODE_EXTENSION_ID = 'kytin.kytin-harness';

export interface RecommendExtensionResult {
  readonly filePath: string;
  readonly added: boolean;
  readonly recommendations: readonly string[];
}

/**
 * Strips JSONC `//` line comments, `/* ... *\/` block comments, and trailing commas
 * outside quoted strings so existing hand-edited `.vscode/extensions.json` files parse safely.
 */
function parseJsoncObject(rawText: string): Record<string, unknown> {
  let out = '';
  let inString = false;
  let escaped = false;
  let i = 0;

  while (i < rawText.length) {
    const ch = rawText[i]!;
    const next = rawText[i + 1];

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < rawText.length && rawText[i] !== '\n') {
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < rawText.length && !(rawText[i] === '*' && rawText[i + 1] === '/')) {
        i += 1;
      }
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  const withoutTrailingCommas = out.replace(/,\s*([}\]])/g, '$1').trim();
  if (!withoutTrailingCommas) {
    return {};
  }
  const parsed = JSON.parse(withoutTrailingCommas) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Expected .vscode/extensions.json root value to be a JSON object.');
  }
  return { ...(parsed as Record<string, unknown>) };
}

export function recommendKytinExtension(workspaceDir: string): RecommendExtensionResult {
  const resolvedWorkspace = path.resolve(workspaceDir);
  const vscodeDir = path.join(resolvedWorkspace, '.vscode');
  const extensionsJsonPath = path.join(vscodeDir, 'extensions.json');

  let rootObj: Record<string, unknown> = {};
  if (fs.existsSync(extensionsJsonPath)) {
    const existingRaw = fs.readFileSync(extensionsJsonPath, 'utf8');
    rootObj = parseJsoncObject(existingRaw);
  }

  const existingList = Array.isArray(rootObj['recommendations'])
    ? rootObj['recommendations'].filter((item): item is string => typeof item === 'string')
    : [];

  const alreadyPresent = existingList.some(
    (id) => id.trim().toLowerCase() === KYTIN_VSCODE_EXTENSION_ID,
  );
  const nextRecommendations = alreadyPresent
    ? [...existingList]
    : [...existingList, KYTIN_VSCODE_EXTENSION_ID];

  rootObj['recommendations'] = nextRecommendations;

  fs.mkdirSync(vscodeDir, { recursive: true });
  const tmpPath = `${extensionsJsonPath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(rootObj, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, extensionsJsonPath);

  return {
    filePath: extensionsJsonPath,
    added: !alreadyPresent,
    recommendations: nextRecommendations,
  };
}

export async function runRecommendExtensionCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const workspaceDir = getStringFlag(args.flags, 'workspace') ?? services.io.cwd;
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);

  const result = recommendKytinExtension(workspaceDir);
  if (asJson) {
    services.io.stdout(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  }

  if (result.added) {
    services.io.stdout(
      `${c.green('✓')} Added ${c.bold(KYTIN_VSCODE_EXTENSION_ID)} to ${result.filePath}\n`,
    );
  } else {
    services.io.stdout(
      `${c.green('✓')} ${c.bold(KYTIN_VSCODE_EXTENSION_ID)} is already listed in ${result.filePath}\n`,
    );
  }
  return 0;
}
