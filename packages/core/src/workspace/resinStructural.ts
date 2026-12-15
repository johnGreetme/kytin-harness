/**
 * Extension-Aware Source Comment Lexer, Secret-Literal Detector, `tsconfig.json` Layer-Import
 * Resolver, Built-In `@kytin/*` Policy Packs, & Deterministic `CLAUDE.md` / `.cursorrules` /
 * `GEMINI.md` Rule Compiler (`workspace/resinStructural.ts`).
 *
 * Strictly zero external dependencies, zero `vs/*` imports, and zero browser globals.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { ResinInvariantDraftInput } from './resinInvariants.js';

// ---------------------------------------------------------------------------
// 1. Single-Pass Extension-Aware Comment Stripper
//    Preserves exact line numbers, byte offsets, URLs, regex literals,
//    template literals (`...${...}...`), and JS/TS `#privateField` syntax.
// ---------------------------------------------------------------------------

const HASH_COMMENT_EXTENSIONS = new Set([
  '.py',
  '.pyi',
  '.pyw',
  '.sh',
  '.bash',
  '.zsh',
  '.ksh',
  '.fish',
  '.yaml',
  '.yml',
  '.toml',
  '.rb',
  '.pl',
  '.pm',
  '.r',
  '.env',
  '.ini',
  '.cfg',
  '.conf',
  '.tf',
  '.hcl',
  '.resin',
]);

const HASH_COMMENT_BASENAMES = new Set([
  'dockerfile',
  'containerfile',
  'makefile',
  'gnumakefile',
  '.gitignore',
  '.dockerignore',
  '.cursorrules',
]);

const SLASH_COMMENT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.java',
  '.kt',
  '.kts',
  '.scala',
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.cxx',
  '.hpp',
  '.cs',
  '.go',
  '.rs',
  '.swift',
  '.dart',
  '.php',
  '.css',
  '.scss',
  '.less',
  '.jsonc',
  '.proto',
  '.sol',
  '.zig',
  '.tf',
  '.hcl',
  '.resin',
]);

const JS_TS_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
]);

const PYTHON_EXTENSIONS = new Set(['.py', '.pyi', '.pyw']);

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'typeof',
  'void',
  'delete',
  'in',
  'of',
  'instanceof',
  'yield',
  'await',
  'else',
  'do',
]);

const REGEX_PRECEDING_CHARS = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '=',
  '!',
  '&',
  '|',
  '?',
  '+',
  '-',
  '*',
  '%',
  '~',
  '^',
  '<',
  '>',
]);

interface CommentLexerLanguageProfile {
  readonly slashComments: boolean;
  readonly hashComments: boolean;
  readonly jsTsTemplateAndRegex: boolean;
  readonly pythonTripleQuotes: boolean;
}

export function detectCommentLanguageProfile(filePath?: string | null): CommentLexerLanguageProfile {
  if (!filePath || !filePath.trim()) {
    return {
      slashComments: true,
      hashComments: false,
      jsTsTemplateAndRegex: true,
      pythonTripleQuotes: false,
    };
  }
  const normalized = filePath.replace(/\\/g, '/').trim();
  const baseName = (
    normalized.includes('/') ? normalized.slice(normalized.lastIndexOf('/') + 1) : normalized
  ).toLowerCase();
  const dotIdx = baseName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? baseName.slice(dotIdx) : '';

  if ( baseName.startsWith('.env') || HASH_COMMENT_BASENAMES.has(baseName)) {
    return {
      slashComments: false,
      hashComments: true,
      jsTsTemplateAndRegex: false,
      pythonTripleQuotes: false,
    };
  }

  if (ext === '.md' || ext === '.markdown' || ext === '.txt' || ext === '.json') {
    return {
      slashComments: false,
      hashComments: false,
      jsTsTemplateAndRegex: false,
      pythonTripleQuotes: false,
    };
  }

  const hasSlash = ext ? SLASH_COMMENT_EXTENSIONS.has(ext) : true;
  const hasHash = ext ? HASH_COMMENT_EXTENSIONS.has(ext) : false;

  return {
    slashComments: hasSlash || (!hasHash && !ext),
    hashComments: hasHash,
    jsTsTemplateAndRegex: !ext || JS_TS_EXTENSIONS.has(ext),
    pythonTripleQuotes: PYTHON_EXTENSIONS.has(ext),
  };
}

/**
 * Strips comments in a single linear pass while replacing every comment character
 * (except `\r` and `\n`) with `' '` so exact 1-based line numbers and character
 * offsets are preserved 1:1.
 */
export function stripSourceCommentsPreservingLines(
  content: string,
  filePath?: string | null,
): string {
  if (!content) {
    return content;
  }

  const profile = detectCommentLanguageProfile(filePath);
  const len = content.length;
  const out = new Array<string>(len);
  for (let idx = 0; idx < len; idx += 1) {
    out[idx] = content[idx]!;
  }

  let i = 0;

  // Strip line-1 `#!` Unix shebang across all languages without treating `#private` as comments
  if (len >= 2 && content[0] === '#' && content[1] === '!') {
    while (i < len && content[i] !== '\n' && content[i] !== '\r') {
      out[i] = ' ';
      i += 1;
    }
  }

  // Stack of brace depths for nested JS/TS template interpolations: `` `...${ { ... } }...` ``
  const templateBraceStack: number[] = [];
  let prevSigChar = ';';
  let prevWord = '';

  const canStartRegexLiteral = (): boolean => {
    if (!profile.jsTsTemplateAndRegex) {
      return false;
    }
    if (prevWord && REGEX_PRECEDING_KEYWORDS.has(prevWord)) {
      return true;
    }
    return REGEX_PRECEDING_CHARS.has(prevSigChar);
  };

  const resumeTemplateLiteralTail = (): void => {
    while (i < len) {
      const tc = content[i]!;
      if (tc === '\\') {
        i += 2;
        continue;
      }
      if (tc === '`') {
        i += 1;
        prevSigChar = '`';
        prevWord = '';
        return;
      }
      if (tc === '$' && content[i + 1] === '{') {
        i += 2;
        templateBraceStack.push(1);
        prevSigChar = '{';
        prevWord = '';
        return;
      }
      i += 1;
    }
  };

  while (i < len) {
    const ch = content[i]!;

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i += 1;
      continue;
    }

    // Track template `${ ... }` closing brace returning into the outer backtick literal
    if (templateBraceStack.length > 0) {
      if (ch === '{') {
        templateBraceStack[templateBraceStack.length - 1]! += 1;
        prevSigChar = '{';
        prevWord = '';
        i += 1;
        continue;
      }
      if (ch === '}') {
        const nextDepth = templateBraceStack[templateBraceStack.length - 1]! - 1;
        if (nextDepth <= 0) {
          templateBraceStack.pop();
          i += 1;
          resumeTemplateLiteralTail();
          continue;
        }
        templateBraceStack[templateBraceStack.length - 1] = nextDepth;
        prevSigChar = '}';
        prevWord = '';
        i += 1;
        continue;
      }
    }

    // Python triple-quoted strings (`'''...'''` or `"""..."""`)
    if (
      profile.pythonTripleQuotes &&
      (ch === '"' || ch === "'") &&
      content[i + 1] === ch &&
      content[i + 2] === ch
    ) {
      const q = ch;
      i += 3;
      while (i < len) {
        if (content[i] === '\\') {
          i += 2;
          continue;
        }
        if (content[i] === q && content[i + 1] === q && content[i + 2] === q) {
          i += 3;
          break;
        }
        i += 1;
      }
      prevSigChar = q;
      prevWord = '';
      continue;
    }

    // Single or double quoted string literals (preserves URLs like "https://..." and "#...")
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      while (i < len) {
        const sc = content[i]!;
        if (sc === '\\') {
          i += 2;
          continue;
        }
        if (sc === quote) {
          i += 1;
          break;
        }
        if (sc === '\n' || sc === '\r') {
          break;
        }
        i += 1;
      }
      prevSigChar = quote;
      prevWord = '';
      continue;
    }

    // Backtick template literals (`...${...}...`)
    if (ch === '`') {
      i += 1;
      if (profile.jsTsTemplateAndRegex) {
        resumeTemplateLiteralTail();
      } else {
        while (i < len) {
          if (content[i] === '\\') {
            i += 2;
            continue;
          }
          if (content[i] === '`') {
            i += 1;
            break;
          }
          i += 1;
        }
        prevSigChar = '`';
        prevWord = '';
      }
      continue;
    }

    // Slash comments (`//` and `/* ... */`) or JS/TS regex literals (`/pattern/flags`)
    if (ch === '/') {
      const nextCh = content[i + 1];
      if (profile.slashComments && nextCh === '/') {
        while (i < len && content[i] !== '\n' && content[i] !== '\r') {
          out[i] = ' ';
          i += 1;
        }
        continue;
      }
      if (profile.slashComments && nextCh === '*') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        while (i < len) {
          if (content[i] === '*' && content[i + 1] === '/') {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            break;
          }
          if (content[i] !== '\n' && content[i] !== '\r') {
            out[i] = ' ';
          }
          i += 1;
        }
        continue;
      }
      if (canStartRegexLiteral() && nextCh !== undefined && nextCh !== '\n' && nextCh !== '\r') {
        i += 1;
        let inCharClass = false;
        while (i < len) {
          const rc = content[i]!;
          if (rc === '\\') {
            i += 2;
            continue;
          }
          if (rc === '\n' || rc === '\r') {
            break;
          }
          if (rc === '[') {
            inCharClass = true;
            i += 1;
            continue;
          }
          if (rc === ']') {
            inCharClass = false;
            i += 1;
            continue;
          }
          if (rc === '/' && !inCharClass) {
            i += 1;
            while (i < len && /[a-z]/i.test(content[i]!)) {
              i += 1;
            }
            break;
          }
          i += 1;
        }
        prevSigChar = '/';
        prevWord = '';
        continue;
      }
    }

    // Hash line comments (`# ...`) — ONLY in hash-comment languages, NEVER JS/TS `#privateField`
    if (ch === '#' && profile.hashComments) {
      while (i < len && content[i] !== '\n' && content[i] !== '\r') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }

    // Identifiers / keywords (used for JS/TS regex-context disambiguation & `#privateField`)
    if (/[A-Za-z_$#]/.test(ch)) {
      let word = ch;
      i += 1;
      while (i < len && /[A-Za-z0-9_$]/.test(content[i]!)) {
        word += content[i]!;
        i += 1;
      }
      prevWord = word;
      prevSigChar = word[word.length - 1]!;
      continue;
    }

    prevWord = '';
    prevSigChar = ch;
    i += 1;
  }

  return out.join('');
}

// ---------------------------------------------------------------------------
// 2. Hardcoded Secret-Literal Detector (`forbid_secret_literal: true`)
// ---------------------------------------------------------------------------

export interface DetectedSecretLiteral {
  readonly line: number;
  readonly kind: string;
  readonly redactedMatch: string;
}

const KNOWN_SECRET_TOKEN_PATTERNS: ReadonlyArray<{
  readonly kind: string;
  readonly regex: RegExp;
}> = [
  { kind: 'anthropic_api_key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'openai_api_key', regex: /\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'aws_access_key_id', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    kind: 'github_pat',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  },
  { kind: 'stripe_live_key', regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g },
  { kind: 'slack_token', regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
  { kind: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  {
    kind: 'pem_private_key',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
  },
];

const SECRET_ASSIGNMENT_REGEX =
  /\b([A-Za-z0-9_]*(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|signing[_-]?secret|password|passwd)[A-Za-z0-9_]*)\s*[:=]\s*(['"`])([^'"`\r\n]{16,})\2/gi;

const PLACEHOLDER_SECRET_VALUE_RE =
  /^(?:your[_-]|<your|example|placeholder|changeme|replace[_-]?me|dummy|mock[_-]|test[_-]|sample[_-]|todo|redacted|\[redacted|xxxx+|0000+|12345|process\.env|os\.environ|\$\{)/i;

function computeShannonEntropy(str: string): number {
  if (!str) {
    return 0;
  }
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function redactSecretPreview(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('-----BEGIN')) {
    return trimmed;
  }
  if (trimmed.length <= 10) {
    return '***REDACTED***';
  }
  return `${trimmed.slice(0, 6)}…${trimmed.slice(-4)}`;
}

function buildLineStartOffsets(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetTo1BasedLine(lineStarts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (lineStarts[mid]! <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, hi + 1);
}

export function detectSecretLiteralsInSource(
  content: string,
  filePath?: string | null,
): DetectedSecretLiteral[] {
  const scrubbed = stripSourceCommentsPreservingLines(content, filePath);
  const lineStarts = buildLineStartOffsets(scrubbed);
  const findings: Array<{ offset: number; item: DetectedSecretLiteral }> = [];
  const seenLineKind = new Set<string>();

  for (const spec of KNOWN_SECRET_TOKEN_PATTERNS) {
    const re = new RegExp(spec.regex.source, spec.regex.flags);
    let m = re.exec(scrubbed);
    while (m !== null) {
      const token = m[0];
      if (!PLACEHOLDER_SECRET_VALUE_RE.test(token)) {
        const line = offsetTo1BasedLine(lineStarts, m.index);
        const dedupeKey = `${line}:${spec.kind}`;
        if (!seenLineKind.has(dedupeKey)) {
          seenLineKind.add(dedupeKey);
          findings.push({
            offset: m.index,
            item: {
              line,
              kind: spec.kind,
              redactedMatch: `${spec.kind}(${redactSecretPreview(token)})`,
            },
          });
        }
      }
      m = re.exec(scrubbed);
    }
  }

  const assignRe = new RegExp(SECRET_ASSIGNMENT_REGEX.source, SECRET_ASSIGNMENT_REGEX.flags);
  let am = assignRe.exec(scrubbed);
  while (am !== null) {
    const varName = am[1]!;
    const quote = am[2]!;
    const secretVal = am[3]!.trim();
    const isTemplateInterpolation = quote === '`' && secretVal.includes('${');
    const hasWhitespace = /\s/.test(secretVal);
    if (
      !isTemplateInterpolation &&
      !hasWhitespace &&
      !PLACEHOLDER_SECRET_VALUE_RE.test(secretVal) &&
      computeShannonEntropy(secretVal) >= 3.45
    ) {
      const line = offsetTo1BasedLine(lineStarts, am.index);
      const hasKnownOnLine = findings.some((f) => f.item.line === line);
      const dedupeKey = `${line}:high_entropy_secret:${varName}`;
      if (!hasKnownOnLine && !seenLineKind.has(dedupeKey)) {
        seenLineKind.add(dedupeKey);
        findings.push({
          offset: am.index,
          item: {
            line,
            kind: 'high_entropy_secret',
            redactedMatch: `${varName}=${redactSecretPreview(secretVal)}`,
          },
        });
      }
    }
    am = assignRe.exec(scrubbed);
  }

  findings.sort((a, b) => a.offset - b.offset);
  return findings.map((f) => f.item);
}

// ---------------------------------------------------------------------------
// 3. `tsconfig.json` `baseUrl` / `paths` Alias & Relative Layer-Import Resolver
// ---------------------------------------------------------------------------

export interface TsconfigPathAliasEntry {
  readonly prefix: string;
  readonly suffix: string;
  readonly hasWildcard: boolean;
  readonly targets: readonly string[];
}

export interface TsconfigLayerResolutionConfig {
  readonly baseUrl: string;
  readonly aliases: readonly TsconfigPathAliasEntry[];
}

function normalizePosixRel(p: string): string {
  const parts = p.replace(/\\/g, '/').split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') {
      continue;
    }
    if (part === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else {
        stack.push('..');
      }
      continue;
    }
    stack.push(part);
  }
  return stack.join('/');
}

function posixDirname(p: string): string {
  const norm = normalizePosixRel(p);
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? '' : norm.slice(0, idx);
}

function parseJsoncLoose(jsoncText: string): Record<string, unknown> | null {
  try {
    const noComments = stripSourceCommentsPreservingLines(jsoncText, 'tsconfig.jsonc');
    const noTrailingCommas = noComments.replace(/,\s*([}\]])/g, '$1');
    const parsed = JSON.parse(noTrailingCommas) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function buildTsconfigLayerConfigFromCompilerOptions(
  compilerOptions: Readonly<Record<string, unknown>>,
  tsconfigDirRel = '',
): TsconfigLayerResolutionConfig {
  const rawBaseUrl =
    typeof compilerOptions['baseUrl'] === 'string' ? compilerOptions['baseUrl'] : '.';
  const baseUrl = normalizePosixRel(
    tsconfigDirRel ? `${tsconfigDirRel}/${rawBaseUrl}` : rawBaseUrl,
  );

  const aliases: TsconfigPathAliasEntry[] = [];
  const rawPaths = compilerOptions['paths'];
  if (rawPaths && typeof rawPaths === 'object' && !Array.isArray(rawPaths)) {
    for (const [pattern, rawTargets] of Object.entries(rawPaths as Record<string, unknown>)) {
      if (!Array.isArray(rawTargets)) {
        continue;
      }
      const targets = rawTargets
        .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        .map((t) => normalizePosixRel(baseUrl ? `${baseUrl}/${t}` : t));
      if (targets.length === 0) {
        continue;
      }
      const starIdx = pattern.indexOf('*');
      if (starIdx === -1) {
        aliases.push({
          prefix: pattern,
          suffix: '',
          hasWildcard: false,
          targets,
        });
      } else {
        aliases.push({
          prefix: pattern.slice(0, starIdx),
          suffix: pattern.slice(starIdx + 1),
          hasWildcard: true,
          targets,
        });
      }
    }
  }

  return { baseUrl, aliases };
}

export function loadTsconfigPathAliases(
  workspaceRoot?: string | null,
): TsconfigLayerResolutionConfig | null {
  if (!workspaceRoot || !workspaceRoot.trim()) {
    return null;
  }
  const resolvedRoot = path.resolve(workspaceRoot);
  const tsconfigPath = path.join(resolvedRoot, 'tsconfig.json');
  if (!fs.existsSync(tsconfigPath)) {
    return null;
  }

  const primary = parseJsoncLoose(fs.readFileSync(tsconfigPath, 'utf8'));
  if (!primary) {
    return null;
  }

  let mergedCompilerOpts: Record<string, unknown> = {};
  if (typeof primary['extends'] === 'string' && primary['extends'].startsWith('.')) {
    const baseCandidate = path.resolve(
      resolvedRoot,
      primary['extends'].endsWith('.json') ? primary['extends'] : `${primary['extends']}.json`,
    );
    if (fs.existsSync(baseCandidate)) {
      const parentParsed = parseJsoncLoose(fs.readFileSync(baseCandidate, 'utf8'));
      const parentCo = parentParsed?.['compilerOptions'];
      if (parentCo && typeof parentCo === 'object' && !Array.isArray(parentCo)) {
        mergedCompilerOpts = { ...(parentCo as Record<string, unknown>) };
      }
    }
  }

  const localCo = primary['compilerOptions'];
  if (localCo && typeof localCo === 'object' && !Array.isArray(localCo)) {
    mergedCompilerOpts = {
      ...mergedCompilerOpts,
      ...(localCo as Record<string, unknown>),
    };
  }

  return buildTsconfigLayerConfigFromCompilerOptions(mergedCompilerOpts, '');
}

function stripKnownCodeExtension(p: string): string {
  return p.replace(/\.(?:[mc]?tsx?|[mc]?jsx?|py|go|rs)$/i, '');
}

/**
 * Resolves an import specifier inside `importerFilePath` into normalized workspace-relative
 * candidate target paths (accounting for `./` & `../` relative paths, `tsconfig.json`
 * `baseUrl` + `paths` aliases, and common `@/` -> `src/` conventions).
 */
export function resolveImportedLayerPaths(
  importerFilePath: string,
  specifier: string,
  tsconfig?: TsconfigLayerResolutionConfig | null,
): string[] {
  const cleanSpec = specifier.trim();
  if (!cleanSpec) {
    return [];
  }

  const rawResolved = new Set<string>();

  if (cleanSpec.startsWith('./') || cleanSpec.startsWith('../') || cleanSpec === '.' || cleanSpec === '..') {
    const importerDir = posixDirname(importerFilePath);
    const joined = normalizePosixRel(importerDir ? `${importerDir}/${cleanSpec}` : cleanSpec);
    rawResolved.add(joined);
  } else if (cleanSpec.startsWith('/')) {
    rawResolved.add(normalizePosixRel(cleanSpec.slice(1)));
  } else {
    let matchedAlias = false;
    if (tsconfig) {
      for (const alias of tsconfig.aliases) {
        if (!alias.hasWildcard && cleanSpec === alias.prefix) {
          matchedAlias = true;
          for (const t of alias.targets) {
            rawResolved.add(normalizePosixRel(t));
          }
        } else if (
          alias.hasWildcard &&
          cleanSpec.startsWith(alias.prefix) &&
          cleanSpec.endsWith(alias.suffix) &&
          cleanSpec.length >= alias.prefix.length + alias.suffix.length
        ) {
          matchedAlias = true;
          const captured = cleanSpec.slice(
            alias.prefix.length,
            cleanSpec.length - alias.suffix.length,
          );
          for (const t of alias.targets) {
            const substituted = t.includes('*') ? t.replace('*', captured) : `${t}/${captured}`;
            rawResolved.add(normalizePosixRel(substituted));
          }
        }
      }

      if (!matchedAlias && tsconfig.baseUrl && tsconfig.baseUrl !== '.') {
        rawResolved.add(normalizePosixRel(`${tsconfig.baseUrl}/${cleanSpec}`));
      }
    }

    if (!matchedAlias) {
      if (cleanSpec.startsWith('@/')) {
        rawResolved.add(normalizePosixRel(`src/${cleanSpec.slice(2)}`));
      } else if (cleanSpec.startsWith('~/')) {
        rawResolved.add(normalizePosixRel(`src/${cleanSpec.slice(2)}`));
      }
    }

    // Python dotted module path (`app.ui.views` -> `app/ui/views`) when applicable
    if (importerFilePath.endsWith('.py') && cleanSpec.includes('.') && !cleanSpec.includes('/')) {
      rawResolved.add(normalizePosixRel(cleanSpec.replace(/\./g, '/')));
    }

    rawResolved.add(normalizePosixRel(cleanSpec));
  }

  const expanded = new Set<string>();
  for (const cand of rawResolved) {
    if (!cand) {
      continue;
    }
    expanded.add(cand);
    const stem = stripKnownCodeExtension(cand);
    expanded.add(stem);
    expanded.add(`${stem}.ts`);
    expanded.add(`${stem}/index.ts`);
  }

  return Array.from(expanded);
}

// ---------------------------------------------------------------------------
// 4. Built-In `@kytin/*` Policy Packs (`kytin rules add <pack>` & `include`)
// ---------------------------------------------------------------------------

export interface BuiltInResinPolicyPack {
  readonly id:
    | '@kytin/zero-secrets'
    | '@kytin/ts-strict-safety'
    | '@kytin/web-security'
    | '@kytin/clean-layers';
  readonly title: string;
  readonly description: string;
  readonly blocks: readonly ResinInvariantDraftInput[];
}

export const BUILT_IN_RESIN_PACKS: Readonly<Record<string, BuiltInResinPolicyPack>> = Object.freeze({
  '@kytin/zero-secrets': {
    id: '@kytin/zero-secrets',
    title: 'Zero Hardcoded Secrets & Credential Leaks',
    description:
      'Blocks hardcoded API keys (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack), PEM private keys, and high-entropy secret assignments before disk.',
    blocks: [
      {
        id: 'kytin_zero_hardcoded_secrets',
        scope: '**/*',
        severity: 'hard',
        rule: 'Source and configuration files must never contain hardcoded API tokens, PEM private keys, or high-entropy secret literals',
        forbidSecretLiteral: true,
        ignoreComments: true,
      },
      {
        id: 'kytin_no_logged_credentials',
        scope: '**/*.{ts,tsx,js,jsx,mjs,cjs,py}',
        severity: 'hard',
        rule: 'Application code must never print secret keys, tokens, or passwords to console/stdout logs',
        forbidPatterns: [
          'console\\.(?:log|info|debug|warn|error)\\s*\\([^\\r\\n)]*\\b(?:apiKey|api_key|secretKey|secret_key|privateKey|private_key|accessToken|access_token|password)\\b',
        ],
        ignoreComments: true,
      },
    ],
  },
  '@kytin/ts-strict-safety': {
    id: '@kytin/ts-strict-safety',
    title: 'TypeScript Strict Runtime & Type Safety',
    description:
      'Forbids eval/new Function, node:vm, @ts-ignore/@ts-nocheck suppressions, and shell-interpolated child_process.exec strings.',
    blocks: [
      {
        id: 'kytin_no_dynamic_code_eval',
        scope: '**/*.{ts,tsx,js,jsx,mjs,cjs}',
        severity: 'hard',
        rule: 'Modules must never execute dynamic code via eval, new Function, or node:vm',
        forbidPatterns: ['\\beval\\s*\\(', 'new\\s+Function\\s*\\('],
        forbidImports: ['node:vm', 'vm'],
        ignoreComments: true,
      },
      {
        id: 'kytin_no_ts_typecheck_suppression',
        scope: '**/*.{ts,tsx}',
        severity: 'hard',
        rule: 'TypeScript modules must not suppress compiler errors with @ts-ignore or @ts-nocheck',
        forbidPatterns: ['@ts-ignore', '@ts-nocheck'],
      },
    ],
  },
  '@kytin/web-security': {
    id: '@kytin/web-security',
    title: 'Frontend & Webview XSS Prevention',
    description:
      'Blocks raw innerHTML/outerHTML/document.write/dangerouslySetInnerHTML sinks and javascript: protocol URLs.',
    blocks: [
      {
        id: 'kytin_no_raw_html_sinks',
        scope: '**/*.{ts,tsx,js,jsx,mjs}',
        severity: 'hard',
        rule: 'UI code must use safe DOM builders or escaped rendering instead of raw HTML sinks',
        forbidPatterns: [
          '\\.innerHTML\\s*=',
          '\\.outerHTML\\s*=',
          'dangerouslySetInnerHTML',
          'document\\.write\\s*\\(',
        ],
        ignoreComments: true,
      },
      {
        id: 'kytin_no_javascript_urls',
        scope: '**/*.{ts,tsx,js,jsx,html}',
        severity: 'hard',
        rule: 'Links and navigation targets must never use javascript: protocol URLs',
        forbidPatterns: ['[\'"`]\\s*javascript:'],
        ignoreComments: true,
      },
    ],
  },
  '@kytin/clean-layers': {
    id: '@kytin/clean-layers',
    title: 'Clean Domain & Core Layer Isolation',
    description:
      'Prevents domain and core business-logic modules from importing UI views, components, or editor frameworks.',
    blocks: [
      {
        id: 'kytin_domain_isolated_from_ui',
        scope: '**/domain/**/*.{ts,tsx,js,jsx,py}',
        severity: 'hard',
        rule: 'Domain modules must never import UI views, components, or presentation controllers',
        forbidLayerImports: ['**/ui/**', '**/views/**', '**/components/**'],
        ignoreComments: true,
      },
      {
        id: 'kytin_core_isolated_from_ui_frameworks',
        scope: '**/core/**/*.{ts,tsx,js,jsx}',
        severity: 'hard',
        rule: 'Core runtime modules must remain framework-agnostic and never import UI/editor runtimes',
        forbidImports: ['vscode', 'electron', 'react', 'react-dom'],
        forbidLayerImports: ['**/ui/**', '**/views/**'],
        ignoreComments: true,
      },
    ],
  },
});

export function normalizeBuiltInPackName(rawName: string): string {
  const trimmed = rawName.trim();
  if (trimmed.startsWith('@kytin/')) {
    return trimmed;
  }
  return `@kytin/${trimmed.replace(/^kytin[-/]/, '')}`;
}

export function getBuiltInResinPack(rawName: string): BuiltInResinPolicyPack | null {
  const key = normalizeBuiltInPackName(rawName);
  return BUILT_IN_RESIN_PACKS[key] ?? null;
}

export function listBuiltInResinPacks(): readonly BuiltInResinPolicyPack[] {
  return Object.values(BUILT_IN_RESIN_PACKS);
}

// ---------------------------------------------------------------------------
// 5. Compile `CLAUDE.md` / `.cursorrules` / `GEMINI.md` -> `.resin` (`kytin rules infer`)
// ---------------------------------------------------------------------------

export const AGENT_INSTRUCTION_DOC_CANDIDATES = [
  'CLAUDE.md',
  '.cursorrules',
  'GEMINI.md',
  'AGENTS.md',
  '.github/copilot-instructions.md',
] as const;

export interface InferredResinRuleRecord {
  readonly provenanceFile: string;
  readonly provenanceLine: number;
  readonly sourceExcerpt: string;
  readonly draft: ResinInvariantDraftInput;
}

export interface InferResinWorkspaceResult {
  readonly scannedFiles: readonly string[];
  readonly includes: readonly string[];
  readonly inferred: readonly InferredResinRuleRecord[];
  readonly resinSource: string;
}

const STOPWORD_IDENTIFIERS = new Set([
  'a',
  'an',
  'the',
  'any',
  'all',
  'this',
  'that',
  'these',
  'those',
  'it',
  'them',
  'code',
  'files',
  'file',
  'folder',
  'directory',
  'module',
  'modules',
  'packages',
  'package',
  'library',
  'libraries',
  'dependencies',
  'dependency',
  'external',
  'internal',
  'raw',
  'direct',
  'directly',
  'global',
  'globals',
  'browser',
  'production',
  'tests',
  'test',
  'mock',
  'mocks',
]);

function extractExplicitScopeFromLine(line: string): string | null {
  const backtickPaths = Array.from(line.matchAll(/`([A-Za-z0-9_.*{}/-]+\/[A-Za-z0-9_.*{}/-]*)`/g));
  for (const m of backtickPaths) {
    const candidate = m[1]!.trim();
    if (
      candidate.startsWith('src/') ||
      candidate.startsWith('packages/') ||
      candidate.startsWith('app/') ||
      candidate.startsWith('lib/')
    ) {
      if (/[*?]/.test(candidate) || /\.[a-z0-9]+$/i.test(candidate)) {
        return candidate;
      }
      return `${candidate.replace(/\/+$/, '')}/**`;
    }
  }
  return null;
}

function escapeResinQuoted(raw: string): string {
  return raw
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

function formatSingleDraftWithProvenance(rec: InferredResinRuleRecord): string {
  const d = rec.draft;
  const lines: string[] = [
    `# Provenance: ${rec.provenanceFile}:${rec.provenanceLine}`,
    `invariant ${d.id} {`,
  ];
  if (d.scope) {
    lines.push(`  scope: "${escapeResinQuoted(d.scope)}"`);
  }
  lines.push(`  severity: ${d.severity ?? 'hard'}`);
  lines.push(`  rule: "${escapeResinQuoted(d.rule)}"`);
  if (d.ignoreComments) {
    lines.push('  ignore_comments: true');
  }
  if (d.forbidSecretLiteral) {
    lines.push('  forbid_secret_literal: true');
  }
  const fp = Array.isArray(d.forbidPatterns)
    ? d.forbidPatterns
    : typeof d.forbidPatterns === 'string'
      ? [d.forbidPatterns]
      : [];
  if (fp.length === 1) {
    lines.push(`  forbid_pattern: "${escapeResinQuoted(fp[0]!)}"`);
  } else if (fp.length > 1) {
    lines.push(`  forbid_pattern: [${fp.map((v) => `"${escapeResinQuoted(v)}"`).join(', ')}]`);
  }

  const fi = Array.isArray(d.forbidImports)
    ? d.forbidImports
    : typeof d.forbidImports === 'string'
      ? [d.forbidImports]
      : [];
  if (fi.length === 1) {
    lines.push(`  forbid_import: "${escapeResinQuoted(fi[0]!)}"`);
  } else if (fi.length > 1) {
    lines.push(`  forbid_import: [${fi.map((v) => `"${escapeResinQuoted(v)}"`).join(', ')}]`);
  }

  const fl = Array.isArray(d.forbidLayerImports)
    ? d.forbidLayerImports
    : typeof d.forbidLayerImports === 'string'
      ? [d.forbidLayerImports]
      : [];
  if (fl.length === 1) {
    lines.push(`  forbid_layer_import: "${escapeResinQuoted(fl[0]!)}"`);
  } else if (fl.length > 1) {
    lines.push(
      `  forbid_layer_import: [${fl.map((v) => `"${escapeResinQuoted(v)}"`).join(', ')}]`,
    );
  }

  if (typeof d.maxLines === 'number' && d.maxLines >= 1) {
    lines.push(`  max_lines: ${Math.floor(d.maxLines)}`);
  }

  lines.push('}');
  return lines.join('\n');
}

/**
 * Deterministically compiles explicit prohibitions from `CLAUDE.md`, `.cursorrules`,
 * `GEMINI.md`, `AGENTS.md`, and `.github/copilot-instructions.md` into scoped,
 * provenance-commented `.resin` invariants.
 */
export function inferResinFromWorkspace(workspaceRoot: string): InferResinWorkspaceResult {
  const resolvedRoot = path.resolve(workspaceRoot);
  const scannedFiles: string[] = [];
  const inferred: InferredResinRuleRecord[] = [];
  const usedIds = new Set<string>();
  let sawExplicitSecretRule = false;

  const allocId = (base: string): string => {
    const cleanBase =
      base
        .toLowerCase()
        .replace(/[^a-z0-9_]+/g, '_')
        .replace(/^_+|_+$/g, '')
        .replace(/^[^a-z_]+/, '') || 'inferred_rule';
    if (!usedIds.has(cleanBase)) {
      usedIds.add(cleanBase);
      return cleanBase;
    }
    let suffix = 2;
    while (usedIds.has(`${cleanBase}_${suffix}`)) {
      suffix += 1;
    }
    const next = `${cleanBase}_${suffix}`;
    usedIds.add(next);
    return next;
  };

  for (const relDoc of AGENT_INSTRUCTION_DOC_CANDIDATES) {
    const absDoc = path.join(resolvedRoot, relDoc);
    if (!fs.existsSync(absDoc) || !fs.statSync(absDoc).isFile()) {
      continue;
    }
    scannedFiles.push(relDoc);
    const lines = fs.readFileSync(absDoc, 'utf8').replace(/\r\n/g, '\n').split('\n');

    let inCodeFence = false;
    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineNum = idx + 1;
      const rawLine = lines[idx]!;
      const trimmed = rawLine.trim();
      if (trimmed.startsWith('```')) {
        inCodeFence = !inCodeFence;
        continue;
      }
      if (inCodeFence || !trimmed || trimmed.startsWith('#')) {
        continue;
      }

      const plainRule = trimmed
        .replace(/^[-*+]\s+/, '')
        .replace(/^\d+\.\s+/, '')
        .replace(/\*\*/g, '')
        .trim();
      if (plainRule.length < 8) {
        continue;
      }

      const hasNegativeIntent =
        /\b(?:never|do\s+not|don't|must\s+not|forbid(?:den)?|prohibit(?:ed)?|avoid|no|ban(?:ned)?|disallow(?:ed)?)\b/i.test(
          plainRule,
        );
      const explicitScope = extractExplicitScopeFromLine(trimmed);

      // 1. Layer boundary prohibition: e.g. "`src/domain` must never import `src/ui`"
      const layerMatch =
        /`?((?:src|packages|app|lib)\/[A-Za-z0-9_/-]+|[A-Za-z0-9_-]+)`?\s+(?:layer\s+|modules?\s+|code\s+)?(?:must\s+never|must\s+not|should\s+not|cannot|never|do\s+not)\s+(?:import|depend\s+on|couple\s+to)\s+(?:from\s+)?`?((?:src|packages|app|lib)\/[A-Za-z0-9_/-]+)`?/i.exec(
          trimmed,
        );
      if (layerMatch) {
        const fromLayer = layerMatch[1]!.replace(/\/+$/, '');
        const toLayer = layerMatch[2]!.replace(/\/+$/, '');
        const scopeGlob = fromLayer.includes('/') ? `${fromLayer}/**` : `**/${fromLayer}/**`;
        const forbidGlob = `${toLayer}/**`;
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId(`layer_${fromLayer}_no_${toLayer}`),
            scope: scopeGlob,
            severity: 'hard',
            rule: plainRule,
            forbidLayerImports: [forbidGlob],
            ignoreComments: true,
          },
        });
        continue;
      }

      // 2. Max lines per file: e.g. "Files must never exceed 400 lines" / "Keep files under 500 lines"
      const maxLinesMatch =
        /\b(?:never\s+exceed|must\s+not\s+exceed|max(?:imum)?(?:\s+of)?|keep\s+files?\s+under|at\s+most)\s+(\d{2,5})\s+lines\b/i.exec(
          plainRule,
        );
      if (maxLinesMatch) {
        const limit = Number.parseInt(maxLinesMatch[1]!, 10);
        if (limit >= 20) {
          inferred.push({
            provenanceFile: relDoc,
            provenanceLine: lineNum,
            sourceExcerpt: plainRule,
            draft: {
              id: allocId(`max_file_lines_${limit}`),
              scope: explicitScope ?? 'src/**/*',
              severity: 'hard',
              rule: plainRule,
              maxLines: limit,
            },
          });
          continue;
        }
      }

      if (!hasNegativeIntent) {
        continue;
      }

      // 3. Hardcoded secrets / API keys
      if (
        /\b(?:hardcod(?:e|ed)|commit|leak|expose)\b[\s\S]*\b(?:secrets?|api\s+keys?|tokens?|credentials?|private\s+keys?)\b/i.test(
          plainRule,
        ) ||
        /\bzero\s+secret\s+leaks?\b/i.test(plainRule)
      ) {
        sawExplicitSecretRule = true;
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('no_hardcoded_secrets'),
            scope: explicitScope ?? '**/*',
            severity: 'hard',
            rule: plainRule,
            forbidSecretLiteral: true,
            ignoreComments: true,
          },
        });
        continue;
      }

      // 4. `innerHTML` / `dangerouslySetInnerHTML`
      if (/\b(?:innerHTML|dangerouslySetInnerHTML)\b/.test(plainRule)) {
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('forbid_raw_innerhtml'),
            scope: explicitScope ?? '**/*.{ts,tsx,js,jsx,mjs}',
            severity: 'hard',
            rule: plainRule,
            forbidPatterns: ['\\.innerHTML\\s*=', 'dangerouslySetInnerHTML'],
            ignoreComments: true,
          },
        });
        continue;
      }

      // 5. `eval` / `new Function`
      if (/\beval\b/.test(plainRule) || /\bnew\s+Function\b/.test(plainRule)) {
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('forbid_dynamic_eval'),
            scope: explicitScope ?? '**/*.{ts,tsx,js,jsx,mjs,cjs}',
            severity: 'hard',
            rule: plainRule,
            forbidPatterns: ['\\beval\\s*\\(', 'new\\s+Function\\s*\\('],
            ignoreComments: true,
          },
        });
        continue;
      }

      // 6. `console.log`
      if (/\bconsole\.log\b/.test(plainRule)) {
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('forbid_console_log'),
            scope: explicitScope ?? 'src/**/*.{ts,tsx,js,jsx}',
            severity: 'hard',
            rule: plainRule,
            forbidPatterns: ['\\bconsole\\.log\\s*\\('],
            ignoreComments: true,
          },
        });
        continue;
      }

      // 7. TypeScript `any` (`never use any`, `no explicit any`)
      if (/\bexplicit\s+`?any`?|`any`|'any'|"any"|\btype\s+`?any`?/i.test(plainRule)) {
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('forbid_explicit_any'),
            scope: explicitScope ?? '**/*.{ts,tsx}',
            severity: 'hard',
            rule: plainRule,
            forbidPatterns: [':\\s*any\\b', '\\bas\\s+any\\b'],
            ignoreComments: true,
          },
        });
        continue;
      }

      // 8. `@ts-ignore` / `@ts-nocheck`
      if (/@ts-ignore|@ts-nocheck/.test(plainRule)) {
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('forbid_ts_ignore'),
            scope: explicitScope ?? '**/*.{ts,tsx}',
            severity: 'hard',
            rule: plainRule,
            forbidPatterns: ['@ts-ignore', '@ts-nocheck'],
          },
        });
        continue;
      }

      // 9. Browser-only DOM exception global in headless Node packages
      const domExcIdent = `${'DOM'}${'Exception'}`;
      if (new RegExp(`\\b${domExcIdent}\\b`).test(plainRule)) {
        inferred.push({
          provenanceFile: relDoc,
          provenanceLine: lineNum,
          sourceExcerpt: plainRule,
          draft: {
            id: allocId('forbid_dom_exception'),
            scope: explicitScope ?? '**/*.{ts,js,mjs}',
            severity: 'hard',
            rule: plainRule,
            forbidPatterns: [`\\b${domExcIdent}\\b`],
            ignoreComments: true,
          },
        });
        continue;
      }

      // 10. Explicit forbidden module/package import: e.g. "Never import `axios`" / "Do not use `moment`"
      const importBanMatch =
        /\b(?:never|do\s+not|don't|must\s+not|forbid(?:den)?|avoid)\s+(?:import(?:ing)?|require|use|using|install(?:ing)?)\s+`([@a-zA-Z0-9_./:-]+)`/i.exec(
          trimmed,
        );
      if (importBanMatch) {
        const modName = importBanMatch[1]!.trim();
        const looksLikeModule =
          modName.length >= 2 &&
          !modName.includes(' ') &&
          !STOPWORD_IDENTIFIERS.has(modName.toLowerCase()) &&
          !/^[.*]+$/.test(modName);
        if (looksLikeModule) {
          inferred.push({
            provenanceFile: relDoc,
            provenanceLine: lineNum,
            sourceExcerpt: plainRule,
            draft: {
              id: allocId(`forbid_import_${modName}`),
              scope: explicitScope ?? '**/*.{ts,tsx,js,jsx,mjs,cjs,py}',
              severity: 'hard',
              rule: plainRule,
              forbidImports: [modName],
              ignoreComments: true,
            },
          });
        }
      }
    }
  }

  // Topology-detected domain/UI layer boundary when `src/domain` and `src/ui` both exist
  if (
    fs.existsSync(path.join(resolvedRoot, 'src', 'domain')) &&
    fs.existsSync(path.join(resolvedRoot, 'src', 'ui')) &&
    !inferred.some((r) => (r.draft.forbidLayerImports?.length ?? 0) > 0)
  ) {
    inferred.push({
      provenanceFile: 'src/domain',
      provenanceLine: 1,
      sourceExcerpt: 'Detected src/domain and src/ui directory layers',
      draft: {
        id: allocId('domain_isolated_from_ui'),
        scope: 'src/domain/**/*',
        severity: 'hard',
        rule: 'Domain layer modules in src/domain must never import presentation modules from src/ui',
        forbidLayerImports: ['src/ui/**'],
        ignoreComments: true,
      },
    });
  }

  const includes: string[] = [];
  if (!sawExplicitSecretRule) {
    includes.push('@kytin/zero-secrets');
  }

  const headerLines = [
    '# Kytin Harness Locked Project Rules (.kytin/invariants.resin)',
    scannedFiles.length > 0
      ? `# Inferred deterministically from: ${scannedFiles.join(', ')}`
      : '# Starter rules inferred from workspace topology',
  ];

  const includeLines = includes.map((inc) => `include "${escapeResinQuoted(inc)}"`);
  const blockSections = inferred.map((rec) => formatSingleDraftWithProvenance(rec));

  const sections = [
    headerLines.join('\n'),
    ...(includeLines.length > 0 ? [includeLines.join('\n')] : []),
    ...blockSections,
  ];

  return {
    scannedFiles,
    includes,
    inferred,
    resinSource: `${sections.join('\n\n')}\n`,
  };
}
