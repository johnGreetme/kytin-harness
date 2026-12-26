// Pure Deterministic `.kytin/invariants.resin` Parser, Validator, Formatter,
// Machine-Checkable Predicate Engine, Supersession Cycle Detector, & `Certified U`
// Diff/Sync Engine (`workspace/resinInvariants.ts`).
//
// Strictly zero external dependencies:
//   - ZERO `vs/*` imports and ZERO DOM / browser globals
//   - 100% backwards-compatible with plain-English `rule`-only blocks and
//     `kytin-certifier` `v0.3.1+` `ConfigDict(extra="forbid")` wire contracts.
//
// Declarative `.resin` grammar example:
//   invariant compact_non_empty_ledger {
//     scope: "ledger.py"
//     severity: hard
//     rule: "Ledger module must be non-empty and stay within 250 lines"
//     expr: "line_count <= 250 && is_empty == false"
//   }
//
//   invariant no_raw_eval {
//     scope: "src/**/*.ts"
//     severity: hard
//     rule: "Source modules must never use eval or child_process exec"
//     forbid_pattern: ["\\beval\\s*\\(", "new\\s+Function\\s*\\("]
//     forbid_import: "node:vm"
//     require_pattern: "export\\s+"
//   }

import {
  detectSecretLiteralsInSource,
  getBuiltInResinPack,
  loadTsconfigPathAliases,
  normalizeBuiltInPackName,
  resolveImportedLayerPaths,
  stripSourceCommentsPreservingLines,
  type TsconfigLayerResolutionConfig,
} from './resinStructural.js';

export type ResinSeverity = 'hard' | 'advisory';

export type ResinDiagnosticSeverity = 'error' | 'warning';

export type ResinPredicateKind =
  | 'forbid_pattern'
  | 'require_pattern'
  | 'forbid_import'
  | 'forbid_layer_import'
  | 'forbid_secret_literal'
  | 'max_lines'
  | 'expr';

export interface ResinDiagnostic {
  readonly code:
    | 'RESIN_SYNTAX_ERROR'
    | 'RESIN_UNCLOSED_STRING'
    | 'RESIN_UNCLOSED_BLOCK'
    | 'RESIN_UNCLOSED_ATTRIBUTES'
    | 'RESIN_UNKNOWN_ATTRIBUTE'
    | 'RESIN_UNKNOWN_FIELD'
    | 'RESIN_UNKNOWN_INCLUDE'
    | 'RESIN_DUPLICATE_FIELD'
    | 'RESIN_INVALID_SEVERITY'
    | 'RESIN_INVALID_REGEX'
    | 'RESIN_INVALID_EXPR'
    | 'RESIN_UNGROUNDED_EXPR'
    | 'RESIN_INVALID_MAX_LINES'
    | 'RESIN_MISSING_RULE'
    | 'RESIN_EMPTY_RULE'
    | 'RESIN_DUPLICATE_ID'
    | 'RESIN_SELF_SUPERSEDE'
    | 'RESIN_SUPERSEDE_CYCLE'
    | 'RESIN_UNKNOWN_SUPERSEDE_TARGET'
    | 'RESIN_CONFLICT_WITH_CERTIFIED_U';
  readonly severity: ResinDiagnosticSeverity;
  readonly message: string;
  readonly startLineNumber: number;
  readonly startColumn: number;
  readonly endLineNumber: number;
  readonly endColumn: number;
  readonly invariantId?: string;
}

export interface ResinInvariantBlock {
  readonly id: string;
  readonly scope: string | null;
  readonly severity: ResinSeverity;
  readonly rule: string;
  readonly forbidPatterns: readonly string[];
  readonly requirePatterns: readonly string[];
  readonly forbidImports: readonly string[];
  readonly forbidLayerImports: readonly string[];
  readonly forbidSecretLiteral: boolean;
  readonly maxLines: number | null;
  readonly ignoreComments: boolean;
  readonly expr: string | null;
  readonly hasDeterministicPredicates: boolean;
  readonly deprecated: boolean;
  readonly supersedes: string | null;
  readonly fromInclude?: string | null;
  readonly startLineNumber: number;
  readonly startColumn: number;
  readonly endLineNumber: number;
  readonly endColumn: number;
  readonly idLineNumber: number;
  readonly idStartColumn: number;
  readonly idEndColumn: number;
}

export interface ResinParseResult {
  readonly blocks: readonly ResinInvariantBlock[];
  readonly declaredBlocks?: readonly ResinInvariantBlock[];
  readonly includes?: readonly string[];
  readonly diagnostics: readonly ResinDiagnostic[];
  readonly valid: boolean;
}

export interface ResinCertifiedInvariantRef {
  readonly invariant_id: string;
  readonly statement: string;
  readonly root_cause_id?: string | null;
  readonly superseded_by?: string | null;
}

export type ResinSyncState =
  | 'synced'
  | 'pending_lock'
  | 'remote_only'
  | 'deprecated'
  | 'conflict';

export interface ResinInvariantSyncEntry {
  readonly id: string;
  readonly state: ResinSyncState;
  readonly scope: string | null;
  readonly severity: ResinSeverity;
  readonly rule: string;
  readonly forbidPatterns: readonly string[];
  readonly requirePatterns: readonly string[];
  readonly forbidImports: readonly string[];
  readonly expr: string | null;
  readonly hasDeterministicPredicates: boolean;
  readonly remoteStatement: string | null;
  readonly deprecated: boolean;
  readonly supersedes: string | null;
  readonly supersededBy: string | null;
  readonly conflictReason: string | null;
  readonly startLineNumber: number | null;
  readonly endLineNumber: number | null;
}

export interface ResinSyncValidationReport {
  readonly entries: readonly ResinInvariantSyncEntry[];
  readonly diagnostics: readonly ResinDiagnostic[];
  readonly syncedCount: number;
  readonly pendingLockCount: number;
  readonly remoteOnlyCount: number;
  readonly deprecatedCount: number;
  readonly conflictCount: number;
}

export interface ResinInvariantDraftInput {
  readonly id: string;
  readonly rule: string;
  readonly scope?: string | null;
  readonly severity?: ResinSeverity;
  readonly forbidPatterns?: string | readonly string[] | null;
  readonly forbid_pattern?: string | readonly string[] | null;
  readonly requirePatterns?: string | readonly string[] | null;
  readonly require_pattern?: string | readonly string[] | null;
  readonly forbidImports?: string | readonly string[] | null;
  readonly forbid_import?: string | readonly string[] | null;
  readonly forbidLayerImports?: string | readonly string[] | null;
  readonly forbid_layer_import?: string | readonly string[] | null;
  readonly forbidSecretLiteral?: boolean;
  readonly forbid_secret_literal?: boolean;
  readonly maxLines?: number | null;
  readonly max_lines?: number | null;
  readonly ignoreComments?: boolean;
  readonly ignore_comments?: boolean;
  readonly expr?: string | null;
  readonly deprecated?: boolean;
  readonly supersedes?: string | null;
}

export type ResinExprValue = string | number | boolean | null;

export type GroundedResinVarType = 'number' | 'boolean' | 'string';

export const GROUNDED_RESIN_EXPR_VARS: Readonly<Record<string, GroundedResinVarType>> =
  Object.freeze({
    line_count: 'number',
    char_count: 'number',
    is_empty: 'boolean',
    file_path: 'string',
  });

export type ResinCandidateFileInput =
  | {
      readonly filePath: string;
      readonly content: string;
      readonly vars?: Readonly<Record<string, ResinExprValue>>;
    }
  | {
      readonly path: string;
      readonly content: string;
      readonly vars?: Readonly<Record<string, ResinExprValue>>;
    };

export interface ResinPredicateInvariantInput {
  readonly id: string;
  readonly rule?: string;
  readonly scope?: string | null;
  readonly deprecated?: boolean;
  readonly forbidPatterns?: string | readonly string[] | null;
  readonly forbid_pattern?: string | readonly string[] | null;
  readonly requirePatterns?: string | readonly string[] | null;
  readonly require_pattern?: string | readonly string[] | null;
  readonly forbidImports?: string | readonly string[] | null;
  readonly forbid_import?: string | readonly string[] | null;
  readonly forbidLayerImports?: string | readonly string[] | null;
  readonly forbid_layer_import?: string | readonly string[] | null;
  readonly forbidSecretLiteral?: boolean;
  readonly forbid_secret_literal?: boolean;
  readonly maxLines?: number | null;
  readonly max_lines?: number | null;
  readonly ignoreComments?: boolean;
  readonly ignore_comments?: boolean;
  readonly expr?: string | null;
}

export interface ResinPredicateViolation {
  readonly invariantId: string;
  readonly predicateKind: ResinPredicateKind;
  readonly filePath: string;
  readonly line: number;
  readonly matchedText: string;
  readonly rule: string;
}

export const RESIN_IDENTIFIER_REGEX = /^[A-Za-z_][A-Za-z0-9_-]*$/;

export function isValidResinIdentifier(id: string): boolean {
  return RESIN_IDENTIFIER_REGEX.test(id);
}

export function sanitizeResinIdentifier(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/^[^A-Za-z_]+/, '');
  return cleaned || 'rule_1';
}

function normalizeStringListInput(
  primary?: string | readonly string[] | null,
  alias?: string | readonly string[] | null,
): string[] {
  const raw = primary !== undefined && primary !== null ? primary : alias;
  if (raw === undefined || raw === null) {
    return [];
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    return trimmed.length > 0 ? [trimmed] : [];
  }
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = item.trim();
    if (trimmed.length > 0) {
      out.push(trimmed);
    }
  }
  return out;
}

export function computeHasDeterministicPredicates(input: {
  readonly forbidPatterns?: readonly string[];
  readonly requirePatterns?: readonly string[];
  readonly forbidImports?: readonly string[];
  readonly forbidLayerImports?: readonly string[];
  readonly forbidSecretLiteral?: boolean;
  readonly maxLines?: number | null;
  readonly expr?: string | null;
}): boolean {
  return (
    (input.forbidPatterns?.length ?? 0) > 0 ||
    (input.requirePatterns?.length ?? 0) > 0 ||
    (input.forbidImports?.length ?? 0) > 0 ||
    (input.forbidLayerImports?.length ?? 0) > 0 ||
    Boolean(input.forbidSecretLiteral) ||
    (typeof input.maxLines === 'number' && input.maxLines >= 1) ||
    Boolean(input.expr && input.expr.trim().length > 0)
  );
}

// ---------------------------------------------------------------------------
// Pure Recursive-Descent `expr` Validator & AST Evaluator
// Operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`
// ---------------------------------------------------------------------------

type ExprCompareOp = '==' | '!=' | '<' | '<=' | '>' | '>=';

type ExprAstNode =
  | {
      readonly kind: 'literal';
      readonly value: ResinExprValue;
      readonly startOffset: number;
      readonly endOffset: number;
    }
  | {
      readonly kind: 'ident';
      readonly name: string;
      readonly startOffset: number;
      readonly endOffset: number;
    }
  | {
      readonly kind: 'not';
      readonly operand: ExprAstNode;
      readonly startOffset: number;
      readonly endOffset: number;
    }
  | {
      readonly kind: 'logical';
      readonly op: '&&' | '||';
      readonly left: ExprAstNode;
      readonly right: ExprAstNode;
      readonly startOffset: number;
      readonly endOffset: number;
    }
  | {
      readonly kind: 'compare';
      readonly op: ExprCompareOp;
      readonly left: ExprAstNode;
      readonly right: ExprAstNode;
      readonly startOffset: number;
      readonly endOffset: number;
    };

interface ExprToken {
  readonly kind: 'ident' | 'number' | 'string' | 'op' | 'lparen' | 'rparen' | 'eof';
  readonly value: string;
  readonly startOffset: number;
  readonly endOffset: number;
}

interface ExprSourcePositionMapper {
  (innerOffset: number): { readonly line: number; readonly col: number };
}

function defaultPositionMapper(
  exprSource: string,
  baseLine = 1,
  baseCol = 1,
): ExprSourcePositionMapper {
  return (innerOffset: number) => {
    const clamped = Math.max(0, Math.min(innerOffset, exprSource.length));
    let line = baseLine;
    let col = baseCol;
    for (let idx = 0; idx < clamped; idx++) {
      if (exprSource[idx] === '\n') {
        line += 1;
        col = 1;
      } else {
        col += 1;
      }
    }
    return { line, col };
  };
}

function tokenizeExpr(
  exprSource: string,
  mapPos: ExprSourcePositionMapper,
  invariantId?: string,
): { readonly tokens: readonly ExprToken[]; readonly error: ResinDiagnostic | null } {
  const tokens: ExprToken[] = [];
  let i = 0;
  const len = exprSource.length;

  const makeError = (startOff: number, endOff: number, message: string): ResinDiagnostic => {
    const start = mapPos(startOff);
    const end = mapPos(Math.max(startOff + 1, endOff));
    return {
      code: 'RESIN_INVALID_EXPR',
      severity: 'error',
      message,
      startLineNumber: start.line,
      startColumn: start.col,
      endLineNumber: end.line,
      endColumn: end.col,
      ...(invariantId ? { invariantId } : {}),
    };
  };

  while (i < len) {
    const ch = exprSource[i]!;
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i += 1;
      continue;
    }

    const start = i;

    if (ch === '(') {
      i += 1;
      tokens.push({ kind: 'lparen', value: '(', startOffset: start, endOffset: i });
      continue;
    }
    if (ch === ')') {
      i += 1;
      tokens.push({ kind: 'rparen', value: ')', startOffset: start, endOffset: i });
      continue;
    }

    const three = exprSource.slice(i, i + 3);
    if (three === '===' || three === '!==') {
      return {
        tokens,
        error: makeError(
          start,
          start + 3,
          `Unsupported operator "${three}" in expr; use "${three.slice(0, 2)}" instead.`,
        ),
      };
    }

    const two = exprSource.slice(i, i + 2);
    if (
      two === '==' ||
      two === '!=' ||
      two === '<=' ||
      two === '>=' ||
      two === '&&' ||
      two === '||'
    ) {
      i += 2;
      tokens.push({ kind: 'op', value: two, startOffset: start, endOffset: i });
      continue;
    }

    if (ch === '<' || ch === '>' || ch === '!') {
      i += 1;
      tokens.push({ kind: 'op', value: ch, startOffset: start, endOffset: i });
      continue;
    }

    if (ch === '=' || ch === '&' || ch === '|') {
      return {
        tokens,
        error: makeError(
          start,
          start + 1,
          `Invalid operator "${ch}" in expr; supported operators are ==, !=, <, <=, >, >=, &&, ||, !.`,
        ),
      };
    }

    if (/[0-9]/.test(ch) || (ch === '-' && i + 1 < len && /[0-9]/.test(exprSource[i + 1]!))) {
      let num = '';
      if (ch === '-') {
        num += '-';
        i += 1;
      }
      while (i < len && /[0-9]/.test(exprSource[i]!)) {
        num += exprSource[i]!;
        i += 1;
      }
      if (i < len && exprSource[i] === '.') {
        num += '.';
        i += 1;
        if (i >= len || !/[0-9]/.test(exprSource[i]!)) {
          return {
            tokens,
            error: makeError(start, i, `Malformed numeric literal "${num}" in expr.`),
          };
        }
        while (i < len && /[0-9]/.test(exprSource[i]!)) {
          num += exprSource[i]!;
          i += 1;
        }
      }
      tokens.push({ kind: 'number', value: num, startOffset: start, endOffset: i });
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let strVal = '';
      let closed = false;
      while (i < len) {
        const c = exprSource[i]!;
        if (c === '\\') {
          i += 1;
          if (i >= len) {
            break;
          }
          strVal += exprSource[i]!;
          i += 1;
          continue;
        }
        if (c === quote) {
          i += 1;
          closed = true;
          break;
        }
        strVal += c;
        i += 1;
      }
      if (!closed) {
        return {
          tokens,
          error: makeError(start, i, `Unclosed string literal in expr; expected closing ${quote}.`),
        };
      }
      tokens.push({ kind: 'string', value: strVal, startOffset: start, endOffset: i });
      continue;
    }

    if (/[A-Za-z_]/.test(ch)) {
      let ident = '';
      while (i < len && /[A-Za-z0-9_.-]/.test(exprSource[i]!)) {
        ident += exprSource[i]!;
        i += 1;
      }
      if (ident.startsWith('.') || ident.endsWith('.') || ident.includes('..')) {
        return {
          tokens,
          error: makeError(start, i, `Invalid identifier "${ident}" in expr.`),
        };
      }
      tokens.push({ kind: 'ident', value: ident, startOffset: start, endOffset: i });
      continue;
    }

    return {
      tokens,
      error: makeError(
        start,
        start + 1,
        `Unexpected character "${ch}" in expr; supported operators are ==, !=, <, <=, >, >=, &&, ||, !.`,
      ),
    };
  }

  tokens.push({ kind: 'eof', value: '', startOffset: len, endOffset: len });
  return { tokens, error: null };
}

export interface ResinExprValidationResult {
  readonly valid: boolean;
  readonly ast: ExprAstNode | null;
  readonly diagnostic: ResinDiagnostic | null;
}

export function validateResinExpr(
  exprSource: string,
  options?: {
    readonly baseLine?: number;
    readonly baseCol?: number;
    readonly mapPosition?: ExprSourcePositionMapper;
    readonly invariantId?: string;
    readonly groundedVars?: Readonly<Record<string, GroundedResinVarType>>;
  },
): ResinExprValidationResult {
  const mapPos =
    options?.mapPosition ??
    defaultPositionMapper(exprSource, options?.baseLine ?? 1, options?.baseCol ?? 1);
  const invId = options?.invariantId;
  const effectiveGroundedVars: Record<string, GroundedResinVarType> = {
    ...GROUNDED_RESIN_EXPR_VARS,
    ...(options?.groundedVars ?? {}),
  };

  const makeDiag = (
    startOff: number,
    endOff: number,
    message: string,
    code: 'RESIN_INVALID_EXPR' | 'RESIN_UNGROUNDED_EXPR' = 'RESIN_INVALID_EXPR',
  ): ResinDiagnostic => {
    const start = mapPos(startOff);
    const end = mapPos(Math.max(startOff + 1, endOff));
    return {
      code,
      severity: 'error',
      message,
      startLineNumber: start.line,
      startColumn: start.col,
      endLineNumber: end.line,
      endColumn: end.col,
      ...(invId ? { invariantId: invId } : {}),
    };
  };

  if (!exprSource.trim()) {
    return {
      valid: false,
      ast: null,
      diagnostic: makeDiag(0, Math.max(1, exprSource.length), 'Field `expr` must not be empty.'),
    };
  }

  const lexed = tokenizeExpr(exprSource, mapPos, invId);
  if (lexed.error) {
    return { valid: false, ast: null, diagnostic: lexed.error };
  }

  const toks = lexed.tokens;
  let pos = 0;
  const peek = (): ExprToken => toks[Math.min(pos, toks.length - 1)]!;
  const consume = (): ExprToken => {
    const t = peek();
    if (pos < toks.length - 1) {
      pos += 1;
    }
    return t;
  };

  let parseError: ResinDiagnostic | null = null;

  const parseOr = (): ExprAstNode | null => {
    let left = parseAnd();
    if (!left || parseError) {
      return null;
    }
    while (peek().kind === 'op' && peek().value === '||') {
      const opTok = consume();
      const right = parseAnd();
      if (!right) {
        if (!parseError) {
          parseError = makeDiag(
            opTok.startOffset,
            opTok.endOffset,
            'Expected right-hand expression after `||`.',
          );
        }
        return null;
      }
      left = {
        kind: 'logical',
        op: '||',
        left,
        right,
        startOffset: left.startOffset,
        endOffset: right.endOffset,
      };
    }
    return left;
  };

  const parseAnd = (): ExprAstNode | null => {
    let left = parseNot();
    if (!left || parseError) {
      return null;
    }
    while (peek().kind === 'op' && peek().value === '&&') {
      const opTok = consume();
      const right = parseNot();
      if (!right) {
        if (!parseError) {
          parseError = makeDiag(
            opTok.startOffset,
            opTok.endOffset,
            'Expected right-hand expression after `&&`.',
          );
        }
        return null;
      }
      left = {
        kind: 'logical',
        op: '&&',
        left,
        right,
        startOffset: left.startOffset,
        endOffset: right.endOffset,
      };
    }
    return left;
  };

  const parseNot = (): ExprAstNode | null => {
    if (peek().kind === 'op' && peek().value === '!') {
      const bangTok = consume();
      const operand = parseNot();
      if (!operand) {
        if (!parseError) {
          parseError = makeDiag(
            bangTok.startOffset,
            bangTok.endOffset,
            'Expected expression after `!`.',
          );
        }
        return null;
      }
      return {
        kind: 'not',
        operand,
        startOffset: bangTok.startOffset,
        endOffset: operand.endOffset,
      };
    }
    return parseComparison();
  };

  const isCompareOp = (val: string): val is ExprCompareOp =>
    val === '==' || val === '!=' || val === '<' || val === '<=' || val === '>' || val === '>=';

  const parseComparison = (): ExprAstNode | null => {
    const left = parsePrimary();
    if (!left || parseError) {
      return null;
    }
    const nextTok = peek();
    if (nextTok.kind === 'op' && isCompareOp(nextTok.value)) {
      const opTok = consume();
      const right = parsePrimary();
      if (!right) {
        if (!parseError) {
          parseError = makeDiag(
            opTok.startOffset,
            opTok.endOffset,
            `Expected right-hand operand after \`${opTok.value}\`.`,
          );
        }
        return null;
      }
      if (peek().kind === 'op' && isCompareOp(peek().value)) {
        const chained = peek();
        parseError = makeDiag(
          chained.startOffset,
          chained.endOffset,
          `Chained comparison \`${chained.value}\` is ambiguous; combine comparisons with \`&&\`.`,
        );
        return null;
      }
      return {
        kind: 'compare',
        op: opTok.value as ExprCompareOp,
        left,
        right,
        startOffset: left.startOffset,
        endOffset: right.endOffset,
      };
    }
    return left;
  };

  const parsePrimary = (): ExprAstNode | null => {
    const t = peek();
    if (t.kind === 'lparen') {
      const openTok = consume();
      const inner = parseOr();
      if (!inner) {
        if (!parseError) {
          parseError = makeDiag(
            openTok.startOffset,
            openTok.endOffset,
            'Expected expression inside `(...)`.',
          );
        }
        return null;
      }
      if (peek().kind !== 'rparen') {
        parseError = makeDiag(
          openTok.startOffset,
          openTok.endOffset,
          'Unclosed `(` in expr; expected matching `)`.',
        );
        return null;
      }
      consume();
      return inner;
    }
    if (t.kind === 'number') {
      consume();
      return {
        kind: 'literal',
        value: Number(t.value),
        startOffset: t.startOffset,
        endOffset: t.endOffset,
      };
    }
    if (t.kind === 'string') {
      consume();
      return {
        kind: 'literal',
        value: t.value,
        startOffset: t.startOffset,
        endOffset: t.endOffset,
      };
    }
    if (t.kind === 'ident') {
      consume();
      if (t.value === 'true') {
        return {
          kind: 'literal',
          value: true,
          startOffset: t.startOffset,
          endOffset: t.endOffset,
        };
      }
      if (t.value === 'false') {
        return {
          kind: 'literal',
          value: false,
          startOffset: t.startOffset,
          endOffset: t.endOffset,
        };
      }
      if (t.value === 'null') {
        return {
          kind: 'literal',
          value: null,
          startOffset: t.startOffset,
          endOffset: t.endOffset,
        };
      }
      return {
        kind: 'ident',
        name: t.value,
        startOffset: t.startOffset,
        endOffset: t.endOffset,
      };
    }

    if (t.kind === 'eof') {
      return null;
    }

    parseError = makeDiag(
      t.startOffset,
      Math.max(t.startOffset + 1, t.endOffset),
      `Unexpected token "${t.value}" in \`expr\`.`,
    );
    return null;
  };

  const ast = parseOr();
  if (parseError || !ast) {
    return {
      valid: false,
      ast: null,
      diagnostic: parseError ?? makeDiag(0, exprSource.length, 'Invalid `expr` syntax.'),
    };
  }

  if (peek().kind !== 'eof') {
    const extra = peek();
    return {
      valid: false,
      ast: null,
      diagnostic: makeDiag(
        extra.startOffset,
        Math.max(extra.startOffset + 1, extra.endOffset),
        `Unexpected token "${extra.value}" in \`expr\`.`,
      ),
    };
  }

  let typeError: ResinDiagnostic | null = null;
  let referencedIdentCount = 0;

  const inferNodeType = (node: ExprAstNode): GroundedResinVarType | null => {
    switch (node.kind) {
      case 'literal': {
        if (typeof node.value === 'number') {
          return 'number';
        }
        if (typeof node.value === 'boolean') {
          return 'boolean';
        }
        if (typeof node.value === 'string') {
          return 'string';
        }
        typeError =
          typeError ??
          makeDiag(
            node.startOffset,
            node.endOffset,
            'Unsupported `null` literal in `expr`; expected typed number, boolean, or string.',
          );
        return null;
      }
      case 'ident': {
        referencedIdentCount += 1;
        const groundedType = effectiveGroundedVars[node.name];
        if (!groundedType) {
          const allowedList = Object.keys(effectiveGroundedVars).sort().join(', ');
          typeError =
            typeError ??
            makeDiag(
              node.startOffset,
              node.endOffset,
              `Ungrounded identifier "${node.name}" in \`expr\`. Only grounded typed variables (${allowedList}) are supported; use \`forbid_pattern\` or \`require_pattern\` for source-text rules.`,
              'RESIN_UNGROUNDED_EXPR',
            );
          return null;
        }
        return groundedType;
      }
      case 'not': {
        const innerT = inferNodeType(node.operand);
        if (innerT === null) {
          return null;
        }
        if (innerT !== 'boolean') {
          typeError =
            typeError ??
            makeDiag(
              node.startOffset,
              node.endOffset,
              `Logical negation \`!\` requires a boolean expression, got ${innerT}.`,
            );
          return null;
        }
        return 'boolean';
      }
      case 'logical': {
        const lType = inferNodeType(node.left);
        const rType = inferNodeType(node.right);
        if (lType === null || rType === null) {
          return null;
        }
        if (lType !== 'boolean' || rType !== 'boolean') {
          typeError =
            typeError ??
            makeDiag(
              node.startOffset,
              node.endOffset,
              `Logical operator \`${node.op}\` requires boolean operands, got ${lType} and ${rType}.`,
            );
          return null;
        }
        return 'boolean';
      }
      case 'compare': {
        const lType = inferNodeType(node.left);
        const rType = inferNodeType(node.right);
        if (lType === null || rType === null) {
          return null;
        }
        if (node.op === '<' || node.op === '<=' || node.op === '>' || node.op === '>=') {
          if (lType !== 'number' || rType !== 'number') {
            typeError =
              typeError ??
              makeDiag(
                node.startOffset,
                node.endOffset,
                `Ordered comparison \`${node.op}\` requires numeric operands, got ${lType} and ${rType}.`,
              );
            return null;
          }
          return 'boolean';
        }
        if (lType !== rType) {
          typeError =
            typeError ??
            makeDiag(
              node.startOffset,
              node.endOffset,
              `Type mismatch in \`${node.op}\` comparison: cannot compare ${lType} with ${rType}.`,
            );
          return null;
        }
        return 'boolean';
      }
    }
  };

  const rootType = inferNodeType(ast);
  if (typeError || rootType === null) {
    return {
      valid: false,
      ast: null,
      diagnostic: typeError ?? makeDiag(0, exprSource.length, 'Invalid typed `expr`.'),
    };
  }
  if (rootType !== 'boolean') {
    return {
      valid: false,
      ast: null,
      diagnostic: makeDiag(
        ast.startOffset,
        ast.endOffset,
        `Field \`expr\` must evaluate to a boolean predicate, got ${rootType}.`,
      ),
    };
  }
  if (referencedIdentCount === 0) {
    return {
      valid: false,
      ast: null,
      diagnostic: makeDiag(
        ast.startOffset,
        ast.endOffset,
        'Constant-only `expr` is ungrounded; reference at least one grounded typed variable.',
        'RESIN_UNGROUNDED_EXPR',
      ),
    };
  }

  return { valid: true, ast, diagnostic: null };
}

function collectExprIdentifiers(node: ExprAstNode, out = new Set<string>()): Set<string> {
  switch (node.kind) {
    case 'literal':
      return out;
    case 'ident':
      out.add(node.name);
      return out;
    case 'not':
      return collectExprIdentifiers(node.operand, out);
    case 'logical':
    case 'compare':
      collectExprIdentifiers(node.left, out);
      collectExprIdentifiers(node.right, out);
      return out;
  }
}

function evaluateExprAst(
  node: ExprAstNode,
  env: Readonly<Record<string, ResinExprValue>>,
): ResinExprValue {
  switch (node.kind) {
    case 'literal':
      return node.value;
    case 'ident':
      return env[node.name] ?? null;
    case 'not':
      return !Boolean(evaluateExprAst(node.operand, env));
    case 'logical': {
      if (node.op === '&&') {
        return (
          Boolean(evaluateExprAst(node.left, env)) && Boolean(evaluateExprAst(node.right, env))
        );
      }
      return Boolean(evaluateExprAst(node.left, env)) || Boolean(evaluateExprAst(node.right, env));
    }
    case 'compare': {
      const l = evaluateExprAst(node.left, env);
      const r = evaluateExprAst(node.right, env);
      switch (node.op) {
        case '==':
          return l === r;
        case '!=':
          return l !== r;
        case '<':
          return typeof l === 'number' && typeof r === 'number'
            ? l < r
            : String(l ?? '') < String(r ?? '');
        case '<=':
          return typeof l === 'number' && typeof r === 'number'
            ? l <= r
            : String(l ?? '') <= String(r ?? '');
        case '>':
          return typeof l === 'number' && typeof r === 'number'
            ? l > r
            : String(l ?? '') > String(r ?? '');
        case '>=':
          return typeof l === 'number' && typeof r === 'number'
            ? l >= r
            : String(l ?? '') >= String(r ?? '');
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Lexer with Exact 1-Based Line, Column, & Source Offset Tracking
// ---------------------------------------------------------------------------

type TokenKind =
  | 'ident'
  | 'string'
  | 'number'
  | 'op'
  | 'lbrace'
  | 'rbrace'
  | 'lbracket'
  | 'rbracket'
  | 'lparen'
  | 'rparen'
  | 'colon'
  | 'comma'
  | 'eof';

interface StringCharPos {
  readonly line: number;
  readonly col: number;
}

interface Token {
  readonly kind: TokenKind;
  readonly value: string;
  readonly line: number;
  readonly col: number;
  readonly endLine: number;
  readonly endCol: number;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly stringClosed?: boolean;
  readonly stringCharPositions?: readonly StringCharPos[];
}

function tokenizeResin(source: string): {
  readonly tokens: readonly Token[];
  readonly diagnostics: ResinDiagnostic[];
} {
  const tokens: Token[] = [];
  const diagnostics: ResinDiagnostic[] = [];

  let i = 0;
  let line = 1;
  let col = 1;
  const len = source.length;

  const advance = (): string => {
    const ch = source[i] ?? '';
    i += 1;
    if (ch === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
    return ch;
  };

  while (i < len) {
    const ch = source[i]!;

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      advance();
      continue;
    }

    if (ch === '#') {
      while (i < len && source[i] !== '\n') {
        advance();
      }
      continue;
    }

    if (ch === '/' && source[i + 1] === '/') {
      while (i < len && source[i] !== '\n') {
        advance();
      }
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const startLine = line;
      const startCol = col;
      advance();
      advance();
      let closed = false;
      while (i < len) {
        if (source[i] === '*' && source[i + 1] === '/') {
          advance();
          advance();
          closed = true;
          break;
        }
        advance();
      }
      if (!closed) {
        diagnostics.push({
          code: 'RESIN_SYNTAX_ERROR',
          severity: 'error',
          message: 'Unclosed block comment `/* ... */` in .resin file.',
          startLineNumber: startLine,
          startColumn: startCol,
          endLineNumber: line,
          endColumn: col,
        });
      }
      continue;
    }

    const startLine = line;
    const startCol = col;
    const startOffset = i;

    if (ch === '{') {
      advance();
      tokens.push({
        kind: 'lbrace',
        value: '{',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === '}') {
      advance();
      tokens.push({
        kind: 'rbrace',
        value: '}',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === '[') {
      advance();
      tokens.push({
        kind: 'lbracket',
        value: '[',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === ']') {
      advance();
      tokens.push({
        kind: 'rbracket',
        value: ']',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === '(') {
      advance();
      tokens.push({
        kind: 'lparen',
        value: '(',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === ')') {
      advance();
      tokens.push({
        kind: 'rparen',
        value: ')',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === ':') {
      advance();
      tokens.push({
        kind: 'colon',
        value: ':',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === ',') {
      advance();
      tokens.push({
        kind: 'comma',
        value: ',',
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }

    if (ch === '"') {
      advance();
      let out = '';
      const charPositions: StringCharPos[] = [];
      let closed = false;
      while (i < len) {
        const c = source[i]!;
        if (c === '\n' || c === '\r') {
          break;
        }
        if (c === '\\') {
          const escLine = line;
          const escCol = col;
          advance();
          if (i >= len) {
            break;
          }
          const escCharLine = line;
          const escCharCol = col;
          const esc = advance();
          if (esc === 'n') {
            out += '\n';
            charPositions.push({ line: escLine, col: escCol });
          } else if (esc === 't') {
            out += '\t';
            charPositions.push({ line: escLine, col: escCol });
          } else if (esc === 'r') {
            out += '\r';
            charPositions.push({ line: escLine, col: escCol });
          } else if (esc === '"') {
            out += '"';
            charPositions.push({ line: escLine, col: escCol });
          } else if (esc === '\\') {
            out += '\\';
            charPositions.push({ line: escLine, col: escCol });
          } else {
            out += '\\' + esc;
            charPositions.push({ line: escLine, col: escCol });
            charPositions.push({ line: escCharLine, col: escCharCol });
          }
          continue;
        }
        if (c === '"') {
          advance();
          closed = true;
          break;
        }
        charPositions.push({ line, col });
        out += advance();
      }

      if (!closed) {
        diagnostics.push({
          code: 'RESIN_UNCLOSED_STRING',
          severity: 'error',
          message: 'Unclosed string literal; expected closing `"`.',
          startLineNumber: startLine,
          startColumn: startCol,
          endLineNumber: line,
          endColumn: col,
        });
      }

      tokens.push({
        kind: 'string',
        value: out,
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
        stringClosed: closed,
        stringCharPositions: charPositions,
      });
      continue;
    }

    const three = source.slice(i, i + 3);
    if (three === '===' || three === '!==') {
      advance();
      advance();
      advance();
      tokens.push({
        kind: 'op',
        value: three,
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    const two = source.slice(i, i + 2);
    if (
      two === '==' ||
      two === '!=' ||
      two === '<=' ||
      two === '>=' ||
      two === '&&' ||
      two === '||'
    ) {
      advance();
      advance();
      tokens.push({
        kind: 'op',
        value: two,
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }
    if (ch === '<' || ch === '>' || ch === '!' || ch === '=' || ch === '&' || ch === '|') {
      advance();
      tokens.push({
        kind: 'op',
        value: ch,
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }

    if (/[0-9]/.test(ch) || (ch === '-' && i + 1 < len && /[0-9]/.test(source[i + 1]!))) {
      let num = '';
      if (ch === '-') {
        num += advance();
      }
      while (i < len && /[0-9.]/.test(source[i]!)) {
        num += advance();
      }
      tokens.push({
        kind: 'number',
        value: num,
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }

    if (/[A-Za-z_]/.test(ch)) {
      let ident = '';
      while (i < len && /[A-Za-z0-9_.-]/.test(source[i]!)) {
        ident += advance();
      }
      tokens.push({
        kind: 'ident',
        value: ident,
        line: startLine,
        col: startCol,
        endLine: line,
        endCol: col,
        startOffset,
        endOffset: i,
      });
      continue;
    }

    const badChar = advance();
    diagnostics.push({
      code: 'RESIN_SYNTAX_ERROR',
      severity: 'error',
      message: `Unexpected character "${badChar}" in .resin file.`,
      startLineNumber: startLine,
      startColumn: startCol,
      endLineNumber: line,
      endColumn: col,
    });
  }

  tokens.push({
    kind: 'eof',
    value: '',
    line,
    col,
    endLine: line,
    endCol: col,
    startOffset: len,
    endOffset: len,
  });

  return { tokens, diagnostics };
}

// ---------------------------------------------------------------------------
// Parser & Semantic Validator (`parseResinFile`)
// ---------------------------------------------------------------------------

const KNOWN_RESIN_FIELDS = new Set<string>([
  'scope',
  'severity',
  'rule',
  'forbid_pattern',
  'require_pattern',
  'forbid_import',
  'forbid_layer_import',
  'forbid_secret_literal',
  'max_lines',
  'ignore_comments',
  'expr',
  'supersedes',
  'deprecated',
]);

function mapStringTokenOffset(tok: Token): ExprSourcePositionMapper {
  const positions = tok.stringCharPositions ?? [];
  return (innerOffset: number) => {
    if (positions.length === 0) {
      return { line: tok.line, col: tok.col + 1 };
    }
    if (innerOffset < positions.length) {
      return positions[Math.max(0, innerOffset)]!;
    }
    const last = positions[positions.length - 1]!;
    return { line: last.line, col: last.col + (innerOffset - positions.length + 1) };
  };
}

function validateRegexToken(
  fieldName: 'forbid_pattern' | 'require_pattern',
  strTok: Token,
  invId: string,
  diagnostics: ResinDiagnostic[],
): string | null {
  if (!strTok.value) {
    diagnostics.push({
      code: 'RESIN_INVALID_REGEX',
      severity: 'error',
      message: `Field \`${fieldName}\` in invariant "${invId}" must not be an empty regex pattern.`,
      startLineNumber: strTok.line,
      startColumn: strTok.col,
      endLineNumber: strTok.endLine,
      endColumn: strTok.endCol,
      invariantId: invId,
    });
    return null;
  }
  try {
    void new RegExp(strTok.value, 'm');
    return strTok.value;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      code: 'RESIN_INVALID_REGEX',
      severity: 'error',
      message: `Invalid regular expression in \`${fieldName}\` for invariant "${invId}": ${detail}`,
      startLineNumber: strTok.line,
      startColumn: strTok.col,
      endLineNumber: strTok.endLine,
      endColumn: strTok.endCol,
      invariantId: invId,
    });
    return null;
  }
}

export interface ParseResinOptions {
  readonly expandIncludes?: boolean;
  readonly resolveInclude?: (spec: string) => string | null;
  readonly groundedVars?: Readonly<Record<string, GroundedResinVarType>>;
}

function draftToSyntheticIncludedBlock(
  draft: ResinInvariantDraftInput,
  includeSpec: string,
  lineNum: number,
  colNum: number,
): ResinInvariantBlock {
  const forbidPatterns = normalizeStringListInput(draft.forbidPatterns, draft.forbid_pattern);
  const requirePatterns = normalizeStringListInput(draft.requirePatterns, draft.require_pattern);
  const forbidImports = normalizeStringListInput(draft.forbidImports, draft.forbid_import);
  const forbidLayerImports = normalizeStringListInput(
    draft.forbidLayerImports,
    draft.forbid_layer_import,
  );
  const forbidSecretLiteral = Boolean(draft.forbidSecretLiteral ?? draft.forbid_secret_literal);
  const rawMax = draft.maxLines ?? draft.max_lines ?? null;
  const maxLines = typeof rawMax === 'number' && rawMax >= 1 ? Math.floor(rawMax) : null;
  const ignoreComments = Boolean(draft.ignoreComments ?? draft.ignore_comments);
  const expr = draft.expr?.trim() || null;

  return {
    id: sanitizeResinIdentifier(draft.id),
    scope: draft.scope?.trim() || null,
    severity: draft.severity === 'advisory' ? 'advisory' : 'hard',
    rule: draft.rule.trim(),
    forbidPatterns,
    requirePatterns,
    forbidImports,
    forbidLayerImports,
    forbidSecretLiteral,
    maxLines,
    ignoreComments,
    expr,
    hasDeterministicPredicates: computeHasDeterministicPredicates({
      forbidPatterns,
      requirePatterns,
      forbidImports,
      forbidLayerImports,
      forbidSecretLiteral,
      maxLines,
      expr,
    }),
    deprecated: Boolean(draft.deprecated),
    supersedes: draft.supersedes?.trim() || null,
    fromInclude: includeSpec,
    startLineNumber: lineNum,
    startColumn: colNum,
    endLineNumber: lineNum,
    endColumn: colNum,
    idLineNumber: lineNum,
    idStartColumn: colNum,
    idEndColumn: colNum,
  };
}

export function parseResinFile(source: string, options?: ParseResinOptions): ResinParseResult {
  const { tokens, diagnostics } = tokenizeResin(source);
  const declaredBlocks: ResinInvariantBlock[] = [];
  const includedBlocks: ResinInvariantBlock[] = [];
  const includes: string[] = [];
  const expandIncludes = options?.expandIncludes ?? true;
  let cursor = 0;

  const peek = (offset = 0): Token => tokens[Math.min(cursor + offset, tokens.length - 1)]!;
  const next = (): Token => {
    const tok = peek();
    if (cursor < tokens.length - 1) {
      cursor += 1;
    }
    return tok;
  };

  const recoverToNextBlock = (): void => {
    while (peek().kind !== 'eof') {
      if (peek().kind === 'rbrace') {
        next();
        return;
      }
      if (peek().kind === 'ident' && peek().value === 'invariant') {
        return;
      }
      next();
    }
  };

  const parseStringOrStringArrayField = (
    fieldName: 'forbid_pattern' | 'require_pattern' | 'forbid_import' | 'forbid_layer_import',
    invId: string,
  ): Token[] => {
    const collected: Token[] = [];
    const first = peek();
    if (first.kind === 'string') {
      collected.push(next());
      return collected;
    }
    if (first.kind === 'lbracket') {
      const openBracket = next();
      let closed = false;
      while (peek().kind !== 'eof') {
        if (peek().kind === 'rbracket') {
          next();
          closed = true;
          break;
        }
        if (
          peek().kind === 'rbrace' ||
          (peek().kind === 'ident' && peek().value === 'invariant')
        ) {
          break;
        }
        const elem = peek();
        if (elem.kind !== 'string') {
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message: `Expected quoted string element inside \`${fieldName}: [...]\` in invariant "${invId}", found "${elem.value || elem.kind}".`,
            startLineNumber: elem.line,
            startColumn: elem.col,
            endLineNumber: elem.endLine,
            endColumn: elem.endCol,
            invariantId: invId,
          });
          next();
        } else {
          collected.push(next());
        }
        if (peek().kind === 'comma') {
          next();
        }
      }
      if (!closed) {
        diagnostics.push({
          code: 'RESIN_SYNTAX_ERROR',
          severity: 'error',
          message: `Unclosed array \`[\` in field \`${fieldName}\` of invariant "${invId}"; expected \`]\`.`,
          startLineNumber: openBracket.line,
          startColumn: openBracket.col,
          endLineNumber: peek().line,
          endColumn: peek().col,
          invariantId: invId,
        });
      }
      return collected;
    }

    diagnostics.push({
      code: 'RESIN_SYNTAX_ERROR',
      severity: 'error',
      message: `Field \`${fieldName}\` in invariant "${invId}" must be a quoted string or array of strings (e.g., \`${fieldName}: "..."\` or \`${fieldName}: ["..."]\`).`,
      startLineNumber: first.line,
      startColumn: first.col,
      endLineNumber: first.endLine,
      endColumn: first.endCol,
      invariantId: invId,
    });
    if (first.kind !== 'rbrace' && first.kind !== 'eof') {
      next();
    }
    return collected;
  };

  const parseAttributeBracketInto = (
    state: { deprecated: boolean; supersedes: string | null },
    invId?: string,
  ): void => {
    const openBracket = next();
    let closedBracket = false;

    while (peek().kind !== 'eof') {
      if (peek().kind === 'rbracket') {
        next();
        closedBracket = true;
        break;
      }
      const attrTok = peek();
      if (attrTok.kind !== 'ident') {
        diagnostics.push({
          code: 'RESIN_SYNTAX_ERROR',
          severity: 'error',
          message: `Expected attribute name inside \`[...]\`, found "${attrTok.value || attrTok.kind}".`,
          startLineNumber: attrTok.line,
          startColumn: attrTok.col,
          endLineNumber: attrTok.endLine,
          endColumn: attrTok.endCol,
          ...(invId ? { invariantId: invId } : {}),
        });
        next();
        continue;
      }
      next();

      if (attrTok.value === 'deprecated') {
        state.deprecated = true;
      } else if (attrTok.value === 'supersedes') {
        if (peek().kind !== 'colon') {
          const bad = peek();
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message: 'Expected `:` after `supersedes` attribute.',
            startLineNumber: bad.line,
            startColumn: bad.col,
            endLineNumber: bad.endLine,
            endColumn: bad.endCol,
            ...(invId ? { invariantId: invId } : {}),
          });
        } else {
          next();
          const targetTok = peek();
          if (
            (targetTok.kind === 'ident' || targetTok.kind === 'string') &&
            isValidResinIdentifier(targetTok.value)
          ) {
            next();
            state.supersedes = targetTok.value;
          } else {
            diagnostics.push({
              code: 'RESIN_SYNTAX_ERROR',
              severity: 'error',
              message: 'Expected superseded rule identifier after `supersedes:`.',
              startLineNumber: targetTok.line,
              startColumn: targetTok.col,
              endLineNumber: targetTok.endLine,
              endColumn: targetTok.endCol,
              ...(invId ? { invariantId: invId } : {}),
            });
            if (
              targetTok.kind !== 'rbracket' &&
              targetTok.kind !== 'lbrace' &&
              targetTok.kind !== 'eof'
            ) {
              next();
            }
          }
        }
      } else {
        diagnostics.push({
          code: 'RESIN_UNKNOWN_ATTRIBUTE',
          severity: 'error',
          message: `Unknown invariant attribute "${attrTok.value}". Supported attributes: \`deprecated\`, \`supersedes: <id>\`.`,
          startLineNumber: attrTok.line,
          startColumn: attrTok.col,
          endLineNumber: attrTok.endLine,
          endColumn: attrTok.endCol,
          ...(invId ? { invariantId: invId } : {}),
        });
      }

      if (peek().kind === 'comma') {
        next();
      } else if (
        peek().kind !== 'rbracket' &&
        (peek().kind === 'lbrace' || (peek().kind === 'ident' && peek().value === 'invariant'))
      ) {
        break;
      }
    }

    if (!closedBracket) {
      diagnostics.push({
        code: 'RESIN_UNCLOSED_ATTRIBUTES',
        severity: 'error',
        message: `Unclosed attribute list \`[\`${invId ? ` on invariant "${invId}"` : ''}; expected \`]\`.`,
        startLineNumber: openBracket.line,
        startColumn: openBracket.col,
        endLineNumber: peek().line,
        endColumn: peek().col,
        ...(invId ? { invariantId: invId } : {}),
      });
    }
  };

  while (peek().kind !== 'eof') {
    const attrState: { deprecated: boolean; supersedes: string | null } = {
      deprecated: false,
      supersedes: null,
    };
    while (peek().kind === 'lbracket') {
      parseAttributeBracketInto(attrState);
    }

    const kwTok = peek();
    if (
      kwTok.kind === 'ident' &&
      kwTok.value === 'include' &&
      !attrState.deprecated &&
      attrState.supersedes === null
    ) {
      next();
      const incTok = peek();
      if (incTok.kind !== 'string') {
        diagnostics.push({
          code: 'RESIN_SYNTAX_ERROR',
          severity: 'error',
          message:
            'Expected quoted pack or file specifier after `include` (e.g., `include "@kytin/zero-secrets"`).',
          startLineNumber: incTok.line,
          startColumn: incTok.col,
          endLineNumber: incTok.endLine,
          endColumn: incTok.endCol,
        });
        if (incTok.kind !== 'eof') {
          next();
        }
        continue;
      }
      next();
      const rawSpec = incTok.value.trim();
      if (!rawSpec) {
        diagnostics.push({
          code: 'RESIN_UNKNOWN_INCLUDE',
          severity: 'error',
          message: '`include` target must not be empty.',
          startLineNumber: incTok.line,
          startColumn: incTok.col,
          endLineNumber: incTok.endLine,
          endColumn: incTok.endCol,
        });
        continue;
      }

      if (rawSpec.startsWith('@kytin/')) {
        const pack = getBuiltInResinPack(rawSpec);
        if (!pack) {
          diagnostics.push({
            code: 'RESIN_UNKNOWN_INCLUDE',
            severity: 'error',
            message: `Unknown built-in policy pack "${rawSpec}". Available packs: \`@kytin/zero-secrets\`, \`@kytin/ts-strict-safety\`, \`@kytin/web-security\`, \`@kytin/clean-layers\`.`,
            startLineNumber: incTok.line,
            startColumn: incTok.col,
            endLineNumber: incTok.endLine,
            endColumn: incTok.endCol,
          });
          continue;
        }
        if (!includes.includes(pack.id)) {
          includes.push(pack.id);
          if (expandIncludes) {
            for (const draft of pack.blocks) {
              includedBlocks.push(
                draftToSyntheticIncludedBlock(draft, pack.id, kwTok.line, kwTok.col),
              );
            }
          }
        }
      } else {
        if (!includes.includes(rawSpec)) {
          includes.push(rawSpec);
        }
        if (expandIncludes && options?.resolveInclude) {
          const extSource = options.resolveInclude(rawSpec);
          if (extSource === null) {
            diagnostics.push({
              code: 'RESIN_UNKNOWN_INCLUDE',
              severity: 'error',
              message: `Unable to resolve included .resin file "${rawSpec}".`,
              startLineNumber: incTok.line,
              startColumn: incTok.col,
              endLineNumber: incTok.endLine,
              endColumn: incTok.endCol,
            });
          } else {
            const subParsed = parseResinFile(extSource, { expandIncludes: true });
            for (const subBlk of subParsed.blocks) {
              includedBlocks.push({
                ...subBlk,
                fromInclude: rawSpec,
              });
            }
          }
        }
      }
      continue;
    }

    if (kwTok.kind !== 'ident' || kwTok.value !== 'invariant') {
      diagnostics.push({
        code: 'RESIN_SYNTAX_ERROR',
        severity: 'error',
        message: `Expected \`invariant <id> { ... }\`, found "${kwTok.value || kwTok.kind}".`,
        startLineNumber: kwTok.line,
        startColumn: kwTok.col,
        endLineNumber: kwTok.endLine,
        endColumn: kwTok.endCol,
      });
      next();
      recoverToNextBlock();
      continue;
    }
    next();

    const idTok = peek();
    if (idTok.kind !== 'ident' || !isValidResinIdentifier(idTok.value)) {
      diagnostics.push({
        code: 'RESIN_SYNTAX_ERROR',
        severity: 'error',
        message:
          'Expected a valid rule identifier after `invariant` (e.g., `invariant no_overdraft`).',
        startLineNumber: idTok.line,
        startColumn: idTok.col,
        endLineNumber: idTok.endLine,
        endColumn: idTok.endCol,
      });
      recoverToNextBlock();
      continue;
    }
    next();
    const invId = idTok.value;

    while (peek().kind === 'lbracket') {
      parseAttributeBracketInto(attrState, invId);
    }

    let deprecated = attrState.deprecated;
    let supersedes: string | null = attrState.supersedes;

    if (peek().kind !== 'lbrace') {
      const bad = peek();
      diagnostics.push({
        code: 'RESIN_SYNTAX_ERROR',
        severity: 'error',
        message: `Expected \`{\` to open invariant "${invId}".`,
        startLineNumber: bad.line,
        startColumn: bad.col,
        endLineNumber: bad.endLine,
        endColumn: bad.endCol,
        invariantId: invId,
      });
      recoverToNextBlock();
      continue;
    }

    const openBrace = next();
    let scope: string | null = null;
    let severity: ResinSeverity = 'hard';
    let rule: string | null = null;
    const forbidPatterns: string[] = [];
    const requirePatterns: string[] = [];
    const forbidImports: string[] = [];
    const forbidLayerImports: string[] = [];
    let forbidSecretLiteral = false;
    let maxLines: number | null = null;
    let ignoreComments = false;
    let expr: string | null = null;

    const seenFields = new Set<string>();
    let endTok: Token = openBrace;
    let closedBrace = false;

    while (peek().kind !== 'eof') {
      if (peek().kind === 'rbrace') {
        endTok = next();
        closedBrace = true;
        break;
      }

      if (peek().kind === 'ident' && peek().value === 'invariant') {
        break;
      }

      const fieldTok = peek();
      if (fieldTok.kind !== 'ident') {
        diagnostics.push({
          code: 'RESIN_SYNTAX_ERROR',
          severity: 'error',
          message: `Expected field name (\`scope\`, \`severity\`, \`rule\`, \`forbid_pattern\`, \`require_pattern\`, \`forbid_import\`, or \`expr\`) inside invariant "${invId}".`,
          startLineNumber: fieldTok.line,
          startColumn: fieldTok.col,
          endLineNumber: fieldTok.endLine,
          endColumn: fieldTok.endCol,
          invariantId: invId,
        });
        next();
        continue;
      }
      next();

      if (seenFields.has(fieldTok.value)) {
        diagnostics.push({
          code: 'RESIN_DUPLICATE_FIELD',
          severity: 'error',
          message: `Duplicate field "${fieldTok.value}" in invariant "${invId}".`,
          startLineNumber: fieldTok.line,
          startColumn: fieldTok.col,
          endLineNumber: fieldTok.endLine,
          endColumn: fieldTok.endCol,
          invariantId: invId,
        });
      }
      if (KNOWN_RESIN_FIELDS.has(fieldTok.value)) {
        seenFields.add(fieldTok.value);
      }

      if (peek().kind !== 'colon') {
        const bad = peek();
        diagnostics.push({
          code: 'RESIN_SYNTAX_ERROR',
          severity: 'error',
          message: `Expected \`:\` after field "${fieldTok.value}".`,
          startLineNumber: bad.line,
          startColumn: bad.col,
          endLineNumber: bad.endLine,
          endColumn: bad.endCol,
          invariantId: invId,
        });
        continue;
      }
      const colonTok = next();

      const valTok = peek();
      if (fieldTok.value === 'scope') {
        if (valTok.kind !== 'string') {
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message: 'Field `scope` must be a quoted string (e.g., `scope: "ledger.py"`).',
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
          if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
            next();
          }
        } else {
          next();
          scope = valTok.value.trim() || null;
        }
      } else if (fieldTok.value === 'severity') {
        if (valTok.kind === 'ident' || valTok.kind === 'string') {
          next();
          if (valTok.value === 'hard' || valTok.value === 'advisory') {
            severity = valTok.value;
          } else {
            diagnostics.push({
              code: 'RESIN_INVALID_SEVERITY',
              severity: 'error',
              message: `Invalid severity "${valTok.value}" in invariant "${invId}". Expected \`hard\` or \`advisory\`.`,
              startLineNumber: valTok.line,
              startColumn: valTok.col,
              endLineNumber: valTok.endLine,
              endColumn: valTok.endCol,
              invariantId: invId,
            });
          }
        } else {
          diagnostics.push({
            code: 'RESIN_INVALID_SEVERITY',
            severity: 'error',
            message: `Expected \`hard\` or \`advisory\` for \`severity\` in invariant "${invId}".`,
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
        }
      } else if (fieldTok.value === 'rule') {
        if (valTok.kind !== 'string') {
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message:
              'Field `rule` must be a quoted string (e.g., `rule: "Balances must never drop below 0"`).',
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
          if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
            next();
          }
        } else {
          next();
          rule = valTok.value;
          if (!rule.trim()) {
            diagnostics.push({
              code: 'RESIN_EMPTY_RULE',
              severity: 'error',
              message: `Invariant "${invId}" has an empty \`rule\` string.`,
              startLineNumber: valTok.line,
              startColumn: valTok.col,
              endLineNumber: valTok.endLine,
              endColumn: valTok.endCol,
              invariantId: invId,
            });
          }
        }
      } else if (fieldTok.value === 'forbid_pattern' || fieldTok.value === 'require_pattern') {
        const strTokens = parseStringOrStringArrayField(fieldTok.value, invId);
        const targetList = fieldTok.value === 'forbid_pattern' ? forbidPatterns : requirePatterns;
        for (const st of strTokens) {
          const validPat = validateRegexToken(fieldTok.value, st, invId, diagnostics);
          if (validPat !== null) {
            targetList.push(validPat);
          }
        }
      } else if (fieldTok.value === 'forbid_import') {
        const strTokens = parseStringOrStringArrayField('forbid_import', invId);
        for (const st of strTokens) {
          const cleanImp = st.value.trim();
          if (!cleanImp) {
            diagnostics.push({
              code: 'RESIN_SYNTAX_ERROR',
              severity: 'error',
              message: `Field \`forbid_import\` in invariant "${invId}" must not contain empty module specifiers.`,
              startLineNumber: st.line,
              startColumn: st.col,
              endLineNumber: st.endLine,
              endColumn: st.endCol,
              invariantId: invId,
            });
          } else {
            forbidImports.push(cleanImp);
          }
        }
      } else if (fieldTok.value === 'forbid_layer_import') {
        const strTokens = parseStringOrStringArrayField('forbid_layer_import', invId);
        for (const st of strTokens) {
          const cleanGlob = st.value.trim();
          if (!cleanGlob) {
            diagnostics.push({
              code: 'RESIN_SYNTAX_ERROR',
              severity: 'error',
              message: `Field \`forbid_layer_import\` in invariant "${invId}" must not contain empty layer globs.`,
              startLineNumber: st.line,
              startColumn: st.col,
              endLineNumber: st.endLine,
              endColumn: st.endCol,
              invariantId: invId,
            });
          } else {
            forbidLayerImports.push(cleanGlob);
          }
        }
      } else if (
        fieldTok.value === 'forbid_secret_literal' ||
        fieldTok.value === 'ignore_comments'
      ) {
        if (
          (valTok.kind === 'ident' || valTok.kind === 'string') &&
          (valTok.value === 'true' || valTok.value === 'false')
        ) {
          next();
          if (fieldTok.value === 'forbid_secret_literal') {
            forbidSecretLiteral = valTok.value === 'true';
          } else {
            ignoreComments = valTok.value === 'true';
          }
        } else {
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message: `Field \`${fieldTok.value}\` in invariant "${invId}" must be \`true\` or \`false\`.`,
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
          if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
            next();
          }
        }
      } else if (fieldTok.value === 'max_lines') {
        if (valTok.kind === 'number' && /^[1-9][0-9]*$/.test(valTok.value)) {
          next();
          maxLines = Number.parseInt(valTok.value, 10);
        } else {
          diagnostics.push({
            code: 'RESIN_INVALID_MAX_LINES',
            severity: 'error',
            message: `Field \`max_lines\` in invariant "${invId}" must be a positive integer (e.g., \`max_lines: 400\`).`,
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
          if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
            next();
          }
        }
      } else if (fieldTok.value === 'expr') {
        if (valTok.kind === 'string') {
          next();
          if (valTok.stringClosed !== false) {
            const validated = validateResinExpr(valTok.value, {
              mapPosition: mapStringTokenOffset(valTok),
              invariantId: invId,
              ...(options?.groundedVars ? { groundedVars: options.groundedVars } : {}),
            });
            if (!validated.valid && validated.diagnostic) {
              diagnostics.push(validated.diagnostic);
            } else {
              expr = valTok.value.trim();
            }
          }
        } else if (
          valTok.line === colonTok.line &&
          valTok.kind !== 'rbrace' &&
          valTok.kind !== 'eof'
        ) {
          const firstExprTok = valTok;
          let lastExprTok = valTok;
          while (
            peek().kind !== 'eof' &&
            peek().kind !== 'rbrace' &&
            peek().line === colonTok.line &&
            !(peek().kind === 'comma' && peek(1).kind === 'ident' && peek(2).kind === 'colon')
          ) {
            lastExprTok = next();
          }
          const rawSlice = source.slice(firstExprTok.startOffset, lastExprTok.endOffset);
          const validated = validateResinExpr(rawSlice, {
            baseLine: firstExprTok.line,
            baseCol: firstExprTok.col,
            invariantId: invId,
            ...(options?.groundedVars ? { groundedVars: options.groundedVars } : {}),
          });
          if (!validated.valid && validated.diagnostic) {
            diagnostics.push(validated.diagnostic);
          } else {
            expr = rawSlice.trim();
          }
        } else {
          diagnostics.push({
            code: 'RESIN_INVALID_EXPR',
            severity: 'error',
            message: `Expected expression after \`expr:\` in invariant "${invId}".`,
            startLineNumber: colonTok.line,
            startColumn: colonTok.endCol,
            endLineNumber: colonTok.endLine,
            endColumn: colonTok.endCol + 1,
            invariantId: invId,
          });
        }
      } else if (fieldTok.value === 'supersedes') {
        if (
          (valTok.kind === 'string' || valTok.kind === 'ident') &&
          isValidResinIdentifier(valTok.value)
        ) {
          next();
          supersedes = valTok.value;
        } else {
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message: `Field \`supersedes\` in invariant "${invId}" must be a valid invariant identifier.`,
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
          if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
            next();
          }
        }
      } else if (fieldTok.value === 'deprecated') {
        if (
          (valTok.kind === 'ident' || valTok.kind === 'string') &&
          (valTok.value === 'true' || valTok.value === 'false')
        ) {
          next();
          deprecated = valTok.value === 'true';
        } else {
          diagnostics.push({
            code: 'RESIN_SYNTAX_ERROR',
            severity: 'error',
            message: `Field \`deprecated\` in invariant "${invId}" must be \`true\` or \`false\`.`,
            startLineNumber: valTok.line,
            startColumn: valTok.col,
            endLineNumber: valTok.endLine,
            endColumn: valTok.endCol,
            invariantId: invId,
          });
          if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
            next();
          }
        }
      } else {
        diagnostics.push({
          code: 'RESIN_UNKNOWN_FIELD',
          severity: 'error',
          message: `Unknown field "${fieldTok.value}" in invariant "${invId}". Supported fields: \`scope\`, \`severity\`, \`rule\`, \`forbid_pattern\`, \`require_pattern\`, \`forbid_import\`, \`expr\`.`,
          startLineNumber: fieldTok.line,
          startColumn: fieldTok.col,
          endLineNumber: fieldTok.endLine,
          endColumn: fieldTok.endCol,
          invariantId: invId,
        });
        if (valTok.kind !== 'rbrace' && valTok.kind !== 'eof') {
          next();
        }
      }

      if (peek().kind === 'comma') {
        next();
      }
    }

    if (!closedBrace) {
      diagnostics.push({
        code: 'RESIN_UNCLOSED_BLOCK',
        severity: 'error',
        message: `Unclosed invariant block "${invId}"; expected closing \`}\`.`,
        startLineNumber: openBrace.line,
        startColumn: openBrace.col,
        endLineNumber: peek().line,
        endColumn: peek().col,
        invariantId: invId,
      });
      endTok = peek();
    }

    const hasDeterministicPredicates = computeHasDeterministicPredicates({
      forbidPatterns,
      requirePatterns,
      forbidImports,
      forbidLayerImports,
      forbidSecretLiteral,
      maxLines,
      expr,
    });

    if (rule === null && !hasDeterministicPredicates) {
      diagnostics.push({
        code: 'RESIN_MISSING_RULE',
        severity: 'error',
        message: `Invariant "${invId}" is missing a required \`rule: "..."\` statement.`,
        startLineNumber: kwTok.line,
        startColumn: kwTok.col,
        endLineNumber: endTok.endLine,
        endColumn: endTok.endCol,
        invariantId: invId,
      });
    }

    const resolvedRule =
      rule !== null
        ? rule.trim()
        : synthesizePredicateFallbackRule({
            id: invId,
            forbidPatterns,
            requirePatterns,
            forbidImports,
            forbidLayerImports,
            forbidSecretLiteral,
            maxLines,
            expr,
          });

    declaredBlocks.push({
      id: invId,
      scope,
      severity,
      rule: resolvedRule,
      forbidPatterns,
      requirePatterns,
      forbidImports,
      forbidLayerImports,
      forbidSecretLiteral,
      maxLines,
      ignoreComments,
      expr,
      hasDeterministicPredicates,
      deprecated,
      supersedes,
      fromInclude: null,
      startLineNumber: kwTok.line,
      startColumn: kwTok.col,
      endLineNumber: endTok.endLine,
      endColumn: endTok.endCol,
      idLineNumber: idTok.line,
      idStartColumn: idTok.col,
      idEndColumn: idTok.endCol,
    });
  }

  const byId = new Map<string, ResinInvariantBlock>();
  for (const blk of declaredBlocks) {
    if (byId.has(blk.id)) {
      diagnostics.push({
        code: 'RESIN_DUPLICATE_ID',
        severity: 'error',
        message: `Duplicate invariant ID "${blk.id}" in .resin file.`,
        startLineNumber: blk.idLineNumber,
        startColumn: blk.idStartColumn,
        endLineNumber: blk.idLineNumber,
        endColumn: blk.idEndColumn,
        invariantId: blk.id,
      });
    } else {
      byId.set(blk.id, blk);
    }
  }

  const blocks: ResinInvariantBlock[] = [];
  const emittedIncludedIds = new Set<string>();
  for (const incBlk of includedBlocks) {
    if (!byId.has(incBlk.id) && !emittedIncludedIds.has(incBlk.id)) {
      emittedIncludedIds.add(incBlk.id);
      blocks.push(incBlk);
      byId.set(incBlk.id, incBlk);
    }
  }
  blocks.push(...declaredBlocks);

  const reportedCycleMembers = new Set<string>();
  for (const blk of blocks) {
    if (!blk.supersedes) {
      continue;
    }
    if (blk.supersedes === blk.id) {
      diagnostics.push({
        code: 'RESIN_SELF_SUPERSEDE',
        severity: 'error',
        message: `Invariant "${blk.id}" cannot supersede itself.`,
        startLineNumber: blk.idLineNumber,
        startColumn: blk.idStartColumn,
        endLineNumber: blk.idLineNumber,
        endColumn: blk.idEndColumn,
        invariantId: blk.id,
      });
      continue;
    }

    if (!byId.has(blk.supersedes)) {
      diagnostics.push({
        code: 'RESIN_UNKNOWN_SUPERSEDE_TARGET',
        severity: 'warning',
        message: `Invariant "${blk.id}" supersedes "${blk.supersedes}", which is not declared in this .resin file.`,
        startLineNumber: blk.idLineNumber,
        startColumn: blk.idStartColumn,
        endLineNumber: blk.idLineNumber,
        endColumn: blk.idEndColumn,
        invariantId: blk.id,
      });
      continue;
    }

    const visited = new Set<string>([blk.id]);
    let curr: string | null = blk.supersedes;
    while (curr) {
      if (visited.has(curr)) {
        if (!reportedCycleMembers.has(blk.id)) {
          reportedCycleMembers.add(blk.id);
          diagnostics.push({
            code: 'RESIN_SUPERSEDE_CYCLE',
            severity: 'error',
            message: `Circular supersession cycle detected involving invariant "${blk.id}".`,
            startLineNumber: blk.idLineNumber,
            startColumn: blk.idStartColumn,
            endLineNumber: blk.idLineNumber,
            endColumn: blk.idEndColumn,
            invariantId: blk.id,
          });
        }
        break;
      }
      visited.add(curr);
      curr = byId.get(curr)?.supersedes ?? null;
    }
  }

  const hasError = diagnostics.some((d) => d.severity === 'error');
  return {
    blocks,
    declaredBlocks,
    includes,
    diagnostics,
    valid: !hasError,
  };
}

function synthesizePredicateFallbackRule(input: {
  readonly id: string;
  readonly forbidPatterns: readonly string[];
  readonly requirePatterns: readonly string[];
  readonly forbidImports: readonly string[];
  readonly forbidLayerImports?: readonly string[];
  readonly forbidSecretLiteral?: boolean;
  readonly maxLines?: number | null;
  readonly expr: string | null;
}): string {
  const parts: string[] = [];
  if (input.forbidPatterns.length > 0) {
    parts.push(`forbid pattern ${input.forbidPatterns.join(', ')}`);
  }
  if (input.requirePatterns.length > 0) {
    parts.push(`require pattern ${input.requirePatterns.join(', ')}`);
  }
  if (input.forbidImports.length > 0) {
    parts.push(`forbid import ${input.forbidImports.join(', ')}`);
  }
  if (input.forbidLayerImports && input.forbidLayerImports.length > 0) {
    parts.push(`forbid layer import ${input.forbidLayerImports.join(', ')}`);
  }
  if (input.forbidSecretLiteral) {
    parts.push('forbid hardcoded secret literals');
  }
  if (typeof input.maxLines === 'number' && input.maxLines >= 1) {
    parts.push(`max ${input.maxLines} lines`);
  }
  if (input.expr) {
    parts.push(`satisfy ${input.expr}`);
  }
  return parts.length > 0 ? `Deterministic rule (${input.id}): ${parts.join('; ')}` : '';
}

// ---------------------------------------------------------------------------
// `v0.3.1` Wire Rule Text Serialization (`ConfigDict(extra="forbid")` Safe)
// ---------------------------------------------------------------------------

const WIRE_EXPR_SUFFIX_REGEX = /^(.*?)\s*\[expr:\s*([^\]]+)\]\s*$/;

export function serializeResinWireRule(block: {
  readonly rule: string;
  readonly expr?: string | null;
}): string {
  const cleanRule = block.rule.trim();
  const cleanExpr = block.expr?.trim() ?? '';
  if (!cleanExpr) {
    return cleanRule;
  }
  const suffix = `[expr: ${cleanExpr}]`;
  if (cleanRule.endsWith(suffix)) {
    return cleanRule;
  }
  return cleanRule ? `${cleanRule} ${suffix}` : suffix;
}

export function parseResinWireRule(statement: string): {
  readonly rule: string;
  readonly expr: string | null;
} {
  const trimmed = statement.trim();
  const match = WIRE_EXPR_SUFFIX_REGEX.exec(trimmed);
  if (!match) {
    return { rule: trimmed, expr: null };
  }
  const candidateRule = (match[1] ?? '').trim();
  const candidateExpr = (match[2] ?? '').trim();
  if (candidateExpr && validateResinExpr(candidateExpr).valid) {
    return {
      rule: candidateRule || trimmed,
      expr: candidateExpr,
    };
  }
  return { rule: trimmed, expr: null };
}

export function buildCanonicalLockStatement(block: {
  readonly rule: string;
  readonly scope?: string | null;
  readonly expr?: string | null;
}): string {
  return serializeResinWireRule({ rule: block.rule, expr: block.expr ?? null });
}

// ---------------------------------------------------------------------------
// Scope Glob Matcher & Deterministic Predicate Evaluator (`evaluateResinPredicates`)
// ---------------------------------------------------------------------------

function normalizeCandidatePath(rawPath: string): string {
  return rawPath
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/')
    .trim();
}

function expandBraceAlternatives(pattern: string): string[] {
  const openIdx = pattern.indexOf('{');
  if (openIdx === -1) {
    return [pattern];
  }
  const closeIdx = pattern.indexOf('}', openIdx + 1);
  if (closeIdx === -1) {
    return [pattern];
  }
  const prefix = pattern.slice(0, openIdx);
  const body = pattern.slice(openIdx + 1, closeIdx);
  const suffix = pattern.slice(closeIdx + 1);
  const options = body
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (options.length === 0) {
    return [pattern];
  }
  const results: string[] = [];
  for (const opt of options) {
    for (const tail of expandBraceAlternatives(`${prefix}${opt}${suffix}`)) {
      results.push(tail);
    }
  }
  return results;
}

function singleGlobToRegExp(globPattern: string): RegExp {
  const pat = normalizeCandidatePath(globPattern).replace(/^\/+/, '');
  let regexStr = '^';
  let i = 0;

  while (i < pat.length) {
    if (pat.slice(i, i + 3) === '**/') {
      regexStr += '(?:.+/)?';
      i += 3;
      continue;
    }
    if (pat.slice(i, i + 3) === '/**' && i + 3 === pat.length) {
      regexStr += '(?:/.*)?';
      i += 3;
      continue;
    }
    if (pat.slice(i, i + 2) === '**') {
      regexStr += '.*';
      i += 2;
      continue;
    }
    const ch = pat[i]!;
    if (ch === '*') {
      regexStr += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
      continue;
    }
    if (/[.+^$()[\]|\\{}]/.test(ch)) {
      regexStr += '\\' + ch;
    } else {
      regexStr += ch;
    }
    i += 1;
  }

  regexStr += '$';
  return new RegExp(regexStr);
}

export function matchesResinScope(scope: string | null | undefined, filePath: string): boolean {
  if (!scope || !scope.trim()) {
    return true;
  }
  const trimmedScope = scope.trim();
  if (trimmedScope === '*' || trimmedScope === '**' || trimmedScope === '**/*') {
    return true;
  }

  const normFile = normalizeCandidatePath(filePath);
  const relFile = normFile.replace(/^\/+/, '');
  const baseName = relFile.includes('/') ? relFile.slice(relFile.lastIndexOf('/') + 1) : relFile;

  for (const expanded of expandBraceAlternatives(trimmedScope)) {
    const cleanScope = normalizeCandidatePath(expanded)
      .replace(/^\/+/, '')
      .replace(/\/+$/, '');
    if (!cleanScope) {
      return true;
    }

    const hasGlobChars = /[*?]/.test(cleanScope);
    if (!hasGlobChars) {
      if (
        relFile === cleanScope ||
        relFile.endsWith(`/${cleanScope}`) ||
        relFile.startsWith(`${cleanScope}/`) ||
        normFile === expanded.trim()
      ) {
        return true;
      }
      continue;
    }

    const globRe = singleGlobToRegExp(cleanScope);
    if (globRe.test(relFile)) {
      return true;
    }
    if (!cleanScope.includes('/') && globRe.test(baseName)) {
      return true;
    }
    let slashIdx = relFile.indexOf('/');
    while (slashIdx !== -1) {
      const subPath = relFile.slice(slashIdx + 1);
      if (globRe.test(subPath)) {
        return true;
      }
      slashIdx = relFile.indexOf('/', slashIdx + 1);
    }
  }

  return false;
}

function buildLineStarts(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i++) {
    if (content[i] === '\n') {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLineNumber(lineStarts: readonly number[], offset: number): number {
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

interface ExtractedImportOccurrence {
  readonly specifier: string;
  readonly matchedText: string;
  readonly line: number;
}

function extractImportsFromSource(
  content: string,
  lineStarts: readonly number[],
  filePath?: string,
): ExtractedImportOccurrence[] {
  const scrubbed = stripSourceCommentsPreservingLines(content, filePath);
  const rawMatches: Array<{
    offset: number;
    specifier: string;
    matchedText: string;
    line: number;
  }> = [];

  const record = (offset: number, specifier: string, fullMatch: string): void => {
    const cleanSpec = specifier.trim();
    if (!cleanSpec) {
      return;
    }
    const line = offsetToLineNumber(lineStarts, offset);
    const compactMatch = fullMatch.replace(/\s+/g, ' ').trim();
    rawMatches.push({ offset, specifier: cleanSpec, matchedText: compactMatch, line });
  };

  const esFromRe = /\b(?:import|export)\s+(?:type\s+)?[\s\S]*?\bfrom\s*(['"])([^'"\r\n]+)\1/g;
  for (let m = esFromRe.exec(scrubbed); m !== null; m = esFromRe.exec(scrubbed)) {
    record(m.index, m[2]!, content.slice(m.index, m.index + m[0].length));
  }

  const sideEffectRe = /\bimport\s*(['"])([^'"\r\n]+)\1/g;
  for (let m = sideEffectRe.exec(scrubbed); m !== null; m = sideEffectRe.exec(scrubbed)) {
    record(m.index, m[2]!, content.slice(m.index, m.index + m[0].length));
  }

  const callImportRe = /\b(?:import|require)\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)/g;
  for (let m = callImportRe.exec(scrubbed); m !== null; m = callImportRe.exec(scrubbed)) {
    record(m.index, m[2]!, content.slice(m.index, m.index + m[0].length));
  }

  const pyFromRe = /^[ \t]*from\s+([A-Za-z_.][A-Za-z0-9_.]*)\s+import\s+[^\r\n]+/gm;
  for (let m = pyFromRe.exec(scrubbed); m !== null; m = pyFromRe.exec(scrubbed)) {
    record(m.index, m[1]!, content.slice(m.index, m.index + m[0].length));
  }

  const pyImportRe =
    /^[ \t]*import\s+([A-Za-z_][A-Za-z0-9_.]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?)*)[ \t]*$/gm;
  for (let m = pyImportRe.exec(scrubbed); m !== null; m = pyImportRe.exec(scrubbed)) {
    const fullText = content.slice(m.index, m.index + m[0].length);
    for (const part of m[1]!.split(',')) {
      const modName = part.trim().split(/\s+as\s+/)[0]?.trim() ?? '';
      if (modName) {
        record(m.index, modName, fullText);
      }
    }
  }

  rawMatches.sort((a, b) => a.offset - b.offset);
  const deduped: ExtractedImportOccurrence[] = [];
  const seenKey = new Set<string>();
  for (const item of rawMatches) {
    const key = `${item.line}:${item.specifier}`;
    if (!seenKey.has(key)) {
      seenKey.add(key);
      deduped.push({
        specifier: item.specifier,
        matchedText: item.matchedText,
        line: item.line,
      });
    }
  }
  return deduped;
}

function matchesForbiddenImportSpecifier(forbiddenTarget: string, specifier: string): boolean {
  const target = forbiddenTarget.trim();
  const spec = specifier.trim();
  if (!target || !spec) {
    return false;
  }
  if (/[*?]/.test(target)) {
    return singleGlobToRegExp(target).test(spec.replace(/^\/+/, ''));
  }
  if (spec === target) {
    return true;
  }
  if (spec.startsWith(`${target}/`) || spec.startsWith(`${target}.`)) {
    return true;
  }
  const bareTarget = target.startsWith('node:') ? target.slice('node:'.length) : target;
  const bareSpec = spec.startsWith('node:') ? spec.slice('node:'.length) : spec;
  if (
    !target.startsWith('.') &&
    !target.startsWith('/') &&
    !spec.startsWith('.') &&
    !spec.startsWith('/')
  ) {
    if (bareSpec === bareTarget || bareSpec.startsWith(`${bareTarget}/`)) {
      return true;
    }
  }
  return false;
}

function normalizeCandidateFiles(
  candidateFiles:
    | readonly ResinCandidateFileInput[]
    | Readonly<Record<string, string>>
    | ReadonlyMap<string, string>,
): Array<{
  readonly filePath: string;
  readonly content: string;
  readonly vars?: Readonly<Record<string, ResinExprValue>>;
}> {
  if (candidateFiles instanceof Map) {
    const out: Array<{ filePath: string; content: string }> = [];
    for (const [fp, content] of candidateFiles.entries()) {
      out.push({ filePath: fp, content });
    }
    return out;
  }
  if (Array.isArray(candidateFiles)) {
    return candidateFiles.map((item) => {
      const fp = 'filePath' in item ? item.filePath : item.path;
      return {
        filePath: fp,
        content: item.content,
        ...(item.vars ? { vars: item.vars } : {}),
      };
    });
  }
  const rec = candidateFiles as Readonly<Record<string, string>>;
  return Object.keys(rec)
    .sort()
    .map((fp) => ({
      filePath: fp,
      content: rec[fp]!,
    }));
}

export interface EvaluateResinPredicatesOptions {
  readonly workspaceRoot?: string | null;
  readonly tsconfig?: TsconfigLayerResolutionConfig | null;
}

/**
 * Pure, zero-dependency deterministic predicate evaluator for `.kytin/invariants.resin`.
 *
 * Evaluates `forbid_pattern`, `require_pattern`, `forbid_import`, `forbid_layer_import`,
 * `forbid_secret_literal`, `max_lines`, and `expr` across `candidateFiles`, honoring `scope`
 * path/glob matching, extension-aware comment stripping, and skipping `[deprecated]` rules.
 */
export function evaluateResinPredicates(
  invariants: readonly ResinPredicateInvariantInput[] | ResinParseResult | string,
  candidateFiles:
    | readonly ResinCandidateFileInput[]
    | Readonly<Record<string, string>>
    | ReadonlyMap<string, string>,
  options?: EvaluateResinPredicatesOptions,
): ResinPredicateViolation[] {
  const blocks: readonly ResinPredicateInvariantInput[] =
    typeof invariants === 'string'
      ? parseResinFile(invariants).blocks
      : 'blocks' in invariants
        ? invariants.blocks
        : invariants;

  const files = normalizeCandidateFiles(candidateFiles);
  const violations: ResinPredicateViolation[] = [];
  let resolvedTsconfig: TsconfigLayerResolutionConfig | null | undefined = options?.tsconfig;

  const getTsconfig = (): TsconfigLayerResolutionConfig | null => {
    if (resolvedTsconfig === undefined) {
      resolvedTsconfig = loadTsconfigPathAliases(options?.workspaceRoot);
    }
    return resolvedTsconfig ?? null;
  };

  const preparedFiles = files.map((file) => {
    const lineStarts = buildLineStarts(file.content);
    const actualLineCount =
      file.content.length === 0
        ? 0
        : file.content.endsWith('\n')
          ? Math.max(1, lineStarts.length - 1)
          : lineStarts.length;
    let cachedScrubbed: string | null = null;
    let cachedImports: ExtractedImportOccurrence[] | null = null;
    return {
      filePath: file.filePath,
      content: file.content,
      vars: file.vars,
      lineStarts,
      actualLineCount,
      getScrubbed: (): string => {
        if (cachedScrubbed === null) {
          cachedScrubbed = stripSourceCommentsPreservingLines(file.content, file.filePath);
        }
        return cachedScrubbed;
      },
      getImports: (): ExtractedImportOccurrence[] => {
        if (cachedImports === null) {
          cachedImports = extractImportsFromSource(file.content, lineStarts, file.filePath);
        }
        return cachedImports;
      },
    };
  });

  for (const inv of blocks) {
    if (inv.deprecated) {
      continue;
    }

    const forbidPatterns = normalizeStringListInput(inv.forbidPatterns, inv.forbid_pattern);
    const requirePatterns = normalizeStringListInput(inv.requirePatterns, inv.require_pattern);
    const forbidImports = normalizeStringListInput(inv.forbidImports, inv.forbid_import);
    const forbidLayerImports = normalizeStringListInput(
      inv.forbidLayerImports,
      inv.forbid_layer_import,
    );
    const forbidSecretLiteral = Boolean(
      inv.forbidSecretLiteral ?? inv.forbid_secret_literal ?? false,
    );
    const rawMaxLines = inv.maxLines ?? inv.max_lines ?? null;
    const maxLines =
      typeof rawMaxLines === 'number' && Number.isFinite(rawMaxLines) && rawMaxLines >= 1
        ? Math.floor(rawMaxLines)
        : null;
    const ignoreComments = Boolean(inv.ignoreComments ?? inv.ignore_comments ?? false);
    const exprText = inv.expr?.trim() || null;

    if (
      forbidPatterns.length === 0 &&
      requirePatterns.length === 0 &&
      forbidImports.length === 0 &&
      forbidLayerImports.length === 0 &&
      !forbidSecretLiteral &&
      maxLines === null &&
      exprText === null
    ) {
      continue;
    }

    const ruleText =
      (inv.rule && inv.rule.trim()) ||
      synthesizePredicateFallbackRule({
        id: inv.id,
        forbidPatterns,
        requirePatterns,
        forbidImports,
        forbidLayerImports,
        forbidSecretLiteral,
        maxLines,
        expr: exprText,
      });

    const compiledForbidRegexes: Array<{ pattern: string; regex: RegExp }> = [];
    for (const pat of forbidPatterns) {
      try {
        compiledForbidRegexes.push({ pattern: pat, regex: new RegExp(pat, 'gm') });
      } catch {
        // Surfaced at parse time
      }
    }

    const compiledRequireRegexes: Array<{ pattern: string; regex: RegExp }> = [];
    for (const pat of requirePatterns) {
      try {
        compiledRequireRegexes.push({ pattern: pat, regex: new RegExp(pat, 'm') });
      } catch {
        // Surfaced at parse time
      }
    }

    for (const file of preparedFiles) {
      if (!matchesResinScope(inv.scope, file.filePath)) {
        continue;
      }

      const targetText = ignoreComments ? file.getScrubbed() : file.content;

      for (const { regex } of compiledForbidRegexes) {
        regex.lastIndex = 0;
        let match = regex.exec(targetText);
        while (match !== null) {
          const matchedText = file.content.slice(match.index, match.index + match[0].length);
          const line = offsetToLineNumber(file.lineStarts, match.index);
          violations.push({
            invariantId: inv.id,
            predicateKind: 'forbid_pattern',
            filePath: file.filePath,
            line,
            matchedText,
            rule: ruleText,
          });
          if (match[0].length === 0) {
            regex.lastIndex += 1;
            if (regex.lastIndex > targetText.length) {
              break;
            }
          }
          match = regex.exec(targetText);
        }
      }

      for (const { pattern, regex } of compiledRequireRegexes) {
        if (!regex.test(targetText)) {
          violations.push({
            invariantId: inv.id,
            predicateKind: 'require_pattern',
            filePath: file.filePath,
            line: 1,
            matchedText: `missing: ${pattern}`,
            rule: ruleText,
          });
        }
      }

      if (forbidImports.length > 0) {
        const imports = file.getImports();
        for (const imp of imports) {
          for (const target of forbidImports) {
            if (matchesForbiddenImportSpecifier(target, imp.specifier)) {
              violations.push({
                invariantId: inv.id,
                predicateKind: 'forbid_import',
                filePath: file.filePath,
                line: imp.line,
                matchedText: imp.matchedText,
                rule: ruleText,
              });
              break;
            }
          }
        }
      }

      if (forbidLayerImports.length > 0) {
        const imports = file.getImports();
        const tsconfig = getTsconfig();
        for (const imp of imports) {
          const resolvedLayerCandidates = resolveImportedLayerPaths(
            file.filePath,
            imp.specifier,
            tsconfig,
          );
          let hitLayer = false;
          for (const layerGlob of forbidLayerImports) {
            if (
              resolvedLayerCandidates.some((candPath) => matchesResinScope(layerGlob, candPath))
            ) {
              violations.push({
                invariantId: inv.id,
                predicateKind: 'forbid_layer_import',
                filePath: file.filePath,
                line: imp.line,
                matchedText: `${imp.matchedText} -> ${layerGlob}`,
                rule: ruleText,
              });
              hitLayer = true;
              break;
            }
          }
          if (hitLayer) {
            continue;
          }
        }
      }

      if (forbidSecretLiteral) {
        const secrets = detectSecretLiteralsInSource(file.content, file.filePath);
        for (const sec of secrets) {
          violations.push({
            invariantId: inv.id,
            predicateKind: 'forbid_secret_literal',
            filePath: file.filePath,
            line: sec.line,
            matchedText: sec.redactedMatch,
            rule: ruleText,
          });
        }
      }

      if (maxLines !== null && file.actualLineCount > maxLines) {
        violations.push({
          invariantId: inv.id,
          predicateKind: 'max_lines',
          filePath: file.filePath,
          line: maxLines + 1,
          matchedText: `${file.actualLineCount} lines > max_lines (${maxLines})`,
          rule: ruleText,
        });
      }

      if (exprText) {
        const env: Record<string, ResinExprValue> = {
          line_count: file.actualLineCount,
          char_count: file.content.length,
          is_empty: file.content.trim().length === 0,
          file_path: file.filePath,
          ...(file.vars ?? {}),
        };
        const fileGroundedVars: Record<string, GroundedResinVarType> = {
          ...GROUNDED_RESIN_EXPR_VARS,
        };
        if (file.vars) {
          for (const [varKey, varVal] of Object.entries(file.vars)) {
            if (
              typeof varVal === 'number' ||
              typeof varVal === 'boolean' ||
              typeof varVal === 'string'
            ) {
              fileGroundedVars[varKey] = typeof varVal as GroundedResinVarType;
            }
          }
        }

        const parsedExpr = validateResinExpr(exprText, {
          groundedVars: fileGroundedVars,
          invariantId: inv.id,
        });

        if (!parsedExpr.valid || !parsedExpr.ast) {
          violations.push({
            invariantId: inv.id,
            predicateKind: 'expr',
            filePath: file.filePath,
            line: 1,
            matchedText: parsedExpr.diagnostic?.message ?? `ungrounded/invalid expr: ${exprText}`,
            rule: ruleText,
          });
        } else {
          const exprRequiredVars = collectExprIdentifiers(parsedExpr.ast);
          let unboundVar: string | null = null;
          for (const varName of exprRequiredVars) {
            if (!(varName in env) || env[varName] === null || env[varName] === undefined) {
              unboundVar = varName;
              break;
            }
          }
          if (unboundVar !== null) {
            violations.push({
              invariantId: inv.id,
              predicateKind: 'expr',
              filePath: file.filePath,
              line: 1,
              matchedText: `Ungrounded expr variable "${unboundVar}" in: ${exprText}`,
              rule: ruleText,
            });
          } else if (!Boolean(evaluateExprAst(parsedExpr.ast, env))) {
            violations.push({
              invariantId: inv.id,
              predicateKind: 'expr',
              filePath: file.filePath,
              line: 1,
              matchedText: exprText,
              rule: ruleText,
            });
          }
        }
      }
    }
  }

  return violations;
}

// ---------------------------------------------------------------------------
// Diff & Sync Engine Against `Certified U` (`validateResinAgainstCertifiedU`)
// ---------------------------------------------------------------------------

function normalizeRuleText(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

export function validateResinAgainstCertifiedU(
  parsed: ResinParseResult | string,
  certifiedInvariants: readonly ResinCertifiedInvariantRef[],
): ResinSyncValidationReport {
  const parseRes = typeof parsed === 'string' ? parseResinFile(parsed) : parsed;
  const remoteById = new Map<string, ResinCertifiedInvariantRef>();
  for (const inv of certifiedInvariants) {
    remoteById.set(inv.invariant_id, inv);
  }

  const mergedDiagnostics: ResinDiagnostic[] = parseRes.diagnostics.filter((diag) => {
    if (diag.code !== 'RESIN_UNKNOWN_SUPERSEDE_TARGET' || !diag.invariantId) {
      return true;
    }
    const matchingBlock = parseRes.blocks.find((b) => b.id === diag.invariantId);
    if (matchingBlock?.supersedes && remoteById.has(matchingBlock.supersedes)) {
      return false;
    }
    return true;
  });

  const locallySupersededBy = new Map<string, string>();
  for (const blk of parseRes.blocks) {
    if (blk.supersedes && blk.supersedes !== blk.id) {
      locallySupersededBy.set(blk.supersedes, blk.id);
    }
  }

  const entries: ResinInvariantSyncEntry[] = [];
  const seenIds = new Set<string>();

  for (const blk of parseRes.blocks) {
    if (seenIds.has(blk.id)) {
      continue;
    }
    seenIds.add(blk.id);

    const remote = remoteById.get(blk.id) ?? null;
    const supersededBy = remote?.superseded_by ?? locallySupersededBy.get(blk.id) ?? null;

    if (blk.deprecated || supersededBy !== null) {
      entries.push({
        id: blk.id,
        state: 'deprecated',
        scope: blk.scope,
        severity: blk.severity,
        rule: blk.rule,
        forbidPatterns: blk.forbidPatterns,
        requirePatterns: blk.requirePatterns,
        forbidImports: blk.forbidImports,
        expr: blk.expr,
        hasDeterministicPredicates: blk.hasDeterministicPredicates,
        remoteStatement: remote?.statement ?? null,
        deprecated: true,
        supersedes: blk.supersedes,
        supersededBy,
        conflictReason: null,
        startLineNumber: blk.startLineNumber,
        endLineNumber: blk.endLineNumber,
      });
      continue;
    }

    if (!remote) {
      entries.push({
        id: blk.id,
        state: 'pending_lock',
        scope: blk.scope,
        severity: blk.severity,
        rule: blk.rule,
        forbidPatterns: blk.forbidPatterns,
        requirePatterns: blk.requirePatterns,
        forbidImports: blk.forbidImports,
        expr: blk.expr,
        hasDeterministicPredicates: blk.hasDeterministicPredicates,
        remoteStatement: null,
        deprecated: false,
        supersedes: blk.supersedes,
        supersededBy: null,
        conflictReason: null,
        startLineNumber: blk.startLineNumber,
        endLineNumber: blk.endLineNumber,
      });
      continue;
    }

    const localWireNorm = normalizeRuleText(buildCanonicalLockStatement(blk));
    const remoteNorm = normalizeRuleText(remote.statement);
    if (localWireNorm === remoteNorm) {
      entries.push({
        id: blk.id,
        state: 'synced',
        scope: blk.scope,
        severity: blk.severity,
        rule: blk.rule,
        forbidPatterns: blk.forbidPatterns,
        requirePatterns: blk.requirePatterns,
        forbidImports: blk.forbidImports,
        expr: blk.expr,
        hasDeterministicPredicates: blk.hasDeterministicPredicates,
        remoteStatement: remote.statement,
        deprecated: false,
        supersedes: blk.supersedes,
        supersededBy: null,
        conflictReason: null,
        startLineNumber: blk.startLineNumber,
        endLineNumber: blk.endLineNumber,
      });
    } else {
      const reason = `Rule "${blk.id}" differs from the locked engine rule ("${remote.statement}"). Create a new rule with \`[supersedes: ${blk.id}]\` instead of mutating a locked rule in place.`;
      mergedDiagnostics.push({
        code: 'RESIN_CONFLICT_WITH_CERTIFIED_U',
        severity: 'warning',
        message: reason,
        startLineNumber: blk.startLineNumber,
        startColumn: blk.startColumn,
        endLineNumber: blk.endLineNumber,
        endColumn: blk.endColumn,
        invariantId: blk.id,
      });
      entries.push({
        id: blk.id,
        state: 'conflict',
        scope: blk.scope,
        severity: blk.severity,
        rule: blk.rule,
        forbidPatterns: blk.forbidPatterns,
        requirePatterns: blk.requirePatterns,
        forbidImports: blk.forbidImports,
        expr: blk.expr,
        hasDeterministicPredicates: blk.hasDeterministicPredicates,
        remoteStatement: remote.statement,
        deprecated: false,
        supersedes: blk.supersedes,
        supersededBy: null,
        conflictReason: reason,
        startLineNumber: blk.startLineNumber,
        endLineNumber: blk.endLineNumber,
      });
    }
  }

  for (const remote of certifiedInvariants) {
    if (seenIds.has(remote.invariant_id)) {
      continue;
    }
    seenIds.add(remote.invariant_id);
    const isSuperseded =
      Boolean(remote.superseded_by) || locallySupersededBy.has(remote.invariant_id);
    const parsedWire = parseResinWireRule(remote.statement);
    entries.push({
      id: remote.invariant_id,
      state: isSuperseded ? 'deprecated' : 'remote_only',
      scope: null,
      severity: 'hard',
      rule: parsedWire.rule,
      forbidPatterns: [],
      requirePatterns: [],
      forbidImports: [],
      expr: parsedWire.expr,
      hasDeterministicPredicates: parsedWire.expr !== null,
      remoteStatement: remote.statement,
      deprecated: isSuperseded,
      supersedes: null,
      supersededBy: remote.superseded_by ?? locallySupersededBy.get(remote.invariant_id) ?? null,
      conflictReason: null,
      startLineNumber: null,
      endLineNumber: null,
    });
  }

  let syncedCount = 0;
  let pendingLockCount = 0;
  let remoteOnlyCount = 0;
  let deprecatedCount = 0;
  let conflictCount = 0;
  for (const e of entries) {
    if (e.state === 'synced') {
      syncedCount += 1;
    } else if (e.state === 'pending_lock') {
      pendingLockCount += 1;
    } else if (e.state === 'remote_only') {
      remoteOnlyCount += 1;
    } else if (e.state === 'deprecated') {
      deprecatedCount += 1;
    } else if (e.state === 'conflict') {
      conflictCount += 1;
    }
  }

  return {
    entries,
    diagnostics: mergedDiagnostics,
    syncedCount,
    pendingLockCount,
    remoteOnlyCount,
    deprecatedCount,
    conflictCount,
  };
}

// ---------------------------------------------------------------------------
// Deterministic Formatter, Upsert, Export, & Supersede/Deprecate Helpers
// ---------------------------------------------------------------------------

function escapeResinString(raw: string): string {
  return raw
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

function formatStringOrArrayField(fieldName: string, values: readonly string[]): string | null {
  if (values.length === 0) {
    return null;
  }
  if (values.length === 1) {
    return `  ${fieldName}: "${escapeResinString(values[0]!)}"`;
  }
  const quoted = values.map((v) => `"${escapeResinString(v)}"`).join(', ');
  return `  ${fieldName}: [${quoted}]`;
}

function blockToDraftInput(blk: ResinInvariantBlock): ResinInvariantDraftInput {
  return {
    id: blk.id,
    rule: blk.rule,
    scope: blk.scope,
    severity: blk.severity,
    forbidPatterns: blk.forbidPatterns,
    requirePatterns: blk.requirePatterns,
    forbidImports: blk.forbidImports,
    forbidLayerImports: blk.forbidLayerImports,
    forbidSecretLiteral: blk.forbidSecretLiteral,
    maxLines: blk.maxLines,
    ignoreComments: blk.ignoreComments,
    expr: blk.expr,
    deprecated: blk.deprecated,
    supersedes: blk.supersedes,
  };
}

export function formatResinBlock(input: ResinInvariantDraftInput): string {
  const id = sanitizeResinIdentifier(input.id);
  const attrs: string[] = [];
  if (input.deprecated) {
    attrs.push('deprecated');
  }
  if (input.supersedes && input.supersedes.trim()) {
    attrs.push(`supersedes: ${sanitizeResinIdentifier(input.supersedes)}`);
  }
  const attrSuffix = attrs.length > 0 ? ` [${attrs.join(', ')}]` : '';

  const lines: string[] = [`invariant ${id}${attrSuffix} {`];
  if (input.scope && input.scope.trim()) {
    lines.push(`  scope: "${escapeResinString(input.scope.trim())}"`);
  }
  const sev: ResinSeverity = input.severity === 'advisory' ? 'advisory' : 'hard';
  lines.push(`  severity: ${sev}`);
  lines.push(`  rule: "${escapeResinString(input.rule.trim())}"`);

  if (input.ignoreComments ?? input.ignore_comments) {
    lines.push('  ignore_comments: true');
  }

  if (input.forbidSecretLiteral ?? input.forbid_secret_literal) {
    lines.push('  forbid_secret_literal: true');
  }

  const forbidPatLine = formatStringOrArrayField(
    'forbid_pattern',
    normalizeStringListInput(input.forbidPatterns, input.forbid_pattern),
  );
  if (forbidPatLine) {
    lines.push(forbidPatLine);
  }

  const requirePatLine = formatStringOrArrayField(
    'require_pattern',
    normalizeStringListInput(input.requirePatterns, input.require_pattern),
  );
  if (requirePatLine) {
    lines.push(requirePatLine);
  }

  const forbidImpLine = formatStringOrArrayField(
    'forbid_import',
    normalizeStringListInput(input.forbidImports, input.forbid_import),
  );
  if (forbidImpLine) {
    lines.push(forbidImpLine);
  }

  const forbidLayerLine = formatStringOrArrayField(
    'forbid_layer_import',
    normalizeStringListInput(input.forbidLayerImports, input.forbid_layer_import),
  );
  if (forbidLayerLine) {
    lines.push(forbidLayerLine);
  }

  const rawMax = input.maxLines ?? input.max_lines;
  if (typeof rawMax === 'number' && Number.isFinite(rawMax) && rawMax >= 1) {
    lines.push(`  max_lines: ${Math.floor(rawMax)}`);
  }

  if (input.expr && input.expr.trim()) {
    lines.push(`  expr: "${escapeResinString(input.expr.trim())}"`);
  }

  lines.push('}');
  return lines.join('\n');
}

export function formatResinFile(
  blocks: readonly ResinInvariantDraftInput[],
  headerComment = '# Kytin Harness Locked Project Rules (.kytin/invariants.resin)',
  includes: readonly string[] = [],
): string {
  const header = headerComment.trim();
  const includeLines = includes
    .map((inc) => inc.trim())
    .filter((inc) => inc.length > 0)
    .map((inc) => `include "${escapeResinString(inc)}"`);
  const formattedBlocks = blocks.map((b) => formatResinBlock(b));

  const sections: string[] = [header];
  if (includeLines.length > 0) {
    sections.push(includeLines.join('\n'));
  }
  if (formattedBlocks.length > 0) {
    sections.push(formattedBlocks.join('\n\n'));
  }
  return `${sections.join('\n\n')}\n`;
}

export function addResinPolicyPackToSource(
  existingSource: string,
  packName: string,
): {
  readonly nextSource: string;
  readonly added: boolean;
  readonly packId: string;
} {
  const normalizedPack = normalizeBuiltInPackName(packName);
  const pack = getBuiltInResinPack(normalizedPack);
  if (!pack) {
    throw new Error(
      `Unknown policy pack "${packName}". Available packs: @kytin/zero-secrets, @kytin/ts-strict-safety, @kytin/web-security, @kytin/clean-layers.`,
    );
  }

  const parsed = parseResinFile(existingSource);
  const currentIncludes = [...(parsed.includes ?? [])];
  if (currentIncludes.includes(pack.id)) {
    return {
      nextSource: existingSource,
      added: false,
      packId: pack.id,
    };
  }

  const nextIncludes = [...currentIncludes, pack.id];
  const declared = (parsed.declaredBlocks ?? parsed.blocks.filter((b) => !b.fromInclude)).map(
    (b) => blockToDraftInput(b),
  );
  return {
    nextSource: formatResinFile(
      declared,
      '# Kytin Harness Locked Project Rules (.kytin/invariants.resin)',
      nextIncludes,
    ),
    added: true,
    packId: pack.id,
  };
}

export function upsertResinInvariant(
  existingSource: string,
  draft: ResinInvariantDraftInput,
): string {
  const parsed = parseResinFile(existingSource);
  const cleanId = sanitizeResinIdentifier(draft.id);
  const nextDrafts: ResinInvariantDraftInput[] = [];
  let replaced = false;

  const hasDraftForbidPat =
    draft.forbidPatterns !== undefined || draft.forbid_pattern !== undefined;
  const hasDraftRequirePat =
    draft.requirePatterns !== undefined || draft.require_pattern !== undefined;
  const hasDraftForbidImp = draft.forbidImports !== undefined || draft.forbid_import !== undefined;
  const hasDraftForbidLayer =
    draft.forbidLayerImports !== undefined || draft.forbid_layer_import !== undefined;
  const hasDraftSecretLit =
    draft.forbidSecretLiteral !== undefined || draft.forbid_secret_literal !== undefined;
  const hasDraftMaxLines = draft.maxLines !== undefined || draft.max_lines !== undefined;
  const hasDraftIgnoreComments =
    draft.ignoreComments !== undefined || draft.ignore_comments !== undefined;

  const sourceBlocks = parsed.declaredBlocks ?? parsed.blocks.filter((b) => !b.fromInclude);

  for (const blk of sourceBlocks) {
    if (blk.id === cleanId) {
      if (!replaced) {
        nextDrafts.push({
          id: cleanId,
          rule: draft.rule,
          scope: draft.scope ?? blk.scope,
          severity: draft.severity ?? blk.severity,
          forbidPatterns: hasDraftForbidPat
            ? normalizeStringListInput(draft.forbidPatterns, draft.forbid_pattern)
            : blk.forbidPatterns,
          requirePatterns: hasDraftRequirePat
            ? normalizeStringListInput(draft.requirePatterns, draft.require_pattern)
            : blk.requirePatterns,
          forbidImports: hasDraftForbidImp
            ? normalizeStringListInput(draft.forbidImports, draft.forbid_import)
            : blk.forbidImports,
          forbidLayerImports: hasDraftForbidLayer
            ? normalizeStringListInput(draft.forbidLayerImports, draft.forbid_layer_import)
            : blk.forbidLayerImports,
          forbidSecretLiteral: hasDraftSecretLit
            ? Boolean(draft.forbidSecretLiteral ?? draft.forbid_secret_literal)
            : blk.forbidSecretLiteral,
          maxLines: hasDraftMaxLines ? (draft.maxLines ?? draft.max_lines ?? null) : blk.maxLines,
          ignoreComments: hasDraftIgnoreComments
            ? Boolean(draft.ignoreComments ?? draft.ignore_comments)
            : blk.ignoreComments,
          expr: draft.expr !== undefined ? draft.expr : blk.expr,
          deprecated: draft.deprecated ?? blk.deprecated,
          supersedes: draft.supersedes !== undefined ? draft.supersedes : blk.supersedes,
        });
        replaced = true;
      }
    } else {
      nextDrafts.push(blockToDraftInput(blk));
    }
  }

  if (!replaced) {
    nextDrafts.push({
      id: cleanId,
      rule: draft.rule,
      scope: draft.scope ?? null,
      severity: draft.severity ?? 'hard',
      forbidPatterns: normalizeStringListInput(draft.forbidPatterns, draft.forbid_pattern),
      requirePatterns: normalizeStringListInput(draft.requirePatterns, draft.require_pattern),
      forbidImports: normalizeStringListInput(draft.forbidImports, draft.forbid_import),
      forbidLayerImports: normalizeStringListInput(
        draft.forbidLayerImports,
        draft.forbid_layer_import,
      ),
      forbidSecretLiteral: Boolean(draft.forbidSecretLiteral ?? draft.forbid_secret_literal),
      maxLines: draft.maxLines ?? draft.max_lines ?? null,
      ignoreComments: Boolean(draft.ignoreComments ?? draft.ignore_comments),
      expr: draft.expr ?? null,
      deprecated: draft.deprecated ?? false,
      supersedes: draft.supersedes ?? null,
    });
  }

  return formatResinFile(
    nextDrafts,
    '# Kytin Harness Locked Project Rules (.kytin/invariants.resin)',
    parsed.includes ?? [],
  );
}

export function markResinInvariantDeprecated(
  existingSource: string,
  targetId: string,
  replacement?: {
    readonly newId: string;
    readonly newRule: string;
    readonly scope?: string | null;
    readonly severity?: ResinSeverity;
    readonly forbidPatterns?: string | readonly string[] | null;
    readonly requirePatterns?: string | readonly string[] | null;
    readonly forbidImports?: string | readonly string[] | null;
    readonly expr?: string | null;
  },
): string {
  const parsed = parseResinFile(existingSource);
  const cleanTarget = sanitizeResinIdentifier(targetId);
  const nextDrafts: ResinInvariantDraftInput[] = [];
  let foundTarget: ResinInvariantBlock | null = null;

  for (const blk of parsed.blocks) {
    if (blk.id === cleanTarget) {
      foundTarget = blk;
      nextDrafts.push({
        ...blockToDraftInput(blk),
        deprecated: true,
      });
    } else {
      nextDrafts.push(blockToDraftInput(blk));
    }
  }

  if (!foundTarget) {
    throw new Error(`Cannot deprecate unknown .resin invariant "${targetId}".`);
  }

  if (replacement) {
    const newId = sanitizeResinIdentifier(replacement.newId);
    if (newId === cleanTarget) {
      throw new Error(
        `Replacement invariant ID "${newId}" must differ from deprecated ID "${cleanTarget}".`,
      );
    }
    const existingNewIdx = nextDrafts.findIndex((d) => d.id === newId);
    const replacementBlock: ResinInvariantDraftInput = {
      id: newId,
      rule: replacement.newRule,
      scope: replacement.scope !== undefined ? replacement.scope : foundTarget.scope,
      severity: replacement.severity ?? foundTarget.severity,
      forbidPatterns:
        replacement.forbidPatterns !== undefined
          ? replacement.forbidPatterns
          : foundTarget.forbidPatterns,
      requirePatterns:
        replacement.requirePatterns !== undefined
          ? replacement.requirePatterns
          : foundTarget.requirePatterns,
      forbidImports:
        replacement.forbidImports !== undefined
          ? replacement.forbidImports
          : foundTarget.forbidImports,
      expr: replacement.expr !== undefined ? replacement.expr : foundTarget.expr,
      deprecated: false,
      supersedes: cleanTarget,
    };
    if (existingNewIdx >= 0) {
      nextDrafts[existingNewIdx] = replacementBlock;
    } else {
      nextDrafts.push(replacementBlock);
    }
  }

  return formatResinFile(nextDrafts);
}

export function exportCertifiedUToResinSource(
  existingSource: string,
  certifiedInvariants: readonly ResinCertifiedInvariantRef[],
): string {
  const parsed = parseResinFile(existingSource);
  const draftsById = new Map<string, ResinInvariantDraftInput>();
  const orderedIds: string[] = [];

  for (const blk of parsed.blocks) {
    if (!draftsById.has(blk.id)) {
      orderedIds.push(blk.id);
      draftsById.set(blk.id, blockToDraftInput(blk));
    }
  }

  const supersedesMap = new Map<string, string>();
  for (const inv of certifiedInvariants) {
    if (inv.superseded_by) {
      supersedesMap.set(inv.superseded_by, inv.invariant_id);
    }
  }

  for (const inv of certifiedInvariants) {
    const cleanId = sanitizeResinIdentifier(inv.invariant_id);
    const existing = draftsById.get(cleanId);
    const isSuperseded = Boolean(inv.superseded_by);
    if (existing) {
      draftsById.set(cleanId, {
        ...existing,
        deprecated: existing.deprecated || isSuperseded,
        supersedes: existing.supersedes ?? supersedesMap.get(inv.invariant_id) ?? null,
      });
    } else {
      const parsedWire = parseResinWireRule(inv.statement);
      orderedIds.push(cleanId);
      draftsById.set(cleanId, {
        id: cleanId,
        rule: parsedWire.rule,
        scope: null,
        severity: 'hard',
        expr: parsedWire.expr,
        deprecated: isSuperseded,
        supersedes: supersedesMap.get(inv.invariant_id) ?? null,
      });
    }
  }

  const finalBlocks = orderedIds
    .map((id) => draftsById.get(id))
    .filter((b): b is ResinInvariantDraftInput => b !== undefined);
  return formatResinFile(finalBlocks);
}
