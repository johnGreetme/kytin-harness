/**
 * Headless `G(pi)`-Gated Workspace Tool Registry (`bdi/toolRegistry.ts`).
 *
 * Enforces strict Expected Free Energy `G(pi)` policy-to-tool permissions across the 8 headless tools:
 *   - `EPISTEMIC_PROBE`: `read_file`, `list_dir`, `grep_search`, `run_terminal` (Tier-1 auto / Tier-2 gated),
 *     `read_diagnostics`, `find_symbols`.
 *   - `SYMBOLIC_REVISE`: `draft_patch` (virtual buffer + `POST /jobs/certify`), `read_file`,
 *     `grep_search`, `read_diagnostics`, `find_symbols`.
 *   - `SANDBOX_COMMIT`: ONLY `apply_certified_patch` (requires valid 3-Key `WriteGateReceipt` via `KytinWriteGateInterceptor`).
 *   - `COURAGE_PIVOT` & `DEFER_REM`: ZERO autonomous tools.
 *
 * All workspace file & symbol operations run exclusively through `IKytinFs` with strict
 * workspace-root confinement (`resolveWorkspacePathWithFs`). Zero `vs/*` imports and zero Hands.
 */

import {
  buildManifestDiff,
  type FileDiffPreview,
  type PatchFileOperation,
  type PatchFileOpKind,
  type PatchManifest,
} from '../common/diffHunks.js';
import {
  NodeKytinFs,
  WorkspaceConfinementError,
  isPathWithinWorkspace,
  normalizePosixPath,
  resolveWorkspacePathWithFs,
  toWorkspaceRelativePath,
  type IKytinFs,
} from '../common/fs.js';
import {
  canonicalizePatchManifest,
  computeManifestSha256,
  isReadOnlyProbeToolName,
  READ_ONLY_PROBE_TOOLS,
  renderManifestUnifiedDiff,
  sha256Hex,
  type BdiToolName,
  type CertifyJobRequest,
  type CertifyJobResponse,
  type ComposerMode,
  type GuardedShellRequest,
  type GuardedShellResult,
  type PolicyAction,
  type ProposerToolCall,
  type ProviderChoice,
  type TrackedPremiseInput,
  type WriteGateReceipt,
} from '../common/types.js';
import { isProtectedGovernancePath } from '../security/agentHookEvaluator.js';
import { redactSecretValue } from '../security/secretVault.js';
import { classifyShellCommand } from '../security/shellGuard.js';
import { evaluateResinPredicates, parseResinFile } from '../workspace/resinInvariants.js';
import {
  WriteGateResinPredicateError,
  type ApplyCertifiedManifestOptions,
  type ApplyCertifiedManifestResult,
  type KytinWriteGateInterceptor,
} from '../writegate/writeGateInterceptor.js';
import {
  DEFAULT_DIAGNOSTICS_EXCERPT_MAX_CHARS,
  DEFAULT_GREP_EXCERPT_MAX_CHARS,
  DEFAULT_LIST_DIR_EXCERPT_MAX_CHARS,
  DEFAULT_READ_FILE_EXCERPT_MAX_CHARS,
  DEFAULT_TERMINAL_EXCERPT_MAX_CHARS,
  formatNumberedFileExcerpt,
  type BeliefLedger,
  type EmpiricalObservationBelief,
} from './bdiLedger.js';

export class ToolArgumentError extends Error {
  public readonly toolName: string;

  public constructor(toolName: string, message: string) {
    super(message);
    this.name = 'ToolArgumentError';
    this.toolName = toolName;
  }
}

export class PolicyToolDeniedError extends Error {
  public readonly activePolicy: PolicyAction;
  public readonly requestedTool: string;
  public readonly allowedTools: readonly BdiToolName[];

  public constructor(
    activePolicy: PolicyAction,
    requestedTool: string,
    allowedTools: readonly BdiToolName[],
  ) {
    super(
      `G(pi) policy "${activePolicy}" denied tool "${requestedTool}". Allowed tools: [${allowedTools.join(', ') || 'none'}].`,
    );
    this.name = 'PolicyToolDeniedError';
    this.activePolicy = activePolicy;
    this.requestedTool = requestedTool;
    this.allowedTools = allowedTools;
  }
}

export const POLICY_ALLOWED_TOOLS: Readonly<Record<string, readonly BdiToolName[]>> = Object.freeze({
  EPISTEMIC_PROBE: Object.freeze([
    'read_file',
    'list_dir',
    'grep_search',
    'run_terminal',
    'read_diagnostics',
    'find_symbols',
  ] as const),
  SYMBOLIC_REVISE: Object.freeze([
    'draft_patch',
    'read_file',
    'grep_search',
    'read_diagnostics',
    'find_symbols',
  ] as const),
  SANDBOX_COMMIT: Object.freeze(['apply_certified_patch'] as const),
  COURAGE_PIVOT: Object.freeze([] as const),
  DEFER_REM: Object.freeze([] as const),
});

export function getAllowedToolsForPolicy(policy: PolicyAction): readonly BdiToolName[] {
  return POLICY_ALLOWED_TOOLS[policy] ?? [];
}

export interface GrepMatchItem {
  readonly path: string;
  readonly lineNumber: number;
  readonly lineText: string;
}

export interface DiagnosticEntry {
  readonly path: string;
  readonly startLineNumber: number;
  readonly startColumn: number;
  readonly severity: 'error' | 'warning' | 'info' | 'hint';
  readonly source: string | null;
  readonly code: string | null;
  readonly message: string;
}

export interface IKytinDiagnosticsProvider {
  readDiagnostics(params: {
    readonly workspaceRootPath: string;
    readonly filterPath?: string;
    readonly severity: string;
    readonly limit: number;
  }): Promise<readonly DiagnosticEntry[]> | readonly DiagnosticEntry[];
}

export type SymbolKindLabel =
  | 'class'
  | 'interface'
  | 'type'
  | 'enum'
  | 'function'
  | 'const'
  | 'struct'
  | 'trait'
  | 'method'
  | (string & {});

export interface WorkspaceSymbolEntry {
  readonly name: string;
  readonly kind: SymbolKindLabel;
  readonly path: string;
  readonly lineNumber: number;
  readonly signature: string;
}

export interface IKytinSymbolProvider {
  findSymbols(params: {
    readonly query: string;
    readonly workspaceRootPath: string;
    readonly targetPath?: string;
    readonly limit: number;
  }): Promise<readonly WorkspaceSymbolEntry[]>;
}

export interface DraftedPatchCandidate {
  readonly relPath: string;
  readonly absPath: string;
  readonly content: string;
  readonly patchSha256: string;
  readonly manifestSha256: string;
  readonly manifest: PatchManifest;
  readonly affectedPaths: readonly string[];
  readonly originals: ReadonlyMap<string, string | null>;
  readonly unifiedDiff: string;
  readonly diffPreviews: readonly FileDiffPreview[];
  readonly isSingleFileLegacy: boolean;
  readonly certifyRequest: CertifyJobRequest;
}

export type ToolDispatchResult =
  | {
      readonly kind: 'read_file';
      readonly path: string;
      readonly content: string;
      readonly sha256: string;
      readonly observation: EmpiricalObservationBelief;
    }
  | {
      readonly kind: 'list_dir';
      readonly path: string;
      readonly entries: readonly string[];
      readonly observation: EmpiricalObservationBelief;
    }
  | {
      readonly kind: 'grep_search';
      readonly query: string;
      readonly matches: readonly GrepMatchItem[];
      readonly observation: EmpiricalObservationBelief;
    }
  | {
      readonly kind: 'run_terminal';
      readonly shellResult: GuardedShellResult;
      readonly observation: EmpiricalObservationBelief;
    }
  | {
      readonly kind: 'run_terminal_tier2_pending';
      readonly command: string;
      readonly normalizedCommand: string;
      readonly argv: readonly string[];
      readonly cwd: string;
      readonly riskSummary: string;
      readonly timeoutMs?: number;
    }
  | {
      readonly kind: 'read_diagnostics';
      readonly diagnostics: readonly DiagnosticEntry[];
      readonly errorCount: number;
      readonly observation: EmpiricalObservationBelief;
    }
  | {
      readonly kind: 'find_symbols';
      readonly query: string;
      readonly symbols: readonly WorkspaceSymbolEntry[];
      readonly observation: EmpiricalObservationBelief;
    }
  | {
      readonly kind: 'draft_patch';
      readonly candidate: DraftedPatchCandidate;
      readonly jobResponse: CertifyJobResponse;
    }
  | {
      readonly kind: 'apply_certified_patch';
      readonly candidate: DraftedPatchCandidate;
      readonly appliedResult: ApplyCertifiedManifestResult;
    };

export interface IToolRegistryEngineBridge {
  executeGuardedCommand(
    request: GuardedShellRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<GuardedShellResult>;
  startCertifyJob(
    workspaceId: string,
    request: CertifyJobRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<CertifyJobResponse>;
}

export interface ToolRegistryOptions {
  readonly fs?: IKytinFs;
  readonly runtime: IToolRegistryEngineBridge;
  readonly writeGate: KytinWriteGateInterceptor;
  readonly ledger: BeliefLedger;
  readonly workspaceRootPath: string;
  readonly workerId?: string;
  readonly diagnosticsProvider?: IKytinDiagnosticsProvider | null;
  readonly symbolProvider?: IKytinSymbolProvider | null;
  readonly getRedactionSecrets?: () => readonly (string | null | undefined)[];
}

export interface ToolDispatchContext {
  readonly activePolicy: PolicyAction;
  readonly toolCall: ProposerToolCall;
  readonly workspaceId: string;
  readonly provider?: ProviderChoice;
  readonly modelId?: string | null;
  readonly vramRatio?: number | null;
  readonly customMargins?: Record<string, number>;
  readonly receipt?: WriteGateReceipt;
  readonly applyOptions?: ApplyCertifiedManifestOptions;
  readonly signal?: AbortSignal;
}

const IGNORED_SEARCH_DIRS = new Set(['.git', 'node_modules', '.upstream', 'dist', 'dist-tests', '.kytin']);

const DECLARATION_PATTERNS: ReadonlyArray<{
  readonly kind: SymbolKindLabel;
  readonly regex: RegExp;
}> = [
  {
    kind: 'class',
    regex: /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/,
  },
  { kind: 'interface', regex: /^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)/ },
  { kind: 'type', regex: /^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=/ },
  { kind: 'enum', regex: /^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)/ },
  {
    kind: 'function',
    regex: /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/,
  },
  { kind: 'const', regex: /^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=/ },
  { kind: 'function', regex: /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/ },
  { kind: 'function', regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)/ },
  { kind: 'struct', regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)/ },
  { kind: 'trait', regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_]\w*)/ },
  { kind: 'function', regex: /^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(/ },
  { kind: 'struct', regex: /^\s*type\s+([A-Za-z_]\w*)\s+struct\b/ },
  { kind: 'interface', regex: /^\s*type\s+([A-Za-z_]\w*)\s+interface\b/ },
];

function formatGrepExcerpt(
  matches: readonly GrepMatchItem[],
  secrets: readonly (string | null | undefined)[],
  maxChars = DEFAULT_GREP_EXCERPT_MAX_CHARS,
): string | undefined {
  if (matches.length === 0) {
    return undefined;
  }
  const out: string[] = [];
  let used = 0;
  let shown = 0;
  for (const m of matches) {
    const line = redactSecretValue(`${m.path}:${m.lineNumber}: ${m.lineText.trim()}`, ...secrets);
    const addition = (out.length > 0 ? 1 : 0) + line.length;
    if (used + addition > maxChars - 64) {
      if (out.length === 0) {
        out.push(`${line.slice(0, Math.max(64, maxChars - 64))}…`);
        shown = 1;
      }
      break;
    }
    out.push(line);
    used += addition;
    shown += 1;
  }
  const remaining = matches.length - shown;
  if (remaining > 0) {
    out.push(`... [+${remaining} more match(es)]`);
  }
  return out.join('\n');
}

function formatListDirExcerpt(
  entries: readonly string[],
  secrets: readonly (string | null | undefined)[],
  maxChars = DEFAULT_LIST_DIR_EXCERPT_MAX_CHARS,
): string | undefined {
  if (entries.length === 0) {
    return '(empty directory)';
  }
  const out: string[] = [];
  let used = 0;
  let shown = 0;
  for (const entry of entries) {
    const safe = redactSecretValue(entry, ...secrets);
    const addition = (out.length > 0 ? 1 : 0) + safe.length;
    if (used + addition > maxChars - 48) {
      break;
    }
    out.push(safe);
    used += addition;
    shown += 1;
  }
  const remaining = entries.length - shown;
  if (remaining > 0) {
    out.push(`... [+${remaining} more entries]`);
  }
  return out.join('\n');
}

function takeTailClipped(text: string, budget: number): { readonly text: string; readonly clipped: boolean } {
  if (text.length <= budget) {
    return { text, clipped: false };
  }
  const prefix = '... [earlier output truncated]\n';
  const room = Math.max(32, budget - prefix.length);
  return {
    text: `${prefix}${text.slice(-room)}`,
    clipped: true,
  };
}

function formatTerminalExcerpt(
  shellResult: GuardedShellResult,
  secrets: readonly (string | null | undefined)[],
  maxChars = DEFAULT_TERMINAL_EXCERPT_MAX_CHARS,
): string | undefined {
  const cleanStderr = redactSecretValue(shellResult.stderr ?? '', ...secrets).trim();
  const cleanStdout = redactSecretValue(shellResult.stdout ?? '', ...secrets).trim();
  if (!cleanStderr && !cleanStdout) {
    return undefined;
  }

  const sections: string[] = [];
  if (shellResult.exitCode !== 0) {
    // Prioritize tail of failing stderr first, then tail of stdout with remaining budget.
    const stderrCap = cleanStdout ? Math.floor(maxChars * 0.68) : maxChars - 32;
    let remaining = maxChars - 32;
    if (cleanStderr) {
      const tail = takeTailClipped(cleanStderr, Math.min(stderrCap, remaining));
      const block = `[stderr${tail.clipped ? ' (tail)' : ''}]\n${tail.text}`;
      sections.push(block);
      remaining = Math.max(0, remaining - block.length - 2);
    }
    if (cleanStdout && remaining >= 80) {
      const tail = takeTailClipped(cleanStdout, remaining);
      sections.push(`[stdout${tail.clipped ? ' (tail)' : ''}]\n${tail.text}`);
    }
  } else {
    let remaining = maxChars - 32;
    if (cleanStderr) {
      const stderrCap = cleanStdout ? Math.floor(maxChars * 0.35) : remaining;
      const tail = takeTailClipped(cleanStderr, Math.min(stderrCap, remaining));
      const block = `[stderr${tail.clipped ? ' (tail)' : ''}]\n${tail.text}`;
      sections.push(block);
      remaining = Math.max(0, remaining - block.length - 2);
    }
    if (cleanStdout && remaining >= 80) {
      const tail = takeTailClipped(cleanStdout, remaining);
      sections.push(`[stdout${tail.clipped ? ' (tail)' : ''}]\n${tail.text}`);
    }
  }

  return sections.length > 0 ? sections.join('\n\n') : undefined;
}

function formatDiagnosticsExcerpt(
  diagnostics: readonly DiagnosticEntry[],
  secrets: readonly (string | null | undefined)[],
  maxChars = DEFAULT_DIAGNOSTICS_EXCERPT_MAX_CHARS,
): string | undefined {
  if (diagnostics.length === 0) {
    return undefined;
  }
  const out: string[] = [];
  let used = 0;
  let shown = 0;
  for (const d of diagnostics) {
    const codePart = d.code ? ` (${d.code})` : '';
    const line = redactSecretValue(
      `${d.path}:${d.startLineNumber}:${d.startColumn} [${d.severity}]${codePart} ${d.message}`,
      ...secrets,
    );
    const addition = (out.length > 0 ? 1 : 0) + line.length;
    if (used + addition > maxChars - 48) {
      break;
    }
    out.push(line);
    used += addition;
    shown += 1;
  }
  const remaining = diagnostics.length - shown;
  if (remaining > 0) {
    out.push(`... [+${remaining} more diagnostic(s)]`);
  }
  return out.join('\n');
}

function formatSymbolsExcerpt(
  symbols: readonly WorkspaceSymbolEntry[],
  secrets: readonly (string | null | undefined)[],
  maxChars = DEFAULT_LIST_DIR_EXCERPT_MAX_CHARS,
): string | undefined {
  if (symbols.length === 0) {
    return undefined;
  }
  const out: string[] = [];
  let used = 0;
  let shown = 0;
  for (const s of symbols) {
    const sigPart = s.signature ? ` — ${s.signature}` : '';
    const line = redactSecretValue(
      `${s.path}:${s.lineNumber} [${s.kind}] ${s.name}${sigPart}`,
      ...secrets,
    );
    const addition = (out.length > 0 ? 1 : 0) + line.length;
    if (used + addition > maxChars - 48) {
      break;
    }
    out.push(line);
    used += addition;
    shown += 1;
  }
  const remaining = symbols.length - shown;
  if (remaining > 0) {
    out.push(`... [+${remaining} more symbol(s)]`);
  }
  return out.join('\n');
}

export class ToolRegistry {
  private readonly _fs: IKytinFs;
  private readonly _runtime: IToolRegistryEngineBridge;
  private readonly _writeGate: KytinWriteGateInterceptor;
  private readonly _ledger: BeliefLedger;
  private _diagnosticsProvider: IKytinDiagnosticsProvider | null;
  private _symbolProvider: IKytinSymbolProvider | null;
  private _workspaceRootPath: string;
  private _workerId?: string;
  private readonly _getRedactionSecrets?: () => readonly (string | null | undefined)[];

  private readonly _virtualBuffers = new Map<string, DraftedPatchCandidate>();
  private _latestCandidate: DraftedPatchCandidate | null = null;

  public constructor(options: ToolRegistryOptions) {
    this._fs = options.fs ?? new NodeKytinFs();
    this._runtime = options.runtime;
    this._writeGate = options.writeGate;
    this._ledger = options.ledger;
    this._diagnosticsProvider = options.diagnosticsProvider ?? null;
    this._symbolProvider = options.symbolProvider ?? null;
    this._workspaceRootPath = normalizePosixPath(options.workspaceRootPath || '/workspace');
    this._workerId = options.workerId;
    this._getRedactionSecrets = options.getRedactionSecrets;
  }

  private _secrets(): readonly (string | null | undefined)[] {
    try {
      return this._getRedactionSecrets ? this._getRedactionSecrets() : [];
    } catch {
      return [];
    }
  }

  public get workspaceRootPath(): string {
    return this._workspaceRootPath;
  }

  public setWorkspaceRootPath(rootPath: string): void {
    this._workspaceRootPath = normalizePosixPath(rootPath || '/workspace');
  }

  public setWorkerId(workerId: string | undefined): void {
    this._workerId = workerId;
  }

  public setDiagnosticsProvider(provider: IKytinDiagnosticsProvider | null): void {
    this._diagnosticsProvider = provider;
  }

  public setSymbolProvider(provider: IKytinSymbolProvider | null): void {
    this._symbolProvider = provider;
  }

  public get virtualBuffers(): ReadonlyMap<string, DraftedPatchCandidate> {
    return this._virtualBuffers;
  }

  public get latestCandidate(): DraftedPatchCandidate | null {
    return this._latestCandidate;
  }

  public clearVirtualBuffers(): void {
    this._virtualBuffers.clear();
    this._latestCandidate = null;
  }

  public assertToolPermitted(activePolicy: PolicyAction, toolName: string): void {
    const allowed = getAllowedToolsForPolicy(activePolicy);
    if (!allowed.includes(toolName as BdiToolName)) {
      throw new PolicyToolDeniedError(activePolicy, toolName, allowed);
    }
  }

  public assertConversationalToolPermitted(
    mode: Exclude<ComposerMode, 'certify'>,
    toolName: string,
  ): void {
    if (!isReadOnlyProbeToolName(toolName)) {
      throw new PolicyToolDeniedError(`EPISTEMIC_PROBE:${mode}`, toolName, READ_ONLY_PROBE_TOOLS);
    }
  }

  public async dispatchReadOnlyConversationalProbe(params: {
    readonly mode: Exclude<ComposerMode, 'certify'>;
    readonly toolCall: ProposerToolCall;
    readonly workspaceId: string;
    readonly signal?: AbortSignal;
  }): Promise<ToolDispatchResult> {
    this.assertConversationalToolPermitted(params.mode, params.toolCall.name);
    return this.dispatch({
      activePolicy: 'EPISTEMIC_PROBE',
      toolCall: params.toolCall,
      workspaceId: params.workspaceId,
      signal: params.signal,
    });
  }

  public async dispatch(ctx: ToolDispatchContext): Promise<ToolDispatchResult> {
    this.assertToolPermitted(ctx.activePolicy, ctx.toolCall.name);

    switch (ctx.toolCall.name) {
      case 'read_file':
        return this._executeReadFile(ctx.toolCall.args);

      case 'list_dir':
        return this._executeListDir(ctx.toolCall.args);

      case 'grep_search':
        return this._executeGrepSearch(ctx.toolCall.args);

      case 'run_terminal':
        return this._executeRunTerminal(ctx.toolCall.args, ctx.signal);

      case 'read_diagnostics':
        return this._executeReadDiagnostics(ctx.toolCall.args);

      case 'find_symbols':
        return this._executeFindSymbols(ctx.toolCall.args);

      case 'draft_patch':
        return this._executeDraftPatch(ctx);

      case 'apply_certified_patch':
        return this._executeApplyCertifiedPatch(ctx.toolCall.args, ctx.receipt, ctx.applyOptions);

      default:
        throw new PolicyToolDeniedError(
          ctx.activePolicy,
          String(ctx.toolCall.name),
          getAllowedToolsForPolicy(ctx.activePolicy),
        );
    }
  }

  private async _executeReadFile(args: Record<string, unknown>): Promise<ToolDispatchResult> {
    const rawPath = typeof args['path'] === 'string' ? args['path'] : '';
    if (!rawPath.trim()) {
      throw new ToolArgumentError('read_file', 'read_file requires a non-empty "path" argument.');
    }

    const absPath = await resolveWorkspacePathWithFs(
      this._fs,
      rawPath,
      this._workspaceRootPath,
      { context: `read_file:${rawPath}` },
    );
    const relPath = toWorkspaceRelativePath(absPath, this._workspaceRootPath);
    const fullText = await this._fs.readFile(absPath);
    const digest = sha256Hex(fullText);

    const startLine =
      typeof args['startLine'] === 'number' ? Math.max(1, Math.trunc(args['startLine'])) : null;
    const endLine =
      typeof args['endLine'] === 'number' ? Math.max(1, Math.trunc(args['endLine'])) : null;

    const allLines = fullText.split(/\r?\n/);
    let returnedText = fullText;
    if (startLine !== null || endLine !== null) {
      const fromIdx = (startLine ?? 1) - 1;
      const toIdx = endLine ?? allLines.length;
      returnedText = allLines.slice(fromIdx, toIdx).join('\n');
    }

    const contentExcerpt = formatNumberedFileExcerpt(returnedText, {
      startLine: startLine ?? 1,
      totalFileLines: allLines.length,
      maxChars: DEFAULT_READ_FILE_EXCERPT_MAX_CHARS,
      secrets: this._secrets(),
    });

    const observation = this._ledger.recordObservation({
      tool: 'read_file',
      path: relPath,
      sha256: digest,
      summary: `Read ${relPath} (${fullText.length} bytes, sha256:${digest.slice(0, 12)})`,
      contentExcerpt,
    });

    return {
      kind: 'read_file',
      path: relPath,
      content: returnedText,
      sha256: digest,
      observation,
    };
  }

  private async _executeListDir(args: Record<string, unknown>): Promise<ToolDispatchResult> {
    const rawPath = typeof args['path'] === 'string' && args['path'].trim() ? args['path'] : '.';
    const absPath = await resolveWorkspacePathWithFs(
      this._fs,
      rawPath,
      this._workspaceRootPath,
      { context: `list_dir:${rawPath}` },
    );
    const relPath = toWorkspaceRelativePath(absPath, this._workspaceRootPath);

    let entries: string[] = [];
    if (await this._fs.exists(absPath)) {
      const dirItems = await this._fs.readDir(absPath);
      entries = dirItems
        .map((child) => (child.isDirectory ? `${child.name}/` : child.name))
        .sort((a, b) => a.localeCompare(b));
    }

    const observation = this._ledger.recordObservation({
      tool: 'list_dir',
      path: relPath,
      summary: `Listed ${relPath} (${entries.length} entries)`,
      contentExcerpt: formatListDirExcerpt(entries, this._secrets()),
      metadata: { entries },
    });

    return {
      kind: 'list_dir',
      path: relPath,
      entries,
      observation,
    };
  }

  private async _collectWorkspaceFiles(
    absPath: string,
    out: string[],
    maxFiles = 200,
  ): Promise<void> {
    if (out.length >= maxFiles || !(await this._fs.exists(absPath))) {
      return;
    }
    let st;
    try {
      st = await this._fs.stat(absPath, { followSymlinks: false });
    } catch {
      return;
    }
    if (st.isSymbolicLink) {
      return;
    }
    if (st.isFile) {
      out.push(absPath);
      return;
    }
    if (!st.isDirectory) {
      return;
    }
    let children;
    try {
      children = await this._fs.readDir(absPath);
    } catch {
      return;
    }
    for (const child of children) {
      if (out.length >= maxFiles) {
        return;
      }
      if (child.isSymbolicLink) {
        continue;
      }
      const childAbs = `${absPath}/${child.name}`;
      if (child.isDirectory) {
        if (!IGNORED_SEARCH_DIRS.has(child.name)) {
          await this._collectWorkspaceFiles(childAbs, out, maxFiles);
        }
      } else if (child.isFile) {
        out.push(childAbs);
      }
    }
  }

  private async _executeGrepSearch(args: Record<string, unknown>): Promise<ToolDispatchResult> {
    const query = typeof args['query'] === 'string' ? args['query'] : '';
    if (!query) {
      throw new ToolArgumentError('grep_search', 'grep_search requires a non-empty "query" string.');
    }

    const rawPath = typeof args['path'] === 'string' && args['path'].trim() ? args['path'] : '.';
    const absPath = await resolveWorkspacePathWithFs(
      this._fs,
      rawPath,
      this._workspaceRootPath,
      { context: `grep_search:${rawPath}` },
    );
    const maxResults =
      typeof args['maxResults'] === 'number'
        ? Math.min(200, Math.max(1, Math.trunc(args['maxResults'])))
        : 50;
    let matcher: RegExp | null = null;
    if (args['isRegex'] === true) {
      try {
        matcher = new RegExp(query);
      } catch (err) {
        throw new ToolArgumentError(
          'grep_search',
          `Invalid grep_search regex "${query}": ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const targetFiles: string[] = [];
    await this._collectWorkspaceFiles(absPath, targetFiles);

    const matches: GrepMatchItem[] = [];
    for (const fileAbs of targetFiles) {
      if (matches.length >= maxResults) {
        break;
      }
      let content: string;
      try {
        content = await this._fs.readFile(fileAbs);
      } catch {
        continue;
      }
      const relFile = toWorkspaceRelativePath(fileAbs, this._workspaceRootPath);
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        const hit = matcher ? matcher.test(line) : line.includes(query);
        if (hit) {
          matches.push({
            path: relFile,
            lineNumber: i + 1,
            lineText: line,
          });
          if (matches.length >= maxResults) {
            break;
          }
        }
      }
    }

    const observation = this._ledger.recordObservation({
      tool: 'grep_search',
      path: toWorkspaceRelativePath(absPath, this._workspaceRootPath),
      summary: `Searched "${query}" -> ${matches.length} match(es)`,
      contentExcerpt: formatGrepExcerpt(matches, this._secrets()),
      metadata: { matchCount: matches.length },
    });

    return {
      kind: 'grep_search',
      query,
      matches,
      observation,
    };
  }

  private async _executeRunTerminal(
    args: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<ToolDispatchResult> {
    const command = typeof args['command'] === 'string' ? args['command'] : '';
    const timeoutMs = typeof args['timeoutMs'] === 'number' ? args['timeoutMs'] : undefined;

    const classification = classifyShellCommand(command, this._workspaceRootPath);

    if (classification.tier === 'tier2_approval') {
      return {
        kind: 'run_terminal_tier2_pending',
        command,
        normalizedCommand: classification.normalizedCommand,
        argv: [classification.executable, ...classification.args],
        cwd: this._workspaceRootPath,
        riskSummary: classification.riskSummary,
        timeoutMs,
      };
    }

    const shellResult = await this._runtime.executeGuardedCommand(
      {
        command,
        workspaceRoot: this._workspaceRootPath,
        timeoutMs,
        ...(this._workerId ? { workerId: this._workerId } : {}),
      },
      { signal },
    );

    const secrets = this._secrets();
    const observation = this._ledger.recordObservation({
      tool: 'run_terminal',
      summary: `Ran "${shellResult.command}" -> exit ${shellResult.exitCode} (${shellResult.durationMs}ms)`,
      contentExcerpt: formatTerminalExcerpt(shellResult, secrets),
      metadata: {
        command: shellResult.command,
        exitCode: shellResult.exitCode,
        stdout: redactSecretValue(shellResult.stdout, ...secrets),
        stderr: redactSecretValue(shellResult.stderr, ...secrets),
        truncated: shellResult.truncated,
      },
    });

    return {
      kind: 'run_terminal',
      shellResult,
      observation,
    };
  }

  private async _executeReadDiagnostics(
    args: Record<string, unknown>,
  ): Promise<ToolDispatchResult> {
    const rawPath =
      typeof args['path'] === 'string' && args['path'].trim().length > 0
        ? args['path'].trim()
        : null;
    const filterAbsPath = rawPath
      ? await resolveWorkspacePathWithFs(this._fs, rawPath, this._workspaceRootPath, {
          context: `read_diagnostics:${rawPath}`,
        })
      : null;
    const filterRelPath = filterAbsPath
      ? toWorkspaceRelativePath(filterAbsPath, this._workspaceRootPath)
      : null;

    const severityArg =
      typeof args['severity'] === 'string' ? args['severity'].toLowerCase() : 'all';
    const limit =
      typeof args['limit'] === 'number'
        ? Math.min(200, Math.max(1, Math.trunc(args['limit'])))
        : 50;

    let diagnostics: DiagnosticEntry[] = [];
    if (this._diagnosticsProvider) {
      const provided = await this._diagnosticsProvider.readDiagnostics({
        workspaceRootPath: this._workspaceRootPath,
        filterPath: filterRelPath ?? undefined,
        severity: severityArg,
        limit,
      });
      diagnostics = [...provided].slice(0, limit);
    }

    const errorCount = diagnostics.filter((d) => d.severity === 'error').length;
    const warningCount = diagnostics.filter((d) => d.severity === 'warning').length;
    const scopeLabel = filterRelPath ?? 'workspace';
    const observation = this._ledger.recordObservation({
      tool: 'read_diagnostics',
      path: filterRelPath,
      summary: `Diagnostics (${scopeLabel}): ${errorCount} error(s), ${warningCount} warning(s) (${diagnostics.length} total)`,
      contentExcerpt: formatDiagnosticsExcerpt(diagnostics, this._secrets()),
      metadata: {
        diagnostics,
        errorCount,
        warningCount,
      },
    });

    return {
      kind: 'read_diagnostics',
      diagnostics,
      errorCount,
      observation,
    };
  }

  private async _executeFindSymbols(args: Record<string, unknown>): Promise<ToolDispatchResult> {
    const query = typeof args['query'] === 'string' ? args['query'].trim() : '';
    if (!query) {
      throw new ToolArgumentError('find_symbols', 'find_symbols requires a non-empty "query" string.');
    }

    const rawPath =
      typeof args['path'] === 'string' && args['path'].trim().length > 0 ? args['path'].trim() : '.';
    const absTarget = await resolveWorkspacePathWithFs(
      this._fs,
      rawPath,
      this._workspaceRootPath,
      { context: `find_symbols:${rawPath}` },
    );
    const relTarget = toWorkspaceRelativePath(absTarget, this._workspaceRootPath);
    const limit =
      typeof args['limit'] === 'number'
        ? Math.min(200, Math.max(1, Math.trunc(args['limit'])))
        : 30;

    let symbols: WorkspaceSymbolEntry[] = [];

    if (this._symbolProvider) {
      const provided = await this._symbolProvider.findSymbols({
        query,
        workspaceRootPath: this._workspaceRootPath,
        targetPath: relTarget === '.' ? undefined : relTarget,
        limit,
      });
      symbols = provided
        .filter((s) => isPathWithinWorkspace(s.path, this._workspaceRootPath))
        .slice(0, limit);
    } else {
      symbols = await this._extractDeclarationsFromWorkspace(absTarget, query, limit);
    }

    const observation = this._ledger.recordObservation({
      tool: 'find_symbols',
      path: relTarget,
      summary: `Symbols "${query}" -> ${symbols.length} symbol(s)`,
      contentExcerpt: formatSymbolsExcerpt(symbols, this._secrets()),
      metadata: {
        query,
        symbols,
      },
    });

    return {
      kind: 'find_symbols',
      query,
      symbols,
      observation,
    };
  }

  private async _extractDeclarationsFromWorkspace(
    absTargetPath: string,
    query: string,
    limit: number,
  ): Promise<WorkspaceSymbolEntry[]> {
    const files: string[] = [];
    await this._collectWorkspaceFiles(absTargetPath, files);
    const queryLower = query.toLowerCase();
    const out: WorkspaceSymbolEntry[] = [];

    for (const fileAbs of files) {
      if (out.length >= limit) {
        break;
      }
      let text: string;
      try {
        text = await this._fs.readFile(fileAbs);
      } catch {
        continue;
      }
      const relFile = toWorkspaceRelativePath(fileAbs, this._workspaceRootPath);
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        for (const decl of DECLARATION_PATTERNS) {
          const m = decl.regex.exec(line);
          if (m && m[1] && m[1].toLowerCase().includes(queryLower)) {
            out.push({
              name: m[1],
              kind: decl.kind,
              path: relFile,
              lineNumber: i + 1,
              signature: line.trim(),
            });
            break;
          }
        }
        if (out.length >= limit) {
          break;
        }
      }
    }

    return out;
  }

  private async _resolveSafeManifestRelPath(
    rawPath: string,
    contextLabel: string,
  ): Promise<{ readonly absPath: string; readonly relPath: string }> {
    const absPath = await resolveWorkspacePathWithFs(this._fs, rawPath, this._workspaceRootPath, {
      forbidGitInternal: true,
      context: contextLabel,
    });
    const relPath = toWorkspaceRelativePath(absPath, this._workspaceRootPath);
    if (!relPath || relPath === '.' || relPath.split('/').includes('.git')) {
      throw new WorkspaceConfinementError(
        'GIT_INTERNAL_FORBIDDEN',
        `Invalid manifest path "${rawPath}": must target a workspace file outside .git/.`,
        rawPath,
      );
    }
    if (isProtectedGovernancePath(relPath)) {
      throw new WorkspaceConfinementError(
        'WORKSPACE_ESCAPE',
        `Governance-path self-tampering blocked: autonomous draft_patch cannot modify "${relPath}".`,
        relPath,
      );
    }
    return { absPath, relPath };
  }

  private async _evaluateLocalResinBeforeCertify(
    manifest: PatchManifest,
    originals: ReadonlyMap<string, string | null>,
  ): Promise<void> {
    const candidateFiles: Array<{ readonly path: string; readonly content: string }> = [];
    for (const op of manifest.operations) {
      if (op.op === 'create' || op.op === 'modify') {
        candidateFiles.push({
          path: op.path,
          content: op.content ?? '',
        });
      } else if (op.op === 'rename' && op.newPath) {
        candidateFiles.push({
          path: op.newPath,
          content: op.content !== undefined ? op.content : (originals.get(op.path) ?? ''),
        });
      }
    }
    if (candidateFiles.length === 0) {
      return;
    }

    const resinAbsPath = await resolveWorkspacePathWithFs(
      this._fs,
      '.kytin/invariants.resin',
      this._workspaceRootPath,
      { forbidGitInternal: true, context: 'draft_patch:invariants.resin' },
    );
    let resinText: string | null = null;
    try {
      if (await this._fs.exists(resinAbsPath)) {
        resinText = await this._fs.readFile(resinAbsPath);
      }
    } catch {
      resinText = null;
    }

    if (!resinText || !resinText.trim()) {
      return;
    }

    const parsedResin = parseResinFile(resinText, { expandIncludes: true });
    const hardBlocks = parsedResin.blocks.filter(
      (block) => !block.deprecated && block.severity === 'hard',
    );
    if (hardBlocks.length === 0) {
      return;
    }

    const predicateViolations = evaluateResinPredicates(hardBlocks, candidateFiles, {
      workspaceRoot: this._workspaceRootPath,
    });
    if (predicateViolations.length > 0) {
      throw new WriteGateResinPredicateError(predicateViolations);
    }
  }

  private async _readOriginalsForManifest(manifest: PatchManifest): Promise<{
    readonly originals: Map<string, string | null>;
    readonly affectedPaths: string[];
  }> {
    const originals = new Map<string, string | null>();
    const affectedSet = new Set<string>();

    const readRel = async (relPath: string): Promise<void> => {
      affectedSet.add(relPath);
      if (originals.has(relPath)) {
        return;
      }
      const absPath = await resolveWorkspacePathWithFs(
        this._fs,
        relPath,
        this._workspaceRootPath,
        { forbidGitInternal: true, context: `draft_patch:${relPath}` },
      );
      if (await this._fs.exists(absPath)) {
        originals.set(relPath, await this._fs.readFile(absPath));
      } else {
        originals.set(relPath, null);
      }
    };

    for (const op of manifest.operations) {
      await readRel(op.path);
      if (op.op === 'rename' && op.newPath) {
        await readRel(op.newPath);
      }
    }

    return {
      originals,
      affectedPaths: Array.from(affectedSet),
    };
  }

  private async _executeDraftPatch(ctx: ToolDispatchContext): Promise<ToolDispatchResult> {
    const args = ctx.toolCall.args;
    const rawManifestArg =
      args['manifest'] && typeof args['manifest'] === 'object'
        ? (args['manifest'] as Record<string, unknown>)
        : null;
    const rawOpsArg = Array.isArray(args['operations'])
      ? (args['operations'] as unknown[])
      : rawManifestArg && Array.isArray(rawManifestArg['operations'])
        ? (rawManifestArg['operations'] as unknown[])
        : null;

    let manifest: PatchManifest;
    let relPath: string;
    let absPath: string;
    let content: string;
    let patchSha256: string;
    let manifestSha256: string;
    let isSingleFileLegacy = false;
    let originals: Map<string, string | null>;
    let affectedPaths: string[];
    let unifiedDiff: string;
    let diffPreviews: FileDiffPreview[];

    if (rawOpsArg !== null) {
      if (rawOpsArg.length === 0) {
        throw new ToolArgumentError(
          'draft_patch',
          'draft_patch manifest requires a non-empty "operations" array.',
        );
      }

      const normalizedOps: PatchFileOperation[] = [];
      for (let idx = 0; idx < rawOpsArg.length; idx++) {
        const rawItem = rawOpsArg[idx];
        if (!rawItem || typeof rawItem !== 'object') {
          throw new ToolArgumentError(
            'draft_patch',
            `draft_patch operation[${idx}] must be an object.`,
          );
        }
        const rec = rawItem as Record<string, unknown>;
        const opKind = rec['op'] as PatchFileOpKind;
        if (
          opKind !== 'create' &&
          opKind !== 'modify' &&
          opKind !== 'rename' &&
          opKind !== 'delete'
        ) {
          throw new ToolArgumentError(
            'draft_patch',
            `draft_patch operation[${idx}] has unsupported op "${String(opKind)}".`,
          );
        }
        const rawSrc = typeof rec['path'] === 'string' ? rec['path'] : '';
        if (!rawSrc.trim()) {
          throw new ToolArgumentError(
            'draft_patch',
            `draft_patch operation[${idx}] requires a non-empty "path".`,
          );
        }
        const srcResolved = await this._resolveSafeManifestRelPath(
          rawSrc,
          `draft_patch:op[${idx}].path`,
        );

        let dstRel: string | undefined;
        if (opKind === 'rename') {
          const rawDst = typeof rec['newPath'] === 'string' ? rec['newPath'] : '';
          if (!rawDst.trim()) {
            throw new ToolArgumentError(
              'draft_patch',
              `draft_patch rename operation[${idx}] requires "newPath".`,
            );
          }
          dstRel = (
            await this._resolveSafeManifestRelPath(rawDst, `draft_patch:op[${idx}].newPath`)
          ).relPath;
        } else if (rec['newPath'] !== undefined) {
          throw new ToolArgumentError(
            'draft_patch',
            `draft_patch "${opKind}" operation[${idx}] cannot specify "newPath".`,
          );
        }

        let opContent: string | undefined;
        if (opKind === 'create' || opKind === 'modify') {
          if (typeof rec['content'] !== 'string') {
            throw new ToolArgumentError(
              'draft_patch',
              `draft_patch "${opKind}" operation[${idx}] requires string "content".`,
            );
          }
          opContent = rec['content'];
        } else if (opKind === 'rename' && typeof rec['content'] === 'string') {
          opContent = rec['content'];
        } else if (opKind === 'delete' && rec['content'] !== undefined) {
          throw new ToolArgumentError(
            'draft_patch',
            `draft_patch "delete" operation[${idx}] cannot specify "content".`,
          );
        }

        const prevSha =
          typeof rec['previousSha256'] === 'string' && rec['previousSha256'].trim()
            ? rec['previousSha256'].trim()
            : undefined;

        normalizedOps.push({
          op: opKind,
          path: srcResolved.relPath,
          ...(dstRel !== undefined ? { newPath: dstRel } : {}),
          ...(opContent !== undefined ? { content: opContent } : {}),
          ...(prevSha !== undefined ? { previousSha256: prevSha } : {}),
        });
      }

      manifest = {
        version: 1,
        operations: normalizedOps,
      };
      canonicalizePatchManifest(manifest);

      const snapshotData = await this._readOriginalsForManifest(manifest);
      originals = snapshotData.originals;
      affectedPaths = snapshotData.affectedPaths;
      manifestSha256 = await computeManifestSha256(manifest);
      patchSha256 = manifestSha256;
      unifiedDiff = renderManifestUnifiedDiff(manifest, originals);
      diffPreviews = buildManifestDiff(manifest, originals);

      const firstOp = normalizedOps[0]!;
      relPath =
        normalizedOps.length === 1 && !firstOp.newPath
          ? firstOp.path
          : normalizedOps
              .map((o) => (o.newPath ? `${o.path}->${o.newPath}` : o.path))
              .join(', ');
      absPath = await resolveWorkspacePathWithFs(this._fs, firstOp.path, this._workspaceRootPath, {
        forbidGitInternal: true,
        context: `draft_patch:${firstOp.path}`,
      });
      content = unifiedDiff;
    } else {
      const rawPath = typeof args['path'] === 'string' ? args['path'] : '';
      const rawContent = typeof args['content'] === 'string' ? args['content'] : '';
      if (!rawPath.trim()) {
        throw new ToolArgumentError('draft_patch', 'draft_patch requires a non-empty target "path".');
      }
      if (!rawContent.trim()) {
        throw new ToolArgumentError(
          'draft_patch',
          'draft_patch requires non-empty candidate "content".',
        );
      }

      const resolved = await this._resolveSafeManifestRelPath(rawPath, `draft_patch:${rawPath}`);
      absPath = resolved.absPath;
      relPath = resolved.relPath;
      content = rawContent;
      isSingleFileLegacy = true;

      const existed = await this._fs.exists(absPath);
      const origText = existed ? await this._fs.readFile(absPath) : null;
      originals = new Map<string, string | null>([[relPath, origText]]);
      affectedPaths = [relPath];
      manifest = {
        version: 1,
        operations: [
          {
            op: existed ? 'modify' : 'create',
            path: relPath,
            content,
          },
        ],
      };
      manifestSha256 = await computeManifestSha256(manifest);
      patchSha256 = sha256Hex(content);
      unifiedDiff = renderManifestUnifiedDiff(manifest, originals);
      diffPreviews = buildManifestDiff(manifest, originals);
    }

    const claims = Array.isArray(args['claims'])
      ? (args['claims'] as unknown[]).filter(
          (c: unknown): c is string => typeof c === 'string' && c.trim().length > 0,
        )
      : [];
    const targetAssertions = Array.isArray(args['target_assertions'])
      ? (args['target_assertions'] as unknown[]).filter(
          (c: unknown): c is string => typeof c === 'string',
        )
      : undefined;
    const declarations = Array.isArray(args['declarations'])
      ? (args['declarations'] as unknown[]).filter(
          (c: unknown): c is string => typeof c === 'string',
        )
      : undefined;
    const trackedPremises = Array.isArray(args['tracked_premises'])
      ? (args['tracked_premises'] as TrackedPremiseInput[])
      : undefined;

    const certifyRequest: CertifyJobRequest = {
      patch: isSingleFileLegacy ? content : unifiedDiff,
      claims: claims.length > 0 ? claims : [`certify_patch:${affectedPaths.join(',')}`],
      target_state: typeof args['target_state'] === 'string' ? args['target_state'] : null,
      ...(targetAssertions ? { target_assertions: targetAssertions } : {}),
      ...(declarations ? { declarations } : {}),
      ...(trackedPremises ? { tracked_premises: trackedPremises } : {}),
      sandbox_code: typeof args['sandbox_code'] === 'string' ? args['sandbox_code'] : null,
      ...(ctx.vramRatio !== undefined ? { vram_ratio: ctx.vramRatio } : {}),
      ...(ctx.customMargins ? { custom_margins: ctx.customMargins } : {}),
      ...(ctx.provider ? { provider: ctx.provider } : {}),
      model_id: ctx.modelId ?? null,
    };

    const candidate: DraftedPatchCandidate = {
      relPath,
      absPath,
      content,
      patchSha256,
      manifestSha256,
      manifest,
      affectedPaths,
      originals,
      unifiedDiff,
      diffPreviews,
      isSingleFileLegacy,
      certifyRequest,
    };

    // Fix 1C: Fast-fail local structural `.resin` evaluation BEFORE invoking Z3/sidecar.
    await this._evaluateLocalResinBeforeCertify(manifest, originals);

    this._virtualBuffers.set(relPath, candidate);
    this._latestCandidate = candidate;

    const jobResponse = await this._runtime.startCertifyJob(ctx.workspaceId, certifyRequest, {
      signal: ctx.signal,
    });

    return {
      kind: 'draft_patch',
      candidate,
      jobResponse,
    };
  }

  private async _executeApplyCertifiedPatch(
    args: Record<string, unknown>,
    receipt?: WriteGateReceipt,
    applyOptions?: ApplyCertifiedManifestOptions,
  ): Promise<ToolDispatchResult> {
    const rawKey =
      typeof args['path'] === 'string' && args['path'].trim() ? args['path'].trim() : null;
    let candidate: DraftedPatchCandidate | undefined;
    if (rawKey) {
      candidate = this._virtualBuffers.get(rawKey);
      if (!candidate) {
        const absPath = await resolveWorkspacePathWithFs(
          this._fs,
          rawKey,
          this._workspaceRootPath,
          { forbidGitInternal: true, context: `apply_certified_patch:${rawKey}` },
        );
        const relPath = toWorkspaceRelativePath(absPath, this._workspaceRootPath);
        candidate = this._virtualBuffers.get(relPath);
      }
    } else {
      candidate = this._latestCandidate ?? undefined;
    }

    if (!candidate) {
      this._writeGate.validateThreeKeys(receipt);
      throw new Error('No virtual candidate patch is staged in ToolRegistry.');
    }

    const manifestReceipt: WriteGateReceipt | undefined = receipt
      ? {
          ...receipt,
          manifest_sha256: receipt.manifest_sha256 ?? candidate.manifestSha256,
        }
      : undefined;

    const appliedResult = await this._writeGate.applyCertifiedManifest(
      candidate.manifest,
      manifestReceipt,
      this._workspaceRootPath,
      applyOptions,
    );

    this._virtualBuffers.delete(candidate.relPath);
    if (this._latestCandidate?.relPath === candidate.relPath) {
      this._latestCandidate = null;
    }

    return {
      kind: 'apply_certified_patch',
      candidate,
      appliedResult,
    };
  }
}
