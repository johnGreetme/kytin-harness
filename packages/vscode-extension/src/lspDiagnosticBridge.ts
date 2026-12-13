/**
 * Real-Time VS Code LSP Pre-Apply Diagnostic Bridge (`lspDiagnosticBridge.ts`)
 * & Live `.resin` 1-Based Diagnostic Publisher (`resinDiagnostics`).
 */

import path from 'node:path';
import {
  normalizePosixPath,
  parseResinFile,
  type BaselineDiagnosticsProvider,
  type IPreApplyDiagnosticChecker,
  type PreApplyDiagnosticCheckRequest,
  type PreApplyDiagnosticError,
  type ResinDiagnostic,
} from '@kytin/core';

export interface EditorDiagnosticLike {
  readonly range: {
    readonly start: { readonly line: number; readonly character: number };
    readonly end: { readonly line: number; readonly character: number };
  };
  readonly message: string;
  readonly severity?: number; // VS Code DiagnosticSeverity: 0 = Error, 1 = Warning
  readonly source?: string;
  readonly code?: string | number | { readonly value: string | number };
}

export interface EditorUriLike {
  readonly fsPath: string;
}

export type GetEditorDiagnosticsFn = () => ReadonlyArray<
  readonly [EditorUriLike, readonly EditorDiagnosticLike[]]
>;

function extractDiagCode(
  rawCode: EditorDiagnosticLike['code'],
): string | null {
  if (rawCode === undefined || rawCode === null) {
    return null;
  }
  if (typeof rawCode === 'object' && 'value' in rawCode) {
    return String(rawCode.value);
  }
  return String(rawCode);
}

/**
 * Converts VS Code 0-based `vscode.languages.getDiagnostics()` error entries into
 * `@kytin/core`'s 1-based `PreApplyDiagnosticError[]` for `KytinWriteGateInterceptor`.
 */
export function collectWorkspaceEditorErrorDiagnostics(
  workspaceRoot: string,
  getDiagnostics: GetEditorDiagnosticsFn,
  filterRelPaths?: ReadonlySet<string>,
): PreApplyDiagnosticError[] {
  const resolvedRoot = path.resolve(workspaceRoot);
  const errors: PreApplyDiagnosticError[] = [];

  for (const [uri, list] of getDiagnostics()) {
    const absFile = path.resolve(uri.fsPath);
    if (absFile !== resolvedRoot && !absFile.startsWith(`${resolvedRoot}${path.sep}`)) {
      continue;
    }
    const relPosix = normalizePosixPath(path.relative(resolvedRoot, absFile));
    if (filterRelPaths && !filterRelPaths.has(relPosix)) {
      continue;
    }
    for (const d of list) {
      // VS Code DiagnosticSeverity.Error === 0
      if (d.severity !== undefined && d.severity !== 0) {
        continue;
      }
      errors.push({
        filePath: relPosix,
        line: d.range.start.line + 1,
        column: d.range.start.character + 1,
        message: d.message,
        severity: 'error',
        source: d.source ?? null,
        code: extractDiagCode(d.code),
      });
    }
  }

  return errors;
}

export function createVsCodeLspDiagnosticBridge(options: {
  readonly getDiagnostics: GetEditorDiagnosticsFn;
  readonly validateCandidateInEditor?: (
    req: PreApplyDiagnosticCheckRequest,
  ) => Promise<readonly PreApplyDiagnosticError[]> | readonly PreApplyDiagnosticError[];
}): {
  readonly baselineProvider: BaselineDiagnosticsProvider;
  readonly preApplyChecker: IPreApplyDiagnosticChecker;
} {
  const baselineProvider: BaselineDiagnosticsProvider = (workspaceRoot, candidateRelPaths) => {
    const filter = new Set(candidateRelPaths.map((p) => normalizePosixPath(p)));
    return collectWorkspaceEditorErrorDiagnostics(workspaceRoot, options.getDiagnostics, filter);
  };

  const preApplyChecker: IPreApplyDiagnosticChecker = {
    async checkCandidateDiagnostics(
      request: PreApplyDiagnosticCheckRequest,
    ): Promise<readonly PreApplyDiagnosticError[]> {
      if (options.validateCandidateInEditor) {
        return options.validateCandidateInEditor(request);
      }
      const filter = new Set(request.candidates.map((c) => normalizePosixPath(c.relPath)));
      return collectWorkspaceEditorErrorDiagnostics(
        request.workspaceRoot,
        options.getDiagnostics,
        filter,
      );
    },
  };

  return { baselineProvider, preApplyChecker };
}

/**
 * Computes 0-based VS Code diagnostic ranges from 1-based `parseResinFile` diagnostics
 * for `vscode.languages.createDiagnosticCollection('kytin-resin')`.
 */
export interface ComputedResinEditorDiagnostic {
  readonly startLine0: number;
  readonly startCol0: number;
  readonly endLine0: number;
  readonly endCol0: number;
  readonly message: string;
  readonly code: ResinDiagnostic['code'];
  readonly isError: boolean;
}

export function computeResinEditorDiagnostics(
  documentText: string,
): ComputedResinEditorDiagnostic[] {
  const parsed = parseResinFile(documentText);
  return parsed.diagnostics.map((d) => ({
    startLine0: Math.max(0, d.startLineNumber - 1),
    startCol0: Math.max(0, d.startColumn - 1),
    endLine0: Math.max(0, d.endLineNumber - 1),
    endCol0: Math.max(1, d.endColumn - 1),
    message: d.message,
    code: d.code,
    isError: d.severity === 'error',
  }));
}
