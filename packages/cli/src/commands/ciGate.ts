/**
 * Headless CI/CD Pull-Request Verification Gate (`kytin ci-gate`) (`commands/ciGate.ts`).
 *
 * Flags:
 *   --workspace <dir>
 *   --diff <file> OR --base-ref <git-ref>
 *   --invariants <path>
 *   --receipts-dir <path>
 *   --require-signed-receipts
 *   --pubkey <path>
 *   --json-out <path>
 *   --markdown-summary
 *
 * Execution Guarantees:
 *   1. Spawns `kytin-certifier` ephemerally on a random loopback port (unless injected / `--engine-url`),
 *      always reaping it in `finally` even on `SIGINT`/`SIGTERM`.
 *   2. Loads `.kytin/invariants.resin` and runs `evaluateResinPredicates` across every changed file in
 *      the candidate PR diff with exact `invariantId`, file path, and 1-based line annotations.
 *   3. Runs pre-patch `evaluatePolicy` (Z3 CBF `V(s)`) + `certifyJob` (Z3 symbolic + Anti-Shortcut).
 *   4. Verifies the Ed25519 hash-chained receipt ledger when present or when `--require-signed-receipts` is set.
 *   5. Emits a PR-ready Markdown summary + optional JSON artifact, exiting `0` (SAT + valid) or `1`
 *      (UNSAT / conflict / hard predicate violation / tampered or missing required ledger).
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  appendKytinLiveEvent,
  evaluateResinPredicates,
  normalizePosixPath,
  parseResinFile,
  serializeResinWireRule,
  verifyReceiptLedger,
  type ResinDiagnostic,
  type ResinPredicateViolation,
} from '@kytin/core';
import {
  deriveStableWorkspaceId,
  withManagedOrInjectedEngine,
  type CliServicesOverrides,
  type ResolvedCliServices,
} from '../context.js';
import { createAnsiPalette } from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';

export interface CandidateChangedFile {
  readonly filePath: string;
  readonly status: 'added' | 'modified' | 'deleted';
  readonly content: string;
}

export interface CiGateJsonReport {
  readonly passed: boolean;
  readonly verdict: 'SAT' | 'UNSAT' | 'BLOCKED';
  readonly workspace: string;
  readonly changedFiles: readonly string[];
  readonly activeInvariantCount: number;
  readonly resinParseErrors: readonly ResinDiagnostic[];
  readonly hardPredicateViolations: readonly ResinPredicateViolation[];
  readonly advisoryPredicateWarnings: readonly ResinPredicateViolation[];
  readonly engineVerification: {
    readonly executed: boolean;
    readonly policyRecommended: string | null;
    readonly cbfAdmissible: boolean | null;
    readonly vScore: number | null;
    readonly symbolicVerdict: string | null;
    readonly antiShortcutAlert: string | null;
  };
  readonly ledgerVerification: {
    readonly checked: boolean;
    readonly required: boolean;
    readonly valid: boolean;
    readonly verifiedCount: number;
    readonly tamperCode: string | null;
    readonly message: string | null;
  };
  readonly failureReasons: readonly string[];
  readonly markdownSummary: string;
}

/**
 * Reconstructs candidate post-patch file contents from a unified diff file (`--diff <file>`)
 * applied against the current `<workspaceDir>` baseline files (without mutating disk!).
 */
export function extractCandidateFilesFromUnifiedDiff(
  diffText: string,
  workspaceDir: string,
): CandidateChangedFile[] {
  const normalized = diffText.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const results: CandidateChangedFile[] = [];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    let oldHeaderPath: string | null = null;
    let newHeaderPath: string | null = null;

    if (line.startsWith('diff --git ')) {
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      if (m) {
        oldHeaderPath = m[1]!;
        newHeaderPath = m[2]!;
      }
      i += 1;
      while (i < lines.length && !lines[i]!.startsWith('@@') && !lines[i]!.startsWith('diff --git ')) {
        const hdr = lines[i]!;
        if (hdr.startsWith('--- ')) {
          const raw = hdr.slice(4).trim();
          oldHeaderPath = raw === '/dev/null' ? '/dev/null' : raw.replace(/^a\//, '');
        } else if (hdr.startsWith('+++ ')) {
          const raw = hdr.slice(4).trim();
          newHeaderPath = raw === '/dev/null' ? '/dev/null' : raw.replace(/^b\//, '');
        }
        i += 1;
      }
    } else if (line.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ ')) {
      const rawOld = line.slice(4).trim();
      const rawNew = lines[i + 1]!.slice(4).trim();
      oldHeaderPath = rawOld === '/dev/null' ? '/dev/null' : rawOld.replace(/^a\//, '');
      newHeaderPath = rawNew === '/dev/null' ? '/dev/null' : rawNew.replace(/^b\//, '');
      i += 2;
    } else {
      i += 1;
      continue;
    }

    const hunks: Array<{
      readonly oldStart: number;
      readonly oldCount: number;
      readonly hunkLines: readonly string[];
    }> = [];

    while (i < lines.length && lines[i]!.startsWith('@@')) {
      const hunkHdr = lines[i]!;
      const hm = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(hunkHdr);
      const oldStart = hm ? Number.parseInt(hm[1]!, 10) : 1;
      const oldCount = hm && hm[2] !== undefined ? Number.parseInt(hm[2]!, 10) : 1;
      i += 1;
      const hunkLines: string[] = [];
      while (
        i < lines.length &&
        !lines[i]!.startsWith('@@') &&
        !lines[i]!.startsWith('diff --git ') &&
        !(lines[i]!.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ '))
      ) {
        const hl = lines[i]!;
        if (hl.startsWith('\\ No newline at end of file')) {
          i += 1;
          continue;
        }
        if (hl.startsWith('+') || hl.startsWith('-') || hl.startsWith(' ')) {
          hunkLines.push(hl);
          i += 1;
        } else if (hl === '' && i === lines.length - 1) {
          i += 1;
        } else {
          break;
        }
      }
      hunks.push({ oldStart, oldCount, hunkLines });
    }

    if (!newHeaderPath && !oldHeaderPath) {
      continue;
    }

    if (newHeaderPath === '/dev/null' && oldHeaderPath && oldHeaderPath !== '/dev/null') {
      results.push({
        filePath: normalizePosixPath(oldHeaderPath),
        status: 'deleted',
        content: '',
      });
      continue;
    }

    const targetRelPath = normalizePosixPath(
      (newHeaderPath && newHeaderPath !== '/dev/null' ? newHeaderPath : oldHeaderPath) ?? '',
    );
    if (!targetRelPath) {
      continue;
    }

    const isCreated = oldHeaderPath === '/dev/null';
    const baseAbsPath = path.resolve(
      workspaceDir,
      oldHeaderPath && oldHeaderPath !== '/dev/null' ? oldHeaderPath : targetRelPath,
    );
    const baseText =
      !isCreated && fs.existsSync(baseAbsPath) ? fs.readFileSync(baseAbsPath, 'utf8') : '';
    const baseLines = baseText.length > 0 ? baseText.replace(/\r\n/g, '\n').split('\n') : [];
    if (baseLines.length > 0 && baseLines.at(-1) === '') {
      baseLines.pop();
    }

    const outLines: string[] = [];
    let baseCursor = 0;

    for (const hunk of hunks) {
      const targetIdx = Math.max(0, hunk.oldStart - 1);
      while (baseCursor < targetIdx && baseCursor < baseLines.length) {
        outLines.push(baseLines[baseCursor]!);
        baseCursor += 1;
      }
      for (const hl of hunk.hunkLines) {
        const prefix = hl[0];
        const body = hl.slice(1);
        if (prefix === ' ') {
          outLines.push(body);
          baseCursor += 1;
        } else if (prefix === '-') {
          baseCursor += 1;
        } else if (prefix === '+') {
          outLines.push(body);
        }
      }
    }

    while (baseCursor < baseLines.length) {
      outLines.push(baseLines[baseCursor]!);
      baseCursor += 1;
    }

    results.push({
      filePath: targetRelPath,
      status: isCreated ? 'added' : 'modified',
      content: outLines.length > 0 ? `${outLines.join('\n')}\n` : '',
    });
  }

  return results;
}

function collectCandidateFilesFromGitDiff(
  workspaceDir: string,
  baseRef?: string,
): { readonly diffText: string; readonly files: CandidateChangedFile[] } {
  const diffRangeArgs = baseRef ? [baseRef] : ['HEAD'];
  let nameStatusOut = '';
  let diffText = '';

  try {
    nameStatusOut = execFileSync('git', ['diff', '--name-status', ...diffRangeArgs], {
      cwd: workspaceDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    diffText = execFileSync('git', ['diff', ...diffRangeArgs], {
      cwd: workspaceDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    throw new Error(
      `Failed to compute Git diff against "${baseRef ?? 'HEAD'}" in ${workspaceDir}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const files: CandidateChangedFile[] = [];
  for (const rawLine of nameStatusOut.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }
    const parts = line.split('\t');
    const statusToken = parts[0] ?? '';
    if (statusToken.startsWith('D')) {
      const delPath = normalizePosixPath(parts[1] ?? '');
      if (delPath) {
        files.push({ filePath: delPath, status: 'deleted', content: '' });
      }
      continue;
    }
    const relPath = normalizePosixPath(
      statusToken.startsWith('R') ? (parts[2] ?? parts[1] ?? '') : (parts[1] ?? ''),
    );
    if (!relPath) {
      continue;
    }
    const absFile = path.resolve(workspaceDir, relPath);
    const content = fs.existsSync(absFile) ? fs.readFileSync(absFile, 'utf8') : '';
    files.push({
      filePath: relPath,
      status: statusToken.startsWith('A') ? 'added' : 'modified',
      content,
    });
  }

  return { diffText, files };
}

function buildPrMarkdownSummary(input: {
  readonly passed: boolean;
  readonly verdict: 'SAT' | 'UNSAT' | 'BLOCKED';
  readonly changedFiles: readonly string[];
  readonly activeInvariantCount: number;
  readonly resinParseErrors: readonly ResinDiagnostic[];
  readonly hardViolations: readonly ResinPredicateViolation[];
  readonly advisoryWarnings: readonly ResinPredicateViolation[];
  readonly policyRecommended: string | null;
  readonly cbfAdmissible: boolean | null;
  readonly vScore: number | null;
  readonly symbolicVerdict: string | null;
  readonly antiShortcutAlert: string | null;
  readonly ledgerChecked: boolean;
  readonly ledgerValid: boolean;
  readonly ledgerCount: number;
  readonly ledgerMessage: string | null;
  readonly failureReasons: readonly string[];
}): string {
  const lines: string[] = [
    `## ${input.passed ? '✅ Kytin CI Gate — PASSED' : '❌ Kytin CI Gate — BLOCKED'}`,
    '',
    '> **Proof before disk.** Deterministic pull-request verification summary.',
    '',
    '| Gate | Status | Details |',
    '| :--- | :--- | :--- |',
    `| **Locked Project Rules (\`.resin\`)** | ${input.resinParseErrors.length === 0 && input.hardViolations.length === 0 ? '✅ Pass' : '❌ Fail'} | ${input.activeInvariantCount} active rule(s), ${input.hardViolations.length} hard violation(s), ${input.advisoryWarnings.length} advisory |`,
    `| **Verification Engine (Z3 + CBF)** | ${input.symbolicVerdict === 'SAT' && input.cbfAdmissible !== false ? '✅ SAT' : input.symbolicVerdict ? `❌ ${input.symbolicVerdict}` : '⚠️ Not Passed'} | V(s)=${input.vScore !== null ? input.vScore.toFixed(3) : 'n/a'}, policy=${input.policyRecommended ?? 'n/a'} |`,
  ];

  if (input.ledgerChecked) {
    lines.push(
      `| **Signed Audit Ledger (Ed25519)** | ${input.ledgerValid ? '✅ Valid' : '❌ Invalid'} | ${input.ledgerMessage ?? `${input.ledgerCount} receipt(s) verified`} |`,
    );
  }

  lines.push(`| **Changed Files Checked** | ${input.changedFiles.length} | ${input.changedFiles.slice(0, 6).map((f) => `\`${f}\``).join(', ') || 'none'} |`);

  if (input.hardViolations.length > 0) {
    lines.push('', '### Hard `.resin` Predicate Violations');
    for (const v of input.hardViolations) {
      lines.push(
        `- **\`[${v.invariantId}]\`** at \`${v.filePath}:${v.line}\` — \`${v.predicateKind}\` (${v.matchedText}) violated: _"${v.rule}"_`,
      );
    }
  }

  if (input.advisoryWarnings.length > 0) {
    lines.push('', '### Advisory `.resin` Warnings');
    for (const w of input.advisoryWarnings) {
      lines.push(
        `- **\`[${w.invariantId}]\`** at \`${w.filePath}:${w.line}\` — ${w.rule}`,
      );
    }
  }

  if (input.resinParseErrors.length > 0) {
    lines.push('', '### `.resin` Parse Errors');
    for (const d of input.resinParseErrors) {
      lines.push(`- Line ${d.startLineNumber}:${d.startColumn} \`[${d.code}]\`: ${d.message}`);
    }
  }

  if (input.antiShortcutAlert) {
    lines.push('', `### Anti-Shortcut Alert\n- ${input.antiShortcutAlert}`);
  }

  if (!input.passed && input.failureReasons.length > 0) {
    lines.push('', '### Failure Summary');
    for (const reason of input.failureReasons) {
      lines.push(`- ${reason}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

export async function runCiGateCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
  overrides: CliServicesOverrides = {},
): Promise<number> {
  const { io } = services;
  const c = createAnsiPalette(io.colorEnabled);

  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? io.cwd);
  const diffFileFlag = getStringFlag(args.flags, 'diff');
  const baseRefFlag = getStringFlag(args.flags, 'base-ref');
  const invariantsPath = path.resolve(
    workspaceDir,
    getStringFlag(args.flags, 'invariants') ?? path.join('.kytin', 'invariants.resin'),
  );
  const receiptsDirPath = path.resolve(
    workspaceDir,
    getStringFlag(args.flags, 'receipts-dir') ?? path.join('.kytin', 'receipts'),
  );
  const requireSignedReceipts = getBooleanFlag(args.flags, 'require-signed-receipts');
  const pubkeyFlag = getStringFlag(args.flags, 'pubkey');
  const jsonOutFlag = getStringFlag(args.flags, 'json-out');
  const emitMarkdown = getBooleanFlag(args.flags, 'markdown-summary');
  const asJson = getBooleanFlag(args.flags, 'json');
  const engineUrlFlag = getStringFlag(args.flags, 'engine-url');

  const failureReasons: string[] = [];

  // 1. Resolve candidate PR diff & changed files
  let rawDiffText = '';
  let candidateFiles: CandidateChangedFile[] = [];

  try {
    if (diffFileFlag) {
      const absDiffFile = path.resolve(io.cwd, diffFileFlag);
      if (!fs.existsSync(absDiffFile)) {
        throw new Error(`Diff file not found: ${absDiffFile}`);
      }
      rawDiffText = fs.readFileSync(absDiffFile, 'utf8');
      candidateFiles = extractCandidateFilesFromUnifiedDiff(rawDiffText, workspaceDir);
    } else {
      const gitCollected = collectCandidateFilesFromGitDiff(workspaceDir, baseRefFlag);
      rawDiffText = gitCollected.diffText;
      candidateFiles = gitCollected.files;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    io.stderr(`${c.red('✗')} kytin ci-gate diff resolution failed: ${msg}\n`);
    return 1;
  }

  // 2. Parse `.kytin/invariants.resin` and run `evaluateResinPredicates`
  const resinSource = fs.existsSync(invariantsPath)
    ? fs.readFileSync(invariantsPath, 'utf8')
    : '';
  const parsedResin = parseResinFile(resinSource);
  const resinParseErrors = parsedResin.diagnostics.filter((d) => d.severity === 'error');
  if (resinParseErrors.length > 0) {
    failureReasons.push(
      `Found ${resinParseErrors.length} syntax/validation error(s) in ${invariantsPath}.`,
    );
  }

  const activeInvariants = parsedResin.blocks.filter((b) => !b.deprecated);
  const hardInvariants = activeInvariants.filter((b) => b.severity === 'hard');
  const advisoryInvariants = activeInvariants.filter((b) => b.severity === 'advisory');
  const nonDeletedCandidates = candidateFiles
    .filter((f) => f.status !== 'deleted')
    .map((f) => ({ path: f.filePath, content: f.content }));

  const hardViolations =
    resinParseErrors.length === 0 && hardInvariants.length > 0 && nonDeletedCandidates.length > 0
      ? evaluateResinPredicates(hardInvariants, nonDeletedCandidates, {
          workspaceRoot: workspaceDir,
        })
      : [];

  const advisoryWarnings =
    resinParseErrors.length === 0 && advisoryInvariants.length > 0 && nonDeletedCandidates.length > 0
      ? evaluateResinPredicates(advisoryInvariants, nonDeletedCandidates, {
          workspaceRoot: workspaceDir,
        })
      : [];

  for (const hv of hardViolations) {
    failureReasons.push(
      `Hard .resin predicate [${hv.invariantId}] failed at ${hv.filePath}:${hv.line} (${hv.predicateKind}: ${hv.matchedText}).`,
    );
  }

  // 3. Ephemeral `kytin-certifier` pre-patch `evaluatePolicy` + Z3 CBF + Anti-Shortcut check
  let engineExecuted = false;
  let policyRecommended: string | null = null;
  let cbfAdmissible: boolean | null = null;
  let vScore: number | null = null;
  let symbolicVerdict: string | null = null;
  let antiShortcutAlert: string | null = null;

  const effectiveOverrides: CliServicesOverrides = {
    ...overrides,
    ...(engineUrlFlag ? { engineBaseUrl: engineUrlFlag } : {}),
  };

  try {
    const wsId = `${deriveStableWorkspaceId(workspaceDir)}_ci`;
    const vramMargins = await services.vramMonitor.buildCbfCustomMargins();

    await withManagedOrInjectedEngine(services, effectiveOverrides, async (client) => {
      engineExecuted = true;

      for (const blk of activeInvariants) {
        await client.lockInvariant(wsId, {
          invariant_id: blk.id,
          rule: serializeResinWireRule(blk),
          commit: true,
          provider: 'deterministic',
        });
      }

      const policyRes = await client.evaluatePolicy(wsId, {
        desire_goal: `CI PR verification (${candidateFiles.length} changed file(s))`,
        observation_count: Math.max(1, candidateFiles.length),
        has_candidate_patch: candidateFiles.length > 0,
        custom_margins: vramMargins,
      });
      policyRecommended = policyRes.recommended_policy;
      cbfAdmissible = policyRes.cbf_admissible && policyRes.viability.admissible;
      vScore = policyRes.viability.v_score;

      if (!cbfAdmissible || vScore < 0) {
        failureReasons.push(
          `CBF viability barrier failed (V(s)=${vScore.toFixed(3)}, admissible=${String(cbfAdmissible)}).`,
        );
      }

      const claims =
        activeInvariants.length > 0
          ? activeInvariants.map((b) => b.rule)
          : ['Candidate PR diff preserves workspace safety invariants'];
      const patchPayload =
        rawDiffText.trim() ||
        `# Changed files: ${candidateFiles.map((f) => f.filePath).join(', ') || 'none'}`;

      const certRes = await client.certifyJob(wsId, {
        claims,
        patch: patchPayload,
        custom_margins: vramMargins,
        provider: 'deterministic',
      });

      symbolicVerdict = certRes.verdict;
      antiShortcutAlert = certRes.anti_shortcut_alert ?? null;

      if (certRes.verdict !== 'SAT') {
        failureReasons.push(
          `Verification engine returned symbolic verdict "${certRes.verdict}".`,
        );
      }
      if (certRes.anti_shortcut_alert) {
        failureReasons.push(`Anti-Shortcut violation: ${certRes.anti_shortcut_alert}`);
      }
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    failureReasons.push(`Verification engine check failed: ${msg}`);
  }

  // 4. Optional / Required Ed25519 Receipt Ledger Verification
  const receiptsDirExists = fs.existsSync(receiptsDirPath);
  const shouldVerifyLedger = requireSignedReceipts || receiptsDirExists;
  let ledgerValid = true;
  let ledgerVerifiedCount = 0;
  let ledgerTamperCode: string | null = null;
  let ledgerMessage: string | null = null;

  if (shouldVerifyLedger) {
    let pubkeyPem: string | undefined;
    if (pubkeyFlag) {
      const absPub = path.resolve(io.cwd, pubkeyFlag);
      if (!fs.existsSync(absPub)) {
        ledgerValid = false;
        ledgerTamperCode = 'MISSING_PUBLIC_KEY';
        ledgerMessage = `Pinned public key file not found at ${absPub}.`;
        failureReasons.push(ledgerMessage);
      } else {
        pubkeyPem = fs.readFileSync(absPub, 'utf8');
      }
    }

    if (ledgerTamperCode === null) {
      const ledgerRes = verifyReceiptLedger(workspaceDir, pubkeyPem, {
        receiptsDir: receiptsDirPath,
      });
      ledgerValid = ledgerRes.valid;
      ledgerVerifiedCount = ledgerRes.verifiedCount;
      ledgerTamperCode = ledgerRes.tamperDetail?.code ?? null;
      ledgerMessage = ledgerRes.tamperDetail?.message ?? null;

      if (!ledgerRes.valid) {
        failureReasons.push(
          `Signed receipt ledger tampered [${ledgerTamperCode ?? 'INVALID'}]: ${ledgerMessage ?? 'verification failed'}`,
        );
      } else if (requireSignedReceipts && ledgerRes.verifiedCount === 0) {
        ledgerValid = false;
        ledgerTamperCode = 'MISSING_RECEIPT';
        ledgerMessage = `--require-signed-receipts specified, but 0 signed receipts exist in ${receiptsDirPath}.`;
        failureReasons.push(ledgerMessage);
      }
    }
  }

  const passed =
    failureReasons.length === 0 &&
    resinParseErrors.length === 0 &&
    hardViolations.length === 0 &&
    symbolicVerdict === 'SAT' &&
    cbfAdmissible !== false &&
    ledgerValid;

  const finalVerdict: 'SAT' | 'UNSAT' | 'BLOCKED' = passed
    ? 'SAT'
    : symbolicVerdict === 'UNSAT'
      ? 'UNSAT'
      : 'BLOCKED';

  const changedFilePaths = candidateFiles.map((f) => f.filePath);
  const markdownSummary = buildPrMarkdownSummary({
    passed,
    verdict: finalVerdict,
    changedFiles: changedFilePaths,
    activeInvariantCount: activeInvariants.length,
    resinParseErrors,
    hardViolations,
    advisoryWarnings,
    policyRecommended,
    cbfAdmissible,
    vScore,
    symbolicVerdict,
    antiShortcutAlert,
    ledgerChecked: shouldVerifyLedger,
    ledgerValid,
    ledgerCount: ledgerVerifiedCount,
    ledgerMessage,
    failureReasons,
  });

  const report: CiGateJsonReport = {
    passed,
    verdict: finalVerdict,
    workspace: workspaceDir,
    changedFiles: changedFilePaths,
    activeInvariantCount: activeInvariants.length,
    resinParseErrors,
    hardPredicateViolations: hardViolations,
    advisoryPredicateWarnings: advisoryWarnings,
    engineVerification: {
      executed: engineExecuted,
      policyRecommended,
      cbfAdmissible,
      vScore,
      symbolicVerdict,
      antiShortcutAlert,
    },
    ledgerVerification: {
      checked: shouldVerifyLedger,
      required: requireSignedReceipts,
      valid: ledgerValid,
      verifiedCount: ledgerVerifiedCount,
      tamperCode: ledgerTamperCode,
      message: ledgerMessage,
    },
    failureReasons,
    markdownSummary,
  };

  if (jsonOutFlag) {
    const absJsonOut = path.resolve(io.cwd, jsonOutFlag);
    fs.mkdirSync(path.dirname(absJsonOut), { recursive: true });
    fs.writeFileSync(absJsonOut, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }

  const ghStepSummary = io.env['GITHUB_STEP_SUMMARY'];
  if (emitMarkdown && ghStepSummary) {
    try {
      fs.appendFileSync(ghStepSummary, `\n${markdownSummary}`, 'utf8');
    } catch {
      // Non-fatal if GITHUB_STEP_SUMMARY path is unwritable
    }
  }

  if (asJson) {
    io.stdout(`${JSON.stringify(report, null, 2)}\n`);
  } else if (emitMarkdown) {
    io.stdout(markdownSummary);
  } else if (passed) {
    io.stdout(
      `${c.green('✓')} ${c.bold('Kytin CI Gate PASSED')} — ${changedFilePaths.length} file(s), ${activeInvariants.length} rule(s), verdict=${finalVerdict}\n`,
    );
  } else {
    io.stderr(`${c.red('✗')} ${c.bold('Kytin CI Gate BLOCKED')} (${finalVerdict}):\n`);
    for (const reason of failureReasons) {
      io.stderr(`  • ${reason}\n`);
    }
  }

  if (hardViolations.length > 0) {
    const firstHv = hardViolations[0]!;
    appendKytinLiveEvent(workspaceDir, {
      source: 'cli',
      engineState: 'blocked',
      failingJaw: 1,
      summary: `CI Gate blocked [${firstHv.invariantId}] at ${firstHv.filePath}:${firstHv.line}`,
      violation: {
        invariantId: firstHv.invariantId,
        file: firstHv.filePath,
        line: firstHv.line,
        rule: firstHv.rule,
        predicateKind: firstHv.predicateKind,
        matchedText: firstHv.matchedText,
      },
    });
  } else if (passed) {
    appendKytinLiveEvent(workspaceDir, {
      source: 'cli',
      engineState: 'certified',
      summary: `CI Gate passed (${changedFilePaths.length} file(s), ${activeInvariants.length} rule(s))`,
    });
  }

  return passed ? 0 : 1;
}
