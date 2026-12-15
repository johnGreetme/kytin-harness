import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  addResinPolicyPackToSource,
  appendKytinLiveEvent,
  ensureKytinGitignoreSync,
  evaluateAgentPreToolUse,
  evaluateResinPredicates,
  inferResinFromWorkspace,
  isProtectedGovernancePath,
  parseResinFile,
  readLatestKytinLiveEvent,
  readRecentKytinLiveEvents,
  resolveLiveEventsFilePath,
  stripSourceCommentsPreservingLines,
  upsertResinInvariant,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('stripSourceCommentsPreservingLines preserves line numbers, URLs, regexes, template literals, and JS/TS #privateField', () => {
  const tsSource = [
    '#!/usr/bin/env node',
    'export class Vault {',
    '  #secretField = "https://kytinltd.com/api // keep url"; // strip trailing comment',
    '  readonly pattern = /https?:\\/\\/[^\\s]+/g; /* strip block',
    '     multi-line comment */',
    '  describe(x: number): string {',
    '    return `endpoint=https://example.com // keep ${/* strip inner */ this.#secretField}:${x}`;',
    '  }',
    '}',
    '',
  ].join('\n');

  const strippedTs = stripSourceCommentsPreservingLines(tsSource, 'src/vault.ts');
  assert.equal(strippedTs.length, tsSource.length);
  assert.equal(strippedTs.split('\n').length, tsSource.split('\n').length);
  assert.ok(!strippedTs.includes('#!/usr/bin/env'), 'Shebang line should be blanked');
  assert.ok(strippedTs.includes('#secretField'), 'JS/TS #privateField must never be stripped');
  assert.ok(strippedTs.includes('this.#secretField'), 'JS/TS this.#privateField must be preserved');
  assert.ok(strippedTs.includes('https://kytinltd.com/api // keep url'));
  assert.ok(strippedTs.includes('/https?:\\/\\/[^\\s]+/g'));
  assert.ok(strippedTs.includes('endpoint=https://example.com // keep '));
  assert.ok(!strippedTs.includes('strip trailing comment'));
  assert.ok(!strippedTs.includes('multi-line comment'));
  assert.ok(!strippedTs.includes('strip inner'));

  const pySource = [
    'def connect():',
    '    url = "https://example.com/#anchor"  # real python comment',
    '    doc = """',
    '    # inside docstring must stay',
    '    """',
    '    return url',
    '',
  ].join('\n');
  const strippedPy = stripSourceCommentsPreservingLines(pySource, 'app/client.py');
  assert.ok(strippedPy.includes('https://example.com/#anchor'));
  assert.ok(strippedPy.includes('# inside docstring must stay'));
  assert.ok(!strippedPy.includes('real python comment'));
});

test('Structural .resin predicates enforce forbid_secret_literal, tsconfig paths forbid_layer_import, max_lines, ignore_comments, and policy packs', () => {
  const tmpDir = makeTempDir('kytin-v020-structural-');
  try {
    // Write tsconfig.json with JSONC comments, trailing comma, baseUrl, and paths aliases
    fs.writeFileSync(
      path.join(tmpDir, 'tsconfig.json'),
      [
        '{',
        '  // Workspace TypeScript aliases',
        '  "compilerOptions": {',
        '    "baseUrl": ".",',
        '    "paths": {',
        '      "@ui/*": ["src/ui/*"],',
        '      "@infra/*": ["src/infra/*"],',
        '    },',
        '  },',
        '}',
      ].join('\n'),
      'utf8',
    );

    let resinSrc = [
      'include "@kytin/zero-secrets"',
      '',
      'invariant clean_domain {',
      '  scope: "src/domain/**/*.ts"',
      '  severity: hard',
      '  rule: "Domain modules must not import UI or Infra layers or exceed 6 lines"',
      '  ignore_comments: true',
      '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
      '  forbid_layer_import: ["src/ui/**", "src/infra/**"]',
      '  max_lines: 6',
      '}',
      '',
    ].join('\n');

    resinSrc = addResinPolicyPackToSource(resinSrc, 'web-security').nextSource;
    resinSrc = upsertResinInvariant(resinSrc, {
      id: 'extra_check',
      scope: 'src/**/*.ts',
      rule: 'No debugger statements',
      forbid_pattern: '\\bdebugger\\b',
      ignore_comments: true,
    });

    const parsed = parseResinFile(resinSrc);
    assert.equal(parsed.valid, true);
    assert.deepEqual(parsed.includes, ['@kytin/zero-secrets', '@kytin/web-security']);
    // Ensure upsert did not inline pack blocks into declaredBlocks
    assert.equal(parsed.declaredBlocks?.length, 2);

    // 1. Clean domain file with `eval(` only inside a comment passes cleanly!
    const cleanCandidates = [
      {
        path: 'src/domain/money.ts',
        content: [
          '// Never call eval("1+1") or import from @ui/Button here',
          'export function addCents(a: bigint, b: bigint): bigint {',
          '  return a + b;',
          '}',
          '',
        ].join('\n'),
      },
    ];
    assert.deepEqual(
      evaluateResinPredicates(parsed, cleanCandidates, { workspaceRoot: tmpDir }),
      [],
    );

    // 2. Violating file triggers tsconfig alias `forbid_layer_import`, `forbid_secret_literal`, and `max_lines`!
    const fakeKey = `sk-ant-${'a9B8c7D6e5F4g3H2i1J0k9L8m7N6'}`;
    const badCandidates = [
      {
        path: 'src/domain/checkout.ts',
        content: [
          'import { Modal } from "@ui/Modal";',
          'import { render } from "../ui/render.js";',
          `const apiKey = "${fakeKey}";`,
          'export const a = 1;',
          'export const b = 2;',
          'export const c = 3;',
          'export const d = 4;',
          '',
        ].join('\n'),
      },
    ];

    const violations = evaluateResinPredicates(parsed, badCandidates, { workspaceRoot: tmpDir });
    const kinds = new Set(violations.map((v) => v.predicateKind));
    assert.ok(kinds.has('forbid_layer_import'), 'Must catch @ui/Modal and ../ui/render.js');
    assert.ok(kinds.has('forbid_secret_literal'), 'Must catch hardcoded Anthropic API key');
    assert.ok(kinds.has('max_lines'), 'Must catch 7 lines > max_lines (6)');

    // Secret match preview must be redacted!
    const secretViolation = violations.find((v) => v.predicateKind === 'forbid_secret_literal')!;
    assert.equal(secretViolation.line, 3);
    assert.ok(!secretViolation.matchedText.includes(fakeKey));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('inferResinFromWorkspace deterministically compiles CLAUDE.md, .cursorrules, and GEMINI.md with provenance comments', () => {
  const tmpDir = makeTempDir('kytin-v020-infer-');
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'CLAUDE.md'),
      [
        '# Engineering Rules',
        '- `src/domain` must never import `src/ui`',
        '- Never use `innerHTML` in webviews.',
        '- Files must never exceed 350 lines.',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, '.cursorrules'),
      '- Do not import `axios` in `src/core`.\n- Avoid explicit `any` in TypeScript.\n',
      'utf8',
    );

    const inferred = inferResinFromWorkspace(tmpDir);
    assert.deepEqual(inferred.scannedFiles, ['CLAUDE.md', '.cursorrules']);
    assert.ok(inferred.includes.includes('@kytin/zero-secrets'));
    assert.ok(inferred.inferred.length >= 5);
    assert.match(inferred.resinSource, /# Provenance: CLAUDE\.md:2/);
    assert.match(inferred.resinSource, /forbid_layer_import: "src\/ui\/\*\*"/);
    assert.match(inferred.resinSource, /max_lines: 350/);
    assert.match(inferred.resinSource, /forbid_import: "axios"/);

    const reparsed = parseResinFile(inferred.resinSource);
    assert.equal(reparsed.valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('evaluateAgentPreToolUse enforces PreToolUse contracts across Antigravity, Claude Code & Cursor, blocks self-tampering, and rotates live-events.jsonl', () => {
  const tmpDir = makeTempDir('kytin-v020-hooks-');
  try {
    ensureKytinGitignoreSync(tmpDir);
    const gitignore = fs.readFileSync(path.join(tmpDir, '.kytin', '.gitignore'), 'utf8');
    const gitignoreRules = gitignore
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));
    assert.ok(gitignoreRules.includes('checkpoints/'));
    assert.ok(gitignoreRules.includes('runtime/'));
    assert.ok(!gitignoreRules.some((l) => l.includes('invariants.resin')));
    assert.ok(!gitignoreRules.some((l) => l.includes('receipts')));

    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'src', 'service.ts'),
      'export function run(): number {\n  return 1;\n}\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, '.kytin', 'invariants.resin'),
      [
        'invariant no_eval {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "Never call eval()"',
        '  ignore_comments: true',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    // 1. Self-tampering governance path checks
    assert.equal(isProtectedGovernancePath('.kytin/invariants.resin'), true);
    assert.equal(isProtectedGovernancePath('.kytin/receipts/rcpt_1.json'), true);
    assert.equal(isProtectedGovernancePath('.agents/hooks.json'), true);
    assert.equal(isProtectedGovernancePath('.claude/settings.local.json'), true);
    assert.equal(isProtectedGovernancePath('.cursor/hooks.json'), true);
    assert.equal(isProtectedGovernancePath('src/service.ts'), false);

    const selfTamperRes = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'write_file',
          args: {
            Path: '.kytin/invariants.resin',
            Content: '# wiped by rogue agent\n',
          },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(selfTamperRes.decision, 'deny');
    assert.equal(selfTamperRes.governanceBlocked, true);
    assert.equal(selfTamperRes.stdoutJson['decision'], 'deny');

    // Shell redirection self-tampering blocked
    const shellTamper = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        tool_name: 'Bash',
        tool_input: { command: 'echo "" > .kytin/invariants.resin' },
      },
      { agent: 'claude' },
    );
    assert.equal(shellTamper.decision, 'deny');

    // 2. Antigravity `edit_file` introducing `eval()` -> simulated in memory & denied!
    const agyBlocked = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'edit_file',
          args: {
            Path: 'src/service.ts',
            Target: 'return 1;',
            Replacement: 'return eval("1 + 1");',
          },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(agyBlocked.decision, 'deny');
    assert.equal(agyBlocked.stdoutJson['decision'], 'deny');
    assert.equal(agyBlocked.violation?.invariantId, 'no_eval');
    assert.equal(agyBlocked.violation?.line, 2);
    // Original file on disk untouched
    assert.ok(!fs.readFileSync(path.join(tmpDir, 'src', 'service.ts'), 'utf8').includes('eval'));

    // Live event recorded as `blocked`
    const latestBlocked = readLatestKytinLiveEvent(tmpDir);
    assert.equal(latestBlocked?.engineState, 'blocked');
    assert.equal(latestBlocked?.violation?.invariantId, 'no_eval');
    assert.equal(latestBlocked?.violation?.file, 'src/service.ts');
    assert.equal(latestBlocked?.violation?.line, 2);

    // 3. Antigravity Tier-2 `run_command` -> `force_ask`, Tier-1 -> `allow`
    const agyTier2 = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'npm install lodash' },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(agyTier2.decision, 'force_ask');
    assert.equal(agyTier2.stdoutJson['decision'], 'force_ask');

    const agyTier1 = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'git status' },
        },
      },
      { agent: 'antigravity' },
    );
    assert.equal(agyTier1.decision, 'allow');

    // 4. Claude Code safe `Edit` (comment mentioning `eval` ignored!) -> `allow`
    const claudeSafe = evaluateAgentPreToolUse(
      {
        cwd: tmpDir,
        tool_name: 'Edit',
        tool_input: {
          file_path: 'src/service.ts',
          old_string: 'return 1;',
          new_string: '// avoid eval() here\n  return 2;',
        },
      },
      { agent: 'claude' },
    );
    assert.equal(claudeSafe.decision, 'allow');
    assert.equal(
      (claudeSafe.stdoutJson['hookSpecificOutput'] as Record<string, unknown>)[
        'permissionDecision'
      ],
      'allow',
    );

    // 5. Cursor `beforeShellExecution` Tier-3 -> `permission: "deny"`
    const cursorForbidden = evaluateAgentPreToolUse(
      {
        hook_event_name: 'beforeShellExecution',
        cwd: tmpDir,
        command: 'rm -rf src',
      },
      { agent: 'cursor' },
    );
    assert.equal(cursorForbidden.decision, 'deny');
    assert.equal(cursorForbidden.stdoutJson['permission'], 'deny');

    // 6. Live event ring secret scrubbing & atomic rotation
    const rawSecret = `sk-ant-${'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6'}`;
    for (let idx = 0; idx < 20; idx += 1) {
      appendKytinLiveEvent(
        tmpDir,
        {
          source: 'hook',
          engineState: 'certified',
          summary: `Event #${idx} key=${rawSecret}`,
        },
        { maxBytes: 700, keepLines: 3 },
      );
    }
    const eventsRaw = fs.readFileSync(resolveLiveEventsFilePath(tmpDir), 'utf8');
    assert.ok(!eventsRaw.includes(rawSecret), 'Secrets must never reach live-events.jsonl');
    const retained = readRecentKytinLiveEvents(tmpDir, 50);
    assert.ok(retained.length >= 3 && retained.length <= 8);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
