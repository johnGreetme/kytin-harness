import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  AirGapEgressBlockedError,
  assertOutboundUrlAllowed,
  evaluateResinPredicates,
  HOST_VRAM_HEADROOM_MARGIN_KEY,
  InMemoryMasterKeyStore,
  KytinSecretVault,
  KytinVramMonitor,
  markResinInvariantDeprecated,
  normalizeAirGapAllowedLanCidrs,
  parseMacOsVmStat,
  parseNvidiaSmiCsv,
  parseResinFile,
  parseResinWireRule,
  ProposerRelay,
  serializeResinWireRule,
  upsertResinInvariant,
  validateResinAgainstCertifiedU,
  type SleepRequest,
} from '../src/index.js';

test('.resin parser validates grounded expr & structural predicates, fails closed on ungrounded expr (RESIN_UNGROUNDED_EXPR), checks 1-based diagnostics, cycles, [deprecated], and Certified U sync', () => {
  const validSource = [
    '# Project Sovereign Invariants',
    'invariant no_overdraft {',
    '  scope: "src/ledger/**/*.ts"',
    '  severity: hard',
    '  rule: "Account modules must be compact, non-empty, and free of eval/vm"',
    '  forbid_pattern: ["\\\\beval\\\\s*\\\\(", "dangerouslyBypass"]',
    '  require_pattern: "export\\\\s+"',
    '  forbid_import: ["node:vm", "child_process"]',
    '  expr: "line_count <= 20 && is_empty == false && file_path != \\"src/ledger/forbidden.ts\\""',
    '}',
    '',
    '[deprecated]',
    'invariant legacy_limit {',
    '  scope: "src/ledger/**/*.ts"',
    '  severity: hard',
    '  rule: "Old limit rule"',
    '  forbid_pattern: "balance"',
    '}',
  ].join('\n');

  const parsed = parseResinFile(validSource);
  assert.equal(parsed.diagnostics.length, 0);
  assert.equal(parsed.blocks.length, 2);
  const blk = parsed.blocks[0]!;
  assert.equal(blk.id, 'no_overdraft');
  assert.equal(blk.hasDeterministicPredicates, true);
  assert.deepEqual(blk.forbidPatterns, ['\\beval\\s*\\(', 'dangerouslyBypass']);
  assert.deepEqual(blk.requirePatterns, ['export\\s+']);
  assert.deepEqual(blk.forbidImports, ['node:vm', 'child_process']);
  assert.equal(
    blk.expr,
    'line_count <= 20 && is_empty == false && file_path != "src/ledger/forbidden.ts"',
  );

  // Wire serialization round-trips grounded expr cleanly inside rule string without extra wire keys
  const wireRule = serializeResinWireRule(blk);
  const unpacked = parseResinWireRule(wireRule);
  assert.equal(
    unpacked.rule,
    'Account modules must be compact, non-empty, and free of eval/vm',
  );
  assert.equal(
    unpacked.expr,
    'line_count <= 20 && is_empty == false && file_path != "src/ledger/forbidden.ts"',
  );

  // evaluateResinPredicates skips [deprecated] legacy_limit, checks scope, patterns, imports, and grounded expr
  const passingViolations = evaluateResinPredicates(parsed, [
    {
      filePath: 'src/ledger/account.ts',
      content: 'export function credit(balance: number): number {\n  return balance + 10;\n}\n',
    },
    {
      // Out-of-scope file ignores src/ledger/**/*.ts predicates
      filePath: 'scripts/tool.ts',
      content: 'import cp from "child_process";\neval("1");\n',
    },
  ]);
  assert.equal(passingViolations.length, 0);

  const failingViolations = evaluateResinPredicates(parsed, [
    {
      filePath: 'src/ledger/forbidden.ts',
      content: 'import { exec } from "child_process";\nconst x = eval("2");\n',
    },
  ]);
  const violatedKinds = new Set(failingViolations.map((v) => v.predicateKind));
  assert.equal(violatedKinds.has('forbid_pattern'), true);
  assert.equal(violatedKinds.has('require_pattern'), true);
  assert.equal(violatedKinds.has('forbid_import'), true);
  assert.equal(violatedKinds.has('expr'), true);

  // P2: Ungrounded `expr` identifiers MUST fail closed at parse time with RESIN_UNGROUNDED_EXPR
  // AND fail closed at evaluation time instead of silently passing!
  const ungroundedResin = parseResinFile(
    [
      'invariant fake_domain_expr {',
      '  scope: "src/**/*.ts"',
      '  severity: hard',
      '  rule: "Ungrounded domain variable without declaration"',
      '  expr: "balance >= 0"',
      '}',
    ].join('\n'),
  );
  assert.equal(ungroundedResin.valid, false);
  assert.equal(ungroundedResin.diagnostics[0]?.code, 'RESIN_UNGROUNDED_EXPR');
  assert.equal(ungroundedResin.diagnostics[0]?.startLineNumber, 5);

  const constOnlyResin = parseResinFile(
    'invariant tautology_expr {\n  rule: "Tautology"\n  expr: "1 == 1"\n}\n',
  );
  assert.equal(constOnlyResin.valid, false);
  assert.equal(constOnlyResin.diagnostics[0]?.code, 'RESIN_UNGROUNDED_EXPR');

  // Direct programmatic evaluateResinPredicates call with an unbound expr variable ALSO fails closed!
  const directUnboundViolations = evaluateResinPredicates(
    [
      {
        id: 'direct_ungrounded',
        scope: 'src/**/*.ts',
        rule: 'Must fail closed when expr variable is unbound',
        expr: 'unbound_balance >= 0',
      },
    ],
    [{ filePath: 'src/app.ts', content: 'export const x = 1;\n' }],
  );
  assert.equal(directUnboundViolations.length, 1);
  assert.equal(directUnboundViolations[0]?.predicateKind, 'expr');

  // Explicit typed domain variables work when groundedVars + file.vars are both supplied
  const domainGrounded = parseResinFile(
    'invariant explicit_domain {\n  scope: "src/**/*.ts"\n  rule: "Explicitly grounded balance"\n  expr: "balance >= 0"\n}\n',
    { groundedVars: { balance: 'number' } },
  );
  assert.equal(domainGrounded.valid, true);
  assert.equal(
    evaluateResinPredicates(domainGrounded, [
      { filePath: 'src/app.ts', content: 'export const x = 1;\n', vars: { balance: 25 } },
    ]).length,
    0,
  );
  assert.equal(
    evaluateResinPredicates(domainGrounded, [
      { filePath: 'src/app.ts', content: 'export const x = 1;\n', vars: { balance: -5 } },
    ]).length,
    1,
  );

  // Invalid regex, invalid expr, duplicate IDs, and supersession cycles report accurate 1-based line/column diagnostics
  const brokenSource = [
    'invariant bad_regex {',
    '  rule: "Broken regex"',
    '  forbid_pattern: "[unclosed"',
    '}',
    'invariant bad_expr {',
    '  rule: "Broken expr"',
    '  expr: "balance === 0 ||"',
    '}',
    'invariant bad_regex {',
    '  rule: "Duplicate ID"',
    '}',
    'invariant cyc_a {',
    '  rule: "Cycle A"',
    '  supersedes: "cyc_b"',
    '}',
    'invariant cyc_b {',
    '  rule: "Cycle B"',
    '  supersedes: "cyc_a"',
    '}',
  ].join('\n');

  const brokenParsed = parseResinFile(brokenSource);
  const codes = new Set(brokenParsed.diagnostics.map((d) => d.code));
  assert.equal(codes.has('RESIN_INVALID_REGEX'), true);
  assert.equal(codes.has('RESIN_INVALID_EXPR'), true);
  assert.equal(codes.has('RESIN_DUPLICATE_ID'), true);
  assert.equal(codes.has('RESIN_SUPERSEDE_CYCLE'), true);

  const regexDiag = brokenParsed.diagnostics.find((d) => d.code === 'RESIN_INVALID_REGEX')!;
  assert.equal(regexDiag.startLineNumber, 3);
  assert.ok(regexDiag.startColumn >= 1);

  const exprDiag = brokenParsed.diagnostics.find((d) => d.code === 'RESIN_INVALID_EXPR')!;
  assert.equal(exprDiag.startLineNumber, 7);
  assert.ok(exprDiag.startColumn >= 1);

  // Certified U sync validation (synced, pending_lock, conflict, deprecated, remote_only)
  const localForSync = [
    'invariant rule_synced {',
    '  rule: "Exact statement"',
    '}',
    'invariant rule_pending {',
    '  rule: "Brand new local rule"',
    '}',
    'invariant rule_conflict {',
    '  rule: "Locally edited text"',
    '}',
    '[deprecated]',
    'invariant rule_dep {',
    '  rule: "Deprecated rule"',
    '}',
  ].join('\n');

  const syncReport = validateResinAgainstCertifiedU(localForSync, [
    {
      invariant_id: 'rule_synced',
      root_cause_id: 'rc1',
      statement: 'Exact statement',
      superseded_by: null,
    },
    {
      invariant_id: 'rule_conflict',
      root_cause_id: 'rc2',
      statement: 'Remote locked text',
      superseded_by: null,
    },
    {
      invariant_id: 'rule_remote_only',
      root_cause_id: 'rc3',
      statement: 'Only in SQLite Certified U',
      superseded_by: null,
    },
  ]);

  const byId = new Map(syncReport.entries.map((e) => [e.id, e.state]));
  assert.equal(byId.get('rule_synced'), 'synced');
  assert.equal(byId.get('rule_pending'), 'pending_lock');
  assert.equal(byId.get('rule_conflict'), 'conflict');
  assert.equal(byId.get('rule_dep'), 'deprecated');
  assert.equal(byId.get('rule_remote_only'), 'remote_only');

  // Upsert & deprecate helpers preserve deterministic formatting
  const upserted = upsertResinInvariant(localForSync, {
    id: 'rule_pending',
    rule: 'Updated pending rule',
    forbidImports: ['axios'],
  });
  const deprecatedSrc = markResinInvariantDeprecated(upserted, 'rule_pending');
  const reparsed = parseResinFile(deprecatedSrc);
  const pendingBlk = reparsed.blocks.find((b) => b.id === 'rule_pending')!;
  assert.equal(pendingBlk.deprecated, true);
  assert.deepEqual(pendingBlk.forbidImports, ['axios']);
});

test('KytinVramMonitor parses nvidia-smi & macOS vm_stat, builds CBF margins, and triggers GPU sleep before heavy builds when headroom < 0.25', async () => {
  const nvidiaSnap = parseNvidiaSmiCsv('NVIDIA RTX 4090, 24564, 20000, 4564\n');
  assert.ok(nvidiaSnap);
  assert.equal(nvidiaSnap.available, true);
  assert.equal(nvidiaSnap.backend, 'nvidia_smi');
  assert.equal(nvidiaSnap.totalMemoryMb, 24564);
  assert.equal(nvidiaSnap.freeMemoryMb, 4564);
  assert.ok(nvidiaSnap.vramHeadroomMargin < 0.25);

  const vmStatOut = [
    'Mach Virtual Memory Statistics: (page size of 16384 bytes)',
    'Pages free:                               100000.',
    'Pages active:                             200000.',
    'Pages inactive:                           100000.',
    'Pages speculative:                         10000.',
    'Pages throttled:                               0.',
    'Pages wired down:                         150000.',
    'Pages purgeable:                            5000.',
  ].join('\n');
  const macSnap = parseMacOsVmStat(vmStatOut, 16 * 1024 * 1024 * 1024, {
    deviceName: 'Apple M3 Max Unified Memory',
  });
  assert.ok(macSnap);
  assert.equal(macSnap.available, true);
  assert.equal(macSnap.backend, 'apple_unified');
  assert.ok(macSnap.vramHeadroomMargin > 0.15 && macSnap.vramHeadroomMargin < 0.3);

  const lowVramMonitor = new KytinVramMonitor({
    cacheTtlMs: 0,
    probe: {
      probe: async () => nvidiaSnap,
    },
  });

  const margins = await lowVramMonitor.buildCbfCustomMargins({ custom_floor: 0.5 });
  assert.equal(margins['custom_floor'], 0.5);
  assert.equal(margins[HOST_VRAM_HEADROOM_MARGIN_KEY], nvidiaSnap.vramHeadroomMargin);
  assert.equal(KytinVramMonitor.toVramRatio(nvidiaSnap) > 0.75, true);

  const sleepCalls: SleepRequest[] = [];
  const enterSleep = async (req: SleepRequest) => {
    sleepCalls.push(req);
    return {
      state: 'CERTIFY_SLEEP',
      scope: 'workspace' as const,
      workspace_id: req.workspace_id ?? null,
      wal_flushed: true,
      vram_unloaded: Boolean(req.unload_local_vram),
      active_jobs_remaining: 0,
      vram_ratio: 0.0,
    };
  };

  // Non-heavy command does NOT trigger sleep
  const lightYield = await lowVramMonitor.maybeYieldBeforeHeavyBuild('git status', enterSleep);
  assert.equal(lightYield.yielded, false);
  assert.equal(sleepCalls.length, 0);

  // Heavy build with sibling active job does NOT unload VRAM
  const busyYield = await lowVramMonitor.maybeYieldBeforeHeavyBuild('cargo build --release', enterSleep, {
    activeOtherJobs: 1,
  });
  assert.equal(busyYield.yielded, false);
  assert.equal(sleepCalls.length, 0);

  // Heavy build with headroom < 0.25 and 0 other jobs triggers enterSleep({ unload_local_vram: true, flush_wal: true })
  const heavyYield = await lowVramMonitor.maybeYieldBeforeHeavyBuild('cargo build --release', enterSleep, {
    workspaceId: 'ws_vram',
    activeOtherJobs: 0,
  });
  assert.equal(heavyYield.yielded, true);
  assert.equal(sleepCalls.length, 1);
  assert.deepEqual(sleepCalls[0], {
    workspace_id: 'ws_vram',
    unload_local_vram: true,
    flush_wal: true,
  });

  // Probe failure degrades gracefully to { available: false, vramHeadroomMargin: 1.0 }
  const offlineMonitor = new KytinVramMonitor({
    probe: {
      probe: async () => {
        throw new Error('nvidia-smi ENOENT');
      },
    },
  });
  const fallback = await offlineMonitor.getTelemetry({ forceRefresh: true });
  assert.equal(fallback.available, false);
  assert.equal(fallback.vramHeadroomMargin, 1.0);
});

test('Strict Air-Gap Lock blocks all non-loopback / non-allowlisted-LAN egress in assertOutboundUrlAllowed & ProposerRelay', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-airgap-'));
  try {
    // Rejects wildcard public CIDRs like 0.0.0.0/0 while keeping valid RFC1918 / Tailscale ranges
    const normalizedCidrs = normalizeAirGapAllowedLanCidrs([
      '192.168.10.0/24',
      '100.64.0.0/10',
      '0.0.0.0/0',
      '8.8.8.0/24',
    ]);
    assert.deepEqual(normalizedCidrs, ['192.168.10.0/24', '100.64.0.0/10']);

    const airGapCfg = {
      strictAirGapMode: true,
      airGapAllowedLanCidrs: normalizedCidrs,
    };

    // Loopback & allowlisted private LAN hosts allowed
    assert.equal(assertOutboundUrlAllowed('http://127.0.0.1:8080/v1/chat/completions', airGapCfg).hostname, '127.0.0.1');
    assert.equal(assertOutboundUrlAllowed('http://localhost:8000/v1/models', airGapCfg).hostname, 'localhost');
    assert.equal(assertOutboundUrlAllowed('http://[::1]:8090/health', airGapCfg).hostname, '[::1]');
    assert.equal(assertOutboundUrlAllowed('http://192.168.10.42:8080/v1/chat/completions', airGapCfg).hostname, '192.168.10.42');
    assert.equal(assertOutboundUrlAllowed('http://100.100.12.5:8000/v1/chat/completions', airGapCfg).hostname, '100.100.12.5');

    // Public cloud endpoints & non-allowlisted LAN subnets deterministically throw AirGapEgressBlockedError
    assert.throws(
      () => assertOutboundUrlAllowed('https://api.anthropic.com/v1/messages', airGapCfg),
      AirGapEgressBlockedError,
    );
    assert.throws(
      () => assertOutboundUrlAllowed('https://generativelanguage.googleapis.com/v1beta', airGapCfg),
      AirGapEgressBlockedError,
    );
    assert.throws(
      () => assertOutboundUrlAllowed('http://10.0.0.5:8080/v1/chat/completions', airGapCfg),
      AirGapEgressBlockedError,
    );

    // ProposerRelay blocks cloud calls BEFORE invoking fetchImpl when strictAirGapMode === true
    let fetchInvocations = 0;
    const vault = new KytinSecretVault({
      storagePath: path.join(tmpDir, 'vault.enc.json'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    });
    vault.setProviderKey('claude', 'sk-ant-airgapTestKey123456789');

    const relay = new ProposerRelay({
      secretVault: vault,
      getAirGapConfig: () => airGapCfg,
      fetchImpl: async () => {
        fetchInvocations += 1;
        throw new Error('fetchImpl must never be called when Air-Gap Lock blocks egress');
      },
    });

    await assert.rejects(
      () =>
        relay.streamChatTurn({
          mode: 'ask',
          provider: 'claude',
          prompt: 'Hello cloud',
          workspaceId: 'ws_airgap',
        }),
      AirGapEgressBlockedError,
    );
    assert.equal(fetchInvocations, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
