import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { InMemoryMasterKeyStore } from '@kytin/core';
import {
  createBufferedCliIo,
  runKytinCli,
  type CiGateJsonReport,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startMockCiGateCertifierServer(): Promise<{
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const url = req.url ?? '/';
      if (req.method === 'GET' && url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'ok',
            version: '0.3.3',
            diana_os_core_online: true,
            diana_os_core_status: 'online',
            bwrap_available: false,
            sandbox_backend: 'subprocess_rlimit',
            supported_backends: ['llama_server'],
            capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
          }),
        );
        return;
      }

      const wsMatch = /^\/v1\/workspaces\/([^/]+)\/(.+)$/.exec(url);
      if (wsMatch) {
        const wsId = decodeURIComponent(wsMatch[1]!);
        const sub = wsMatch[2]!;

        if (req.method === 'POST' && sub === 'invariants/lock') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              verified: true,
              committed: true,
              preview: {
                statement: 'rule',
                declarations: [],
                tracked_premises: [],
                target_state: 'true',
                formal_repr: 'true',
                resin_dsl: {},
                solver_verdict: 'SAT',
                unsat_core: [],
                core_hash: null,
              },
              invariant: null,
              receipt: null,
            }),
          );
          return;
        }

        if (req.method === 'POST' && sub === 'policy/evaluate') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              evaluated_at: '2026-01-01T00:00:00Z',
              recommended_policy: 'SANDBOX_COMMIT',
              cbf_admissible: true,
              viability: {
                v_score: 0.89,
                admissible: true,
                cbf_forward_invariant: true,
                margins: { vram_headroom_margin: 0.89 },
                vram_ratio: 0.11,
              },
              policy_ranking: [
                { action: 'SANDBOX_COMMIT', g_score: -1.8, probability: 0.96, cbf_admissible: true },
              ],
              courage_pivot_triggered: false,
              trigger_reason: null,
            }),
          );
          return;
        }

        if (req.method === 'POST' && sub === 'jobs/certify') {
          res.writeHead(202, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              job_id: 'job_ci_1',
              workspace_id: wsId,
              root_cause_id: 'rc_ci',
              status: 'ready_for_approval',
              fsm_state: 'DREAM_REM',
              verdict: 'SAT',
              elimination_tension: 0.0,
              viability: {
                viability_v: 0.89,
                is_viable: true,
                bottleneck_margin: 'vram_headroom_margin',
                margins: { vram_headroom_margin: 0.89 },
                cbf_admissible: true,
                cbf_unsat_core: [],
              },
              efe_rankings: [],
              unsat_core: [],
              core_hash: null,
              anti_shortcut_alert: null,
              probe_request: null,
              courage_pivot: null,
              sandbox: null,
              receipt_ready: true,
              receipt: {
                receipt_id: 'rcpt_ci_1',
                frame_id: 'frame_ci_1',
                root_cause_id: 'rc_ci',
                solver_verdict: 'SAT',
                empirical_verified: true,
                residual_tension: 0.0,
                issued_at: '2026-01-01T00:00:00Z',
              },
              event_count: 1,
            }),
          );
          return;
        }

        if (req.method === 'GET' && sub.startsWith('jobs/job_ci_1/stream')) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          res.write(
            `id: 1\nevent: receipt_ready\ndata: ${JSON.stringify({
              seq: 1,
              job_id: 'job_ci_1',
              workspace_id: wsId,
              event_type: 'receipt_ready',
              fsm_state: 'DREAM_REM',
              verdict: 'SAT',
              receipt_ready: true,
              timestamp: '2026-01-01T00:00:00Z',
            })}\n\n`,
          );
          res.end();
          return;
        }
      }

      res.writeHead(404);
      res.end();
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((r) => server.close(() => r())),
      });
    });
  });
}

test('kytin ci-gate blocks PR diffs violating hard .resin predicates with exact file:line Markdown annotations and passes clean PR diffs', async () => {
  const tmpDir = makeTempDir('kytin-cli-cigate-');
  const mockServer = await startMockCiGateCertifierServer();
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(workspaceDir, '.kytin'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });

    fs.writeFileSync(
      path.join(workspaceDir, 'src', 'handler.ts'),
      'export function handle(input: string): string {\n  return input.trim();\n}\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(workspaceDir, '.kytin', 'invariants.resin'),
      [
        'invariant no_eval_or_vm {',
        '  scope: "src/**/*.ts"',
        '  severity: hard',
        '  rule: "PR diffs must never introduce eval() or node:vm imports in src/"',
        '  forbid_pattern: "\\\\beval\\\\s*\\\\("',
        '  forbid_import: "node:vm"',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.master.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      engineBaseUrl: mockServer.baseUrl,
    };

    // Case 1: Candidate PR diff introduces `import vm from "node:vm"` & `eval(...)` -> exit 1 + Markdown summary
    const badPatchPath = path.join(tmpDir, 'bad.patch');
    fs.writeFileSync(
      badPatchPath,
      [
        'diff --git a/src/handler.ts b/src/handler.ts',
        '--- a/src/handler.ts',
        '+++ b/src/handler.ts',
        '@@ -1,3 +1,4 @@',
        '+import vm from "node:vm";',
        ' export function handle(input: string): string {',
        '-  return input.trim();',
        '+  return String(eval(input));',
        ' }',
        '',
      ].join('\n'),
      'utf8',
    );

    const badJsonOut = path.join(tmpDir, 'bad-report.json');
    const badIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const badCode = await runKytinCli(
      [
        'ci-gate',
        '--workspace',
        workspaceDir,
        '--diff',
        badPatchPath,
        '--markdown-summary',
        '--json-out',
        badJsonOut,
      ],
      badIo,
      overrides,
    );
    assert.equal(badCode, 1);
    const mdOut = badIo.getStdout();
    assert.match(mdOut, /❌ Kytin CI Gate — BLOCKED/);
    assert.match(mdOut, /\[no_eval_or_vm\]/);
    assert.match(mdOut, /src\/handler\.ts:1/);
    assert.match(mdOut, /src\/handler\.ts:3/);

    const badReport = JSON.parse(fs.readFileSync(badJsonOut, 'utf8')) as CiGateJsonReport;
    assert.equal(badReport.passed, false);
    assert.equal(badReport.hardPredicateViolations.length, 2);

    // Case 2: Clean PR diff passes with exit 0
    const goodPatchPath = path.join(tmpDir, 'good.patch');
    fs.writeFileSync(
      goodPatchPath,
      [
        'diff --git a/src/handler.ts b/src/handler.ts',
        '--- a/src/handler.ts',
        '+++ b/src/handler.ts',
        '@@ -1,3 +1,3 @@',
        ' export function handle(input: string): string {',
        '-  return input.trim();',
        '+  return input.trim().toLowerCase();',
        ' }',
        '',
      ].join('\n'),
      'utf8',
    );

    const goodJsonOut = path.join(tmpDir, 'good-report.json');
    const goodIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const goodCode = await runKytinCli(
      [
        'ci-gate',
        '--workspace',
        workspaceDir,
        '--diff',
        goodPatchPath,
        '--markdown-summary',
        '--json-out',
        goodJsonOut,
      ],
      goodIo,
      overrides,
    );
    assert.equal(goodCode, 0);
    assert.match(goodIo.getStdout(), /✅ Kytin CI Gate — PASSED/);
    const goodReport = JSON.parse(fs.readFileSync(goodJsonOut, 'utf8')) as CiGateJsonReport;
    assert.equal(goodReport.passed, true);
    assert.equal(goodReport.verdict, 'SAT');

    // Case 3: `--require-signed-receipts` fails when 0 receipts exist
    const missingRcptIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const missingRcptCode = await runKytinCli(
      [
        'ci-gate',
        '--workspace',
        workspaceDir,
        '--diff',
        goodPatchPath,
        '--require-signed-receipts',
      ],
      missingRcptIo,
      overrides,
    );
    assert.equal(missingRcptCode, 1);
  } finally {
    await mockServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test(
  'Live Sidecar kytin ci-gate (KYTIN_LIVE_SIDECAR=1): ephemerally spawns ../kytin-certifier over --base-ref Git diff and reaps cleanly',
  { skip: process.env['KYTIN_LIVE_SIDECAR'] !== '1' },
  async () => {
    const tmpDir = makeTempDir('kytin-cli-live-cigate-');
    try {
      const repoDir = path.join(tmpDir, 'repo');
      const homeDir = path.join(tmpDir, 'home');
      fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
      fs.mkdirSync(path.join(repoDir, '.kytin'), { recursive: true });
      fs.mkdirSync(homeDir, { recursive: true });

      execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Kytin CI'], { cwd: repoDir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'ci@kytin.local'], { cwd: repoDir, stdio: 'ignore' });

      fs.writeFileSync(
        path.join(repoDir, '.kytin', 'invariants.resin'),
        [
          'invariant no_child_process_exec {',
          '  scope: "src/**/*.ts"',
          '  severity: hard',
          '  rule: "Never import child_process in src/ modules"',
          '  forbid_import: "node:child_process"',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );
      fs.writeFileSync(
        path.join(repoDir, 'src', 'worker.ts'),
        'export function processItem(x: number): number {\n  return x + 1;\n}\n',
        'utf8',
      );
      execFileSync('git', ['add', '.'], { cwd: repoDir, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'base commit'], { cwd: repoDir, stdio: 'ignore' });

      const overrides = {
        configPath: path.join(homeDir, '.kytin', 'config.json'),
        vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
        masterKeyPath: path.join(homeDir, '.kytin', 'vault.master.key'),
        masterKeyStore: new InMemoryMasterKeyStore(),
      };
      const isolatedEnv = {
        ...process.env,
        KYTIN_HOME: path.join(homeDir, '.kytin'),
      };

      // 1. Violating branch commit -> live `kytin ci-gate --base-ref HEAD~1` exits 1
      execFileSync('git', ['checkout', '-b', 'pr/unsafe'], { cwd: repoDir, stdio: 'ignore' });
      fs.writeFileSync(
        path.join(repoDir, 'src', 'worker.ts'),
        'import { exec } from "node:child_process";\nexport function processItem(x: number): number {\n  void exec;\n  return x + 1;\n}\n',
        'utf8',
      );
      execFileSync('git', ['add', 'src/worker.ts'], { cwd: repoDir, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'unsafe import'], { cwd: repoDir, stdio: 'ignore' });

      const failIo = createBufferedCliIo({ cwd: repoDir, homedir: homeDir, env: isolatedEnv });
      const failExit = await runKytinCli(
        ['ci-gate', '--workspace', repoDir, '--base-ref', 'main', '--markdown-summary'],
        failIo,
        overrides,
      );
      assert.equal(failExit, 1);
      assert.match(failIo.getStdout(), /\[no_child_process_exec\]/);

      // 2. Fix violation on branch -> live `kytin ci-gate --base-ref main` exits 0 against live 0.3.x sidecar!
      fs.writeFileSync(
        path.join(repoDir, 'src', 'worker.ts'),
        'export function processItem(x: number): number {\n  return x + 2;\n}\n',
        'utf8',
      );
      execFileSync('git', ['add', 'src/worker.ts'], { cwd: repoDir, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'safe fix'], { cwd: repoDir, stdio: 'ignore' });

      const passJsonPath = path.join(tmpDir, 'live-pass.json');
      const passIo = createBufferedCliIo({ cwd: repoDir, homedir: homeDir, env: isolatedEnv });
      const passExit = await runKytinCli(
        [
          'ci-gate',
          '--workspace',
          repoDir,
          '--base-ref',
          'main',
          '--markdown-summary',
          '--json-out',
          passJsonPath,
        ],
        passIo,
        overrides,
      );
      assert.equal(passExit, 0);
      assert.match(passIo.getStdout(), /✅ Kytin CI Gate — PASSED/);
      const liveReport = JSON.parse(fs.readFileSync(passJsonPath, 'utf8')) as CiGateJsonReport;
      assert.equal(liveReport.passed, true);
      assert.equal(liveReport.engineVerification.executed, true);
      assert.equal(liveReport.engineVerification.symbolicVerdict, 'SAT');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);
