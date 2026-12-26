import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  computeManifestSha256,
  InMemoryMasterKeyStore,
  KytinCheckpointService,
  KytinReceiptLedgerSigner,
  KytinSecretVault,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  type PatchManifest,
} from '@kytin/core';
import {
  createBufferedCliIo,
  KYTIN_HERO_SLOGAN,
  KYTIN_HERO_SUBHEADING,
  KYTIN_VSCODE_EXTENSION_ID,
  runKytinCli,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startMockCertifierHttpServer(): Promise<{
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}> {
  const lockedRules: Array<{
    invariant_id: string;
    root_cause_id: string;
    statement: string;
    formal_repr: string | null;
    falsifiable: boolean;
    superseded_by: string | null;
    created_at: string;
  }> = [];

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const body = bodyStr ? (JSON.parse(bodyStr) as Record<string, unknown>) : {};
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
            supported_backends: ['llama_server', 'gemini', 'claude', 'grok', 'vllm'],
            capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
          }),
        );
        return;
      }

      if (req.method === 'POST' && url === '/v1/sleep') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            state: 'CERTIFY_SLEEP',
            scope: 'workspace',
            workspace_id: body['workspace_id'] ?? null,
            wal_flushed: true,
            vram_unloaded: Boolean(body['unload_local_vram']),
            active_jobs_remaining: 0,
            vram_ratio: 0.0,
          }),
        );
        return;
      }

      const wsMatch = /^\/v1\/workspaces\/([^/]+)\/(.+)$/.exec(url);
      if (wsMatch) {
        const wsId = decodeURIComponent(wsMatch[1]!);
        const subRoute = wsMatch[2]!;

        if (req.method === 'GET' && subRoute === 'invariants') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              count: lockedRules.length,
              invariants: lockedRules,
            }),
          );
          return;
        }

        if (req.method === 'POST' && subRoute === 'invariants/lock') {
          const id = String(body['invariant_id'] ?? `inv_${lockedRules.length + 1}`);
          const stmt = String(body['rule'] ?? body['statement'] ?? '');
          const inv = {
            invariant_id: id,
            root_cause_id: `rc_${id}`,
            statement: stmt,
            formal_repr: '(>= x 0)',
            falsifiable: true,
            superseded_by: null,
            created_at: '2026-01-01T00:00:00Z',
          };
          lockedRules.push(inv);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              verified: true,
              committed: true,
              preview: {
                statement: stmt,
                declarations: [],
                tracked_premises: [],
                target_state: 'true',
                formal_repr: '(>= x 0)',
                resin_dsl: {},
                solver_verdict: 'SAT',
                unsat_core: [],
                core_hash: null,
              },
              invariant: inv,
              receipt: null,
            }),
          );
          return;
        }

        if (req.method === 'POST' && subRoute === 'policy/evaluate') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              evaluated_at: '2026-01-01T00:00:00Z',
              recommended_policy: 'SYMBOLIC_REVISE',
              cbf_admissible: true,
              viability: {
                v_score: 0.91,
                admissible: true,
                cbf_forward_invariant: true,
                margins: { vram_headroom_margin: 0.91 },
                vram_ratio: 0.09,
              },
              policy_ranking: [
                {
                  action: 'SYMBOLIC_REVISE',
                  g_score: -1.4,
                  probability: 0.92,
                  cbf_admissible: true,
                },
              ],
              courage_pivot_triggered: false,
              trigger_reason: null,
            }),
          );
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

test('kytin --help displays locked hero slogan/subheading & kytin init 4-step wizard persists encrypted BYOK + extensions.json', async () => {
  const tmpDir = makeTempDir('kytin-cli-init-');
  const mockServer = await startMockCertifierHttpServer();
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceDir, '.vscode'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });

    // Pre-seed .vscode/extensions.json with JSONC comments & existing team recommendation
    fs.writeFileSync(
      path.join(workspaceDir, '.vscode', 'extensions.json'),
      [
        '{',
        '  // Existing team recommendations',
        '  "recommendations": [',
        '    "dbaeumer.vscode-eslint",',
        '  ],',
        '  "unwantedRecommendations": ["ms-vscode.dead-ext"]',
        '}',
      ].join('\n'),
      'utf8',
    );

    // 1. Verify --help banner includes locked hero slogan and subheading
    const helpIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const helpCode = await runKytinCli(['--help'], helpIo);
    assert.equal(helpCode, 0);
    assert.ok(helpIo.getStdout().includes(KYTIN_HERO_SLOGAN));
    assert.ok(helpIo.getStdout().includes(KYTIN_HERO_SUBHEADING));

    // 2. Drive interactive 4-step `kytin init` wizard
    const geminiSecret = 'AIzaSyCliWizardTestOfficialDeveloperKey123';
    const initIo = createBufferedCliIo({
      cwd: workspaceDir,
      homedir: homeDir,
      inputs: [
        '1', // Step 1: Review Every Edit
        '1', // Step 1: Safe terminal policy
        'n', // Step 1: Air-Gap Mode off so we test BYOK encryption
        'http://127.0.0.1:8080', // Step 2: local llama-server URL
        'qwen2.5-coder-14b', // Step 2: custom local model ID
        'gemini', // Step 2: add BYOK key for gemini
        geminiSecret, // Step 2: secret key input
        'y', // Step 2: enable Split Fast/Deep Routing
        'gemini', // Fast probe provider
        'gemini-2.5-flash', // Fast probe model
        'llama_server', // Deep revise provider
        'qwen2.5-coder-14b', // Deep revise model
        '', // Step 3: engine binary (already using mockServer override)
        'y', // Step 4: create starter .kytin/invariants.resin
        'y', // Step 4: recommend Kytin Harness in .vscode/extensions.json
      ],
    });

    const configPath = path.join(homeDir, '.kytin', 'config.json');
    const vaultPath = path.join(homeDir, '.kytin', 'vault.enc.json');
    const masterKeyPath = path.join(homeDir, '.kytin', 'vault.master.key');

    const initCode = await runKytinCli(['init', '--workspace', workspaceDir], initIo, {
      configPath,
      vaultPath,
      masterKeyPath,
      masterKeyStore: new InMemoryMasterKeyStore(),
      engineBaseUrl: mockServer.baseUrl,
    });
    assert.equal(initCode, 0);
    assert.match(initIo.getStdout(), /Engine Health: ok \(v0\.3\./);
    assert.match(initIo.getStdout(), /Policy & Safety Check: Ready/);

    // Verify zero plaintext secret in config.json OR vault.enc.json
    const rawConfig = fs.readFileSync(configPath, 'utf8');
    const rawVault = fs.readFileSync(vaultPath, 'utf8');
    assert.equal(rawConfig.includes(geminiSecret), false);
    assert.equal(rawVault.includes(geminiSecret), false);
    const parsedConfig = JSON.parse(rawConfig) as {
      onboardingCompleted: boolean;
      splitRouting: { enabled: boolean };
      customModels: Array<{ modelId: string }>;
    };
    assert.equal(parsedConfig.onboardingCompleted, true);
    assert.equal(parsedConfig.splitRouting.enabled, true);
    assert.equal(parsedConfig.customModels.some((m) => m.modelId === 'qwen2.5-coder-14b'), true);

    // Verify starter .kytin/invariants.resin created
    assert.equal(fs.existsSync(path.join(workspaceDir, '.kytin', 'invariants.resin')), true);

    // Verify .vscode/extensions.json preserved existing entries + added kytin.kytin-harness
    const extJson = JSON.parse(
      fs.readFileSync(path.join(workspaceDir, '.vscode', 'extensions.json'), 'utf8'),
    ) as { recommendations: string[]; unwantedRecommendations: string[] };
    assert.deepEqual(extJson.recommendations, [
      'dbaeumer.vscode-eslint',
      KYTIN_VSCODE_EXTENSION_ID,
    ]);
    assert.deepEqual(extJson.unwantedRecommendations, ['ms-vscode.dead-ext']);

    // Idempotent `kytin recommend-extension` does not duplicate entry
    const recIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const recCode = await runKytinCli(['recommend-extension', '--json'], recIo);
    assert.equal(recCode, 0);
    const recParsed = JSON.parse(recIo.getStdout()) as { added: boolean; recommendations: string[] };
    assert.equal(recParsed.added, false);
    assert.equal(recParsed.recommendations.length, 2);
  } finally {
    await mockServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('kytin verify-ledger, rules check|sync|export, doctor --json, sleep, worktree, and rollback work end-to-end', async () => {
  const tmpDir = makeTempDir('kytin-cli-gov-');
  const mockServer = await startMockCertifierHttpServer();
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });

    execFileSync('git', ['init', '-b', 'main'], { cwd: workspaceDir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Kytin Test'], { cwd: workspaceDir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@kytin.local'], { cwd: workspaceDir, stdio: 'ignore' });
    fs.writeFileSync(path.join(workspaceDir, '.gitignore'), '.kytin/\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, 'src', 'app.ts'), 'export const count = 1;\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: workspaceDir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: workspaceDir, stdio: 'ignore' });

    const sharedKeyStore = new InMemoryMasterKeyStore();
    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.master.key'),
      masterKeyStore: sharedKeyStore,
      engineBaseUrl: mockServer.baseUrl,
    };

    // 1. `kytin rules check` fails with line/column diagnostics on malformed .resin, passes once fixed
    const resinPath = path.join(workspaceDir, '.kytin', 'invariants.resin');
    fs.mkdirSync(path.dirname(resinPath), { recursive: true });
    fs.writeFileSync(
      resinPath,
      'invariant broken_rule {\n  rule: "Missing closing regex"\n  forbid_pattern: "[unclosed"\n}\n',
      'utf8',
    );

    const badRulesIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const badRulesCode = await runKytinCli(['rules', 'check'], badRulesIo, overrides);
    assert.equal(badRulesCode, 1);
    assert.match(badRulesIo.getStderr(), /:3:\d+ \[RESIN_INVALID_REGEX\]/);

    fs.writeFileSync(
      resinPath,
      'invariant no_eval {\n  scope: "src/**/*.ts"\n  severity: hard\n  rule: "Never invoke eval()"\n  forbid_pattern: "\\\\beval\\\\s*\\\\("\n}\n',
      'utf8',
    );
    const okRulesIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['rules', 'check'], okRulesIo, overrides), 0);

    // `kytin rules sync` locks local rule into mock Certified U
    const syncIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['rules', 'sync', '--json'], syncIo, overrides), 0);
    const syncJson = JSON.parse(syncIo.getStdout()) as { synced: boolean; lockedCount: number };
    assert.equal(syncJson.synced, true);
    assert.equal(syncJson.lockedCount, 1);

    // 2. Apply a certified edit so we have a real checkpoint + Ed25519 receipt on disk
    const vault = new KytinSecretVault({
      storagePath: overrides.vaultPath,
      masterKeyPath: overrides.masterKeyPath,
      masterKeyStore: sharedKeyStore,
    });
    const signer = new KytinReceiptLedgerSigner({ secretVault: vault });
    const nodeFs = new NodeKytinFs();
    const checkpoints = new KytinCheckpointService({ fs: nodeFs });
    const writeGate = new KytinWriteGateInterceptor({
      fs: nodeFs,
      checkpointService: checkpoints,
      receiptSigner: signer,
    });
    const manifest: PatchManifest = {
      version: 1,
      operations: [{ op: 'modify', path: 'src/app.ts', content: 'export const count = 2;\n' }],
    };
    const sha = await computeManifestSha256(manifest);
    await writeGate.applyCertifiedManifest(
      manifest,
      {
        receipt_id: 'rcpt_cli_gov_01',
        frame_id: 'frame_1',
        root_cause_id: 'rc_1',
        job_id: 'job_1',
        workspace_id: 'ws_cli_gov',
        patch_sha256: sha,
        manifest_sha256: sha,
        solver_verdict: 'SAT',
        viability: {
          viability_v: 0.9,
          is_viable: true,
          bottleneck_margin: 'vram_headroom_margin',
          margins: { vram_headroom_margin: 0.9 },
          cbf_admissible: true,
          cbf_unsat_core: [],
        },
        empirical_verified: true,
        residual_tension: 0.0,
        issued_at: '2026-01-01T00:00:00Z',
      },
      workspaceDir,
    );

    // 3. `kytin verify-ledger` passes (exit 0) with --receipts-dir & --pubkey
    const receiptsDir = path.join(workspaceDir, '.kytin', 'receipts');
    const pubkeyFile = path.join(receiptsDir, 'public-key.pem');
    const verifyOkIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const verifyOkCode = await runKytinCli(
      ['verify-ledger', '--receipts-dir', receiptsDir, '--pubkey', pubkeyFile, '--json'],
      verifyOkIo,
      overrides,
    );
    assert.equal(verifyOkCode, 0);
    assert.equal((JSON.parse(verifyOkIo.getStdout()) as { valid: boolean }).valid, true);

    // 4. `kytin doctor --json` reports sidecar, VRAM, Air-Gap, models, rules, and valid ledger
    const doctorIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['doctor', '--json'], doctorIo, overrides), 0);
    const docJson = JSON.parse(doctorIo.getStdout()) as {
      sidecar: { platform: string };
      hardwareVram: { vramHeadroomMargin: number };
      airGap: { strictAirGapMode: boolean };
      models: unknown[];
      rules: { activeRulesCount: number };
      ledger: { valid: boolean; verifiedCount: number };
    };
    assert.equal(typeof docJson.sidecar.platform, 'string');
    assert.equal(typeof docJson.hardwareVram.vramHeadroomMargin, 'number');
    assert.equal(docJson.airGap.strictAirGapMode, false);
    assert.ok(docJson.models.length >= 4);
    assert.equal(docJson.rules.activeRulesCount, 1);
    assert.equal(docJson.ledger.valid, true);
    assert.equal(docJson.ledger.verifiedCount, 1);

    // 5. `kytin rollback` restores src/app.ts to original content (and appends signed tombstone)
    const rbIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['rollback'], rbIo, overrides), 0);
    assert.equal(
      fs.readFileSync(path.join(workspaceDir, 'src', 'app.ts'), 'utf8'),
      'export const count = 1;\n',
    );

    // 6. Tamper 1 byte of receipt file -> `kytin verify-ledger` exits 1!
    const rcptFile = path.join(receiptsDir, 'rcpt_cli_gov_01.json');
    const rcptObj = JSON.parse(fs.readFileSync(rcptFile, 'utf8')) as Record<string, unknown>;
    rcptObj['vScore'] = 0.01;
    fs.writeFileSync(rcptFile, JSON.stringify(rcptObj, null, 2), 'utf8');

    const verifyBadIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const verifyBadCode = await runKytinCli(['verify-ledger'], verifyBadIo, overrides);
    assert.equal(verifyBadCode, 1);
    assert.match(verifyBadIo.getStderr(), /TAMPERED \[PAYLOAD_TAMPERED\]/);

    // 7. `kytin sleep --json` & `kytin worktree launch | list | stop`
    const sleepIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['sleep', '--json'], sleepIo, overrides), 0);
    assert.equal((JSON.parse(sleepIo.getStdout()) as { wal_flushed: boolean }).wal_flushed, true);

    const wtLaunchIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(
      await runKytinCli(['worktree', 'launch', 'Refactor auth', '--worker-id', 'wt-cli-1', '--json'], wtLaunchIo, overrides),
      0,
    );
    const wtListIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['worktree', 'list', '--json'], wtListIo, overrides), 0);
    assert.equal(
      (JSON.parse(wtListIo.getStdout()) as { worktrees: Array<{ workerId: string }> }).worktrees[0]?.workerId,
      'wt-cli-1',
    );
    const wtStopIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['worktree', 'stop', '--all'], wtStopIo, overrides), 0);
  } finally {
    await mockServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
