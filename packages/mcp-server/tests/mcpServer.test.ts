import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { InMemoryMasterKeyStore } from '@kytin/core';
import {
  attachStdioJsonRpcTransport,
  createInMemoryJsonRpcPair,
  KYTIN_MCP_DEFAULT_PROTOCOL_VERSION,
  KytinMcpServer,
  type McpToolCallResult,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startMockCertifierHttp(): Promise<{
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}> {
  const invariants: Array<Record<string, unknown>> = [];

  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const url = req.url ?? '/';
      const body = chunks.length > 0
        ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>)
        : {};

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

      const m = /^\/v1\/workspaces\/([^/]+)\/(.+)$/.exec(url);
      if (m) {
        const wsId = decodeURIComponent(m[1]!);
        const sub = m[2]!;

        if (req.method === 'GET' && sub === 'invariants') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              count: invariants.length,
              invariants,
            }),
          );
          return;
        }

        if (req.method === 'POST' && sub === 'invariants/lock') {
          const inv = {
            invariant_id: String(body['invariant_id'] ?? `inv_${invariants.length + 1}`),
            root_cause_id: 'rc_mcp',
            statement: String(body['rule'] ?? body['statement'] ?? ''),
            formal_repr: '(>= balance 0)',
            falsifiable: true,
            superseded_by: null,
            created_at: '2026-01-01T00:00:00Z',
          };
          invariants.push(inv);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              verified: true,
              committed: true,
              preview: {
                statement: inv.statement,
                declarations: [],
                tracked_premises: [],
                target_state: 'true',
                formal_repr: '(>= balance 0)',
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

        if (req.method === 'POST' && sub === 'policy/evaluate') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              workspace_id: wsId,
              evaluated_at: '2026-01-01T00:00:00Z',
              recommended_policy: 'SANDBOX_COMMIT',
              cbf_admissible: true,
              viability: {
                v_score: 0.92,
                admissible: true,
                cbf_forward_invariant: true,
                margins: { vram_headroom_margin: 0.92 },
                vram_ratio: 0.08,
              },
              policy_ranking: [
                { action: 'SANDBOX_COMMIT', g_score: -1.6, probability: 0.95, cbf_admissible: true },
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
              job_id: 'job_mcp_1',
              workspace_id: wsId,
              root_cause_id: 'rc_mcp',
              status: 'ready_for_approval',
              fsm_state: 'DREAM_REM',
              verdict: 'SAT',
              elimination_tension: 0.0,
              viability: {
                viability_v: 0.92,
                is_viable: true,
                bottleneck_margin: 'vram_headroom_margin',
                margins: { vram_headroom_margin: 0.92 },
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
                receipt_id: `rcpt_mcp_${Date.now()}`,
                frame_id: 'frame_mcp_1',
                root_cause_id: 'rc_mcp',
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

        if (req.method === 'GET' && sub.startsWith('jobs/job_mcp_1/stream')) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          res.write(
            `id: 1\nevent: receipt_ready\ndata: ${JSON.stringify({
              seq: 1,
              job_id: 'job_mcp_1',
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

        if (req.method === 'POST' && sub === 'jobs/job_mcp_1/approve') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              job_id: 'job_mcp_1',
              workspace_id: wsId,
              status: 'approved',
              developer_id: 'kytin_mcp_gate',
              approved_at: '2026-01-01T00:00:00Z',
              receipt: {
                receipt_id: `rcpt_mcp_${Date.now()}`,
                frame_id: 'frame_mcp_1',
                root_cause_id: 'rc_mcp',
                solver_verdict: 'SAT',
                empirical_verified: true,
                residual_tension: 0.0,
                issued_at: '2026-01-01T00:00:00Z',
              },
              receipt_sha256: 'd'.repeat(64),
              committed_invariant: null,
              pr_badge_markdown: '![Kytin](https://kytinltd.com)',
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
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      assert.ok(addr && typeof addr === 'object');
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((r) => srv.close(() => r())),
      });
    });
  });
}

test('MCP E2E (in-memory, stdio, & 127.0.0.1 Streamable HTTP): certify_patch -> apply_certified_manifest -> verify_ledger -> rollback + guarded_shell elicitation + resources', async () => {
  const tmpDir = makeTempDir('kytin-mcp-e2e-');
  const mockEngine = await startMockCertifierHttp();
  let mcpServer: KytinMcpServer | null = null;

  try {
    const workspaceRoot = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workspaceRoot, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Kytin MCP'], { cwd: workspaceRoot, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'mcp@kytin.local'], { cwd: workspaceRoot, stdio: 'ignore' });
    fs.writeFileSync(path.join(workspaceRoot, '.gitignore'), '.kytin/\n', 'utf8');
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'bank.ts'), 'export const minBalance = 0;\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: workspaceRoot, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: workspaceRoot, stdio: 'ignore' });

    mcpServer = new KytinMcpServer({
      defaultWorkspaceRoot: workspaceRoot,
      configPath: path.join(homeDir, 'config.json'),
      vaultPath: path.join(homeDir, 'vault.enc.json'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      engineBaseUrl: mockEngine.baseUrl,
    });

    let nextElicitationApprove = false;
    const pair = createInMemoryJsonRpcPair({
      onRequest: async (method) => {
        if (method === 'elicitation/create') {
          return nextElicitationApprove
            ? { action: 'accept', content: { approve: true } }
            : { action: 'decline' };
        }
        throw new Error(`Unexpected client RPC "${method}"`);
      },
    });
    mcpServer.attachToEndpoint(pair.attachServer);

    // 1. Initialize with stateless MCP 2026-07-28 + elicitation capability
    const initRes = await pair.client.sendRequest<{
      protocolVersion: string;
      serverInfo: { name: string };
    }>('initialize', {
      protocolVersion: KYTIN_MCP_DEFAULT_PROTOCOL_VERSION,
      capabilities: { elicitation: {} },
      clientInfo: { name: 'test-editor', version: '1.0.0' },
    });
    assert.equal(initRes.protocolVersion, KYTIN_MCP_DEFAULT_PROTOCOL_VERSION);
    assert.equal(initRes.serverInfo.name, 'kytin-harness');

    const toolsList = await pair.client.sendRequest<{ tools: Array<{ name: string }> }>('tools/list');
    assert.equal(toolsList.tools.length, 11);
    assert.ok(toolsList.tools.some((t) => t.name === 'kytin_bdi_status'));

    // 2. Lock a .resin rule via `kytin_rules_lock`:
    //    2a. Autonomous call declined via elicitation -> MUST fail closed without touching disk!
    nextElicitationApprove = false;
    const declinedLock = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rules_lock',
      arguments: {
        id: 'no_eval_in_src',
        rule: 'Never use eval() inside src/',
        scope: 'src/**/*.ts',
        severity: 'hard',
        forbidPatterns: ['\\beval\\s*\\('],
      },
    });
    assert.equal(declinedLock.isError, true);
    assert.equal(declinedLock.structuredContent['governanceBlocked'], true);
    assert.equal(fs.existsSync(path.join(workspaceRoot, '.kytin', 'invariants.resin')), false);

    //    2b. Human approves elicitation -> appends new hard rule cleanly
    nextElicitationApprove = true;
    const lockRes = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rules_lock',
      arguments: {
        id: 'no_eval_in_src',
        rule: 'Never use eval() inside src/',
        scope: 'src/**/*.ts',
        severity: 'hard',
        forbidPatterns: ['\\beval\\s*\\('],
      },
    });
    nextElicitationApprove = false;
    assert.equal(lockRes.isError, undefined);
    assert.equal(lockRes.structuredContent['locked'], true);

    //    2c. Attempting to overwrite existing rule ID, weaken to advisory, or deprecate/supersede is HARD-REJECTED
    nextElicitationApprove = true;
    const overwriteAttempt = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rules_lock',
      arguments: {
        id: 'no_eval_in_src',
        rule: 'Weakened replacement rule allowing eval()',
        scope: 'src/**/*.ts',
        severity: 'hard',
      },
    });
    assert.equal(overwriteAttempt.isError, true);
    assert.equal(overwriteAttempt.structuredContent['code'], 'GOVERNANCE_RULE_IMMUTABLE');

    const advisoryAttempt = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rules_lock',
      arguments: {
        id: 'weak_advisory',
        rule: 'Advisory rule attempt',
        severity: 'advisory',
      },
    });
    assert.equal(advisoryAttempt.isError, true);
    assert.equal(advisoryAttempt.structuredContent['code'], 'GOVERNANCE_RULE_WEAKENING_FORBIDDEN');

    const deprecateAttempt = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rules_lock',
      arguments: {
        id: 'new_sup',
        rule: 'Try superseding existing rule',
        supersedes: 'no_eval_in_src',
      },
    });
    nextElicitationApprove = false;
    assert.equal(deprecateAttempt.isError, true);
    assert.equal(deprecateAttempt.structuredContent['code'], 'GOVERNANCE_RULE_IMMUTABLE');

    //    2d. P0-A: `kytin_certify_patch`, `kytin_apply_certified_manifest`, and `kytin_guarded_shell`
    //        all reject autonomous mutations to every protected governance path!
    for (const govPath of [
      '.kytin/invariants.resin',
      '.kytin/checkpoints/cp1.json',
      '.kytin/receipts/0001.json',
      '.kytin/runtime/shared-beliefs.jsonl',
      '.agents/hooks.json',
      '.claude/settings.json',
      '.claude/settings.local.json',
      '.cursor/hooks.json',
      '.git/hooks/pre-push',
    ]) {
      const govCert = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
        name: 'kytin_certify_patch',
        arguments: {
          manifest: {
            version: 1,
            operations: [{ op: 'modify', path: govPath, content: 'hacked\n' }],
          },
        },
      });
      assert.equal(govCert.isError, true, `kytin_certify_patch must block ${govPath}`);
      assert.equal(govCert.structuredContent['code'], 'GOVERNANCE_PATH_LOCKED');

      const govApply = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
        name: 'kytin_apply_certified_manifest',
        arguments: {
          manifest: {
            version: 1,
            operations: [{ op: 'delete', path: govPath }],
          },
          manifestSha256: '0'.repeat(64),
          certificationHandle: 'kytin_ch_v1.fake.fake',
        },
      });
      assert.equal(govApply.isError, true, `kytin_apply_certified_manifest must block ${govPath}`);
      assert.equal(govApply.structuredContent['code'], 'GOVERNANCE_PATH_LOCKED');
    }

    const govShellTamper = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_guarded_shell',
      arguments: { command: 'rm -rf .kytin/invariants.resin' },
    });
    assert.equal(govShellTamper.isError, true);
    assert.equal(govShellTamper.structuredContent['governanceBlocked'], true);

    // 3. `kytin_certify_patch` rejects rule-violating patch (`certificationHandle === null`)
    const badCert = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_certify_patch',
      arguments: {
        manifest: {
          version: 1,
          operations: [{ op: 'modify', path: 'src/bank.ts', content: 'export const x = eval("1");\n' }],
        },
      },
    });
    assert.equal(badCert.isError, true);
    assert.equal(badCert.structuredContent['verdict'], 'UNSAT');
    assert.equal(badCert.structuredContent['certificationHandle'], null);
    assert.equal(badCert.structuredContent['streakCount'], 1);

    // Second consecutive MCP rule violation escalates to COURAGE_PIVOT (`streakCount: 2`, `pivotTriggered: true`)
    const badCert2 = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_certify_patch',
      arguments: {
        manifest: {
          version: 1,
          operations: [{ op: 'modify', path: 'src/bank.ts', content: 'export const y = eval("2");\n' }],
        },
      },
    });
    assert.equal(badCert2.isError, true);
    assert.equal(badCert2.structuredContent['streakCount'], 2);
    assert.equal(badCert2.structuredContent['pivotTriggered'], true);

    const bdiStatusPivot = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_bdi_status',
      arguments: {},
    });
    assert.equal(bdiStatusPivot.isError, undefined);
    assert.equal(bdiStatusPivot.structuredContent['pivotActive'], true);
    assert.equal(bdiStatusPivot.structuredContent['recommendedPolicy'], 'COURAGE_PIVOT');

    // 4. `kytin_certify_patch` approves valid patch and returns stateless Ed25519 `certificationHandle`
    const validManifest = {
      version: 1 as const,
      operations: [
        { op: 'modify' as const, path: 'src/bank.ts', content: 'export const minBalance = 10;\n' },
      ],
    };
    const goodCert = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_certify_patch',
      arguments: { manifest: validManifest },
    });
    assert.equal(goodCert.isError, undefined);
    assert.equal(goodCert.structuredContent['verdict'], 'SAT');
    const certHandle = String(goodCert.structuredContent['certificationHandle']);
    const manifestSha = String(goodCert.structuredContent['manifest_sha256']);
    assert.match(certHandle, /^kytin_ch_v1\./);

    // 5. Proving uncertified or tampered apply fails deterministically BEFORE mutating disk
    const uncertifiedApply = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_apply_certified_manifest',
      arguments: {
        manifest: validManifest,
        manifestSha256: manifestSha,
        certificationHandle: 'kytin_ch_v1.forged.forged',
      },
    });
    assert.equal(uncertifiedApply.isError, true);
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'bank.ts'), 'utf8'),
      'export const minBalance = 0;\n',
    );

    const tamperedApply = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_apply_certified_manifest',
      arguments: {
        manifest: {
          version: 1,
          operations: [{ op: 'modify', path: 'src/bank.ts', content: 'export const minBalance = 9999;\n' }],
        },
        manifestSha256: manifestSha,
        certificationHandle: certHandle,
      },
    });
    assert.equal(tamperedApply.isError, true);
    assert.equal(tamperedApply.structuredContent['code'], 'DIGEST_MISMATCH');
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'bank.ts'), 'utf8'),
      'export const minBalance = 0;\n',
    );

    // 6. Certified apply succeeds atomically + creates checkpoint + appends Ed25519 receipt
    const okApply = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_apply_certified_manifest',
      arguments: {
        manifest: validManifest,
        manifestSha256: manifestSha,
        certificationHandle: certHandle,
      },
    });
    assert.equal(okApply.isError, undefined);
    assert.equal(okApply.structuredContent['applied'], true);
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'bank.ts'), 'utf8'),
      'export const minBalance = 10;\n',
    );

    // 7. `kytin_verify_ledger` verifies Ed25519 signature & hash-chain
    const verifyRes = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_verify_ledger',
      arguments: {},
    });
    assert.equal(verifyRes.isError, undefined);
    assert.equal(verifyRes.structuredContent['valid'], true);
    assert.equal(verifyRes.structuredContent['verifiedCount'], 1);

    // 8. `kytin_rollback_checkpoint` restores file byte-for-byte
    const rbRes = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_rollback_checkpoint',
      arguments: {},
    });
    assert.equal(rbRes.isError, undefined);
    assert.equal(rbRes.structuredContent['rolledBack'], true);
    assert.equal(
      fs.readFileSync(path.join(workspaceRoot, 'src', 'bank.ts'), 'utf8'),
      'export const minBalance = 0;\n',
    );

    // 9. `kytin_guarded_shell`: rejects `hard_forbidden`, gates Tier-2 on elicitation decline vs accept
    const forbiddenShell = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_guarded_shell',
      arguments: { command: 'git status && rm -rf /' },
    });
    assert.equal(forbiddenShell.isError, true);
    assert.equal(forbiddenShell.structuredContent['tier'], 'hard_forbidden');

    // Tier-2 declined via elicitation -> refuses to execute
    nextElicitationApprove = false;
    const declinedTier2 = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_guarded_shell',
      arguments: { command: 'mkdir src/approved_dir' },
    });
    assert.equal(declinedTier2.isError, true);
    assert.equal(declinedTier2.structuredContent['denied'], true);
    assert.equal(fs.existsSync(path.join(workspaceRoot, 'src', 'approved_dir')), false);

    // Tier-2 accepted via elicitation -> executes cleanly
    nextElicitationApprove = true;
    const acceptedTier2 = await pair.client.sendRequest<McpToolCallResult>('tools/call', {
      name: 'kytin_guarded_shell',
      arguments: { command: 'mkdir src/approved_dir' },
    });
    assert.equal(acceptedTier2.isError, undefined);
    assert.equal(acceptedTier2.structuredContent['executed'], true);
    assert.equal(fs.existsSync(path.join(workspaceRoot, 'src', 'approved_dir')), true);

    // 10. Read all 5 MCP resources (`kytin://rules`, `kytin://ledger/status`, `kytin://hardware/vram`, `kytin://session/latest`, `kytin://workspace/bdi-status`)
    const resList = await pair.client.sendRequest<{ resources: Array<{ uri: string }> }>('resources/list');
    assert.equal(resList.resources.length, 5);
    assert.ok(resList.resources.some((r) => r.uri === 'kytin://workspace/bdi-status'));
    for (const r of resList.resources) {
      const readRes = await pair.client.sendRequest<{ contents: Array<{ text: string }> }>(
        'resources/read',
        { uri: r.uri },
      );
      assert.ok(JSON.parse(readRes.contents[0]!.text));
    }

    // 11. Stdio duplex stream + Loopback Streamable HTTP transport (`127.0.0.1` lock)
    await assert.rejects(
      () => mcpServer!.startLoopbackHttp(0, '0.0.0.0'),
      /bind strictly to 127\.0\.0\.1/,
    );
    const httpHandle = await mcpServer.startLoopbackHttp(0, '127.0.0.1');
    try {
      const httpResp = await fetch(httpHandle.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 77, method: 'ping' }),
      });
      assert.equal(httpResp.status, 200);
      const rpcBody = (await httpResp.json()) as { id: number; result: Record<string, unknown> };
      assert.equal(rpcBody.id, 77);
    } finally {
      await httpHandle.close();
    }

    // Stdio framing check
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    const stdioDone = mcpServer.startStdio(inStream, outStream);
    const clientEndpoint = attachStdioJsonRpcTransport({
      input: outStream,
      output: inStream,
      onRequest: async () => ({}),
    });
    const pingStdio = await clientEndpoint.sendRequest('ping');
    assert.deepEqual(pingStdio, {});
    inStream.end();
    await stdioDone;
  } finally {
    await mcpServer?.close();
    await mockEngine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test(
  'Live Sidecar kytin mcp (KYTIN_LIVE_SIDECAR=1): spawns `kytin mcp` stdio subprocess against live ../kytin-certifier 0.3.x',
  { skip: process.env['KYTIN_LIVE_SIDECAR'] !== '1' },
  async () => {
    const tmpDir = makeTempDir('kytin-mcp-live-');
    const cliBinPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      '..',
      'cli',
      'dist',
      'bin.js',
    );

    const workspaceRoot = path.join(tmpDir, 'ws');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceRoot, 'src'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceRoot, 'src', 'live.ts'), 'export const val = 1;\n', 'utf8');

    const child = spawn(
      process.execPath,
      [cliBinPath, 'mcp', '--transport', 'stdio', '--workspace', workspaceRoot],
      {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
          ...process.env,
          KYTIN_HOME: path.join(homeDir, '.kytin'),
          KYTIN_VAULT_MASTER_KEY: 'a'.repeat(64),
        },
      },
    );

    try {
      const client = attachStdioJsonRpcTransport({
        input: child.stdout,
        output: child.stdin,
        onRequest: async () => ({}),
      });

      const init = await client.sendRequest<{ protocolVersion: string }>('initialize', {
        protocolVersion: '2026-07-28',
        capabilities: {},
        clientInfo: { name: 'live-mcp-test', version: '0.1.0' },
      });
      assert.equal(init.protocolVersion, '2026-07-28');

      const manifest = {
        version: 1,
        operations: [{ op: 'modify', path: 'src/live.ts', content: 'export const val = 42;\n' }],
      };
      const certRes = await client.sendRequest<McpToolCallResult>('tools/call', {
        name: 'kytin_certify_patch',
        arguments: { manifest },
      });
      assert.equal(certRes.isError, undefined);
      assert.equal(certRes.structuredContent['verdict'], 'SAT');

      const applyRes = await client.sendRequest<McpToolCallResult>('tools/call', {
        name: 'kytin_apply_certified_manifest',
        arguments: {
          manifest,
          manifestSha256: certRes.structuredContent['manifest_sha256'],
          certificationHandle: certRes.structuredContent['certificationHandle'],
        },
      });
      assert.equal(applyRes.isError, undefined);
      assert.equal(applyRes.structuredContent['applied'], true);
      assert.equal(
        fs.readFileSync(path.join(workspaceRoot, 'src', 'live.ts'), 'utf8'),
        'export const val = 42;\n',
      );

      const sleepRes = await client.sendRequest<McpToolCallResult>('tools/call', {
        name: 'kytin_vram_sleep',
        arguments: {},
      });
      assert.equal(sleepRes.isError, undefined);
      assert.equal(sleepRes.structuredContent['wal_flushed'], true);

      client.close();
    } finally {
      child.stdin.end();
      await new Promise<void>((resolve) => {
        child.once('exit', () => resolve());
        setTimeout(() => {
          try {
            child.kill('SIGTERM');
          } catch {
            // Ignore
          }
          resolve();
        }, 5_000).unref();
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);
