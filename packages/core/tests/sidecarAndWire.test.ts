import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  allocateEphemeralLoopbackPort,
  buildServeApiCliArgs,
  getSidecarDiagnostics,
  IncrementalSseParser,
  KYTIN_PLAIN_GLOSSARY,
  KytinEngineClient,
  KytinSidecarSupervisor,
  parseCertifierSseFrame,
  resolveSidecarBinary,
  sanitizeStrictWirePayload,
  WireSchemaValidationError,
} from '../src/index.js';

test('6-tier sidecar discovery resolves in strict precedence order across darwin, linux, and win32', () => {
  const existingPosix = new Set<string>([
    '/env/kytin-certifier',
    '/custom/kytin-certifier',
    '/app/Resources/kytin-certifier/kytin-certifier',
    '/app/Resources/kytin-certifier/bin/kytin-certifier',
    '/Users/alice/.kytin/runtime/kytin-certifier/kytin-certifier',
    '/Users/alice/.kytin/runtime/bin/kytin-certifier',
    '/usr/local/bin/kytin-certifier',
    '/repos/kytin-certifier/.venv/bin/kytin-certifier',
  ]);

  const basePosixHooks = {
    platform: 'darwin' as const,
    arch: 'arm64',
    homedir: '/Users/alice',
    resourcesPath: '/app/Resources',
    repoRoot: '/repos/kytin-harness',
    customSidecarPath: '/custom/kytin-certifier',
    env: {
      KYTIN_CERTIFIER_BIN: '/env/kytin-certifier',
      PATH: '/usr/bin:/usr/local/bin',
    },
    isExecutableFile: (p: string) => existingPosix.has(p),
  };

  // Tier 1: env
  const t1 = resolveSidecarBinary(basePosixHooks);
  assert.equal(t1.source, 'env');
  assert.equal(t1.resolvedPath, '/env/kytin-certifier');

  // Tier 2: custom
  existingPosix.delete('/env/kytin-certifier');
  const t2 = resolveSidecarBinary({
    ...basePosixHooks,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t2.source, 'custom');
  assert.equal(t2.resolvedPath, '/custom/kytin-certifier');

  // Tier 3: bundled (--standalone directory layout first, then legacy bin/ fallback)
  existingPosix.delete('/custom/kytin-certifier');
  const t3Standalone = resolveSidecarBinary({
    ...basePosixHooks,
    customSidecarPath: null,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t3Standalone.source, 'bundled');
  assert.equal(t3Standalone.resolvedPath, '/app/Resources/kytin-certifier/kytin-certifier');

  existingPosix.delete('/app/Resources/kytin-certifier/kytin-certifier');
  const t3 = resolveSidecarBinary({
    ...basePosixHooks,
    customSidecarPath: null,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t3.source, 'bundled');
  assert.equal(t3.resolvedPath, '/app/Resources/kytin-certifier/bin/kytin-certifier');

  // Tier 4: managed (--standalone directory layout first, then legacy bin/ fallback)
  existingPosix.delete('/app/Resources/kytin-certifier/bin/kytin-certifier');
  const t4Standalone = resolveSidecarBinary({
    ...basePosixHooks,
    platform: 'linux',
    arch: 'x64',
    resourcesPath: null,
    customSidecarPath: null,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t4Standalone.source, 'managed');
  assert.equal(
    t4Standalone.resolvedPath,
    '/Users/alice/.kytin/runtime/kytin-certifier/kytin-certifier',
  );

  existingPosix.delete('/Users/alice/.kytin/runtime/kytin-certifier/kytin-certifier');
  const t4 = resolveSidecarBinary({
    ...basePosixHooks,
    platform: 'linux',
    arch: 'x64',
    resourcesPath: null,
    customSidecarPath: null,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t4.source, 'managed');
  assert.equal(t4.resolvedPath, '/Users/alice/.kytin/runtime/bin/kytin-certifier');

  // Tier 5: system PATH
  existingPosix.delete('/Users/alice/.kytin/runtime/bin/kytin-certifier');
  const t5 = resolveSidecarBinary({
    ...basePosixHooks,
    resourcesPath: null,
    customSidecarPath: null,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t5.source, 'path');
  assert.equal(t5.resolvedPath, '/usr/local/bin/kytin-certifier');

  // Tier 6: dev_sibling
  existingPosix.delete('/usr/local/bin/kytin-certifier');
  const t6 = resolveSidecarBinary({
    ...basePosixHooks,
    resourcesPath: null,
    customSidecarPath: null,
    env: { PATH: '/usr/bin:/usr/local/bin' },
  });
  assert.equal(t6.source, 'dev_sibling');
  assert.equal(t6.resolvedPath, '/repos/kytin-certifier/.venv/bin/kytin-certifier');

  // Not found report via getSidecarDiagnostics
  existingPosix.delete('/repos/kytin-certifier/.venv/bin/kytin-certifier');
  const noneDiag = getSidecarDiagnostics({
    ...basePosixHooks,
    resourcesPath: null,
    customSidecarPath: null,
    env: { PATH: '/usr/bin' },
  });
  assert.equal(noneDiag.source, 'not_found');
  assert.equal(noneDiag.resolvedPath, null);
  assert.equal(noneDiag.status, 'stopped');
  assert.ok(noneDiag.checkedCandidates.length >= 6);
});

test('6-tier sidecar discovery handles win32 .exe, %LOCALAPPDATA%, semicolon PATH, and .venv\\Scripts', () => {
  const winFiles = new Set<string>([
    'C:\\Users\\alice\\AppData\\Local\\Kytin\\runtime\\bin\\kytin-certifier.exe',
    'C:\\Tools\\Kytin\\kytin-certifier.exe',
    'C:\\repos\\kytin-certifier\\.venv\\Scripts\\kytin-certifier.exe',
  ]);

  const winManaged = resolveSidecarBinary({
    platform: 'win32',
    arch: 'x64',
    homedir: 'C:\\Users\\alice',
    resourcesPath: null,
    repoRoot: 'C:\\repos\\kytin-harness',
    env: {
      LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local',
      Path: 'C:\\Windows\\System32;C:\\Tools\\Kytin',
    },
    isExecutableFile: (p) => winFiles.has(p),
  });
  assert.equal(winManaged.source, 'managed');
  assert.equal(
    winManaged.resolvedPath,
    'C:\\Users\\alice\\AppData\\Local\\Kytin\\runtime\\bin\\kytin-certifier.exe',
  );

  winFiles.delete('C:\\Users\\alice\\AppData\\Local\\Kytin\\runtime\\bin\\kytin-certifier.exe');
  const winPath = resolveSidecarBinary({
    platform: 'win32',
    arch: 'x64',
    homedir: 'C:\\Users\\alice',
    resourcesPath: null,
    repoRoot: 'C:\\repos\\kytin-harness',
    env: {
      LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local',
      Path: 'C:\\Windows\\System32;C:\\Tools\\Kytin',
    },
    isExecutableFile: (p) => winFiles.has(p),
  });
  assert.equal(winPath.source, 'path');
  assert.equal(winPath.resolvedPath, 'C:\\Tools\\Kytin\\kytin-certifier.exe');

  winFiles.delete('C:\\Tools\\Kytin\\kytin-certifier.exe');
  const winSibling = resolveSidecarBinary({
    platform: 'win32',
    arch: 'x64',
    homedir: 'C:\\Users\\alice',
    resourcesPath: null,
    repoRoot: 'C:\\repos\\kytin-harness',
    env: {
      LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local',
      Path: 'C:\\Windows\\System32',
    },
    isExecutableFile: (p) => winFiles.has(p),
  });
  assert.equal(winSibling.source, 'dev_sibling');
  assert.equal(
    winSibling.resolvedPath,
    'C:\\repos\\kytin-certifier\\.venv\\Scripts\\kytin-certifier.exe',
  );
});

test('Sidecar supervisor enforces strict loopback binding and builds serve-api CLI flags cleanly', async () => {
  assert.throws(
    () => new KytinSidecarSupervisor({ host: '0.0.0.0' }),
    /refuses non-loopback host/,
  );
  await assert.rejects(
    () => allocateEphemeralLoopbackPort('0.0.0.0'),
    /refuses non-loopback host/,
  );

  const ephemeralPort = await allocateEphemeralLoopbackPort('127.0.0.1');
  assert.ok(ephemeralPort > 0 && ephemeralPort <= 65535);

  const args = buildServeApiCliArgs(
    {
      llmBackend: 'llama_server',
      skipInitialSleep: true,
      dataRoot: '/tmp/kytin-data',
      host: '127.0.0.1',
    },
    9123,
  );
  assert.deepEqual(args, [
    '--llm-backend',
    'llama_server',
    '--skip-initial-sleep',
    'serve-api',
    '--host',
    '127.0.0.1',
    '--port',
    '9123',
    '--data-root',
    '/tmp/kytin-data',
  ]);
});

test('KytinEngineClient enforces v0.3.1 ConfigDict(extra="forbid") wire schemas and workspace_id hygiene', async () => {
  const client = new KytinEngineClient({ baseUrl: 'http://127.0.0.1:59999' });

  // Path traversal workspaceId rejected before network
  await assert.rejects(
    () => client.listInvariants('../escape'),
    /Invalid workspace_id/,
  );

  // Unknown camelCase keys in CertifyJobRequest rejected by WireSchemaValidationError
  await assert.rejects(
    async () => {
      await client.startCertifyJob('ws_valid', {
        claims: ['x >= 0'],
        sandboxCode: 'assert True',
      } as unknown as Parameters<typeof client.startCertifyJob>[1]);
    },
    (err: unknown) => {
      assert.ok(err instanceof WireSchemaValidationError);
      assert.equal(err.schemaName, 'CertifyJobRequest');
      assert.deepEqual(err.unexpectedFields, ['sandboxCode']);
      return true;
    },
  );

  // Unknown keys in EvaluatePolicyRequest rejected
  await assert.rejects(
    async () => {
      await client.evaluatePolicy('ws_valid', {
        desire_goal: 'test',
        extraField: 123,
      } as unknown as Parameters<typeof client.evaluatePolicy>[1]);
    },
    (err: unknown) => err instanceof WireSchemaValidationError,
  );

  // Unknown keys in SleepRequest rejected
  assert.throws(
    () =>
      sanitizeStrictWirePayload(
        'SleepRequest',
        { unload_local_vram: true, unloadLocalVram: true },
        new Set(['workspace_id', 'unload_local_vram', 'flush_wal']),
      ),
    WireSchemaValidationError,
  );
});

test('IncrementalSseParser reassembles chunked frames & KytinEngineClient streams mock certifyJob SSE', async () => {
  const parser = new IncrementalSseParser();
  const f1 = parser.feed('id: 1\r\nevent: fsm_transition\r\ndata: {"seq":1,');
  assert.equal(f1.length, 0);
  const f2 = parser.feed(
    '"job_id":"j1","workspace_id":"ws_test","event_type":"fsm_transition","fsm_state":"INTAKE_DAM","timestamp":"2026-01-01T00:00:00Z"}\r\n\r\n',
  );
  assert.equal(f2.length, 1);
  const parsedEvent = parseCertifierSseFrame(f2[0]!);
  assert.ok(parsedEvent);
  assert.equal(parsedEvent.seq, 1);
  assert.equal(parsedEvent.event_type, 'fsm_transition');

  // Spin up an in-process loopback mock server to test KytinEngineClient end-to-end offline
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          version: '0.3.3',
          diana_os_core_online: true,
          diana_os_core_status: 'online',
          bwrap_available: false,
          sandbox_backend: 'subprocess_rlimit',
          supported_backends: ['llama_server', 'vllm', 'gemini', 'claude', 'grok'],
          capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
        }),
      );
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/workspaces/ws_test/jobs/certify') {
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          job_id: 'job_mock_1',
          workspace_id: 'ws_test',
          root_cause_id: 'rc_mock_1',
          status: 'ready_for_approval',
          fsm_state: 'DREAM_REM',
          verdict: 'SAT',
          elimination_tension: 0.0,
          viability: {
            viability_v: 0.85,
            is_viable: true,
            bottleneck_margin: 'vram_headroom_margin',
            margins: { vram_headroom_margin: 0.85 },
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
            receipt_id: 'rcpt_mock_1',
            frame_id: 'frame_mock_1',
            root_cause_id: 'rc_mock_1',
            solver_verdict: 'SAT',
            empirical_verified: true,
            residual_tension: 0.0,
            issued_at: '2026-01-01T00:00:00Z',
          },
          event_count: 2,
        }),
      );
      return;
    }
    if (
      req.method === 'GET' &&
      req.url?.startsWith('/v1/workspaces/ws_test/jobs/job_mock_1/stream')
    ) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write(
        'id: 1\nevent: fsm_transition\ndata: {"seq":1,"job_id":"job_mock_1","workspace_id":"ws_test","event_type":"fsm_transition","fsm_state":"ACCEPT_VERIFY","timestamp":"2026-01-01T00:00:00Z"}\n\n',
      );
      res.write(
        'id: 2\nevent: receipt_ready\ndata: {"seq":2,"job_id":"job_mock_1","workspace_id":"ws_test","event_type":"receipt_ready","fsm_state":"DREAM_REM","verdict":"SAT","receipt_ready":true,"timestamp":"2026-01-01T00:00:01Z"}\n\n',
      );
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const client = new KytinEngineClient({ baseUrl: `http://127.0.0.1:${addr.port}` });
    const health = await client.health();
    assert.match(health.version, /^0\.3\./);
    assert.equal(client.hasCapability('policy_evaluate'), true);

    const events: string[] = [];
    const jobRes = await client.certifyJob(
      'ws_test',
      { claims: ['balance >= 0'], provider: 'deterministic' },
      { onEvent: (ev) => events.push(ev.event_type) },
    );
    assert.equal(jobRes.verdict, 'SAT');
    assert.deepEqual(events, ['fsm_transition', 'receipt_ready']);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // Plain-English Glossary sanity check
  assert.equal(KYTIN_PLAIN_GLOSSARY.certified_u.label, 'Locked Rules');
  assert.equal(KYTIN_PLAIN_GLOSSARY.viability.label, 'Safety Margin');
  assert.equal(KYTIN_PLAIN_GLOSSARY.tension.label, 'Checks Remaining');
  assert.equal(KYTIN_PLAIN_GLOSSARY.courage_pivot.label, 'Needs Clarification');
  assert.equal(KYTIN_PLAIN_GLOSSARY.gpu_sleep.label, 'GPU Sleep');
});
