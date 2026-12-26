import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  computeManifestSha256,
  InMemoryMasterKeyStore,
  resolveSidecarBinary,
  type CertifierStreamEvent,
  type EvaluatePolicyResponse,
  type IKytinBdiRuntime,
  type ProposerStepOutput,
} from '@kytin/core';
import {
  computeBufferSha256Hex,
  createBufferedCliIo,
  createSingleFileTarGzBuffer,
  KYTIN_HOOK_START_MARKER,
  resolveEngineTargetPlatform,
  runKytinCli,
  type CliHttpResponse,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('kytin chat REPL supports slash commands, Tier-2 Shell Approval, COURAGE_PIVOT, and Per-Hunk Diff Review', async () => {
  const tmpDir = makeTempDir('kytin-cli-repl-');
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'src', 'calc.ts'), 'export const add = (a: number, b: number) => a + b;\n', 'utf8');

    const newCalcContent =
      'export const add = (a: number, b: number): number => {\n  return a + b;\n};\n';

    let desirePhase: 'tier2_then_patch' | 'pivot' = 'tier2_then_patch';
    let stepIndex = 0;
    let sleepInvocations = 0;

    const mockRuntime: IKytinBdiRuntime = {
      health: async () => ({
        status: 'ok',
        version: '0.3.3',
        diana_os_core_online: true,
        diana_os_core_status: 'online',
        bwrap_available: false,
        sandbox_backend: 'subprocess_rlimit',
        supported_backends: ['llama_server'],
        capabilities: ['policy_evaluate', 'explicit_sleep', 'job_cancel'],
      }),
      listInvariants: async (wsId) => ({
        workspace_id: wsId,
        count: 0,
        invariants: [],
      }),
      lockInvariant: async (wsId, req) => ({
        workspace_id: wsId,
        verified: true,
        committed: true,
        preview: {
          statement: req.rule ?? 'rule',
          declarations: [],
          tracked_premises: [],
          target_state: 'true',
          formal_repr: 'true',
          resin_dsl: {},
          solver_verdict: 'SAT',
          unsat_core: [],
          core_hash: null,
        },
        invariant: {
          invariant_id: req.invariant_id ?? 'inv_1',
          root_cause_id: 'rc_1',
          statement: req.rule ?? 'rule',
          formal_repr: 'true',
          falsifiable: true,
          superseded_by: null,
          created_at: '2026-01-01T00:00:00Z',
        },
        receipt: null,
      }),
      evaluatePolicy: async (wsId, req): Promise<EvaluatePolicyResponse> => {
        if (desirePhase === 'pivot') {
          return {
            workspace_id: wsId,
            evaluated_at: '2026-01-01T00:00:00Z',
            recommended_policy: 'COURAGE_PIVOT',
            cbf_admissible: true,
            viability: {
              v_score: 0.5,
              admissible: true,
              cbf_forward_invariant: true,
              margins: { why_budget_margin: 0.5 },
              vram_ratio: 0.1,
            },
            policy_ranking: [
              { action: 'COURAGE_PIVOT', g_score: -2.0, probability: 0.95, cbf_admissible: true },
            ],
            courage_pivot_triggered: true,
            trigger_reason: 'Clarify overflow rounding mode',
          };
        }

        const action = (req.observation_count ?? 0) < 2 ? 'EPISTEMIC_PROBE' : 'SYMBOLIC_REVISE';
        return {
          workspace_id: wsId,
          evaluated_at: '2026-01-01T00:00:00Z',
          recommended_policy: action,
          cbf_admissible: true,
          viability: {
            v_score: 0.9,
            admissible: true,
            cbf_forward_invariant: true,
            margins: { vram_headroom_margin: 0.9 },
            vram_ratio: 0.1,
          },
          policy_ranking: [
            { action, g_score: -1.2, probability: 0.9, cbf_admissible: true },
          ],
          courage_pivot_triggered: false,
          trigger_reason: null,
        };
      },
      proposeAgentStep: async (req): Promise<ProposerStepOutput> => {
        stepIndex += 1;
        if (req.activePolicy === 'EPISTEMIC_PROBE') {
          if (stepIndex === 1) {
            return {
              hypothesis: { claim: 'Create test dir', rationale: 'Trigger Tier-2 prompt' },
              toolCall: { name: 'run_terminal', args: { command: 'mkdir src/tests' } },
            };
          }
          return {
            hypothesis: { claim: 'Read calc.ts', rationale: 'Inspect add()' },
            toolCall: { name: 'read_file', args: { path: 'src/calc.ts' } },
          };
        }
        return {
          hypothesis: { claim: 'Add return type annotation', rationale: 'Explicit return type' },
          toolCall: {
            name: 'draft_patch',
            args: {
              claims: ['add returns number'],
              operations: [{ op: 'modify', path: 'src/calc.ts', content: newCalcContent }],
            },
          },
        };
      },
      startCertifyJob: async (wsId) => {
        const sha = await computeManifestSha256({
          version: 1,
          operations: [{ op: 'modify', path: 'src/calc.ts', content: newCalcContent }],
        });
        return {
          job_id: 'job_repl_1',
          workspace_id: wsId,
          root_cause_id: 'rc_repl',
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
            receipt_id: `rcpt_repl_${sha.slice(0, 8)}`,
            frame_id: 'frame_repl',
            root_cause_id: 'rc_repl',
            solver_verdict: 'SAT',
            empirical_verified: true,
            residual_tension: 0.0,
            issued_at: '2026-01-01T00:00:00Z',
          },
          event_count: 1,
        };
      },
      streamJobEvents: async function* (wsId, jobId): AsyncIterable<CertifierStreamEvent> {
        yield {
          seq: 1,
          job_id: jobId,
          workspace_id: wsId,
          event_type: 'receipt_ready',
          fsm_state: 'DREAM_REM',
          verdict: 'SAT',
          receipt_ready: true,
          timestamp: '2026-01-01T00:00:00Z',
        };
      },
      submitProbeAnswer: async () => {
        throw new Error('Unexpected submitProbeAnswer');
      },
      approveJob: async (wsId, jobId) => ({
        job_id: jobId,
        workspace_id: wsId,
        status: 'approved',
        developer_id: 'cli_user',
        approved_at: '2026-01-01T00:00:00Z',
        receipt: {
          receipt_id: 'rcpt_repl_approved',
          frame_id: 'frame_repl',
          root_cause_id: 'rc_repl',
          solver_verdict: 'SAT',
          empirical_verified: true,
          residual_tension: 0.0,
          issued_at: '2026-01-01T00:00:00Z',
        },
        receipt_sha256: 'e'.repeat(64),
        committed_invariant: null,
        pr_badge_markdown: '![Kytin](https://kytinltd.com)',
      }),
      enterSleep: async (req) => {
        sleepInvocations += 1;
        return {
          state: 'CERTIFY_SLEEP',
          scope: 'workspace',
          workspace_id: req?.workspace_id ?? null,
          wal_flushed: true,
          vram_unloaded: true,
          active_jobs_remaining: 0,
          vram_ratio: 0.0,
        };
      },
      streamChatTurn: async (req) => ({
        markdown: req.mode === 'plan' ? '### Plan\nAnnotate add()' : 'add() sums two numbers.',
        planDraft:
          req.mode === 'plan'
            ? { title: 'Annotate add() return type', affectedPaths: ['src/calc.ts'] }
            : null,
      }),
      executeGuardedCommand: async (req) => ({
        exitCode: 0,
        stdout: 'created\n',
        stderr: '',
        durationMs: 2,
        truncated: false,
        command: req.command,
      }),
    };

    const replIo = createBufferedCliIo({
      cwd: workspaceDir,
      homedir: homeDir,
      inputs: [
        '/lock Functions in src/ must preserve numeric purity',
        '/rules',
        '/ask How does add() work?',
        '/plan Add explicit return type to add()',
        '/certify',
        'a', // Approve Tier-2 `mkdir src/tests`
        'a', // Approve & Apply Per-Hunk Colored Diff Review
        '/status',
        '/rollback',
        '/sleep',
        '/exit',
      ],
    });

    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.master.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
      bdiRuntime: mockRuntime,
    };

    const code = await runKytinCli(['chat', '--workspace', workspaceDir], replIo, overrides);
    assert.equal(code, 0);
    const out = replIo.getStdout();
    assert.match(out, /Locked rule/);
    assert.match(out, /Tier-2 Terminal Approval Required/);
    assert.match(out, /Proposed Verified Patch Diff/);
    assert.match(out, /Applied verified change/);
    assert.match(out, /Rolled back checkpoint/);
    assert.ok(sleepInvocations >= 1);

    // After `/rollback`, src/calc.ts is restored to original content
    assert.equal(
      fs.readFileSync(path.join(workspaceDir, 'src', 'calc.ts'), 'utf8'),
      'export const add = (a: number, b: number) => a + b;\n',
    );

    // Now test COURAGE_PIVOT interactive prompt (`[d]` Defer)
    desirePhase = 'pivot';
    const pivotIo = createBufferedCliIo({
      cwd: workspaceDir,
      homedir: homeDir,
      inputs: [
        '/certify Handle integer overflow rounding',
        'd', // Defer COURAGE_PIVOT
        '/exit',
      ],
    });
    const pivotCode = await runKytinCli(['chat', '--workspace', workspaceDir], pivotIo, overrides);
    assert.equal(pivotCode, 0);
    assert.match(pivotIo.getStdout(), /Needs Clarification \(COURAGE_PIVOT\)/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('kytin demo & kytin hooks install|uninstall work deterministically with zero network', async () => {
  const tmpDir = makeTempDir('kytin-cli-demo-hooks-');
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workspaceDir, stdio: 'ignore' });

    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.master.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    };

    // 1. `kytin demo --json` proves overdraft blocked before disk + certified apply + Ed25519 receipt valid
    const demoIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    const demoCode = await runKytinCli(['demo', '--json'], demoIo, overrides);
    assert.equal(demoCode, 0);
    const demoRes = JSON.parse(demoIo.getStdout()) as {
      ok: boolean;
      blockedBeforeDisk: boolean;
      diskUntouchedOnViolation: boolean;
      ed25519Verified: boolean;
    };
    assert.equal(demoRes.ok, true);
    assert.equal(demoRes.blockedBeforeDisk, true);
    assert.equal(demoRes.diskUntouchedOnViolation, true);
    assert.equal(demoRes.ed25519Verified, true);

    // 2. `kytin hooks install` preserves existing pre-push hook lines & `uninstall` removes cleanly
    const prePushPath = path.join(workspaceDir, '.git', 'hooks', 'pre-push');
    fs.mkdirSync(path.dirname(prePushPath), { recursive: true });
    fs.writeFileSync(prePushPath, '#!/usr/bin/env sh\necho "team-custom-check"\n', 'utf8');

    const hookInstallIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['hooks', 'install'], hookInstallIo, overrides), 0);
    const installedHook = fs.readFileSync(prePushPath, 'utf8');
    assert.ok(installedHook.includes('echo "team-custom-check"'));
    assert.ok(installedHook.includes(KYTIN_HOOK_START_MARKER));
    assert.ok(installedHook.includes('kytin ci-gate'));

    const hookUninstallIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['hooks', 'uninstall'], hookUninstallIo, overrides), 0);
    const afterUninstall = fs.readFileSync(prePushPath, 'utf8');
    assert.ok(afterUninstall.includes('echo "team-custom-check"'));
    assert.equal(afterUninstall.includes(KYTIN_HOOK_START_MARKER), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('kytin engine install verifies SHA-256 checksums, aborts on mismatch, and enforces Strict Air-Gap offline archive import', async () => {
  const tmpDir = makeTempDir('kytin-cli-engine-install-');
  try {
    const homeDir = path.join(tmpDir, 'home');
    const installDir = path.join(tmpDir, 'runtime-bin');
    fs.mkdirSync(homeDir, { recursive: true });

    const fakeBinaryContent = Buffer.from('#!/usr/bin/env sh\necho "kytin-certifier 0.3.2"\n', 'utf8');
    const target = resolveEngineTargetPlatform('darwin', 'arm64');
    const archiveBuf = createSingleFileTarGzBuffer(
      `kytin-certifier/${target.binaryName}`,
      fakeBinaryContent,
    );
    const validSha = computeBufferSha256Hex(archiveBuf);

    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.master.key'),
      masterKeyStore: new InMemoryMasterKeyStore(),
    };

    // 1. Online install with matching SHA-256 succeeds
    const okFetchIo = createBufferedCliIo({
      cwd: tmpDir,
      homedir: homeDir,
      platform: 'darwin',
      arch: 'arm64',
      fetchImpl: async (url): Promise<CliHttpResponse> => {
        if (url.endsWith('/SHA256SUMS')) {
          return {
            ok: true,
            status: 200,
            text: async () => `${validSha}  ${target.archiveFileName}\n`,
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () => '',
          arrayBuffer: async () => new Uint8Array(archiveBuf).buffer,
        };
      },
    });

    const okCode = await runKytinCli(
      ['engine', 'install', '--install-dir', installDir, '--json'],
      okFetchIo,
      overrides,
    );
    assert.equal(okCode, 0);
    const installedPath = path.join(installDir, target.binaryName);
    assert.equal(fs.existsSync(installedPath), true);
    assert.equal(fs.readFileSync(installedPath, 'utf8'), fakeBinaryContent.toString('utf8'));

    // 2. Online install with tampered/mismatched SHA-256 fails deterministically (exit 1)
    const badInstallDir = path.join(tmpDir, 'bad-bin');
    const badFetchIo = createBufferedCliIo({
      cwd: tmpDir,
      homedir: homeDir,
      platform: 'darwin',
      arch: 'arm64',
      fetchImpl: async (url): Promise<CliHttpResponse> => {
        if (url.endsWith('/SHA256SUMS')) {
          return {
            ok: true,
            status: 200,
            text: async () => `${'f'.repeat(64)}  ${target.archiveFileName}\n`,
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () => '',
          arrayBuffer: async () => new Uint8Array(archiveBuf).buffer,
        };
      },
    });

    const badCode = await runKytinCli(
      ['engine', 'install', '--install-dir', badInstallDir],
      badFetchIo,
      overrides,
    );
    assert.equal(badCode, 1);
    assert.match(badFetchIo.getStderr(), /SHA-256 checksum mismatch/);
    assert.equal(fs.existsSync(path.join(badInstallDir, target.binaryName)), false);

    // 3. Strict Air-Gap Mode blocks network download (zero fetch calls!), then succeeds with `--from-archive`
    let airGapFetchCount = 0;
    const airGapBlockedIo = createBufferedCliIo({
      cwd: tmpDir,
      homedir: homeDir,
      platform: 'darwin',
      arch: 'arm64',
      fetchImpl: async () => {
        airGapFetchCount += 1;
        throw new Error('Should not be called in Air-Gap Mode');
      },
    });
    const blockedCode = await runKytinCli(
      ['engine', 'install', '--air-gap', '--install-dir', badInstallDir, '--json'],
      airGapBlockedIo,
      overrides,
    );
    assert.equal(blockedCode, 1);
    assert.equal(airGapFetchCount, 0);
    assert.equal(
      (JSON.parse(airGapBlockedIo.getStdout()) as { code: string }).code,
      'AIR_GAP_EGRESS_BLOCKED',
    );

    // Write local tarball + .sha256 sidecar file and import offline under Strict Air-Gap Mode!
    const localArchivePath = path.join(tmpDir, target.archiveFileName);
    fs.writeFileSync(localArchivePath, archiveBuf);
    fs.writeFileSync(`${localArchivePath}.sha256`, `${validSha}  ${target.archiveFileName}\n`, 'utf8');

    const offlineInstallDir = path.join(tmpDir, 'airgap-offline-bin');
    const airGapOfflineIo = createBufferedCliIo({
      cwd: tmpDir,
      homedir: homeDir,
      platform: 'darwin',
      arch: 'arm64',
    });
    const offlineCode = await runKytinCli(
      [
        'engine',
        'install',
        '--air-gap',
        '--from-archive',
        localArchivePath,
        '--install-dir',
        offlineInstallDir,
        '--json',
      ],
      airGapOfflineIo,
      overrides,
    );
    assert.equal(offlineCode, 0);
    assert.equal(
      fs.readFileSync(path.join(offlineInstallDir, target.binaryName), 'utf8'),
      fakeBinaryContent.toString('utf8'),
    );

    // 4. Multi-file Nuitka `--standalone` directory tarball installs into `~/.kytin/runtime/kytin-certifier/`
    //    preserving sibling `.dylib` libraries + relative symlinks and resolving via Tier 4 discovery
    const standaloneSrcRoot = path.join(tmpDir, 'standalone-src', 'kytin-certifier');
    fs.mkdirSync(path.join(standaloneSrcRoot, 'z3', 'lib'), { recursive: true });
    fs.writeFileSync(
      path.join(standaloneSrcRoot, target.binaryName),
      '#!/usr/bin/env sh\necho "kytin-certifier 0.3.3 standalone"\n',
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(standaloneSrcRoot, 'z3', 'lib', 'libz3.4.13.dylib'),
      'fake-z3-dylib-bytes',
      { mode: 0o755 },
    );
    fs.symlinkSync('libz3.4.13.dylib', path.join(standaloneSrcRoot, 'z3', 'lib', 'libz3.dylib'));

    const standaloneTarGz = path.join(tmpDir, 'standalone-bundle.tar.gz');
    execFileSync('tar', ['-czf', standaloneTarGz, '-C', path.join(tmpDir, 'standalone-src'), 'kytin-certifier'], {
      stdio: 'ignore',
    });
    const standaloneSha = computeBufferSha256Hex(fs.readFileSync(standaloneTarGz));
    fs.writeFileSync(
      `${standaloneTarGz}.sha256`,
      `${standaloneSha}  ${path.basename(standaloneTarGz)}\n`,
      'utf8',
    );

    const standaloneHome = path.join(tmpDir, 'standalone-home');
    fs.mkdirSync(standaloneHome, { recursive: true });
    const standaloneIo = createBufferedCliIo({
      cwd: tmpDir,
      homedir: standaloneHome,
      platform: 'darwin',
      arch: 'arm64',
      env: { KYTIN_HOME: path.join(standaloneHome, '.kytin') },
    });
    const standaloneExit = await runKytinCli(
      ['engine', 'install', '--air-gap', '--from-archive', standaloneTarGz, '--json'],
      standaloneIo,
      overrides,
    );
    assert.equal(standaloneExit, 0);
    const expectedStandaloneExe = path.join(
      standaloneHome,
      '.kytin',
      'runtime',
      'kytin-certifier',
      target.binaryName,
    );
    assert.equal(fs.existsSync(expectedStandaloneExe), true);
    assert.equal(
      fs.existsSync(path.join(standaloneHome, '.kytin', 'runtime', 'kytin-certifier', 'z3', 'lib', 'libz3.4.13.dylib')),
      true,
    );
    assert.equal(
      fs.lstatSync(path.join(standaloneHome, '.kytin', 'runtime', 'kytin-certifier', 'z3', 'lib', 'libz3.dylib')).isSymbolicLink(),
      true,
    );

    const resolvedStandalone = resolveSidecarBinary({
      platform: 'darwin',
      arch: 'arm64',
      homedir: standaloneHome,
      env: { KYTIN_HOME: path.join(standaloneHome, '.kytin') },
    });
    assert.ok(resolvedStandalone);
    assert.equal(resolvedStandalone.source, 'managed');
    assert.equal(resolvedStandalone.resolvedPath, expectedStandaloneExe);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
