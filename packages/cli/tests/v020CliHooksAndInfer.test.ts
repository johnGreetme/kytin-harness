import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createBufferedCliIo, runKytinCli } from '../src/index.js';

const cliPkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('kytin hooks install --agents all --scope local|project, kytin hook-eval fast stdio, kytin rules add, and kytin rules infer --write work end-to-end', async () => {
  const tmpDir = makeTempDir('kytin-v020-cli-');
  try {
    const workspaceDir = path.join(tmpDir, 'repo');
    const homeDir = path.join(tmpDir, 'home');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: workspaceDir, stdio: 'ignore' });

    const overrides = {
      configPath: path.join(homeDir, '.kytin', 'config.json'),
      vaultPath: path.join(homeDir, '.kytin', 'vault.enc.json'),
      masterKeyPath: path.join(homeDir, '.kytin', 'vault.key'),
    };

    // Seed existing user hooks in `.agents/hooks.json` and `.claude/settings.local.json` to prove non-destructive merge
    fs.mkdirSync(path.join(workspaceDir, '.agents'), { recursive: true });
    fs.writeFileSync(
      path.join(workspaceDir, '.agents', 'hooks.json'),
      JSON.stringify({ 'custom-team-linter': { enabled: true } }, null, 2),
      'utf8',
    );

    // 1. `kytin rules infer --write` + `kytin rules add @kytin/web-security`
    fs.writeFileSync(
      path.join(workspaceDir, 'CLAUDE.md'),
      '- Never use `eval` in TypeScript modules.\n- Do not import `moment`.\n',
      'utf8',
    );

    const inferPreviewIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['rules', 'infer'], inferPreviewIo, overrides), 0);
    assert.equal(
      fs.existsSync(path.join(workspaceDir, '.kytin', 'invariants.resin')),
      false,
      'Preview mode without --write must not touch disk',
    );
    assert.match(inferPreviewIo.getStdout(), /# Provenance: CLAUDE\.md:1/);

    const inferWriteIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(await runKytinCli(['rules', 'infer', '--write'], inferWriteIo, overrides), 0);
    const resinPath = path.join(workspaceDir, '.kytin', 'invariants.resin');
    assert.equal(fs.existsSync(resinPath), true);

    const addPackIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(
      await runKytinCli(['rules', 'add', '@kytin/web-security'], addPackIo, overrides),
      0,
    );
    assert.match(fs.readFileSync(resinPath, 'utf8'), /include "@kytin\/web-security"/);

    // 2. `kytin hooks install --agents all --scope local`
    const binJsPath = path.join(cliPkgRoot, 'dist', 'bin.js');
    const installIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(
      await runKytinCli(
        [
          'hooks',
          'install',
          '--agents',
          'all',
          '--scope',
          'local',
          '--cli-path',
          binJsPath,
          '--json',
        ],
        installIo,
        overrides,
      ),
      0,
    );

    const agyHooks = JSON.parse(
      fs.readFileSync(path.join(workspaceDir, '.agents', 'hooks.json'), 'utf8'),
    ) as Record<string, unknown>;
    assert.ok(agyHooks['custom-team-linter'], 'Existing user hook must be preserved');
    assert.ok(agyHooks['kytin-writegate'], 'kytin-writegate hook must be added');

    const cursorHooks = JSON.parse(
      fs.readFileSync(path.join(workspaceDir, '.cursor', 'hooks.json'), 'utf8'),
    ) as Record<string, unknown>;
    assert.equal(cursorHooks['failClosed'], true);

    assert.equal(
      fs.existsSync(path.join(workspaceDir, '.claude', 'settings.local.json')),
      true,
    );
    const gitExclude = fs.readFileSync(
      path.join(workspaceDir, '.git', 'info', 'exclude'),
      'utf8',
    );
    assert.match(gitExclude, /\.agents\/hooks\.json/);
    assert.match(gitExclude, /\.cursor\/hooks\.json/);

    // 3. Execute real `node dist/bin.js hook-eval --agent antigravity` over subprocess stdin/stdout
    const badPayload = JSON.stringify({
      cwd: workspaceDir,
      toolCall: {
        name: 'write_file',
        args: {
          Path: 'src/hack.ts',
          Content: 'export const x = eval("2 + 2");\n',
        },
      },
    });
    const hookStdout = execFileSync(
      process.execPath,
      [binJsPath, 'hook-eval', '--agent', 'antigravity'],
      {
        cwd: workspaceDir,
        input: badPayload,
        encoding: 'utf8',
      },
    );
    const parsedDecision = JSON.parse(hookStdout.trim()) as {
      decision: string;
      reason?: string;
    };
    assert.equal(parsedDecision.decision, 'deny');
    assert.match(parsedDecision.reason ?? '', /forbid_dynamic_eval/);

    // 4. `kytin hooks uninstall --agents all` removes Kytin hooks while keeping user hooks
    const uninstallIo = createBufferedCliIo({ cwd: workspaceDir, homedir: homeDir });
    assert.equal(
      await runKytinCli(['hooks', 'uninstall', '--agents', 'all'], uninstallIo, overrides),
      0,
    );
    const agyAfter = JSON.parse(
      fs.readFileSync(path.join(workspaceDir, '.agents', 'hooks.json'), 'utf8'),
    ) as Record<string, unknown>;
    assert.ok(agyAfter['custom-team-linter']);
    assert.equal(agyAfter['kytin-writegate'], undefined);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
