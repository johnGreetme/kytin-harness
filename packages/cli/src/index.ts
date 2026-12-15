/**
 * `@kytin/cli` Programmatic Entrypoint & Subcommand Router (`index.ts`).
 *
 * "Proof before disk."
 */

import path from 'node:path';
import { runAcpAgentCli } from '@kytin/acp-agent';
import { runMcpServerCli } from '@kytin/mcp-server';
import {
  runBdiCommand,
  runFixCommand,
} from './commands/bdiSteering.js';
import { runChatReplCommand } from './commands/chatRepl.js';
import { runCiGateCommand } from './commands/ciGate.js';
import { runDemoCommand, runHooksCommand } from './commands/demoAndHooks.js';
import { runEngineInstallCommand } from './commands/engineInstall.js';
import { runHookEvalFastFromStdio } from './commands/hookEvalFast.js';
import {
  runDoctorCommand,
  runRollbackCommand,
  runRulesCommand,
  runSleepCommand,
  runVerifyLedgerCommand,
  runWorktreeCommand,
} from './commands/governance.js';
import { runInitWizardCommand } from './commands/initWizard.js';
import { runRecommendExtensionCommand } from './commands/recommendExtension.js';
import {
  resolveCliServices,
  type CliServicesOverrides,
} from './context.js';
import {
  createAnsiPalette,
  KYTIN_CLI_VERSION,
  renderCliHelp,
} from './ui/format.js';
import {
  createProcessCliIo,
  getBooleanFlag,
  getStringFlag,
  parseCliArgv,
  type CliIo,
} from './ui/io.js';

export * from './commands/agentHooks.js';
export * from './commands/bdiSteering.js';
export * from './commands/chatRepl.js';
export * from './commands/ciGate.js';
export * from './commands/demoAndHooks.js';
export * from './commands/engineInstall.js';
export * from './commands/governance.js';
export * from './commands/hookEvalFast.js';
export * from './commands/initWizard.js';
export * from './commands/recommendExtension.js';
export * from './context.js';
export * from './ui/format.js';
export * from './ui/io.js';

export async function runKytinCli(
  argv: readonly string[],
  io?: CliIo,
  overrides: CliServicesOverrides = {},
): Promise<number> {
  const effectiveIo = io ?? createProcessCliIo();
  const parsed = parseCliArgv(argv);

  try {
    if (getBooleanFlag(parsed.flags, 'version')) {
      effectiveIo.stdout(`${KYTIN_CLI_VERSION}\n`);
      return 0;
    }

    const primary = (parsed.positionals[0] ?? '').toLowerCase();
    if (primary === 'hook-eval') {
      const hasExplicitPayload =
        parsed.flags.has('payload') || parsed.flags.has('input');
      const stdinLine =
        io && !hasExplicitPayload ? await effectiveIo.promptLine('') : undefined;
      return await runHookEvalFastFromStdio(argv.slice(1), {
        ...(stdinLine !== undefined ? { stdinText: stdinLine } : {}),
        writeStdout: (t) => effectiveIo.stdout(t),
        writeStderr: (t) => effectiveIo.stderr(t),
        cwd: effectiveIo.cwd,
      });
    }

    if (getBooleanFlag(parsed.flags, 'help') || primary === 'help') {
      effectiveIo.stdout(renderCliHelp(effectiveIo.colorEnabled));
      return 0;
    }

    const services = resolveCliServices(effectiveIo, overrides);
    if (getBooleanFlag(parsed.flags, 'air-gap')) {
      services.routingStore.updateConfig({ strictAirGapMode: true });
    }

    switch (primary) {
      case '':
      case 'chat':
        return await runChatReplCommand(parsed, services, overrides);

      case 'init':
      case 'setup':
        return await runInitWizardCommand(parsed, services, overrides);

      case 'bdi':
        return await runBdiCommand(parsed, services);

      case 'fix':
        return await runFixCommand(parsed, services, overrides);

      case 'rules':
        return await runRulesCommand(parsed, services, overrides);

      case 'worktree':
        return await runWorktreeCommand(parsed, services);

      case 'rollback':
        return await runRollbackCommand(parsed, services);

      case 'sleep':
        return await runSleepCommand(parsed, services, overrides);

      case 'doctor':
        return await runDoctorCommand(parsed, services);

      case 'verify-ledger':
        return await runVerifyLedgerCommand(parsed, services);

      case 'engine': {
        const sub = (parsed.positionals[1] ?? '').toLowerCase();
        if (sub === 'install') {
          return await runEngineInstallCommand(parsed, services);
        }
        effectiveIo.stderr('Usage: kytin engine install [--from-archive <path>]\n');
        return 1;
      }

      case 'demo':
        return await runDemoCommand(parsed, services);

      case 'hooks':
        return await runHooksCommand(parsed, services);

      case 'recommend-extension':
        return await runRecommendExtensionCommand(parsed, services);

      case 'ci-gate':
        return await runCiGateCommand(parsed, services, overrides);

      case 'mcp': {
        const workspaceRoot = path.resolve(
          getStringFlag(parsed.flags, 'workspace') ?? effectiveIo.cwd,
        );
        const rawTransport = (getStringFlag(parsed.flags, 'transport') ?? 'stdio').toLowerCase();
        if (rawTransport !== 'stdio' && rawTransport !== 'http') {
          effectiveIo.stderr('Invalid --transport flag. Expected stdio | http.\n');
          return 1;
        }
        const host = getStringFlag(parsed.flags, 'host') ?? '127.0.0.1';
        const rawPort = getStringFlag(parsed.flags, 'port');
        const port = rawPort ? Number.parseInt(rawPort, 10) : 8911;
        await runMcpServerCli({
          transport: rawTransport,
          host,
          port,
          defaultWorkspaceRoot: workspaceRoot,
          routingStore: services.routingStore,
          secretVault: services.secretVault,
          vramMonitor: services.vramMonitor,
          engineClient: overrides.engineClient,
          engineBaseUrl: overrides.engineBaseUrl,
          discoveryHooks: services.discoveryHooks,
          sidecarSupervisorOptions: overrides.sidecarSupervisorOptions,
          onHttpListening: (url) => {
            effectiveIo.stderr(`Kytin MCP Streamable HTTP listening on ${url}\n`);
          },
        });
        return 0;
      }

      case 'acp': {
        const workspaceRoot = path.resolve(
          getStringFlag(parsed.flags, 'workspace') ?? effectiveIo.cwd,
        );
        await runAcpAgentCli({
          defaultWorkspaceRoot: workspaceRoot,
          routingStore: services.routingStore,
          secretVault: services.secretVault,
          vramMonitor: services.vramMonitor,
          engineClient: overrides.engineClient,
          engineBaseUrl: overrides.engineBaseUrl,
          bdiRuntime: overrides.bdiRuntime,
          fetchImpl: effectiveIo.fetchImpl,
          discoveryHooks: services.discoveryHooks,
          sidecarSupervisorOptions: overrides.sidecarSupervisorOptions,
        });
        return 0;
      }

      default: {
        const c = createAnsiPalette(effectiveIo.colorEnabled);
        effectiveIo.stderr(
          `${c.red('✗')} Unknown command "${primary}". Run \`kytin --help\` for available commands.\n`,
        );
        return 1;
      }
    }
  } catch (err) {
    const c = createAnsiPalette(effectiveIo.colorEnabled);
    const msg = err instanceof Error ? err.message : String(err);
    effectiveIo.stderr(`${c.red('✗')} ${msg}\n`);
    return 1;
  } finally {
    if (!io) {
      effectiveIo.close?.();
    }
  }
}
