#!/usr/bin/env node
/**
 * `kytin` Executable CLI Entrypoint (`bin.ts`).
 *
 * Fast-paths `kytin hook-eval` via dynamic import so `PreToolUse` agent hooks
 * bypass loading MCP, ACP, BDI, and cryptographic modules on the critical path.
 */

const rawArgs = process.argv.slice(2);

if (rawArgs[0] === 'hook-eval') {
  const { runHookEvalFastFromStdio } = await import('./commands/hookEvalFast.js');
  process.exitCode = await runHookEvalFastFromStdio(rawArgs.slice(1));
} else {
  const { runKytinCli } = await import('./index.js');
  process.exitCode = await runKytinCli(rawArgs);
}
