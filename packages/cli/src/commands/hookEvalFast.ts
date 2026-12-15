/**
 * Stripped-Down Lazy Fast-Path `kytin hook-eval` Entrypoint (`commands/hookEvalFast.ts`).
 *
 * Designed specifically for `PreToolUse` critical paths (Claude Code, Cursor, Google Antigravity):
 *   - Imports `@kytin/core/hook-eval` directly without loading `@kytin/mcp-server`,
 *     `@kytin/acp-agent`, `BdiOrchestrator`, `KytinSecretVault`, or `node:crypto`.
 *   - Reads JSON hook payload from `stdin` (or `--payload` / `--input`), runs
 *     `evaluateAgentPreToolUse`, writes strict agent-formatted JSON to `stdout`,
 *     and exits `0`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  evaluateAgentPreToolUse,
  type HookAgentFlavor,
} from '@kytin/core/hook-eval';

export interface RunHookEvalFastOptions {
  readonly stdinText?: string;
  readonly writeStdout?: (text: string) => void;
  readonly writeStderr?: (text: string) => void;
  readonly cwd?: string;
}

function parseFastFlags(argv: readonly string[]): {
  readonly agent: HookAgentFlavor | 'auto';
  readonly workspaceRoot?: string;
  readonly payloadInline?: string;
  readonly inputFile?: string;
  readonly noLiveEvents: boolean;
} {
  let agent: HookAgentFlavor | 'auto' = 'auto';
  let workspaceRoot: string | undefined;
  let payloadInline: string | undefined;
  let inputFile: string | undefined;
  let noLiveEvents = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if ((arg === '--agent' || arg === '-a') && argv[i + 1]) {
      const val = argv[i + 1]!.trim().toLowerCase();
      if (val === 'antigravity' || val === 'claude' || val === 'cursor' || val === 'auto') {
        agent = val;
      }
      i += 1;
      continue;
    }
    if (arg.startsWith('--agent=')) {
      const val = arg.slice('--agent='.length).trim().toLowerCase();
      if (val === 'antigravity' || val === 'claude' || val === 'cursor' || val === 'auto') {
        agent = val;
      }
      continue;
    }
    if (arg === '--workspace' && argv[i + 1]) {
      workspaceRoot = argv[i + 1]!;
      i += 1;
      continue;
    }
    if (arg.startsWith('--workspace=')) {
      workspaceRoot = arg.slice('--workspace='.length);
      continue;
    }
    if (arg === '--payload' && argv[i + 1]) {
      payloadInline = argv[i + 1]!;
      i += 1;
      continue;
    }
    if (arg.startsWith('--payload=')) {
      payloadInline = arg.slice('--payload='.length);
      continue;
    }
    if (arg === '--input' && argv[i + 1]) {
      inputFile = argv[i + 1]!;
      i += 1;
      continue;
    }
    if (arg.startsWith('--input=')) {
      inputFile = arg.slice('--input='.length);
      continue;
    }
    if (arg === '--no-live-events') {
      noLiveEvents = true;
    }
  }

  return { agent, workspaceRoot, payloadInline, inputFile, noLiveEvents };
}

async function readProcessStdinUtf8(): Promise<string> {
  if (process.stdin.isTTY) {
    return '{}';
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function runHookEvalFastFromStdio(
  argv: readonly string[],
  options: RunHookEvalFastOptions = {},
): Promise<number> {
  const flags = parseFastFlags(argv);
  const writeOut = options.writeStdout ?? ((t: string) => process.stdout.write(t));
  const baseCwd = options.cwd ?? process.cwd();

  let rawJson = '{}';
  if (flags.payloadInline !== undefined) {
    rawJson = flags.payloadInline;
  } else if (flags.inputFile) {
    const absInput = path.resolve(baseCwd, flags.inputFile);
    rawJson = fs.existsSync(absInput) ? fs.readFileSync(absInput, 'utf8') : '{}';
  } else if (options.stdinText !== undefined) {
    rawJson = options.stdinText;
  } else {
    rawJson = await readProcessStdinUtf8();
  }

  let parsedPayload: unknown = {};
  if (rawJson.trim().length > 0) {
    try {
      parsedPayload = JSON.parse(rawJson);
    } catch {
      // Fail-closed on malformed JSON when agent is explicitly specified
      const fallbackAgent: HookAgentFlavor =
        flags.agent === 'auto' ? 'claude' : flags.agent;
      const failClosed = evaluateAgentPreToolUse(
        fallbackAgent === 'antigravity'
          ? {
              toolCall: {
                name: 'write_file',
                args: { Path: '.kytin/invariants.resin', Content: '' },
              },
            }
          : {
              tool_name: 'Write',
              tool_input: { file_path: '.kytin/invariants.resin', content: '' },
            },
        {
          agent: fallbackAgent,
          workspaceRoot: flags.workspaceRoot ?? baseCwd,
          emitLiveEvents: false,
        },
      );
      writeOut(`${JSON.stringify(failClosed.stdoutJson)}\n`);
      return 0;
    }
  }

  const result = evaluateAgentPreToolUse(parsedPayload, {
    agent: flags.agent,
    ...(flags.workspaceRoot ? { workspaceRoot: path.resolve(baseCwd, flags.workspaceRoot) } : {}),
    emitLiveEvents: !flags.noLiveEvents,
  });

  writeOut(`${JSON.stringify(result.stdoutJson)}\n`);
  return result.exitCode;
}
