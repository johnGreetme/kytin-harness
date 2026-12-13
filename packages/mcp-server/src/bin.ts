#!/usr/bin/env node
/**
 * `kytin-mcp` Standalone Executable Entrypoint (`bin.ts`).
 */

import { runMcpServerCli } from './index.js';

function parseArgs(argv: readonly string[]): {
  transport: 'stdio' | 'http';
  port: number;
  host: string;
  workspaceRoot?: string;
} {
  let transport: 'stdio' | 'http' = 'stdio';
  let port = 8911;
  let host = '127.0.0.1';
  let workspaceRoot: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i]!;
    if (tok === '--transport' && argv[i + 1]) {
      transport = argv[i + 1] === 'http' ? 'http' : 'stdio';
      i += 1;
    } else if (tok.startsWith('--transport=')) {
      transport = tok.split('=')[1] === 'http' ? 'http' : 'stdio';
    } else if (tok === '--port' && argv[i + 1]) {
      port = Number.parseInt(argv[i + 1]!, 10);
      i += 1;
    } else if (tok.startsWith('--port=')) {
      port = Number.parseInt(tok.split('=')[1]!, 10);
    } else if (tok === '--host' && argv[i + 1]) {
      host = argv[i + 1]!;
      i += 1;
    } else if (tok.startsWith('--host=')) {
      host = tok.split('=')[1]!;
    } else if (tok === '--workspace' && argv[i + 1]) {
      workspaceRoot = argv[i + 1]!;
      i += 1;
    } else if (tok.startsWith('--workspace=')) {
      workspaceRoot = tok.split('=')[1]!;
    }
  }

  return { transport, port, host, workspaceRoot };
}

const parsed = parseArgs(process.argv.slice(2));
await runMcpServerCli({
  transport: parsed.transport,
  port: parsed.port,
  host: parsed.host,
  defaultWorkspaceRoot: parsed.workspaceRoot,
  onHttpListening: (url) => {
    process.stderr.write(`Kytin MCP Streamable HTTP listening on ${url}\n`);
  },
});
