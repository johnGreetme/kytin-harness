#!/usr/bin/env node
/**
 * `kytin-acp` Standalone Executable Entrypoint (`bin.ts`).
 */

import { runAcpAgentCli } from './index.js';

let workspaceRoot: string | undefined;
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 1) {
  const tok = argv[i]!;
  if (tok === '--workspace' && argv[i + 1]) {
    workspaceRoot = argv[i + 1]!;
    i += 1;
  } else if (tok.startsWith('--workspace=')) {
    workspaceRoot = tok.split('=')[1]!;
  }
}

await runAcpAgentCli({ defaultWorkspaceRoot: workspaceRoot });
