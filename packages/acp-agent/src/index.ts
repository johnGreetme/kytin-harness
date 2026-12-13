/**
 * `@kytin/acp-agent` Public Entrypoint (`index.ts`).
 */

export * from './acpAgent.js';
export * from './acpJsonRpc.js';

import { KytinAcpAgent, type KytinAcpAgentOptions } from './acpAgent.js';

export async function runAcpAgentCli(options: KytinAcpAgentOptions = {}): Promise<void> {
  const agent = new KytinAcpAgent(options);
  await agent.startStdio();
}
