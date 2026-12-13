/**
 * `@kytin/mcp-server` Public Entrypoint (`index.ts`).
 */

export * from './certificationHandle.js';
export * from './jsonRpcTransport.js';
export * from './mcpServer.js';

import { KytinMcpServer, type KytinMcpServerOptions } from './mcpServer.js';

export interface RunMcpCliOptions extends KytinMcpServerOptions {
  readonly transport?: 'stdio' | 'http';
  readonly port?: number;
  readonly host?: string;
  readonly onHttpListening?: (url: string, port: number) => void;
  readonly signal?: AbortSignal;
}

export async function runMcpServerCli(options: RunMcpCliOptions = {}): Promise<void> {
  const server = new KytinMcpServer(options);
  const transport = options.transport ?? 'stdio';

  if (transport === 'http') {
    const handle = await server.startLoopbackHttp(
      options.port ?? 8911,
      options.host ?? '127.0.0.1',
    );
    options.onHttpListening?.(handle.url, handle.port);

    await new Promise<void>((resolve) => {
      const shutdown = (): void => {
        void handle
          .close()
          .then(() => server.close())
          .finally(resolve);
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
      options.signal?.addEventListener('abort', shutdown, { once: true });
    });
    return;
  }

  await server.startStdio();
}
