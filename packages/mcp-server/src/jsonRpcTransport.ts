/**
 * Zero-Bloat Bidirectional JSON-RPC 2.0 Transports for MCP (`jsonRpcTransport.ts`):
 *   1. `JsonRpcEndpoint` (bidirectional request/response/notification multiplexing)
 *   2. `createInMemoryJsonRpcPair` (deterministic E2E testing including server->client elicitation)
 *   3. `attachStdioJsonRpcTransport` (newline-delimited JSON-RPC + Content-Length input support)
 *   4. `startLoopbackHttpMcpServer` (Streamable HTTP bound STRICTLY to `127.0.0.1` loopback)
 */

import http from 'node:http';
import type { Readable, Writable } from 'node:stream';

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  readonly jsonrpc: '2.0';
  readonly id: string | number;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface JsonRpcNotification {
  readonly jsonrpc: '2.0';
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface JsonRpcSuccessResponse {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly result: unknown;
}

export interface JsonRpcErrorObject {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface JsonRpcErrorResponse {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;
export type JsonRpcMessage = JsonRpcRequest | JsonRpcNotification | JsonRpcResponse;

export const JSON_RPC_PARSE_ERROR = -32700;
export const JSON_RPC_INVALID_REQUEST = -32600;
export const JSON_RPC_METHOD_NOT_FOUND = -32601;
export const JSON_RPC_INVALID_PARAMS = -32602;
export const JSON_RPC_INTERNAL_ERROR = -32603;

export class JsonRpcError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  public constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = 'JsonRpcError';
    this.code = code;
    this.data = data;
  }
}

export type JsonRpcRequestHandler = (
  method: string,
  params: Record<string, unknown>,
  peer: JsonRpcPeer,
) => Promise<unknown>;

export type JsonRpcNotificationHandler = (
  method: string,
  params: Record<string, unknown>,
  peer: JsonRpcPeer,
) => Promise<void> | void;

export interface JsonRpcPeer {
  sendRequest<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<T>;
  sendNotification(method: string, params?: Record<string, unknown>): void;
  close(): void;
}

export interface JsonRpcWireSink {
  send(message: JsonRpcMessage): void;
  close?(): void;
}

export class JsonRpcEndpoint implements JsonRpcPeer {
  private readonly _sink: JsonRpcWireSink;
  private readonly _onRequest: JsonRpcRequestHandler;
  private readonly _onNotification?: JsonRpcNotificationHandler;
  private _nextOutboundId = 1;
  private _closed = false;
  private readonly _pendingRequests = new Map<
    string | number,
    {
      resolve: (val: unknown) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();

  public constructor(options: {
    readonly sink: JsonRpcWireSink;
    readonly onRequest: JsonRpcRequestHandler;
    readonly onNotification?: JsonRpcNotificationHandler;
  }) {
    this._sink = options.sink;
    this._onRequest = options.onRequest;
    this._onNotification = options.onNotification;
  }

  public sendNotification(method: string, params?: Record<string, unknown>): void {
    if (this._closed) {
      return;
    }
    this._sink.send({
      jsonrpc: '2.0',
      method,
      ...(params !== undefined ? { params } : {}),
    });
  }

  public sendRequest<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs = 30_000,
  ): Promise<T> {
    if (this._closed) {
      return Promise.reject(new Error(`JSON-RPC transport closed before sending "${method}".`));
    }
    const id = `srv-${this._nextOutboundId++}`;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingRequests.delete(id);
        reject(new Error(`JSON-RPC request "${method}" (id=${id}) timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timer.unref();

      this._pendingRequests.set(id, {
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });

      this._sink.send({
        jsonrpc: '2.0',
        id,
        method,
        ...(params !== undefined ? { params } : {}),
      });
    });
  }

  public async receiveRawObject(raw: unknown): Promise<JsonRpcResponse | null> {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      const errResp: JsonRpcErrorResponse = {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: JSON_RPC_INVALID_REQUEST,
          message: 'Invalid JSON-RPC 2.0 message object.',
        },
      };
      this._sink.send(errResp);
      return errResp;
    }

    const msg = raw as Record<string, unknown>;
    if (msg['jsonrpc'] !== '2.0') {
      const id =
        typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
      const errResp: JsonRpcErrorResponse = {
        jsonrpc: '2.0',
        id,
        error: {
          code: JSON_RPC_INVALID_REQUEST,
          message: 'Expected jsonrpc: "2.0".',
        },
      };
      this._sink.send(errResp);
      return errResp;
    }

    // Response to an outbound request (e.g. server -> client `elicitation/create`)
    if (('result' in msg || 'error' in msg) && !('method' in msg)) {
      const id = msg['id'];
      if (typeof id === 'string' || typeof id === 'number') {
        const pending = this._pendingRequests.get(id);
        if (pending) {
          this._pendingRequests.delete(id);
          clearTimeout(pending.timer);
          if ('error' in msg && msg['error'] && typeof msg['error'] === 'object') {
            const errObj = msg['error'] as { code?: number; message?: string; data?: unknown };
            pending.reject(
              new JsonRpcError(
                typeof errObj.code === 'number' ? errObj.code : JSON_RPC_INTERNAL_ERROR,
                typeof errObj.message === 'string' ? errObj.message : 'Remote JSON-RPC error',
                errObj.data,
              ),
            );
          } else {
            pending.resolve(msg['result']);
          }
        }
      }
      return null;
    }

    const method = msg['method'];
    if (typeof method !== 'string' || !method.trim()) {
      const id =
        typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
      const errResp: JsonRpcErrorResponse = {
        jsonrpc: '2.0',
        id,
        error: {
          code: JSON_RPC_INVALID_REQUEST,
          message: 'Missing JSON-RPC method string.',
        },
      };
      this._sink.send(errResp);
      return errResp;
    }

    const params =
      msg['params'] && typeof msg['params'] === 'object' && !Array.isArray(msg['params'])
        ? (msg['params'] as Record<string, unknown>)
        : {};

    // Notification (no `id`)
    if (!('id' in msg) || msg['id'] === undefined) {
      await this._onNotification?.(method, params, this);
      return null;
    }

    const id: JsonRpcId =
      typeof msg['id'] === 'string' || typeof msg['id'] === 'number' || msg['id'] === null
        ? (msg['id'] as JsonRpcId)
        : null;

    try {
      const result = await this._onRequest(method, params, this);
      const okResp: JsonRpcSuccessResponse = {
        jsonrpc: '2.0',
        id,
        result: result === undefined ? {} : result,
      };
      this._sink.send(okResp);
      return okResp;
    } catch (err) {
      const errResp: JsonRpcErrorResponse = {
        jsonrpc: '2.0',
        id,
        error:
          err instanceof JsonRpcError
            ? {
                code: err.code,
                message: err.message,
                ...(err.data !== undefined ? { data: err.data } : {}),
              }
            : {
                code: JSON_RPC_INTERNAL_ERROR,
                message: err instanceof Error ? err.message : String(err),
              },
      };
      this._sink.send(errResp);
      return errResp;
    }
  }

  public close(): void {
    if (this._closed) {
      return;
    }
    this._closed = true;
    for (const [, pending] of this._pendingRequests) {
      clearTimeout(pending.timer);
      pending.reject(new Error('JSON-RPC endpoint closed.'));
    }
    this._pendingRequests.clear();
    this._sink.close?.();
  }
}

export interface InMemoryJsonRpcPair {
  readonly clientEndpoint: JsonRpcEndpoint;
  readonly createServerEndpoint: (handlers: {
    readonly onRequest: JsonRpcRequestHandler;
    readonly onNotification?: JsonRpcNotificationHandler;
  }) => JsonRpcEndpoint;
}

export function createInMemoryJsonRpcPair(clientHandlers?: {
  readonly onRequest?: JsonRpcRequestHandler;
  readonly onNotification?: JsonRpcNotificationHandler;
}): {
  readonly client: JsonRpcEndpoint;
  readonly attachServer: (serverHandlers: {
    readonly onRequest: JsonRpcRequestHandler;
    readonly onNotification?: JsonRpcNotificationHandler;
  }) => JsonRpcEndpoint;
} {
  let serverEndpoint: JsonRpcEndpoint | null = null;
  const client = new JsonRpcEndpoint({
    sink: {
      send: (msg) => {
        if (serverEndpoint) {
          queueMicrotask(() => {
            void serverEndpoint?.receiveRawObject(msg);
          });
        }
      },
    },
    onRequest:
      clientHandlers?.onRequest ??
      (async (method) => {
        throw new JsonRpcError(JSON_RPC_METHOD_NOT_FOUND, `Client has no handler for "${method}".`);
      }),
    onNotification: clientHandlers?.onNotification,
  });

  const attachServer = (serverHandlers: {
    readonly onRequest: JsonRpcRequestHandler;
    readonly onNotification?: JsonRpcNotificationHandler;
  }): JsonRpcEndpoint => {
    serverEndpoint = new JsonRpcEndpoint({
      sink: {
        send: (msg) => {
          queueMicrotask(() => {
            void client.receiveRawObject(msg);
          });
        },
      },
      onRequest: serverHandlers.onRequest,
      onNotification: serverHandlers.onNotification,
    });
    return serverEndpoint;
  };

  return { client, attachServer };
}

/**
 * Attaches an MCP stdio transport (`input` / `output` streams).
 * Supports standard MCP newline-delimited JSON-RPC 2.0 messages AND `Content-Length` framed input.
 */
export function attachStdioJsonRpcTransport(options: {
  readonly input: Readable;
  readonly output: Writable;
  readonly onRequest: JsonRpcRequestHandler;
  readonly onNotification?: JsonRpcNotificationHandler;
  readonly onClose?: () => void;
}): JsonRpcEndpoint {
  const endpoint = new JsonRpcEndpoint({
    sink: {
      send: (msg) => {
        options.output.write(`${JSON.stringify(msg)}\n`);
      },
    },
    onRequest: options.onRequest,
    onNotification: options.onNotification,
  });

  let buffer = Buffer.alloc(0);

  const drainBuffer = (): void => {
    while (buffer.length > 0) {
      // Skip leading CR/LF whitespace between frames
      let trimIdx = 0;
      while (
        trimIdx < buffer.length &&
        (buffer[trimIdx] === 0x0a || buffer[trimIdx] === 0x0d || buffer[trimIdx] === 0x20)
      ) {
        trimIdx += 1;
      }
      if (trimIdx > 0) {
        buffer = buffer.subarray(trimIdx);
      }
      if (buffer.length === 0) {
        return;
      }

      // Check for Content-Length header framing
      const asciiHead = buffer.subarray(0, Math.min(64, buffer.length)).toString('ascii');
      if (/^Content-Length:/i.test(asciiHead)) {
        const sepIdx = buffer.indexOf('\r\n\r\n');
        const lfSepIdx = sepIdx === -1 ? buffer.indexOf('\n\n') : -1;
        const headerEnd = sepIdx !== -1 ? sepIdx : lfSepIdx;
        const sepLen = sepIdx !== -1 ? 4 : 2;
        if (headerEnd === -1) {
          return;
        }
        const headerText = buffer.subarray(0, headerEnd).toString('ascii');
        const match = /Content-Length:\s*(\d+)/i.exec(headerText);
        if (!match) {
          buffer = buffer.subarray(headerEnd + sepLen);
          continue;
        }
        const byteLen = Number.parseInt(match[1]!, 10);
        const bodyStart = headerEnd + sepLen;
        if (buffer.length < bodyStart + byteLen) {
          return;
        }
        const jsonText = buffer.subarray(bodyStart, bodyStart + byteLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + byteLen);
        dispatchJsonLine(jsonText);
        continue;
      }

      // Standard MCP newline-delimited JSON-RPC 2.0
      const nlIdx = buffer.indexOf(0x0a);
      if (nlIdx === -1) {
        return;
      }
      const lineText = buffer.subarray(0, nlIdx).toString('utf8').trim();
      buffer = buffer.subarray(nlIdx + 1);
      if (lineText) {
        dispatchJsonLine(lineText);
      }
    }
  };

  const dispatchJsonLine = (jsonText: string): void => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText);
    } catch {
      options.output.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: JSON_RPC_PARSE_ERROR, message: 'Malformed JSON-RPC frame.' },
        })}\n`,
      );
      return;
    }
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        void endpoint.receiveRawObject(item);
      }
    } else {
      void endpoint.receiveRawObject(parsed);
    }
  };

  options.input.on('data', (chunk: Buffer | string) => {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    buffer = Buffer.concat([buffer, buf]);
    drainBuffer();
  });

  options.input.on('end', () => {
    if (buffer.length > 0) {
      const rem = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (rem) {
        dispatchJsonLine(rem);
      }
    }
    endpoint.close();
    options.onClose?.();
  });

  return endpoint;
}

export interface LoopbackHttpMcpServerHandle {
  readonly host: '127.0.0.1';
  readonly port: number;
  readonly url: string;
  close(): Promise<void>;
}

function isAllowedLoopbackOrigin(originHeader: string | undefined): boolean {
  if (!originHeader) {
    return true;
  }
  try {
    const parsed = new URL(originHeader);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return host === '127.0.0.1' || host === 'localhost' || host === '::1';
  } catch {
    return false;
  }
}

/**
 * Starts a Streamable HTTP MCP server bound STRICTLY to `127.0.0.1` (zero external network exposure).
 */
export async function startLoopbackHttpMcpServer(options: {
  readonly port: number;
  readonly host?: string;
  readonly onRequest: JsonRpcRequestHandler;
  readonly onNotification?: JsonRpcNotificationHandler;
}): Promise<LoopbackHttpMcpServerHandle> {
  const requestedHost = (options.host ?? '127.0.0.1').trim();
  if (requestedHost !== '127.0.0.1') {
    throw new Error(
      `Security lock: MCP HTTP transport must bind strictly to 127.0.0.1 (refused "${requestedHost}").`,
    );
  }
  if (!Number.isInteger(options.port) || options.port < 0 || options.port > 65535) {
    throw new Error(`Invalid MCP loopback HTTP port: ${String(options.port)}`);
  }

  const server = http.createServer((req, res) => {
    // Reject cross-origin DNS-rebinding requests from non-loopback browser origins
    if (!isAllowedLoopbackOrigin(req.headers.origin)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden non-loopback Origin header.' }));
      return;
    }

    const reqUrl = new URL(req.url ?? '/mcp', 'http://127.0.0.1');
    if (reqUrl.pathname !== '/mcp' && reqUrl.pathname !== '/') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not Found. Use POST /mcp.' }));
      return;
    }

    if (req.method === 'DELETE') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'GET') {
      const accept = req.headers.accept ?? '';
      if (accept.includes('text/event-stream')) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        res.write(': kytin-mcp streamable-http ready\n\n');
        req.on('close', () => res.end());
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ name: 'kytin-harness', status: 'ok', transport: 'streamable-http' }));
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method Not Allowed' }));
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      void (async () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        let parsed: unknown;
        try {
          parsed = JSON.parse(rawBody);
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: JSON_RPC_PARSE_ERROR, message: 'Malformed JSON body.' },
            }),
          );
          return;
        }

        const outboundMessages: JsonRpcMessage[] = [];
        const tempEndpoint = new JsonRpcEndpoint({
          sink: {
            send: (msg) => outboundMessages.push(msg),
          },
          onRequest: options.onRequest,
          onNotification: options.onNotification,
        });

        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            await tempEndpoint.receiveRawObject(item);
          }
        } else {
          await tempEndpoint.receiveRawObject(parsed);
        }
        tempEndpoint.close();

        if (outboundMessages.length === 0) {
          res.writeHead(202);
          res.end();
          return;
        }

        const accept = req.headers.accept ?? '';
        const prefersSse =
          accept.includes('text/event-stream') && !accept.includes('application/json');
        if (prefersSse) {
          res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
          });
          for (const msg of outboundMessages) {
            res.write(`event: message\ndata: ${JSON.stringify(msg)}\n\n`);
          }
          res.end();
          return;
        }

        const payload = Array.isArray(parsed) ? outboundMessages : outboundMessages[0];
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      })();
    });
  });

  return new Promise<LoopbackHttpMcpServerHandle>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind MCP loopback server.'));
        return;
      }
      resolve({
        host: '127.0.0.1',
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}/mcp`,
        close: () =>
          new Promise<void>((r) => {
            server.close(() => r());
          }),
      });
    });
  });
}
