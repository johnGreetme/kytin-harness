/**
 * Bidirectional JSON-RPC 2.0 Transport for Agent Client Protocol (ACP v1) (`acpJsonRpc.ts`).
 */

import type { Readable, Writable } from 'node:stream';

export type AcpRpcId = string | number | null;

export interface AcpRpcMessage {
  readonly jsonrpc: '2.0';
  readonly id?: AcpRpcId;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
    readonly data?: unknown;
  };
}

export const ACP_PARSE_ERROR = -32700;
export const ACP_INVALID_REQUEST = -32600;
export const ACP_METHOD_NOT_FOUND = -32601;
export const ACP_INVALID_PARAMS = -32602;
export const ACP_INTERNAL_ERROR = -32603;

export class AcpRpcError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  public constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = 'AcpRpcError';
    this.code = code;
    this.data = data;
  }
}

export interface AcpRpcPeer {
  sendRequest<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<T>;
  sendNotification(method: string, params?: Record<string, unknown>): void;
  close(): void;
}

export type AcpRequestHandler = (
  method: string,
  params: Record<string, unknown>,
  peer: AcpRpcPeer,
) => Promise<unknown>;

export type AcpNotificationHandler = (
  method: string,
  params: Record<string, unknown>,
  peer: AcpRpcPeer,
) => Promise<void> | void;

export class AcpJsonRpcEndpoint implements AcpRpcPeer {
  private readonly _sendWire: (msg: AcpRpcMessage) => void;
  private readonly _onRequest: AcpRequestHandler;
  private readonly _onNotification?: AcpNotificationHandler;
  private _nextId = 1;
  private _closed = false;
  private readonly _pending = new Map<
    string | number,
    {
      resolve: (val: unknown) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();

  public constructor(options: {
    readonly sendWire: (msg: AcpRpcMessage) => void;
    readonly onRequest: AcpRequestHandler;
    readonly onNotification?: AcpNotificationHandler;
  }) {
    this._sendWire = options.sendWire;
    this._onRequest = options.onRequest;
    this._onNotification = options.onNotification;
  }

  public sendNotification(method: string, params?: Record<string, unknown>): void {
    if (this._closed) {
      return;
    }
    this._sendWire({
      jsonrpc: '2.0',
      method,
      ...(params !== undefined ? { params } : {}),
    });
  }

  public sendRequest<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs = 60_000,
  ): Promise<T> {
    if (this._closed) {
      return Promise.reject(new Error(`ACP JSON-RPC closed before sending "${method}".`));
    }
    const id = `acp-${this._nextId++}`;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(id);
        reject(new Error(`ACP request "${method}" timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timer.unref();

      this._pending.set(id, {
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });

      this._sendWire({
        jsonrpc: '2.0',
        id,
        method,
        ...(params !== undefined ? { params } : {}),
      });
    });
  }

  public async receiveObject(raw: unknown): Promise<void> {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      this._sendWire({
        jsonrpc: '2.0',
        id: null,
        error: { code: ACP_INVALID_REQUEST, message: 'Expected JSON-RPC 2.0 object.' },
      });
      return;
    }

    const msg = raw as Record<string, unknown>;
    if (msg['jsonrpc'] !== '2.0') {
      const id =
        typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
      this._sendWire({
        jsonrpc: '2.0',
        id,
        error: { code: ACP_INVALID_REQUEST, message: 'Expected jsonrpc: "2.0".' },
      });
      return;
    }

    // Response to an outbound request
    if (('result' in msg || 'error' in msg) && !('method' in msg)) {
      const id = msg['id'];
      if (typeof id === 'string' || typeof id === 'number') {
        const entry = this._pending.get(id);
        if (entry) {
          this._pending.delete(id);
          clearTimeout(entry.timer);
          if ('error' in msg && msg['error'] && typeof msg['error'] === 'object') {
            const errObj = msg['error'] as { code?: number; message?: string; data?: unknown };
            entry.reject(
              new AcpRpcError(
                typeof errObj.code === 'number' ? errObj.code : ACP_INTERNAL_ERROR,
                typeof errObj.message === 'string' ? errObj.message : 'ACP client error',
                errObj.data,
              ),
            );
          } else {
            entry.resolve(msg['result']);
          }
        }
      }
      return;
    }

    const method = typeof msg['method'] === 'string' ? msg['method'] : '';
    if (!method) {
      const id =
        typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
      this._sendWire({
        jsonrpc: '2.0',
        id,
        error: { code: ACP_INVALID_REQUEST, message: 'Missing JSON-RPC method.' },
      });
      return;
    }

    const params =
      msg['params'] && typeof msg['params'] === 'object' && !Array.isArray(msg['params'])
        ? (msg['params'] as Record<string, unknown>)
        : {};

    if (!('id' in msg) || msg['id'] === undefined) {
      await this._onNotification?.(method, params, this);
      return;
    }

    const id: AcpRpcId =
      typeof msg['id'] === 'string' || typeof msg['id'] === 'number' || msg['id'] === null
        ? (msg['id'] as AcpRpcId)
        : null;

    try {
      const result = await this._onRequest(method, params, this);
      this._sendWire({
        jsonrpc: '2.0',
        id,
        result: result === undefined ? {} : result,
      });
    } catch (err) {
      this._sendWire({
        jsonrpc: '2.0',
        id,
        error:
          err instanceof AcpRpcError
            ? {
                code: err.code,
                message: err.message,
                ...(err.data !== undefined ? { data: err.data } : {}),
              }
            : {
                code: ACP_INTERNAL_ERROR,
                message: err instanceof Error ? err.message : String(err),
              },
      });
    }
  }

  public close(): void {
    if (this._closed) {
      return;
    }
    this._closed = true;
    for (const [, p] of this._pending) {
      clearTimeout(p.timer);
      p.reject(new Error('ACP JSON-RPC endpoint closed.'));
    }
    this._pending.clear();
  }
}

export function createInMemoryAcpRpcPair(clientHandlers?: {
  readonly onRequest?: AcpRequestHandler;
  readonly onNotification?: AcpNotificationHandler;
}): {
  readonly client: AcpJsonRpcEndpoint;
  readonly attachAgent: (agentHandlers: {
    readonly onRequest: AcpRequestHandler;
    readonly onNotification?: AcpNotificationHandler;
  }) => AcpJsonRpcEndpoint;
} {
  let agentEndpoint: AcpJsonRpcEndpoint | null = null;
  const client = new AcpJsonRpcEndpoint({
    sendWire: (msg) => {
      if (agentEndpoint) {
        queueMicrotask(() => {
          void agentEndpoint?.receiveObject(msg);
        });
      }
    },
    onRequest:
      clientHandlers?.onRequest ??
      (async (method) => {
        throw new AcpRpcError(ACP_METHOD_NOT_FOUND, `Client does not implement "${method}".`);
      }),
    onNotification: clientHandlers?.onNotification,
  });

  const attachAgent = (agentHandlers: {
    readonly onRequest: AcpRequestHandler;
    readonly onNotification?: AcpNotificationHandler;
  }): AcpJsonRpcEndpoint => {
    agentEndpoint = new AcpJsonRpcEndpoint({
      sendWire: (msg) => {
        queueMicrotask(() => {
          void client.receiveObject(msg);
        });
      },
      onRequest: agentHandlers.onRequest,
      onNotification: agentHandlers.onNotification,
    });
    return agentEndpoint;
  };

  return { client, attachAgent };
}

export function attachStdioAcpTransport(options: {
  readonly input: Readable;
  readonly output: Writable;
  readonly onRequest: AcpRequestHandler;
  readonly onNotification?: AcpNotificationHandler;
  readonly onClose?: () => void;
}): AcpJsonRpcEndpoint {
  const endpoint = new AcpJsonRpcEndpoint({
    sendWire: (msg) => {
      options.output.write(`${JSON.stringify(msg)}\n`);
    },
    onRequest: options.onRequest,
    onNotification: options.onNotification,
  });

  let buffer = '';
  options.input.setEncoding('utf8');

  options.input.on('data', (chunk: string) => {
    buffer += chunk;
    let nl = buffer.indexOf('\n');
    while (nl !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (line) {
        try {
          const parsed = JSON.parse(line) as unknown;
          void endpoint.receiveObject(parsed);
        } catch {
          options.output.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: ACP_PARSE_ERROR, message: 'Malformed ACP JSON-RPC line.' },
            })}\n`,
          );
        }
      }
      nl = buffer.indexOf('\n');
    }
  });

  options.input.on('end', () => {
    const tail = buffer.trim();
    buffer = '';
    if (tail) {
      try {
        void endpoint.receiveObject(JSON.parse(tail));
      } catch {
        // Ignore malformed EOF fragment
      }
    }
    endpoint.close();
    options.onClose?.();
  });

  return endpoint;
}
