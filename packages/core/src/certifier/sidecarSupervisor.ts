/**
 * Certifier Engine HTTP/SSE Client & 6-Tier Deterministic Sidecar Discovery
 * (`certifier/sidecarSupervisor.ts`).
 *
 * 1. 6-Tier Deterministic Cross-Platform Binary Resolver (`resolveSidecarBinary`):
 *      Tier 1 (`env`)         : `KYTIN_CERTIFIER_BIN` (or `KYTIN_DEV_SIDECAR`)
 *      Tier 2 (`custom`)      : `customSidecarPath` from `KytinRoutingConfigStore`
 *      Tier 3 (`bundled`)     : `<resourcesPath>/kytin-certifier/bin/kytin-certifier(.exe)`
 *      Tier 4 (`managed`)     : `~/.kytin/runtime/bin/kytin-certifier` (or `%LOCALAPPDATA%\Kytin\runtime\bin\kytin-certifier.exe`)
 *      Tier 5 (`path`)        : System `PATH`
 *      Tier 6 (`dev_sibling`) : `../kytin-certifier/.venv/bin/kytin-certifier` (or `.venv\Scripts\kytin-certifier.exe`)
 * 2. Managed Loopback Supervisor (`KytinSidecarSupervisor`):
 *      - Strict loopback host lock (`127.0.0.1` | `localhost` | `::1`), ephemeral (`0` / omitted) or configured port
 *      - Clean `SIGTERM` -> WAL flush + 0% VRAM unload -> `SIGKILL` fallback & `dispose()` reaping
 * 3. Full `kytin-certifier` v0.3.1+ Wire-Strict HTTP + Incremental SSE Client (`KytinEngineClient`):
 *      - Enforces 1:1 `ConfigDict(extra="forbid")` request key validation (`WireSchemaValidationError`)
 *      - Exposes `health` / `checkHealth`, `lockInvariant`, `listInvariants`, `evaluatePolicy`,
 *        `startCertifyJob`, `streamJobEvents`, `certifyJob` (SSE), `submitProbeAnswer`,
 *        `approveJob`, `cancelJob`, and `enterSleep`.
 *
 * Zero `vs/*` imports and zero browser-only globals.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createAbortError,
  KytinEmitter,
  type IDisposable,
  type KytinEvent,
} from '../common/fs.js';
import {
  assertValidWorkspaceId,
  type ApproveJobRequest,
  type ApproveJobResponse,
  type CancelJobRequest,
  type CancelJobResponse,
  type CertifierEventType,
  type CertifierStreamEvent,
  type CertifyJobRequest,
  type CertifyJobResponse,
  type EvaluatePolicyRequest,
  type EvaluatePolicyResponse,
  type HealthResponse,
  type InvariantListResponse,
  type KytinServerCapability,
  type LockInvariantRequest,
  type LockInvariantResponse,
  type ProbeAnswerRequest,
  type ProviderChoice,
  type SidecarCandidateCheck,
  type SidecarCandidateTier,
  type SidecarLifecycleStatus,
  type SidecarResolutionReport,
  type SidecarResolutionSource,
  type SidecarStatusSnapshot,
  type SleepRequest,
  type SleepResponse,
  type TrackedPremiseInput,
} from '../common/types.js';
import { redactSecretValue } from '../security/secretVault.js';

// ---------------------------------------------------------------------------
// 6-Tier Deterministic Sidecar Binary Discovery
// ---------------------------------------------------------------------------

export type LogLevelChoice = 'DEBUG' | 'INFO' | 'WARNING' | 'ERROR';

export interface SidecarFsProbeHook {
  statSync(candidatePath: string): { isFile(): boolean };
  accessSync(candidatePath: string, mode?: number): void;
}

export interface SidecarDiscoveryHooks {
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homedir?: string;
  readonly resourcesPath?: string | null;
  readonly repoRoot?: string;
  readonly customSidecarPath?: string | null;
  readonly fs?: SidecarFsProbeHook;
  readonly isExecutableFile?: (candidatePath: string) => boolean;
}

export interface SidecarBinaryResolution {
  readonly source: SidecarResolutionSource;
  readonly resolvedPath: string | null;
  readonly checkedCandidates: readonly SidecarCandidateCheck[];
  readonly platform: string;
  readonly arch: string;
}

function defaultIsExecutableFile(
  candidatePath: string,
  platform: string,
  fsHook: SidecarFsProbeHook = fs,
): boolean {
  try {
    const stat = fsHook.statSync(candidatePath);
    if (!stat.isFile()) {
      return false;
    }
    if (platform !== 'win32') {
      fsHook.accessSync(candidatePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

export function resolveDefaultRepoRoot(): string {
  try {
    const currentFile = fileURLToPath(import.meta.url);
    let dir = path.dirname(currentFile);
    for (let i = 0; i < 8; i += 1) {
      const pkgPath = path.join(dir, 'package.json');
      if (fs.existsSync(pkgPath)) {
        try {
          const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
            workspaces?: unknown;
          };
          if (Array.isArray(parsed.workspaces)) {
            return dir;
          }
        } catch {
          // Continue climbing directory tree
        }
      }
      if (fs.existsSync(path.join(dir, 'ARCHITECTURE.md'))) {
        return dir;
      }
      const parent = path.dirname(dir);
      if (parent === dir) {
        break;
      }
      dir = parent;
    }
  } catch {
    // Fallback to process.cwd()
  }
  return process.cwd();
}

function resolveSiblingBundledResourcesPath(fsHook: SidecarFsProbeHook = fs): string | null {
  try {
    const currentFile = fileURLToPath(import.meta.url);
    const candidate = path.resolve(path.dirname(currentFile), '..', 'resources');
    const candidateBins = [
      path.join(candidate, 'kytin-certifier', 'kytin-certifier'),
      path.join(candidate, 'kytin-certifier', 'kytin-certifier.exe'),
      path.join(candidate, 'kytin-certifier', 'kytin-certifier.dist', 'kytin-certifier'),
      path.join(candidate, 'kytin-certifier', 'kytin-certifier.dist', 'kytin-certifier.exe'),
      path.join(candidate, 'kytin-certifier', 'bin', 'kytin-certifier'),
      path.join(candidate, 'kytin-certifier', 'bin', 'kytin-certifier.exe'),
    ];
    for (const binPath of candidateBins) {
      try {
        if (fsHook.statSync(binPath).isFile()) {
          return candidate;
        }
      } catch {
        // Continue probing sibling candidate
      }
    }
  } catch {
    // Ignore when import.meta.url is non-file
  }
  return null;
}

/**
 * Pure deterministic 6-tier `kytin-certifier` binary resolver across macOS, Linux, and Windows.
 */
export function resolveSidecarBinary(hooks: SidecarDiscoveryHooks = {}): SidecarBinaryResolution {
  const platform = hooks.platform ?? process.platform;
  const arch = hooks.arch ?? process.arch;
  const isWin = platform === 'win32';
  const pathImpl = isWin ? path.win32 : path.posix;
  const binName = isWin ? 'kytin-certifier.exe' : 'kytin-certifier';

  const env = hooks.env ?? process.env;
  const homedir = hooks.homedir ?? os.homedir();
  const fsHook = hooks.fs ?? fs;
  const resourcesPath =
    hooks.resourcesPath !== undefined
      ? hooks.resourcesPath
      : ((process as NodeJS.Process & { resourcesPath?: string }).resourcesPath ??
         resolveSiblingBundledResourcesPath(fsHook));
  const repoRoot = hooks.repoRoot ?? resolveDefaultRepoRoot();
  const isExecutable =
    hooks.isExecutableFile ?? ((p: string) => defaultIsExecutableFile(p, platform, fsHook));

  const checked: SidecarCandidateCheck[] = [];
  let resolvedSource: SidecarResolutionSource = 'not_found';
  let resolvedPath: string | null = null;

  const checkTier = (
    tier: SidecarCandidateTier,
    label: string,
    candidates: readonly string[],
    emptyReason: string,
  ): void => {
    if (candidates.length === 0) {
      checked.push({
        tier,
        label,
        candidatePath: '',
        found: false,
        reason: emptyReason,
      });
      return;
    }
    for (const candidate of candidates) {
      const trimmed = candidate.trim();
      if (!trimmed) {
        continue;
      }
      const exists = isExecutable(trimmed);
      checked.push({
        tier,
        label,
        candidatePath: trimmed,
        found: exists,
        reason: exists ? 'Executable binary verified' : 'Binary not found or not executable',
      });
      if (exists && resolvedPath === null) {
        resolvedSource = tier;
        resolvedPath = trimmed;
        return;
      }
    }
  };

  // Tier 1: `env` (`KYTIN_CERTIFIER_BIN` > `KYTIN_DEV_SIDECAR`)
  const envBin = (env['KYTIN_CERTIFIER_BIN'] ?? env['KYTIN_DEV_SIDECAR'] ?? '').trim();
  checkTier(
    'env',
    'Environment Override (KYTIN_CERTIFIER_BIN)',
    envBin ? [envBin] : [],
    'KYTIN_CERTIFIER_BIN not set',
  );

  // Tier 2: `custom` (`customSidecarPath` from `KytinRoutingConfigStore`)
  const customPath = (hooks.customSidecarPath ?? '').trim();
  if (resolvedPath === null) {
    checkTier(
      'custom',
      'Custom Sidecar Path (Settings)',
      customPath ? [customPath] : [],
      'No custom binary path configured',
    );
  }

  // Tier 3: `bundled` (`<resourcesPath>/kytin-certifier/kytin-certifier(.exe)` `--standalone` + legacy `bin/`)
  if (resolvedPath === null) {
    const bundledCandidates = resourcesPath
      ? [
          pathImpl.join(resourcesPath, 'kytin-certifier', binName),
          pathImpl.join(resourcesPath, 'kytin-certifier', 'kytin-certifier.dist', binName),
          pathImpl.join(resourcesPath, 'kytin-certifier', 'bin', binName),
        ]
      : [];
    checkTier(
      'bundled',
      'Bundled Runtime (resources/kytin-certifier)',
      bundledCandidates,
      'Bundled resourcesPath unavailable in current process',
    );
  }

  // Tier 4: `managed` (`~/.kytin/runtime/kytin-certifier/kytin-certifier` `--standalone` + legacy `bin/`)
  if (resolvedPath === null) {
    const explicitKytinHome = (env['KYTIN_HOME'] ?? '').trim();
    const managedRuntimeRoot = explicitKytinHome
      ? pathImpl.join(explicitKytinHome, 'runtime')
      : isWin
        ? pathImpl.join(
            (env['LOCALAPPDATA'] ?? pathImpl.join(homedir, 'AppData', 'Local')).trim(),
            'Kytin',
            'runtime',
          )
        : pathImpl.join(homedir, '.kytin', 'runtime');
    const managedCandidates = [
      pathImpl.join(managedRuntimeRoot, 'kytin-certifier', binName),
      pathImpl.join(managedRuntimeRoot, 'kytin-certifier.dist', binName),
      pathImpl.join(managedRuntimeRoot, 'bin', binName),
    ];
    checkTier('managed', 'Managed Kytin Runtime (~/.kytin/runtime)', managedCandidates, '');
  }

  // Tier 5: `path` (System `PATH`)
  if (resolvedPath === null) {
    const rawPath = env['PATH'] ?? env['Path'] ?? '';
    const delimiter = isWin ? ';' : ':';
    const pathDirs = rawPath
      .split(delimiter)
      .map((d) => d.trim())
      .filter(Boolean);
    const pathCandidates = pathDirs.map((dir) => pathImpl.join(dir, binName));
    checkTier('path', 'System PATH', pathCandidates.slice(0, 64), 'System PATH is empty');
  }

  // Tier 6: `dev_sibling` (`../kytin-certifier/.venv/bin/kytin-certifier` or `.venv\Scripts\kytin-certifier.exe`)
  if (resolvedPath === null) {
    const siblingCandidate = isWin
      ? pathImpl.join(
          pathImpl.dirname(repoRoot),
          'kytin-certifier',
          '.venv',
          'Scripts',
          binName,
        )
      : pathImpl.join(
          pathImpl.dirname(repoRoot),
          'kytin-certifier',
          '.venv',
          'bin',
          binName,
        );
    checkTier(
      'dev_sibling',
      'Sibling Dev Venv (../kytin-certifier/.venv)',
      [siblingCandidate],
      'No sibling repo path',
    );
  }

  return {
    source: resolvedSource,
    resolvedPath,
    checkedCandidates: checked,
    platform,
    arch,
  };
}

/**
 * Standalone 6-tier sidecar discovery diagnostic snapshot (`getSidecarDiagnostics`).
 */
export function getSidecarDiagnostics(hooks: SidecarDiscoveryHooks = {}): SidecarResolutionReport {
  const resolved = resolveSidecarBinary(hooks);
  return {
    source: resolved.source,
    resolvedPath: resolved.resolvedPath,
    checkedCandidates: resolved.checkedCandidates,
    platform: resolved.platform,
    arch: resolved.arch,
    status: 'stopped',
    version: null,
    capabilities: [],
    sandboxBackend: null,
  };
}

// ---------------------------------------------------------------------------
// Managed Loopback Sidecar Supervisor (`KytinSidecarSupervisor`)
// ---------------------------------------------------------------------------

export interface KytinSidecarSupervisorOptions {
  /** Explicit executable override (e.g. `process.execPath` for mock test scripts). */
  readonly command?: string;
  /** Optional prefix arguments before CLI flags (e.g. `[mockScriptPath]`). */
  readonly commandArgsPrefix?: readonly string[];
  /** Optional working directory for the sidecar process. */
  readonly cwd?: string;
  /** Optional environment overrides passed to the sidecar process. */
  readonly env?: NodeJS.ProcessEnv;
  /** Strict loopback host (`127.0.0.1` | `localhost` | `::1`). Defaults to `'127.0.0.1'`. */
  readonly host?: string;
  /** TCP port for `serve-api --port`. Omit or pass `0` to allocate an ephemeral loopback port. */
  readonly port?: number;
  /** Optional Unix domain socket path for local IPC transport. */
  readonly socketPath?: string;
  /** Root directory for isolated per-workspace SQLite WAL DBs (`serve-api --data-root`). */
  readonly dataRoot?: string;
  /** Global `--sqlite-path` flag (before `serve-api`). */
  readonly sqlitePath?: string;
  /** Global `--llm-backend` flag (`llama_server` | `vllm` | `gemini` | `claude` | `grok`). */
  readonly llmBackend?: ProviderChoice;
  /** Global `--llm-base-url` flag. */
  readonly llmBaseUrl?: string;
  /** Global `--llm-model-id` flag. */
  readonly llmModelId?: string;
  /** Global `--vllm-sleep-level` (`1` | `2`). */
  readonly vllmSleepLevel?: 1 | 2;
  /** Global `--skip-initial-sleep` flag. */
  readonly skipInitialSleep?: boolean;
  /** `--log-level` (`DEBUG` | `INFO` | `WARNING` | `ERROR`). */
  readonly logLevel?: LogLevelChoice;
  /** Health poll interval in milliseconds while starting (default: `100ms`). */
  readonly healthPollIntervalMs?: number;
  /** Startup readiness timeout in milliseconds (default: `15000ms`). */
  readonly startupTimeoutMs?: number;
  /** Graceful `SIGTERM` drain timeout before `SIGKILL` fallback (default: `10000ms`). */
  readonly gracefulTimeoutMs?: number;
  /** Optional injectable hooks for 6-tier sidecar binary discovery. */
  readonly discoveryHooks?: SidecarDiscoveryHooks;
  /** Optional initial user-configured custom sidecar path. */
  readonly customSidecarPath?: string | null;
}

export interface SidecarShutdownReport {
  readonly cleanExit: boolean;
  readonly forcedSigkill: boolean;
  readonly exitCode: number | null;
  readonly exitSignal: NodeJS.Signals | null;
}

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

export async function allocateEphemeralLoopbackPort(host = '127.0.0.1'): Promise<number> {
  if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
    throw new Error(
      `Security lock: allocateEphemeralLoopbackPort refuses non-loopback host "${host}".`,
    );
  }
  return new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', reject);
    srv.listen(0, host, () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to allocate ephemeral loopback TCP port.')));
        return;
      }
      const allocatedPort = addr.port;
      srv.close((err) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(allocatedPort);
      });
    });
  });
}

export function buildServeApiCliArgs(
  options: KytinSidecarSupervisorOptions,
  resolvedPort?: number,
): string[] {
  const args: string[] = [...(options.commandArgsPrefix ?? [])];

  if (options.sqlitePath) {
    args.push('--sqlite-path', options.sqlitePath);
  }
  if (options.llmBackend && options.llmBackend !== 'deterministic') {
    args.push('--llm-backend', options.llmBackend);
  }
  if (options.llmBaseUrl) {
    args.push('--llm-base-url', options.llmBaseUrl);
  }
  if (options.llmModelId) {
    args.push('--llm-model-id', options.llmModelId);
  }
  if (options.vllmSleepLevel !== undefined) {
    args.push('--vllm-sleep-level', String(options.vllmSleepLevel));
  }
  if (options.skipInitialSleep) {
    args.push('--skip-initial-sleep');
  }
  if (options.logLevel) {
    args.push('--log-level', options.logLevel);
  }

  args.push('serve-api');

  const host = options.host ?? '127.0.0.1';
  if (!options.socketPath && !ALLOWED_LOOPBACK_HOSTS.has(host)) {
    throw new Error(
      `Security lock: KytinSidecarSupervisor refuses to bind sidecar to non-loopback host "${host}".`,
    );
  }
  const effectivePort =
    resolvedPort ?? (options.port && options.port > 0 ? options.port : 8090);
  args.push('--host', host);
  args.push('--port', String(effectivePort));

  if (options.dataRoot) {
    args.push('--data-root', options.dataRoot);
  }
  if (options.logLevel) {
    args.push('--log-level', options.logLevel);
  }

  return args;
}

export class KytinSidecarSupervisor implements IDisposable {
  private readonly _options: KytinSidecarSupervisorOptions;
  private readonly _statusEmitter = new KytinEmitter<SidecarStatusSnapshot>();
  public readonly onDidChangeStatus: KytinEvent<SidecarStatusSnapshot> = this._statusEmitter.event;

  private _status: SidecarLifecycleStatus = 'stopped';
  private _child: ChildProcess | null = null;
  private _boundPort: number | null;
  private _lastHealth: HealthResponse | null = null;
  private _lastError: string | null = null;
  private _stderrTail = '';
  private _startPromise: Promise<SidecarStatusSnapshot> | null = null;
  private _customSidecarPath: string | null;
  private _exitHook: (() => void) | null = null;

  public constructor(options: KytinSidecarSupervisorOptions = {}) {
    const host = options.host ?? '127.0.0.1';
    if (!options.socketPath && !ALLOWED_LOOPBACK_HOSTS.has(host)) {
      throw new Error(
        `Security lock: KytinSidecarSupervisor refuses non-loopback host "${host}".`,
      );
    }
    if (options.port !== undefined && (options.port < 0 || options.port > 65535)) {
      throw new Error(`Invalid loopback port: ${String(options.port)}.`);
    }
    this._options = options;
    this._boundPort = options.port && options.port > 0 ? options.port : null;
    this._customSidecarPath = options.customSidecarPath?.trim() || null;
  }

  public get status(): SidecarLifecycleStatus {
    return this._status;
  }

  public get port(): number | null {
    return this._boundPort;
  }

  public get endpoint(): string {
    if (this._options.socketPath) {
      return `unix://${this._options.socketPath}`;
    }
    const host = this._options.host ?? '127.0.0.1';
    const port = this._boundPort ?? (this._options.port && this._options.port > 0 ? this._options.port : 8090);
    const formattedHost = host.includes(':') ? `[${host}]` : host;
    return `http://${formattedHost}:${port}`;
  }

  public get socketPath(): string | undefined {
    return this._options.socketPath;
  }

  public setCustomSidecarPath(customPath: string | null): void {
    this._customSidecarPath = customPath?.trim() || null;
  }

  public resolveBinary(): SidecarBinaryResolution {
    return resolveSidecarBinary({
      ...this._options.discoveryHooks,
      env: this._options.discoveryHooks?.env ?? this._options.env ?? process.env,
      customSidecarPath:
        this._customSidecarPath ?? this._options.discoveryHooks?.customSidecarPath ?? null,
    });
  }

  public getSidecarDiagnostics(): SidecarResolutionReport {
    const resolved = this.resolveBinary();
    return {
      source: resolved.source,
      resolvedPath: resolved.resolvedPath,
      checkedCandidates: resolved.checkedCandidates,
      platform: resolved.platform,
      arch: resolved.arch,
      status: this._status,
      version: this._lastHealth?.version ?? null,
      capabilities: [...(this._lastHealth?.capabilities ?? [])],
      sandboxBackend: this._lastHealth?.sandbox_backend ?? null,
    };
  }

  public getDiagnostics(): SidecarResolutionReport {
    return this.getSidecarDiagnostics();
  }

  public getSnapshot(): SidecarStatusSnapshot {
    return {
      status: this._status,
      endpoint: this._status === 'stopped' ? null : this.endpoint,
      pid: this._child?.pid ?? null,
      lastHealth: this._lastHealth,
      lastError: this._lastError,
    };
  }

  public createClient(options: Omit<KytinEngineClientOptions, 'baseUrl' | 'socketPath'> = {}): KytinEngineClient {
    const client = new KytinEngineClient({
      ...options,
      ...(this._options.socketPath
        ? { socketPath: this._options.socketPath }
        : { baseUrl: this.endpoint }),
    });
    if (this._lastHealth?.capabilities) {
      client.seedCapabilities(this._lastHealth.capabilities);
    }
    return client;
  }

  private _transition(next: SidecarLifecycleStatus, error: string | null = this._lastError): void {
    this._status = next;
    this._lastError = error;
    this._statusEmitter.fire(this.getSnapshot());
  }

  public async start(): Promise<SidecarStatusSnapshot> {
    if (this._status === 'healthy' && this._child && this._child.exitCode === null) {
      return this.getSnapshot();
    }
    if (this._startPromise) {
      return this._startPromise;
    }

    this._startPromise = this._doStart().finally(() => {
      this._startPromise = null;
    });
    return this._startPromise;
  }

  private async _doStart(): Promise<SidecarStatusSnapshot> {
    const resolved = this._options.command ? null : this.resolveBinary();
    const command =
      this._options.command ??
      resolved?.resolvedPath ??
      (process.env['KYTIN_CERTIFIER_BIN']?.trim() ||
        process.env['KYTIN_DEV_SIDECAR']?.trim() ||
        'kytin-certifier');

    const host = this._options.host ?? '127.0.0.1';
    if (!this._options.socketPath) {
      if (this._options.port === undefined || this._options.port === 0) {
        this._boundPort = await allocateEphemeralLoopbackPort(host);
      } else {
        this._boundPort = this._options.port;
      }
    }

    const args = buildServeApiCliArgs(this._options, this._boundPort ?? undefined);
    this._stderrTail = '';
    this._lastHealth = null;
    this._transition('starting', null);

    const child = spawn(command, args, {
      cwd: this._options.cwd,
      shell: false,
      env: {
        ...process.env,
        ...this._options.env,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this._child = child;

    const reapOnExit = (): void => {
      if (this._child === child && child.exitCode === null && child.signalCode === null) {
        try {
          child.kill('SIGTERM');
        } catch {
          // Process already gone
        }
      }
    };
    this._exitHook = reapOnExit;
    process.once('exit', reapOnExit);

    child.stderr?.on('data', (chunk: Buffer | string) => {
      const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      this._stderrTail = (this._stderrTail + text).slice(-2048);
    });

    let spawnError: Error | null = null;
    child.on('error', (err) => {
      spawnError = err;
      if (this._status !== 'stopping' && this._status !== 'stopped') {
        this._transition('faulted', `Sidecar process error: ${err.message}`);
      }
    });

    child.on('exit', (code, signal) => {
      if (this._exitHook) {
        process.removeListener('exit', this._exitHook);
        this._exitHook = null;
      }
      if (this._child === child && this._status !== 'stopping' && this._status !== 'stopped') {
        const detail = this._stderrTail.trim();
        this._transition(
          'faulted',
          `Sidecar exited unexpectedly (code=${String(code)}, signal=${String(signal)})${detail ? `: ${detail}` : ''}`,
        );
      }
    });

    const startupTimeoutMs = this._options.startupTimeoutMs ?? 15_000;
    const pollIntervalMs = this._options.healthPollIntervalMs ?? 100;
    const deadline = Date.now() + startupTimeoutMs;

    while (Date.now() < deadline) {
      if (spawnError) {
        throw new Error(`Failed to spawn sidecar "${command}": ${(spawnError as Error).message}`);
      }
      if (child.exitCode !== null || child.signalCode !== null) {
        const errMsg =
          this._lastError ??
          `Sidecar exited before becoming healthy (code=${String(child.exitCode)})`;
        this._transition('faulted', errMsg);
        throw new Error(errMsg);
      }

      try {
        const health = await this.probeHealthOnce();
        if (health && (health.status === 'ok' || health.status === 'degraded')) {
          this._lastHealth = health;
          this._transition('healthy', null);
          return this.getSnapshot();
        }
      } catch {
        // Retry until startup deadline
      }

      await new Promise<void>((resolve) => setTimeout(resolve, pollIntervalMs));
    }

    await this.shutdown();
    const timeoutMsg = `Timed out after ${startupTimeoutMs}ms waiting for sidecar GET /health at ${this.endpoint}`;
    this._transition('faulted', timeoutMsg);
    throw new Error(timeoutMsg);
  }

  public probeHealthOnce(timeoutMs = 1_500): Promise<HealthResponse> {
    return new Promise<HealthResponse>((resolve, reject) => {
      const effectivePort =
        this._boundPort ?? (this._options.port && this._options.port > 0 ? this._options.port : 8090);
      const reqOptions: http.RequestOptions = this._options.socketPath
        ? {
            socketPath: this._options.socketPath,
            path: '/health',
            method: 'GET',
          }
        : {
            host: this._options.host ?? '127.0.0.1',
            port: effectivePort,
            path: '/health',
            method: 'GET',
          };

      const req = http.request(reqOptions, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          if ((res.statusCode ?? 500) >= 400) {
            reject(new Error(`GET /health returned HTTP ${String(res.statusCode)}`));
            return;
          }
          try {
            resolve(JSON.parse(raw) as HealthResponse);
          } catch (err) {
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        });
      });

      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error('GET /health request timed out'));
      });
      req.on('error', reject);
      req.end();
    });
  }

  public async shutdown(): Promise<SidecarShutdownReport> {
    if (this._exitHook) {
      process.removeListener('exit', this._exitHook);
      this._exitHook = null;
    }

    const child = this._child;
    if (!child || child.exitCode !== null || child.signalCode !== null) {
      this._child = null;
      this._transition('stopped', null);
      return {
        cleanExit: true,
        forcedSigkill: false,
        exitCode: child?.exitCode ?? 0,
        exitSignal: child?.signalCode ?? null,
      };
    }

    this._transition('stopping', null);
    const gracefulTimeoutMs = this._options.gracefulTimeoutMs ?? 10_000;
    let forcedSigkill = false;

    const exitResult = await new Promise<{
      code: number | null;
      signal: NodeJS.Signals | null;
    }>((resolve) => {
      let settled = false;
      const finish = (code: number | null, signal: NodeJS.Signals | null): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(killTimer);
        resolve({ code, signal });
      };

      child.once('exit', finish);

      const killTimer = setTimeout(() => {
        if (!settled) {
          forcedSigkill = true;
          try {
            child.kill('SIGKILL');
          } catch {
            // Process already gone
          }
        }
      }, gracefulTimeoutMs);
      killTimer.unref();

      try {
        child.kill('SIGTERM');
      } catch {
        finish(child.exitCode, child.signalCode);
      }
    });

    this._child = null;
    this._transition('stopped', null);

    return {
      cleanExit: !forcedSigkill,
      forcedSigkill,
      exitCode: exitResult.code,
      exitSignal: exitResult.signal,
    };
  }

  public dispose(): void {
    void this.shutdown();
    this._statusEmitter.dispose();
  }
}

// ---------------------------------------------------------------------------
// Strict `ConfigDict(extra="forbid")` Wire Payload Validation & SSE Parser
// ---------------------------------------------------------------------------

export class WireSchemaValidationError extends Error {
  public readonly schemaName: string;
  public readonly unexpectedFields: readonly string[];

  public constructor(schemaName: string, unexpectedFields: readonly string[], message?: string) {
    super(
      message ??
        `Wire schema "${schemaName}" violates ConfigDict(extra="forbid"): unexpected field(s) [${unexpectedFields.join(', ')}].`,
    );
    this.name = 'WireSchemaValidationError';
    this.schemaName = schemaName;
    this.unexpectedFields = unexpectedFields;
  }
}

const TRACKED_PREMISE_KEYS = new Set(['premise_id', 'description', 'smt2_assertion']);

const LOCK_INVARIANT_REQUEST_KEYS = new Set([
  'rule',
  'statement',
  'invariant_id',
  'root_cause_id',
  'declarations',
  'formal_hint',
  'commit',
  'sandbox_code',
  'provider',
  'model_id',
  'provider_base_url',
  'auth_scheme',
]);

const CERTIFY_JOB_REQUEST_KEYS = new Set([
  'claims',
  'patch',
  'target_state',
  'target_assertions',
  'declarations',
  'tracked_premises',
  'sandbox_code',
  'syllogism',
  'target_state_dict',
  'current_state_dict',
  'resin_dsl',
  'custom_margins',
  'vram_ratio',
  'alpha_cbf',
  'invariant_id',
  'invariant_statement',
  'invariant_formal_repr',
  'commit_on_approve',
  'provider',
  'model_id',
  'provider_base_url',
  'auth_scheme',
]);

const PROBE_ANSWER_REQUEST_KEYS = new Set([
  'empirical_fact',
  'request_id',
  'updated_claims',
  'updated_target_state',
  'declarations',
  'tracked_premises',
  'sandbox_code',
  'custom_margins',
  'provider',
  'model_id',
  'provider_base_url',
  'auth_scheme',
]);

const APPROVE_JOB_REQUEST_KEYS = new Set(['developer_id', 'note', 'commit_invariant']);

const EVALUATE_POLICY_REQUEST_KEYS = new Set([
  'desire_goal',
  'observation_count',
  'stale_observation_count',
  'failed_test_count',
  'unresolved_core_hashes',
  'repeated_core_count',
  'why_depth',
  'has_candidate_patch',
  'custom_margins',
]);

const CANCEL_JOB_REQUEST_KEYS = new Set(['reason', 'enter_sleep']);

const SLEEP_REQUEST_KEYS = new Set(['workspace_id', 'unload_local_vram', 'flush_wal']);

export function sanitizeStrictWirePayload<T extends object>(
  schemaName: string,
  payload: T,
  allowedKeys: ReadonlySet<string>,
): Record<string, unknown> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new WireSchemaValidationError(
      schemaName,
      [],
      `Wire schema "${schemaName}" requires a plain JSON object.`,
    );
  }
  const rec = payload as Record<string, unknown>;
  const unexpected: string[] = [];
  const out: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(rec)) {
    if (!allowedKeys.has(key)) {
      unexpected.push(key);
      continue;
    }
    if (value !== undefined) {
      out[key] = value;
    }
  }

  if (unexpected.length > 0) {
    throw new WireSchemaValidationError(schemaName, unexpected);
  }

  if (Array.isArray(out['tracked_premises'])) {
    out['tracked_premises'] = (out['tracked_premises'] as TrackedPremiseInput[]).map((item) =>
      sanitizeStrictWirePayload('TrackedPremiseInput', item, TRACKED_PREMISE_KEYS),
    );
  }

  return out;
}

export interface ParsedSseFrame {
  readonly id?: string;
  readonly event?: string;
  readonly data: string;
}

/**
 * Stateful, chunk-safe W3C Server-Sent Events parser capable of reassembling
 * arbitrarily split UTF-8 byte streams, CRLF/LF/CR boundaries, and multi-line `data:` frames.
 */
export class IncrementalSseParser {
  private readonly _decoder = new TextDecoder('utf-8');
  private _buffer = '';
  private _pendingCr = false;
  private _currentId: string | undefined;
  private _currentEvent: string | undefined;
  private _currentDataLines: string[] = [];

  public feed(chunk: string | Uint8Array): ParsedSseFrame[] {
    const decoded =
      typeof chunk === 'string' ? chunk : this._decoder.decode(chunk, { stream: true });

    if (decoded.length === 0) {
      return [];
    }

    let normalized = decoded;
    if (this._pendingCr) {
      this._pendingCr = false;
      if (normalized.startsWith('\n')) {
        normalized = normalized.slice(1);
      }
    }
    if (normalized.endsWith('\r')) {
      this._pendingCr = true;
      normalized = `${normalized.slice(0, -1)}\n`;
    }
    normalized = normalized.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

    this._buffer += normalized;
    const frames: ParsedSseFrame[] = [];

    let newlineIdx = this._buffer.indexOf('\n');
    while (newlineIdx !== -1) {
      const line = this._buffer.slice(0, newlineIdx);
      this._buffer = this._buffer.slice(newlineIdx + 1);
      this._processLine(line, frames);
      newlineIdx = this._buffer.indexOf('\n');
    }

    return frames;
  }

  public flush(): ParsedSseFrame[] {
    const tail = this._decoder.decode();
    const frames: ParsedSseFrame[] = [];
    if (tail) {
      frames.push(...this.feed(tail));
    }
    if (this._buffer.length > 0) {
      const remaining = this._buffer;
      this._buffer = '';
      this._processLine(remaining, frames);
    }
    this._dispatchFrameIfReady(frames);
    return frames;
  }

  private _processLine(line: string, out: ParsedSseFrame[]): void {
    if (line === '') {
      this._dispatchFrameIfReady(out);
      return;
    }
    if (line.startsWith(':')) {
      return;
    }

    const colonIdx = line.indexOf(':');
    let field: string;
    let value: string;
    if (colonIdx === -1) {
      field = line;
      value = '';
    } else {
      field = line.slice(0, colonIdx);
      value = line.slice(colonIdx + 1);
      if (value.startsWith(' ')) {
        value = value.slice(1);
      }
    }

    switch (field) {
      case 'id':
        if (!value.includes('\0')) {
          this._currentId = value;
        }
        break;
      case 'event':
        this._currentEvent = value;
        break;
      case 'data':
        this._currentDataLines.push(value);
        break;
      default:
        break;
    }
  }

  private _dispatchFrameIfReady(out: ParsedSseFrame[]): void {
    if (this._currentDataLines.length === 0) {
      this._currentEvent = undefined;
      return;
    }
    const data = this._currentDataLines.join('\n');
    out.push({
      id: this._currentId,
      event: this._currentEvent,
      data,
    });
    this._currentEvent = undefined;
    this._currentDataLines = [];
  }
}

export function parseCertifierSseFrame(frame: ParsedSseFrame): CertifierStreamEvent {
  const parsed = JSON.parse(frame.data) as CertifierStreamEvent;
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    typeof parsed.seq !== 'number' ||
    typeof parsed.job_id !== 'string' ||
    typeof parsed.workspace_id !== 'string' ||
    typeof parsed.event_type !== 'string' ||
    typeof parsed.fsm_state !== 'string'
  ) {
    throw new Error('Malformed CertifierStreamEvent JSON payload in SSE frame.');
  }
  if (frame.event && frame.event !== (parsed.event_type as CertifierEventType)) {
    throw new Error(
      `SSE frame event mismatch: header="${frame.event}" vs payload.event_type="${parsed.event_type}".`,
    );
  }
  return parsed;
}

export class KytinEngineApiError extends Error {
  public readonly statusCode: number;
  public readonly errorCode: string;

  public constructor(statusCode: number, errorCode: string, detail: string) {
    super(detail);
    this.name = 'KytinEngineApiError';
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

export interface EngineHttpRequest {
  readonly method: 'GET' | 'POST';
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body?: string;
  readonly signal?: AbortSignal;
}

export interface EngineJsonResponse {
  readonly statusCode: number;
  readonly bodyText: string;
}

export interface IKytinEngineTransport {
  requestJson(req: EngineHttpRequest): Promise<EngineJsonResponse>;
  openStream(req: EngineHttpRequest): AsyncIterable<string | Uint8Array>;
}

export interface KytinEngineClientOptions {
  readonly baseUrl?: string;
  readonly socketPath?: string;
  readonly timeoutMs?: number;
  readonly operatorToken?: string;
  readonly transport?: IKytinEngineTransport;
}

function createNodeHttpTransport(options: {
  baseUrl: string;
  socketPath?: string;
  timeoutMs: number;
}): IKytinEngineTransport {
  const parsedBase = new URL(options.baseUrl);
  const isHttps = !options.socketPath && parsedBase.protocol === 'https:';
  const httpMod = isHttps ? https : http;
  const basePathPrefix = parsedBase.pathname === '/' ? '' : parsedBase.pathname.replace(/\/$/, '');

  const buildRequestOptions = (req: EngineHttpRequest): http.RequestOptions => {
    const joinedPath = `${basePathPrefix}${req.path}`;
    if (options.socketPath) {
      return {
        socketPath: options.socketPath,
        path: joinedPath,
        method: req.method,
        headers: req.headers,
      };
    }
    return {
      protocol: parsedBase.protocol,
      hostname: parsedBase.hostname,
      port: parsedBase.port || (isHttps ? 443 : 80),
      path: joinedPath,
      method: req.method,
      headers: req.headers,
    };
  };

  return {
    requestJson(req: EngineHttpRequest): Promise<EngineJsonResponse> {
      return new Promise<EngineJsonResponse>((resolve, reject) => {
        if (req.signal?.aborted) {
          reject(createAbortError());
          return;
        }

        const outgoing = httpMod.request(buildRequestOptions(req), (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            cleanupAbort();
            resolve({
              statusCode: res.statusCode ?? 500,
              bodyText: Buffer.concat(chunks).toString('utf8'),
            });
          });
          res.on('error', (err) => {
            cleanupAbort();
            reject(err);
          });
        });

        const onAbort = (): void => {
          outgoing.destroy(createAbortError());
        };
        const cleanupAbort = (): void => {
          req.signal?.removeEventListener('abort', onAbort);
        };
        req.signal?.addEventListener('abort', onAbort, { once: true });

        outgoing.setTimeout(options.timeoutMs, () => {
          outgoing.destroy(
            new Error(`Kytin engine HTTP request timed out after ${options.timeoutMs}ms`),
          );
        });
        outgoing.on('error', (err) => {
          cleanupAbort();
          reject(err);
        });

        if (req.body !== undefined) {
          outgoing.write(req.body, 'utf8');
        }
        outgoing.end();
      });
    },

    async *openStream(req: EngineHttpRequest): AsyncIterable<string | Uint8Array> {
      if (req.signal?.aborted) {
        throw createAbortError();
      }

      const queue: Array<
        | { kind: 'chunk'; value: Uint8Array }
        | { kind: 'end' }
        | { kind: 'error'; error: unknown }
      > = [];
      let notify: (() => void) | null = null;

      const push = (
        item:
          | { kind: 'chunk'; value: Uint8Array }
          | { kind: 'end' }
          | { kind: 'error'; error: unknown },
      ): void => {
        queue.push(item);
        if (notify) {
          const fn = notify;
          notify = null;
          fn();
        }
      };

      const outgoing = httpMod.request(buildRequestOptions(req), (res) => {
        const statusCode = res.statusCode ?? 500;
        if (statusCode >= 400) {
          const errChunks: Buffer[] = [];
          res.on('data', (c: Buffer) => errChunks.push(c));
          res.on('end', () => {
            const bodyText = Buffer.concat(errChunks).toString('utf8');
            push({
              kind: 'error',
              error: parseApiErrorResponse(statusCode, bodyText),
            });
          });
          return;
        }
        res.on('data', (chunk: Buffer) => {
          push({ kind: 'chunk', value: new Uint8Array(chunk) });
        });
        res.on('end', () => {
          push({ kind: 'end' });
        });
        res.on('error', (err) => {
          push({ kind: 'error', error: err });
        });
      });

      const onAbort = (): void => {
        const abortErr = createAbortError();
        outgoing.destroy(abortErr);
        push({ kind: 'error', error: abortErr });
      };
      req.signal?.addEventListener('abort', onAbort, { once: true });

      outgoing.on('error', (err) => {
        push({ kind: 'error', error: err });
      });
      outgoing.end();

      try {
        while (true) {
          if (queue.length === 0) {
            await new Promise<void>((resolve) => {
              notify = resolve;
            });
          }
          const next = queue.shift();
          if (!next) {
            continue;
          }
          if (next.kind === 'chunk') {
            yield next.value;
          } else if (next.kind === 'end') {
            return;
          } else {
            throw next.error;
          }
        }
      } finally {
        req.signal?.removeEventListener('abort', onAbort);
        outgoing.destroy();
      }
    },
  };
}

function parseApiErrorResponse(
  statusCode: number,
  bodyText: string,
  ...secrets: Array<string | undefined>
): KytinEngineApiError {
  const safeBody = redactSecretValue(bodyText, ...secrets);
  try {
    const parsed = JSON.parse(safeBody) as { error?: string; detail?: unknown };
    const code = typeof parsed.error === 'string' ? parsed.error : `http_${statusCode}`;
    const detail =
      typeof parsed.detail === 'string'
        ? parsed.detail
        : parsed.detail !== undefined
          ? JSON.stringify(parsed.detail)
          : safeBody || `HTTP ${statusCode}`;
    return new KytinEngineApiError(statusCode, code, redactSecretValue(detail, ...secrets));
  } catch {
    return new KytinEngineApiError(
      statusCode,
      `http_${statusCode}`,
      safeBody || `HTTP ${statusCode}`,
    );
  }
}

export interface ProviderAuthCallOptions {
  readonly apiKey?: string;
  readonly operatorToken?: string;
  readonly signal?: AbortSignal;
}

export interface CertifyJobStreamCallOptions extends ProviderAuthCallOptions {
  readonly onEvent?: (event: CertifierStreamEvent) => void;
  readonly streamEvents?: boolean;
}

export interface CertifyJobWithEventsResponse extends CertifyJobResponse {
  readonly events: readonly CertifierStreamEvent[];
}

export class KytinEngineClient {
  public readonly endpointDescription: string;
  private readonly _transport: IKytinEngineTransport;
  private readonly _defaultOperatorToken?: string;
  private _capabilities: Set<string> = new Set<string>();
  private _capabilitiesDiscovered = false;

  public constructor(options: KytinEngineClientOptions = {}) {
    const baseUrl = (options.baseUrl ?? 'http://127.0.0.1:8090').replace(/\/$/, '');
    this.endpointDescription = options.socketPath ? `unix://${options.socketPath}` : baseUrl;
    this._defaultOperatorToken = options.operatorToken;
    this._transport =
      options.transport ??
      createNodeHttpTransport({
        baseUrl,
        socketPath: options.socketPath,
        timeoutMs: options.timeoutMs ?? 30_000,
      });
  }

  public get capabilities(): readonly string[] {
    return Array.from(this._capabilities);
  }

  public get capabilitiesDiscovered(): boolean {
    return this._capabilitiesDiscovered;
  }

  public seedCapabilities(capabilities?: readonly string[] | null): void {
    this._capabilities = new Set(
      Array.isArray(capabilities)
        ? capabilities.filter((c): c is string => typeof c === 'string' && c.length > 0)
        : [],
    );
    this._capabilitiesDiscovered = true;
  }

  public hasCapability(capability: KytinServerCapability): boolean {
    return this._capabilities.has(capability);
  }

  private _buildAuthHeaders(
    auth: ProviderAuthCallOptions | undefined,
    includeJsonContentType = false,
  ): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (includeJsonContentType) {
      headers['Content-Type'] = 'application/json';
    }
    if (auth?.apiKey !== undefined) {
      headers['X-Kytin-Provider-Key'] = auth.apiKey;
      headers['X-Kytin-Auth-Scheme'] = 'api_key';
    }
    const opToken = auth?.operatorToken ?? this._defaultOperatorToken;
    if (opToken !== undefined && opToken.length > 0) {
      headers['X-Kytin-Operator-Token'] = opToken;
    }
    return headers;
  }

  private async _callJson<T>(
    method: 'GET' | 'POST',
    reqPath: string,
    bodyObj?: unknown,
    auth?: ProviderAuthCallOptions,
  ): Promise<T> {
    const apiKey = auth?.apiKey;
    const opToken = auth?.operatorToken ?? this._defaultOperatorToken;
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    const headers = this._buildAuthHeaders(auth, body !== undefined);
    if (body !== undefined) {
      headers['Content-Length'] = String(Buffer.byteLength(body, 'utf8'));
    }

    try {
      const response = await this._transport.requestJson({
        method,
        path: reqPath,
        headers,
        body,
        signal: auth?.signal,
      });
      if (response.statusCode >= 400) {
        throw parseApiErrorResponse(response.statusCode, response.bodyText, apiKey, opToken);
      }
      return JSON.parse(response.bodyText) as T;
    } catch (err) {
      if (err instanceof KytinEngineApiError || err instanceof WireSchemaValidationError) {
        throw err;
      }
      if (err instanceof Error && err.name === 'AbortError') {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(redactSecretValue(msg, apiKey, opToken));
    }
  }

  /**
   * `GET /health`
   */
  public async health(signal?: AbortSignal): Promise<HealthResponse> {
    const health = await this._callJson<HealthResponse>('GET', '/health', undefined, { signal });
    this.seedCapabilities(health.capabilities);
    return health;
  }

  public checkHealth(signal?: AbortSignal): Promise<HealthResponse> {
    return this.health(signal);
  }

  /**
   * `GET /v1/workspaces/{workspace_id}/invariants`
   */
  public async listInvariants(workspaceId: string, signal?: AbortSignal): Promise<InvariantListResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    return this._callJson<InvariantListResponse>(
      'GET',
      `/v1/workspaces/${encodeURIComponent(validWs)}/invariants`,
      undefined,
      { signal },
    );
  }

  /**
   * `POST /v1/workspaces/{workspace_id}/invariants/lock`
   */
  public async lockInvariant(
    workspaceId: string,
    request: LockInvariantRequest,
    auth?: ProviderAuthCallOptions,
  ): Promise<LockInvariantResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const wirePayload = sanitizeStrictWirePayload(
      'LockInvariantRequest',
      request,
      LOCK_INVARIANT_REQUEST_KEYS,
    );
    return this._callJson<LockInvariantResponse>(
      'POST',
      `/v1/workspaces/${encodeURIComponent(validWs)}/invariants/lock`,
      wirePayload,
      auth,
    );
  }

  /**
   * `POST /v1/workspaces/{workspace_id}/policy/evaluate`
   */
  public async evaluatePolicy(
    workspaceId: string,
    request: EvaluatePolicyRequest,
    signal?: AbortSignal,
  ): Promise<EvaluatePolicyResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const cleaned = sanitizeStrictWirePayload(
      'EvaluatePolicyRequest',
      request,
      EVALUATE_POLICY_REQUEST_KEYS,
    );
    if (typeof cleaned['desire_goal'] !== 'string' || !cleaned['desire_goal'].trim()) {
      throw new WireSchemaValidationError(
        'EvaluatePolicyRequest',
        [],
        'EvaluatePolicyRequest requires a non-empty snake_case "desire_goal".',
      );
    }
    const wirePayload = {
      desire_goal: cleaned['desire_goal'],
      observation_count: (cleaned['observation_count'] as number | undefined) ?? 0,
      stale_observation_count: (cleaned['stale_observation_count'] as number | undefined) ?? 0,
      failed_test_count: (cleaned['failed_test_count'] as number | undefined) ?? 0,
      unresolved_core_hashes: Array.isArray(cleaned['unresolved_core_hashes'])
        ? [...(cleaned['unresolved_core_hashes'] as string[])]
        : [],
      repeated_core_count: (cleaned['repeated_core_count'] as number | undefined) ?? 0,
      why_depth: (cleaned['why_depth'] as number | undefined) ?? 0,
      has_candidate_patch: (cleaned['has_candidate_patch'] as boolean | undefined) ?? false,
      custom_margins:
        cleaned['custom_margins'] && typeof cleaned['custom_margins'] === 'object'
          ? { ...(cleaned['custom_margins'] as Record<string, number>) }
          : {},
    };
    return this._callJson<EvaluatePolicyResponse>(
      'POST',
      `/v1/workspaces/${encodeURIComponent(validWs)}/policy/evaluate`,
      wirePayload,
      { signal },
    );
  }

  /**
   * `POST /v1/workspaces/{workspace_id}/jobs/certify`
   */
  public async startCertifyJob(
    workspaceId: string,
    request: CertifyJobRequest,
    auth?: ProviderAuthCallOptions,
  ): Promise<CertifyJobResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const wirePayload = sanitizeStrictWirePayload(
      'CertifyJobRequest',
      request,
      CERTIFY_JOB_REQUEST_KEYS,
    );
    return this._callJson<CertifyJobResponse>(
      'POST',
      `/v1/workspaces/${encodeURIComponent(validWs)}/jobs/certify`,
      wirePayload,
      auth,
    );
  }

  /**
   * `GET /v1/workspaces/{workspace_id}/jobs/{job_id}/stream?since_seq=...`
   */
  public async *streamJobEvents(
    workspaceId: string,
    jobId: string,
    options: { sinceSeq?: number; signal?: AbortSignal } = {},
  ): AsyncIterable<CertifierStreamEvent> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const sinceSeq = Math.max(0, Math.trunc(options.sinceSeq ?? 0));
    const reqPath = `/v1/workspaces/${encodeURIComponent(validWs)}/jobs/${encodeURIComponent(jobId)}/stream?since_seq=${sinceSeq}`;

    const parser = new IncrementalSseParser();
    const byteStream = this._transport.openStream({
      method: 'GET',
      path: reqPath,
      headers: {
        Accept: 'text/event-stream',
        'Cache-Control': 'no-cache',
      },
      signal: options.signal,
    });

    for await (const chunk of byteStream) {
      if (options.signal?.aborted) {
        throw createAbortError();
      }
      const frames = parser.feed(chunk);
      for (const frame of frames) {
        if (options.signal?.aborted) {
          throw createAbortError();
        }
        yield parseCertifierSseFrame(frame);
      }
    }

    for (const frame of parser.flush()) {
      yield parseCertifierSseFrame(frame);
    }
  }

  /**
   * Starts a certification job (`POST .../jobs/certify`) and streams all emitted SSE events
   * (`GET .../jobs/{job_id}/stream?since_seq=0`), invoking `options.onEvent` as frames arrive.
   */
  public async certifyJob(
    workspaceId: string,
    request: CertifyJobRequest,
    options?: CertifyJobStreamCallOptions,
  ): Promise<CertifyJobWithEventsResponse> {
    const job = await this.startCertifyJob(workspaceId, request, options);
    const events: CertifierStreamEvent[] = [];
    if (options?.streamEvents !== false) {
      for await (const ev of this.streamJobEvents(workspaceId, job.job_id, {
        sinceSeq: 0,
        signal: options?.signal,
      })) {
        events.push(ev);
        options?.onEvent?.(ev);
      }
    }
    return {
      ...job,
      events,
    };
  }

  /**
   * `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/probe-answer`
   */
  public async submitProbeAnswer(
    workspaceId: string,
    jobId: string,
    request: ProbeAnswerRequest,
    auth?: ProviderAuthCallOptions,
  ): Promise<CertifyJobResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const wirePayload = sanitizeStrictWirePayload(
      'ProbeAnswerRequest',
      request,
      PROBE_ANSWER_REQUEST_KEYS,
    );
    return this._callJson<CertifyJobResponse>(
      'POST',
      `/v1/workspaces/${encodeURIComponent(validWs)}/jobs/${encodeURIComponent(jobId)}/probe-answer`,
      wirePayload,
      auth,
    );
  }

  /**
   * `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/approve`
   */
  public async approveJob(
    workspaceId: string,
    jobId: string,
    request: ApproveJobRequest = {},
    signal?: AbortSignal,
  ): Promise<ApproveJobResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const wirePayload = sanitizeStrictWirePayload(
      'ApproveJobRequest',
      request,
      APPROVE_JOB_REQUEST_KEYS,
    );
    return this._callJson<ApproveJobResponse>(
      'POST',
      `/v1/workspaces/${encodeURIComponent(validWs)}/jobs/${encodeURIComponent(jobId)}/approve`,
      wirePayload,
      { signal },
    );
  }

  /**
   * `POST /v1/workspaces/{workspace_id}/jobs/{job_id}/cancel`
   */
  public async cancelJob(
    workspaceId: string,
    jobId: string,
    request: CancelJobRequest = {},
    options?: { signal?: AbortSignal; operatorToken?: string } | AbortSignal,
  ): Promise<CancelJobResponse> {
    const validWs = assertValidWorkspaceId(workspaceId);
    const cleaned = sanitizeStrictWirePayload(
      'CancelJobRequest',
      request,
      CANCEL_JOB_REQUEST_KEYS,
    );
    const wirePayload = {
      reason: (cleaned['reason'] as string | undefined) ?? 'user_cancelled',
      enter_sleep: (cleaned['enter_sleep'] as boolean | undefined) ?? false,
    };
    const isAbortSignal =
      options !== undefined && typeof (options as AbortSignal).aborted === 'boolean';
    const auth: ProviderAuthCallOptions = isAbortSignal
      ? { signal: options as AbortSignal }
      : {
          signal: (options as { signal?: AbortSignal; operatorToken?: string } | undefined)?.signal,
          operatorToken: (options as { signal?: AbortSignal; operatorToken?: string } | undefined)
            ?.operatorToken,
        };
    return this._callJson<CancelJobResponse>(
      'POST',
      `/v1/workspaces/${encodeURIComponent(validWs)}/jobs/${encodeURIComponent(jobId)}/cancel`,
      wirePayload,
      auth,
    );
  }

  /**
   * `POST /v1/sleep`
   */
  public async enterSleep(
    request: SleepRequest = {},
    options?: { signal?: AbortSignal; operatorToken?: string } | AbortSignal,
  ): Promise<SleepResponse> {
    const cleaned = sanitizeStrictWirePayload('SleepRequest', request, SLEEP_REQUEST_KEYS);
    const rawWs = cleaned['workspace_id'];
    const wsId =
      rawWs !== undefined && rawWs !== null ? assertValidWorkspaceId(String(rawWs)) : null;
    const wirePayload = {
      workspace_id: wsId,
      unload_local_vram: (cleaned['unload_local_vram'] as boolean | undefined) ?? true,
      flush_wal: (cleaned['flush_wal'] as boolean | undefined) ?? true,
    };
    const isAbortSignal =
      options !== undefined && typeof (options as AbortSignal).aborted === 'boolean';
    const auth: ProviderAuthCallOptions = isAbortSignal
      ? { signal: options as AbortSignal }
      : {
          signal: (options as { signal?: AbortSignal; operatorToken?: string } | undefined)?.signal,
          operatorToken: (options as { signal?: AbortSignal; operatorToken?: string } | undefined)
            ?.operatorToken,
        };
    return this._callJson<SleepResponse>('POST', '/v1/sleep', wirePayload, auth);
  }
}

export { KytinEngineClient as KytinCertifierClient };
