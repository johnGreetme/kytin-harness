/**
 * Hardware GPU / Unified-Memory VRAM Governance (`hardware/vramMonitor.ts`).
 *
 * Guarantees:
 *   1. Probes NVIDIA `nvidia-smi` CSV (Linux/Windows) or macOS `vm_stat` + `sysctl -n hw.memsize`
 *      strictly via `spawn(..., { shell: false })` with a bounded `3000ms` timeout.
 *   2. Injectable `IVramProbe` + pure parsers (`parseNvidiaSmiCsv`, `parseMacOsVmStat`) and
 *      graceful headless/CPU fallback (`{ available: false, vramHeadroomMargin: 1.0 }`).
 *   3. Feeds live VRAM headroom into CBF `custom_margins` (`HOST_VRAM_HEADROOM_MARGIN_KEY`) /
 *      `vram_ratio` and triggers `enterSleep({ unload_local_vram: true, flush_wal: true })`
 *      before heavy local builds whenever headroom `< 0.25` and no sibling job holds local VRAM.
 */

import { spawn } from 'node:child_process';
import { createAbortError } from '../common/fs.js';
import {
  HOST_VRAM_HEADROOM_MARGIN_KEY,
  isHeavyLocalBuildCommand,
  VRAM_AUTO_SLEEP_THRESHOLD,
  type HardwareTelemetrySnapshot,
  type SleepRequest,
  type SleepResponse,
} from '../common/types.js';

export const DEFAULT_VRAM_PROBE_TIMEOUT_MS = 3_000;
export const DEFAULT_VRAM_CACHE_TTL_MS = 2_000;

export interface IVramProbe {
  probe(signal?: AbortSignal): Promise<HardwareTelemetrySnapshot>;
}

export interface KytinVramMonitorOptions {
  readonly probe?: IVramProbe;
  readonly timeoutMs?: number;
  readonly cacheTtlMs?: number;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
}

function clampUnit(value: number): number {
  if (!Number.isFinite(value)) {
    return 1.0;
  }
  if (value < 0) {
    return 0;
  }
  if (value > 1) {
    return 1;
  }
  return Math.round(value * 10_000) / 10_000;
}

export function buildUnavailableHardwareTelemetry(
  errorMessage?: string | null,
  sampledAt = new Date().toISOString(),
): HardwareTelemetrySnapshot {
  return {
    available: false,
    backend: 'unavailable',
    deviceName: null,
    totalMemoryMb: null,
    usedMemoryMb: null,
    freeMemoryMb: null,
    vramHeadroomMargin: 1.0,
    sampledAt,
    errorMessage: errorMessage ?? null,
  };
}

/**
 * Pure parser for `nvidia-smi --query-gpu=name,memory.total,memory.used,memory.free --format=csv,noheader,nounits`.
 */
export function parseNvidiaSmiCsv(
  stdout: string,
  sampledAt = new Date().toISOString(),
): HardwareTelemetrySnapshot | null {
  const lines = (stdout ?? '')
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  if (lines.length === 0) {
    return null;
  }

  let totalMb = 0;
  let usedMb = 0;
  let freeMb = 0;
  const names: string[] = [];

  for (const line of lines) {
    const cols = line.split(',').map((c) => c.trim());
    if (cols.length < 4) {
      continue;
    }
    const name = cols[0] || 'NVIDIA GPU';
    const total = Number.parseFloat(cols[1]!);
    const used = Number.parseFloat(cols[2]!);
    const free = Number.parseFloat(cols[3]!);
    if (!Number.isFinite(total) || total <= 0) {
      continue;
    }
    const safeUsed =
      Number.isFinite(used) && used >= 0
        ? used
        : Math.max(0, total - (Number.isFinite(free) ? free : 0));
    const safeFree = Number.isFinite(free) && free >= 0 ? free : Math.max(0, total - safeUsed);
    names.push(name);
    totalMb += total;
    usedMb += safeUsed;
    freeMb += safeFree;
  }

  if (names.length === 0 || totalMb <= 0) {
    return null;
  }

  const deviceName =
    names.length === 1
      ? names[0]!
      : `${names[0]!} (+${names.length - 1} GPU${names.length - 1 === 1 ? '' : 's'})`;
  const roundedTotal = Math.round(totalMb);
  const roundedUsed = Math.round(usedMb);
  const roundedFree = Math.round(freeMb);

  return {
    available: true,
    backend: 'nvidia_smi',
    deviceName,
    totalMemoryMb: roundedTotal,
    usedMemoryMb: roundedUsed,
    freeMemoryMb: roundedFree,
    vramHeadroomMargin: clampUnit(roundedFree / roundedTotal),
    sampledAt,
    errorMessage: null,
  };
}

/**
 * Pure parser for macOS `vm_stat` + `sysctl -n hw.memsize` output on Apple Silicon unified memory.
 */
export function parseMacOsVmStat(
  vmStatStdout: string,
  totalMemBytes: number,
  options: {
    readonly deviceName?: string | null;
    readonly sampledAt?: string;
  } = {},
): HardwareTelemetrySnapshot | null {
  if (!vmStatStdout || !Number.isFinite(totalMemBytes) || totalMemBytes <= 0) {
    return null;
  }

  const pageSizeMatch = /page size of\s+(\d+)\s+bytes/i.exec(vmStatStdout);
  const pageSize = pageSizeMatch ? Number.parseInt(pageSizeMatch[1]!, 10) : 16_384;
  if (!Number.isFinite(pageSize) || pageSize <= 0) {
    return null;
  }

  const extractPages = (labelRe: RegExp): number => {
    const m = labelRe.exec(vmStatStdout);
    if (!m) {
      return 0;
    }
    const parsed = Number.parseInt(m[1]!.replace(/[^\d]/g, ''), 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  };

  const freePages = extractPages(/Pages free:\s*([\d,]+)\.?/i);
  const inactivePages = extractPages(/Pages inactive:\s*([\d,]+)\.?/i);
  const speculativePages = extractPages(/Pages speculative:\s*([\d,]+)\.?/i);
  const purgeablePages = extractPages(/Pages purgeable:\s*([\d,]+)\.?/i);
  const activePages = extractPages(/Pages active:\s*([\d,]+)\.?/i);
  const wiredPages = extractPages(/Pages wired down:\s*([\d,]+)\.?/i);

  if (freePages === 0 && inactivePages === 0 && activePages === 0 && wiredPages === 0) {
    return null;
  }

  const availableBytes = Math.min(
    totalMemBytes,
    (freePages + inactivePages + speculativePages + purgeablePages) * pageSize,
  );
  const totalMemoryMb = Math.max(1, Math.round(totalMemBytes / (1024 * 1024)));
  const freeMemoryMb = Math.min(
    totalMemoryMb,
    Math.max(0, Math.round(availableBytes / (1024 * 1024))),
  );
  const usedMemoryMb = Math.max(0, totalMemoryMb - freeMemoryMb);

  return {
    available: true,
    backend: 'apple_unified',
    deviceName: options.deviceName?.trim() || 'Apple Silicon Unified Memory',
    totalMemoryMb,
    usedMemoryMb,
    freeMemoryMb,
    vramHeadroomMargin: clampUnit(freeMemoryMb / totalMemoryMb),
    sampledAt: options.sampledAt ?? new Date().toISOString(),
    errorMessage: null,
  };
}

function runCommandNoShell(
  command: string,
  args: readonly string[],
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<{ readonly exitCode: number; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(createAbortError('Hardware telemetry probe aborted.'));
      return;
    }

    const child = spawn(command, [...args], {
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const finish = (err: Error | null, exitCode = 1): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (err) {
        reject(err);
      } else {
        resolve({ exitCode, stdout, stderr });
      }
    };

    const onAbort = (): void => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore kill race
      }
      finish(createAbortError('Hardware telemetry probe aborted.'));
    };

    signal?.addEventListener('abort', onAbort, { once: true });

    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore kill race
      }
      finish(new Error(`${command} timed out after ${timeoutMs}ms.`));
    }, timeoutMs);
    timer.unref();

    child.stdout?.on('data', (chunk: Buffer | string) => {
      stdout += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    });

    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderr += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    });

    child.on('error', (err) => {
      finish(err);
    });

    child.on('close', (code) => {
      finish(null, code ?? 1);
    });
  });
}

export class DefaultOsVramProbe implements IVramProbe {
  private readonly _timeoutMs: number;
  private readonly _platform: NodeJS.Platform;
  private readonly _arch: string;

  public constructor(
    options: {
      readonly timeoutMs?: number;
      readonly platform?: NodeJS.Platform;
      readonly arch?: string;
    } = {},
  ) {
    this._timeoutMs = options.timeoutMs ?? DEFAULT_VRAM_PROBE_TIMEOUT_MS;
    this._platform = options.platform ?? process.platform;
    this._arch = options.arch ?? process.arch;
  }

  public async probe(signal?: AbortSignal): Promise<HardwareTelemetrySnapshot> {
    if (this._platform === 'darwin') {
      try {
        const [memRes, vmRes, brandRes] = await Promise.all([
          runCommandNoShell('sysctl', ['-n', 'hw.memsize'], this._timeoutMs, signal),
          runCommandNoShell('vm_stat', [], this._timeoutMs, signal),
          runCommandNoShell('sysctl', ['-n', 'machdep.cpu.brand_string'], this._timeoutMs, signal).catch(
            () => ({ exitCode: 1, stdout: '', stderr: '' }),
          ),
        ]);
        if (memRes.exitCode === 0 && vmRes.exitCode === 0) {
          const totalBytes = Number.parseInt(memRes.stdout.trim(), 10);
          const brand = brandRes.exitCode === 0 ? brandRes.stdout.trim() : '';
          const deviceLabel = brand
            ? `${brand} Unified Memory`
            : this._arch === 'arm64'
              ? 'Apple Silicon Unified Memory'
              : 'macOS Unified Memory';
          const parsed = parseMacOsVmStat(vmRes.stdout, totalBytes, {
            deviceName: deviceLabel,
          });
          if (parsed) {
            return parsed;
          }
        }
      } catch (err) {
        if (err instanceof Error && err.name === 'AbortError') {
          throw err;
        }
        return buildUnavailableHardwareTelemetry(
          err instanceof Error ? err.message : String(err),
        );
      }
      return buildUnavailableHardwareTelemetry('macOS vm_stat telemetry unavailable.');
    }

    try {
      const smiRes = await runCommandNoShell(
        'nvidia-smi',
        ['--query-gpu=name,memory.total,memory.used,memory.free', '--format=csv,noheader,nounits'],
        this._timeoutMs,
        signal,
      );
      if (smiRes.exitCode === 0) {
        const parsed = parseNvidiaSmiCsv(smiRes.stdout);
        if (parsed) {
          return parsed;
        }
      }
      return buildUnavailableHardwareTelemetry(
        smiRes.stderr.trim() || `nvidia-smi exited with code ${smiRes.exitCode}.`,
      );
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw err;
      }
      return buildUnavailableHardwareTelemetry(
        err instanceof Error ? err.message : String(err),
      );
    }
  }
}

export interface HeavyBuildSleepYieldResult {
  readonly yielded: boolean;
  readonly snapshot: HardwareTelemetrySnapshot | null;
  readonly sleepResponse: SleepResponse | null;
}

export class KytinVramMonitor {
  private readonly _probe: IVramProbe;
  private readonly _cacheTtlMs: number;
  private _cachedSnapshot: HardwareTelemetrySnapshot | null = null;
  private _cachedAtMs = 0;

  public constructor(options: KytinVramMonitorOptions = {}) {
    this._probe =
      options.probe ??
      new DefaultOsVramProbe({
        timeoutMs: options.timeoutMs ?? DEFAULT_VRAM_PROBE_TIMEOUT_MS,
        platform: options.platform,
        arch: options.arch,
      });
    this._cacheTtlMs = options.cacheTtlMs ?? DEFAULT_VRAM_CACHE_TTL_MS;
  }

  public async getTelemetry(
    options: { readonly forceRefresh?: boolean; readonly signal?: AbortSignal } = {},
  ): Promise<HardwareTelemetrySnapshot> {
    const now = Date.now();
    if (
      !options.forceRefresh &&
      this._cacheTtlMs > 0 &&
      this._cachedSnapshot &&
      now - this._cachedAtMs < this._cacheTtlMs
    ) {
      return this._cachedSnapshot;
    }

    try {
      const snapshot = await this._probe.probe(options.signal);
      this._cachedSnapshot = snapshot;
      this._cachedAtMs = Date.now();
      return snapshot;
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw err;
      }
      const fallback = buildUnavailableHardwareTelemetry(
        err instanceof Error ? err.message : String(err),
      );
      this._cachedSnapshot = fallback;
      this._cachedAtMs = Date.now();
      return fallback;
    }
  }

  /**
   * Builds a `kytin-certifier` `custom_margins` map (`host_vram_headroom_margin`) without
   * shadowing `kytin-certifier`'s core viability margin names.
   */
  public async buildCbfCustomMargins(
    baseMargins: Readonly<Record<string, number>> = {},
    options: { readonly forceRefresh?: boolean; readonly signal?: AbortSignal } = {},
  ): Promise<Record<string, number>> {
    const snapshot = await this.getTelemetry(options);
    return {
      ...baseMargins,
      [HOST_VRAM_HEADROOM_MARGIN_KEY]: snapshot.vramHeadroomMargin,
    };
  }

  /**
   * Converts a `HardwareTelemetrySnapshot` into `CertifyJobRequest.vram_ratio` (`0.0..1.0`).
   */
  public static toVramRatio(snapshot: HardwareTelemetrySnapshot): number {
    return clampUnit(1 - snapshot.vramHeadroomMargin);
  }

  /**
   * Automatically triggers `enterSleep({ unload_local_vram: true, flush_wal: true })` prior to
   * heavy local builds (`cargo build`, `xcodebuild`, `npm run build`, `pytest`, etc.) whenever
   * available VRAM headroom drops below `0.25` (`VRAM_AUTO_SLEEP_THRESHOLD`) and no concurrent
   * sibling job holds local GPU weights (`activeOtherJobs === 0`).
   */
  public async maybeYieldBeforeHeavyBuild(
    command: string,
    enterSleep: (req: SleepRequest) => Promise<SleepResponse>,
    options: {
      readonly workspaceId?: string | null;
      readonly threshold?: number;
      readonly activeOtherJobs?: number;
      readonly forceRefresh?: boolean;
      readonly signal?: AbortSignal;
    } = {},
  ): Promise<HeavyBuildSleepYieldResult> {
    if (!isHeavyLocalBuildCommand(command)) {
      return { yielded: false, snapshot: null, sleepResponse: null };
    }
    if ((options.activeOtherJobs ?? 0) > 0) {
      return { yielded: false, snapshot: null, sleepResponse: null };
    }
    const snapshot = await this.getTelemetry({
      forceRefresh: options.forceRefresh ?? true,
      signal: options.signal,
    });
    const threshold = options.threshold ?? VRAM_AUTO_SLEEP_THRESHOLD;
    if (!snapshot.available || snapshot.vramHeadroomMargin >= threshold) {
      return { yielded: false, snapshot, sleepResponse: null };
    }
    const sleepResponse = await enterSleep({
      workspace_id: options.workspaceId ?? null,
      unload_local_vram: true,
      flush_wal: true,
    });
    return {
      yielded: true,
      snapshot,
      sleepResponse,
    };
  }

  public invalidateCache(): void {
    this._cachedSnapshot = null;
    this._cachedAtMs = 0;
  }
}
