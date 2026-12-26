/**
 * Shared CLI Runtime Context & Ephemeral Sidecar Helper (`context.ts`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  KytinEngineClient,
  KytinReceiptLedgerSigner,
  KytinRoutingConfigStore,
  KytinSecretVault,
  KytinSidecarSupervisor,
  KytinVramMonitor,
  type IKytinBdiRuntime,
  type IKytinMasterKeyStore,
  type IVramProbe,
  type KytinSidecarSupervisorOptions,
  type SidecarDiscoveryHooks,
} from '@kytin/core';
import type { CliIo } from './ui/io.js';

export interface CliServicesOverrides {
  readonly configPath?: string;
  readonly vaultPath?: string;
  readonly masterKeyPath?: string;
  readonly masterKeyStore?: IKytinMasterKeyStore;
  readonly allowInsecureKeyfile?: boolean;
  readonly routingStore?: KytinRoutingConfigStore;
  readonly secretVault?: KytinSecretVault;
  readonly vramMonitor?: KytinVramMonitor;
  readonly vramProbe?: IVramProbe;
  readonly engineClient?: KytinEngineClient;
  readonly engineBaseUrl?: string;
  readonly bdiRuntime?: IKytinBdiRuntime;
  readonly discoveryHooks?: SidecarDiscoveryHooks;
  readonly sidecarSupervisorOptions?: KytinSidecarSupervisorOptions;
}

export interface ResolvedCliServices {
  readonly io: CliIo;
  readonly routingStore: KytinRoutingConfigStore;
  readonly secretVault: KytinSecretVault;
  readonly receiptSigner: KytinReceiptLedgerSigner;
  readonly vramMonitor: KytinVramMonitor;
  readonly discoveryHooks: SidecarDiscoveryHooks;
}

export function deriveStableWorkspaceId(workspaceDir: string): string {
  const resolved = path.resolve(workspaceDir);
  const base = path
    .basename(resolved)
    .replace(/[^a-zA-Z0-9_-]+/g, '_')
    .replace(/^[^a-zA-Z0-9]+/, '')
    .slice(0, 32);
  const hash = crypto.createHash('sha256').update(resolved, 'utf8').digest('hex').slice(0, 10);
  const prefix = base.length > 0 ? base : 'ws';
  return `${prefix}_${hash}`;
}

export function resolveCliServices(
  io: CliIo,
  overrides: CliServicesOverrides = {},
): ResolvedCliServices {
  const kytinHome = io.env['KYTIN_HOME']?.trim() || path.join(io.homedir, '.kytin');
  const configPath = overrides.configPath ?? path.join(kytinHome, 'config.json');
  const vaultPath = overrides.vaultPath ?? path.join(kytinHome, 'vault.enc.json');
  const masterKeyPath = overrides.masterKeyPath ?? path.join(kytinHome, 'vault.master.key');

  const routingStore =
    overrides.routingStore ?? new KytinRoutingConfigStore({ configPath });
  const secretVault =
    overrides.secretVault ??
    new KytinSecretVault({
      storagePath: vaultPath,
      legacyMasterKeyPath: masterKeyPath,
      env: io.env,
      ...(overrides.masterKeyStore ? { masterKeyStore: overrides.masterKeyStore } : {}),
      ...(overrides.allowInsecureKeyfile !== undefined
        ? { allowInsecureKeyfile: overrides.allowInsecureKeyfile }
        : {}),
    });
  const receiptSigner = new KytinReceiptLedgerSigner({ secretVault });
  const vramMonitor =
    overrides.vramMonitor ??
    new KytinVramMonitor(overrides.vramProbe ? { probe: overrides.vramProbe } : {});

  const cfg = routingStore.getConfig();
  const discoveryHooks: SidecarDiscoveryHooks = {
    platform: io.platform,
    arch: io.arch,
    env: io.env,
    homedir: io.homedir,
    customSidecarPath:
      overrides.discoveryHooks?.customSidecarPath ?? cfg.customSidecarPath ?? null,
    ...overrides.discoveryHooks,
  };

  return {
    io,
    routingStore,
    secretVault,
    receiptSigner,
    vramMonitor,
    discoveryHooks,
  };
}

/**
 * Connects to an existing `KytinEngineClient` / `--engine-url` if provided, OR spawns
 * `kytin-certifier` ephemerally on a random `127.0.0.1` port and guarantees clean
 * `SIGTERM`/`SIGKILL` reaping in `finally` (including on `SIGINT`/`SIGTERM`).
 */
export async function withManagedOrInjectedEngine<T>(
  services: ResolvedCliServices,
  overrides: CliServicesOverrides,
  fn: (client: KytinEngineClient) => Promise<T>,
  options: { readonly useTempDataRoot?: boolean; readonly dataRoot?: string } = {},
): Promise<T> {
  if (overrides.engineClient) {
    return fn(overrides.engineClient);
  }
  const explicitUrl =
    overrides.engineBaseUrl ?? services.io.env['KYTIN_ENGINE_URL']?.trim() ?? '';
  if (explicitUrl) {
    const client = new KytinEngineClient({ baseUrl: explicitUrl });
    return fn(client);
  }

  const tempDataDir =
    options.dataRoot ??
    (options.useTempDataRoot !== false
      ? fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-cli-sidecar-'))
      : undefined);

  const supervisor = new KytinSidecarSupervisor({
    host: '127.0.0.1',
    port: 0,
    skipInitialSleep: true,
    ...(tempDataDir ? { dataRoot: tempDataDir } : {}),
    discoveryHooks: services.discoveryHooks,
    customSidecarPath: services.routingStore.getConfig().customSidecarPath ?? null,
    ...overrides.sidecarSupervisorOptions,
  });

  const onSignal = (): void => {
    void supervisor.shutdown().catch(() => {});
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    await supervisor.start();
    const client = supervisor.createClient();
    return await fn(client);
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    await supervisor.shutdown().catch(() => {});
    if (tempDataDir && !options.dataRoot) {
      fs.rmSync(tempDataDir, { recursive: true, force: true });
    }
  }
}
