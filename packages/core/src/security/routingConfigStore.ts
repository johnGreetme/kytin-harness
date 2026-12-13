/**
 * Persistent Non-Secret Harness Configuration Store (`security/routingConfigStore.ts`).
 *
 * Persists `~/.kytin/config.json` (with injectable `configPath` for tests) and recursively
 * strips all secret keys (`apiKey`, `secret`, `token`, `authorization`, `password`, `bearer`,
 * `cookie`, `privateKey`) and raw API key / PEM values before writing JSON to disk.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { KytinEmitter, type IDisposable, type KytinEvent } from '../common/fs.js';
import {
  DEFAULT_KYTIN_HARNESS_CONFIG,
  DEFAULT_SPLIT_POLICY_ROUTING,
  SUPPORTED_LLM_BACKENDS,
  type BdiAutonomyMode,
  type CustomModelConfigEntry,
  type CustomModelInput,
  type KytinHarnessConfig,
  type KytinHarnessConfigPatch,
  type KytinModelTierLabel,
  type KytinProviderId,
  type PolicyModelRoute,
  type SplitPolicyRoutingConfig,
  type TerminalApprovalPolicy,
} from '../common/types.js';
import { normalizeAirGapAllowedLanCidrs } from './airGapGuard.js';

const FORBIDDEN_SECRET_KEY_REGEX =
  /(?:api[_-]?key|secret|token|authorization|password|bearer|credential|cookie|private[_-]?key)/i;

const RAW_SECRET_VALUE_REGEX =
  /(?:^(?:sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{12,}|xai-[A-Za-z0-9_-]{8,}|Bearer\s+\S+)|-----BEGIN(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----)/i;

/**
 * Recursively clones an arbitrary input object while stripping forbidden secret keys
 * and scrubbing raw credential token strings.
 */
export function stripForbiddenSecretFields<T>(value: T): T {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    if (RAW_SECRET_VALUE_REGEX.test(value.trim())) {
      return '' as unknown as T;
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripForbiddenSecretFields(item)) as unknown as T;
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_SECRET_KEY_REGEX.test(k)) {
        continue;
      }
      out[k] = stripForbiddenSecretFields(v);
    }
    return out as T;
  }
  return value;
}

function sanitizeEndpointUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed || RAW_SECRET_VALUE_REGEX.test(trimmed)) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
      return parsed.toString().replace(/\/$/, '');
    }
  } catch {
    // Keep non-URL string if non-secret
  }
  return trimmed;
}

function normalizeTierLabel(raw: unknown): KytinModelTierLabel {
  if (
    raw === 'Local' ||
    raw === 'Fast' ||
    raw === 'Balanced' ||
    raw === 'Deep' ||
    raw === 'Custom'
  ) {
    return raw;
  }
  return 'Custom';
}

function normalizeProvider(
  raw: unknown,
  fallback: KytinProviderId = 'llama_server',
): KytinProviderId {
  if (typeof raw === 'string' && (SUPPORTED_LLM_BACKENDS as readonly string[]).includes(raw)) {
    return raw as KytinProviderId;
  }
  return fallback;
}

function normalizeRoute(raw: unknown, fallback: PolicyModelRoute): PolicyModelRoute {
  if (!raw || typeof raw !== 'object') {
    return { ...fallback };
  }
  const rec = stripForbiddenSecretFields(raw as Record<string, unknown>);
  const provider = normalizeProvider(rec['provider'], fallback.provider);
  const modelId =
    rec['modelId'] === null
      ? null
      : typeof rec['modelId'] === 'string' && rec['modelId'].trim()
        ? rec['modelId'].trim()
        : fallback.modelId;
  const endpointUrl =
    rec['endpointUrl'] === null
      ? null
      : sanitizeEndpointUrl(rec['endpointUrl']) ?? fallback.endpointUrl ?? null;
  return {
    provider,
    modelId,
    endpointUrl,
  };
}

function normalizeCustomModelEntry(raw: unknown): CustomModelConfigEntry | null {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const rec = stripForbiddenSecretFields(raw as Record<string, unknown>);
  const providerRaw = rec['provider'];
  if (
    typeof providerRaw !== 'string' ||
    !(SUPPORTED_LLM_BACKENDS as readonly string[]).includes(providerRaw)
  ) {
    return null;
  }
  const provider = providerRaw as KytinProviderId;
  const modelId = typeof rec['modelId'] === 'string' ? rec['modelId'].trim() : '';
  if (!modelId || RAW_SECRET_VALUE_REGEX.test(modelId)) {
    return null;
  }
  const label =
    typeof rec['label'] === 'string' && rec['label'].trim() ? rec['label'].trim() : modelId;
  const id =
    typeof rec['id'] === 'string' && rec['id'].trim()
      ? rec['id'].trim()
      : `custom:${provider}:${modelId.replace(/[^a-zA-Z0-9._-]+/g, '-')}`;
  const endpointUrl = sanitizeEndpointUrl(rec['endpointUrl']);
  const requiresKey = typeof rec['requiresKey'] === 'boolean' ? rec['requiresKey'] : undefined;
  return {
    id,
    label,
    provider,
    modelId,
    tierLabel: normalizeTierLabel(rec['tierLabel']),
    ...(endpointUrl ? { endpointUrl } : {}),
    ...(requiresKey !== undefined ? { requiresKey } : {}),
  };
}

function normalizeSplitRouting(
  raw: unknown,
  base: SplitPolicyRoutingConfig = DEFAULT_SPLIT_POLICY_ROUTING,
): SplitPolicyRoutingConfig {
  if (!raw || typeof raw !== 'object') {
    return {
      enabled: base.enabled,
      defaultRoute: { ...base.defaultRoute },
      probeRoute: { ...base.probeRoute },
      reviseRoute: { ...base.reviseRoute },
    };
  }
  const rec = stripForbiddenSecretFields(raw as Record<string, unknown>);
  return {
    enabled: typeof rec['enabled'] === 'boolean' ? rec['enabled'] : base.enabled,
    defaultRoute: normalizeRoute(rec['defaultRoute'], base.defaultRoute),
    probeRoute: normalizeRoute(rec['probeRoute'], base.probeRoute),
    reviseRoute: normalizeRoute(rec['reviseRoute'], base.reviseRoute),
  };
}

function cloneHarnessConfig(cfg: KytinHarnessConfig): KytinHarnessConfig {
  return {
    defaultAutonomyMode: cfg.defaultAutonomyMode,
    terminalApprovalPolicy: cfg.terminalApprovalPolicy,
    showTechnicalTelemetry: cfg.showTechnicalTelemetry,
    customModels: cfg.customModels.map((m) => ({ ...m })),
    splitRouting: {
      enabled: cfg.splitRouting.enabled,
      defaultRoute: { ...cfg.splitRouting.defaultRoute },
      probeRoute: { ...cfg.splitRouting.probeRoute },
      reviseRoute: { ...cfg.splitRouting.reviseRoute },
    },
    strictAirGapMode: cfg.strictAirGapMode,
    airGapAllowedLanCidrs: [...cfg.airGapAllowedLanCidrs],
    ...(cfg.customSidecarPath ? { customSidecarPath: cfg.customSidecarPath } : {}),
    onboardingCompleted: cfg.onboardingCompleted,
    autoGpuSleepEnabled: cfg.autoGpuSleepEnabled,
    preApplyDiagnosticGateEnabled: cfg.preApplyDiagnosticGateEnabled,
  };
}

function normalizeHarnessConfig(
  raw: unknown,
  base: KytinHarnessConfig = DEFAULT_KYTIN_HARNESS_CONFIG,
): KytinHarnessConfig {
  if (!raw || typeof raw !== 'object') {
    return cloneHarnessConfig(base);
  }
  const rec = stripForbiddenSecretFields(raw as Record<string, unknown>);

  const defaultAutonomyMode: BdiAutonomyMode =
    rec['defaultAutonomyMode'] === 'auto_certified'
      ? 'auto_certified'
      : rec['defaultAutonomyMode'] === 'manual'
        ? 'manual'
        : base.defaultAutonomyMode;

  const terminalApprovalPolicy: TerminalApprovalPolicy =
    rec['terminalApprovalPolicy'] === 'always_ask'
      ? 'always_ask'
      : rec['terminalApprovalPolicy'] === 'tier1_auto_tier2_ask'
        ? 'tier1_auto_tier2_ask'
        : base.terminalApprovalPolicy;

  const showTechnicalTelemetry =
    typeof rec['showTechnicalTelemetry'] === 'boolean'
      ? rec['showTechnicalTelemetry']
      : base.showTechnicalTelemetry;

  const customModels: CustomModelConfigEntry[] = Array.isArray(rec['customModels'])
    ? rec['customModels']
        .map((item) => normalizeCustomModelEntry(item))
        .filter((m): m is CustomModelConfigEntry => m !== null)
    : base.customModels.map((m) => ({ ...m }));

  const splitRouting = normalizeSplitRouting(rec['splitRouting'], base.splitRouting);

  const strictAirGapMode =
    typeof rec['strictAirGapMode'] === 'boolean'
      ? rec['strictAirGapMode']
      : base.strictAirGapMode;

  const airGapAllowedLanCidrs = Array.isArray(rec['airGapAllowedLanCidrs'])
    ? normalizeAirGapAllowedLanCidrs(rec['airGapAllowedLanCidrs'] as string[])
    : normalizeAirGapAllowedLanCidrs(base.airGapAllowedLanCidrs);

  let customSidecarPath: string | undefined;
  if (rec['customSidecarPath'] === null) {
    customSidecarPath = undefined;
  } else if (typeof rec['customSidecarPath'] === 'string') {
    const trimmed = rec['customSidecarPath'].trim();
    customSidecarPath =
      trimmed && !RAW_SECRET_VALUE_REGEX.test(trimmed) ? trimmed : undefined;
  } else {
    customSidecarPath = base.customSidecarPath;
  }

  const onboardingCompleted =
    typeof rec['onboardingCompleted'] === 'boolean'
      ? rec['onboardingCompleted']
      : base.onboardingCompleted;

  const autoGpuSleepEnabled =
    typeof rec['autoGpuSleepEnabled'] === 'boolean'
      ? rec['autoGpuSleepEnabled']
      : base.autoGpuSleepEnabled;

  const preApplyDiagnosticGateEnabled =
    typeof rec['preApplyDiagnosticGateEnabled'] === 'boolean'
      ? rec['preApplyDiagnosticGateEnabled']
      : base.preApplyDiagnosticGateEnabled;

  return {
    defaultAutonomyMode,
    terminalApprovalPolicy,
    showTechnicalTelemetry,
    customModels,
    splitRouting,
    strictAirGapMode,
    airGapAllowedLanCidrs,
    ...(customSidecarPath ? { customSidecarPath } : {}),
    onboardingCompleted,
    autoGpuSleepEnabled,
    preApplyDiagnosticGateEnabled,
  };
}

export interface KytinRoutingConfigStoreOptions {
  /** Explicit JSON path (defaults to `~/.kytin/config.json`). */
  readonly configPath?: string;
  /** Optional home directory override when `configPath` is omitted. */
  readonly kytinHomeDir?: string;
  /** Initial seed custom models when creating a fresh config file. */
  readonly initialCustomModels?: readonly CustomModelInput[];
}

export class KytinRoutingConfigStore implements IDisposable {
  public readonly configPath: string;
  private _config: KytinHarnessConfig;
  private readonly _changeEmitter = new KytinEmitter<KytinHarnessConfig>();
  public readonly onDidConfigChange: KytinEvent<KytinHarnessConfig> = this._changeEmitter.event;

  public constructor(options: KytinRoutingConfigStoreOptions = {}) {
    const baseDir = options.kytinHomeDir ?? path.join(os.homedir(), '.kytin');
    this.configPath = path.resolve(options.configPath ?? path.join(baseDir, 'config.json'));
    this._config = this._loadFromDisk(options.initialCustomModels);
  }

  public get onboardingCompleted(): boolean {
    return this._config.onboardingCompleted;
  }

  private _loadFromDisk(initialCustomModels?: readonly CustomModelInput[]): KytinHarnessConfig {
    try {
      if (fs.existsSync(this.configPath)) {
        const rawText = fs.readFileSync(this.configPath, 'utf8');
        const parsed = JSON.parse(rawText) as unknown;
        return normalizeHarnessConfig(parsed, DEFAULT_KYTIN_HARNESS_CONFIG);
      }
    } catch {
      // Corrupt or unreadable config falls back safely to defaults
    }

    const seededModels = (initialCustomModels ?? [])
      .map((m) => normalizeCustomModelEntry(m))
      .filter((m): m is CustomModelConfigEntry => m !== null);

    return {
      ...cloneHarnessConfig(DEFAULT_KYTIN_HARNESS_CONFIG),
      customModels: seededModels,
    };
  }

  private _persistToDisk(nextConfig: KytinHarnessConfig): void {
    const stripped = stripForbiddenSecretFields(nextConfig);
    const dir = path.dirname(this.configPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.configPath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(stripped, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.renameSync(tmpPath, this.configPath);
  }

  public getConfig(): KytinHarnessConfig {
    return cloneHarnessConfig(this._config);
  }

  public updateConfig(patch: KytinHarnessConfigPatch | Record<string, unknown>): KytinHarnessConfig {
    const cleanPatch = stripForbiddenSecretFields(patch) as KytinHarnessConfigPatch;
    const mergedRaw: Record<string, unknown> = {
      ...this._config,
      ...cleanPatch,
      splitRouting: cleanPatch.splitRouting
        ? {
            ...this._config.splitRouting,
            ...cleanPatch.splitRouting,
          }
        : this._config.splitRouting,
    };

    const normalized = normalizeHarnessConfig(mergedRaw, this._config);
    this._config = normalized;
    this._persistToDisk(normalized);
    const snapshot = cloneHarnessConfig(normalized);
    this._changeEmitter.fire(snapshot);
    return snapshot;
  }

  public addCustomModel(input: CustomModelInput): KytinHarnessConfig {
    if (!input || typeof input !== 'object') {
      throw new Error('CustomModelInput must be an object.');
    }
    const sanitizedInput = stripForbiddenSecretFields(input);
    if (!SUPPORTED_LLM_BACKENDS.includes(sanitizedInput.provider)) {
      throw new Error(`Unsupported model provider "${String(sanitizedInput.provider)}".`);
    }
    const modelId = (sanitizedInput.modelId ?? '').trim();
    if (!modelId) {
      throw new Error('CustomModelInput requires a non-empty modelId.');
    }
    const entry = normalizeCustomModelEntry({
      ...sanitizedInput,
      tierLabel: sanitizedInput.tierLabel ?? 'Custom',
    });
    if (!entry) {
      throw new Error('Invalid CustomModelInput.');
    }

    const nextList = [...this._config.customModels];
    const existingIdx = nextList.findIndex((m) => m.id === entry.id);
    if (existingIdx >= 0) {
      nextList[existingIdx] = entry;
    } else {
      nextList.push(entry);
    }

    return this.updateConfig({ customModels: nextList });
  }

  public removeCustomModel(modelEntryId: string): KytinHarnessConfig {
    const target = (modelEntryId ?? '').trim();
    const nextList = this._config.customModels.filter((m) => m.id !== target);
    return this.updateConfig({ customModels: nextList });
  }

  public dispose(): void {
    this._changeEmitter.dispose();
  }
}
