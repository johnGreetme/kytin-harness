/**
 * `kytin init` — Interactive 4-Step Plain-English Setup Wizard (`commands/initWizard.ts`).
 *
 * Persists non-secret preferences strictly to `KytinRoutingConfigStore` and encrypted BYOK keys
 * strictly to `KytinSecretVault` (zero plaintext secrets on disk).
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  getSidecarDiagnostics,
  KYTIN_PLAIN_GLOSSARY,
  normalizeAirGapAllowedLanCidrs,
  type BdiAutonomyMode,
  type CloudBYOKProvider,
  type ProviderChoice,
  type TerminalApprovalPolicy,
} from '@kytin/core';
import {
  deriveStableWorkspaceId,
  withManagedOrInjectedEngine,
  type CliServicesOverrides,
  type ResolvedCliServices,
} from '../context.js';
import { createAnsiPalette, renderHeroBanner } from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';
import { recommendKytinExtension } from './recommendExtension.js';

export const STARTER_RESIN_TEMPLATE = [
  '# Kytin Locked Project Rules (.kytin/invariants.resin)',
  '# Plain-English rules and deterministic predicates verified before any AI edit touches disk.',
  '',
  'invariant no_dynamic_code_execution {',
  '  scope: "src/**/*"',
  '  severity: hard',
  '  rule: "Application source files must never execute dynamic code via eval() or new Function()"',
  '  forbid_pattern: ["\\\\beval\\\\s*\\\\(", "new\\\\s+Function\\\\s*\\\\("]',
  '}',
  '',
].join('\n');

function isAffirmative(input: string, defaultYes = false): boolean {
  const norm = input.trim().toLowerCase();
  if (!norm) {
    return defaultYes;
  }
  return norm === 'y' || norm === 'yes' || norm === '1' || norm === 'true';
}

export async function runInitWizardCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
  overrides: CliServicesOverrides = {},
): Promise<number> {
  const { io, routingStore, secretVault } = services;
  const c = createAnsiPalette(io.colorEnabled);
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? io.cwd);
  const nonInteractiveDefaults = getBooleanFlag(args.flags, 'yes');
  const currentCfg = routingStore.getConfig();

  io.stdout(`${renderHeroBanner(io.colorEnabled)}\n\n`);
  io.stdout(`${c.bold('Welcome to Kytin Setup (4 quick steps)')}\n\n`);

  // -------------------------------------------------------------------------
  // Step 1: Safety & Autonomy Defaults
  // -------------------------------------------------------------------------
  io.stdout(`${c.bold('Step 1 of 4 — Safety & Approval Defaults')}\n`);
  io.stdout(`  ${c.dim(KYTIN_PLAIN_GLOSSARY.edit_approval.plainText)}\n`);

  let autonomyMode: BdiAutonomyMode = currentCfg.defaultAutonomyMode;
  let terminalPolicy: TerminalApprovalPolicy = currentCfg.terminalApprovalPolicy;
  let strictAirGapMode: boolean =
    getBooleanFlag(args.flags, 'air-gap') || currentCfg.strictAirGapMode;
  let airGapAllowedLanCidrs: string[] = [...currentCfg.airGapAllowedLanCidrs];

  if (!nonInteractiveDefaults) {
    const editChoice = await io.promptLine(
      '  Edit Approval [1 = Review Every Edit (Recommended), 2 = Auto-Apply Verified] (1): ',
      autonomyMode === 'auto_certified' ? '2' : '1',
    );
    autonomyMode = editChoice === '2' || editChoice.toLowerCase().startsWith('auto')
      ? 'auto_certified'
      : 'manual';

    const termChoice = await io.promptLine(
      '  Terminal Policy [1 = Auto-run safe checks & ask before changes, 2 = Always ask] (1): ',
      terminalPolicy === 'always_ask' ? '2' : '1',
    );
    terminalPolicy = termChoice === '2' ? 'always_ask' : 'tier1_auto_tier2_ask';

    const airGapAnswer = await io.promptLine(
      `  Enable Strict Air-Gap Mode (${KYTIN_PLAIN_GLOSSARY.air_gap_lock.label})? [y/N]: `,
      strictAirGapMode ? 'y' : 'n',
    );
    strictAirGapMode = isAffirmative(airGapAnswer, false);
    if (strictAirGapMode) {
      const cidrRaw = await io.promptLine(
        '  Optional private LAN CIDRs allowed in Air-Gap Mode (comma-separated, e.g. 192.168.1.0/24, or Enter for loopback-only): ',
        airGapAllowedLanCidrs.join(','),
      );
      airGapAllowedLanCidrs = normalizeAirGapAllowedLanCidrs(
        cidrRaw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    }
  }

  io.stdout(
    `  ${c.green('✓')} Safety set: ${autonomyMode === 'manual' ? 'Review Every Edit' : 'Auto-Apply Verified'}, Air-Gap=${strictAirGapMode ? 'ON' : 'OFF'}\n\n`,
  );

  // -------------------------------------------------------------------------
  // Step 2: Connect AI Models
  // -------------------------------------------------------------------------
  io.stdout(`${c.bold('Step 2 of 4 — Connect AI Models')}\n`);
  io.stdout(`  ${c.dim(KYTIN_PLAIN_GLOSSARY.byok_models.plainText)}\n`);

  let splitEnabled = currentCfg.splitRouting.enabled;
  let probeProvider: ProviderChoice = currentCfg.splitRouting.probeRoute.provider;
  let probeModelId = currentCfg.splitRouting.probeRoute.modelId;
  let reviseProvider: ProviderChoice = currentCfg.splitRouting.reviseRoute.provider;
  let reviseModelId = currentCfg.splitRouting.reviseRoute.modelId;

  if (!nonInteractiveDefaults) {
    const localUrl = await io.promptLine(
      '  Local/LAN llama-server or vLLM URL (Enter for http://127.0.0.1:8080, or "skip"): ',
      'http://127.0.0.1:8080',
    );
    if (localUrl && localUrl.toLowerCase() !== 'skip') {
      const customModelId = await io.promptLine(
        '  Optional local/custom model ID (Enter to keep default local model): ',
        '',
      );
      if (customModelId) {
        routingStore.addCustomModel({
          label: `Local (${customModelId})`,
          provider: localUrl.includes(':8000') ? 'vllm' : 'llama_server',
          modelId: customModelId,
          endpointUrl: localUrl,
          tierLabel: 'Local',
          requiresKey: false,
        });
      }
    }

    if (!strictAirGapMode) {
      const addByok = await io.promptLine(
        '  Add an encrypted BYOK API key (gemini / claude / grok / none) (none): ',
        'none',
      );
      const chosenProvider = addByok.trim().toLowerCase();
      if (
        chosenProvider === 'gemini' ||
        chosenProvider === 'claude' ||
        chosenProvider === 'grok'
      ) {
        const rawKey = await io.promptSecret(
          `  Enter official ${chosenProvider} developer API key (stored encrypted in KytinSecretVault): `,
        );
        if (rawKey) {
          secretVault.setProviderKey(chosenProvider as CloudBYOKProvider, rawKey);
          io.stdout(`  ${c.green('✓')} Encrypted ${chosenProvider} key saved to local vault.\n`);
        }
      }
    }

    const splitAns = await io.promptLine(
      '  Enable Split Fast/Deep Policy Routing (fast model for file probes, deep model for patch synthesis)? [y/N]: ',
      splitEnabled ? 'y' : 'n',
    );
    splitEnabled = isAffirmative(splitAns, false);
    if (splitEnabled) {
      const fastProv = await io.promptLine(
        `  Fast probe provider [llama_server/vllm/gemini/claude/grok] (${probeProvider}): `,
        probeProvider,
      );
      if (
        fastProv === 'llama_server' ||
        fastProv === 'vllm' ||
        fastProv === 'gemini' ||
        fastProv === 'claude' ||
        fastProv === 'grok'
      ) {
        probeProvider = fastProv;
      }
      probeModelId = await io.promptLine(
        `  Fast probe model ID (${probeModelId ?? 'default'}): `,
        probeModelId ?? '',
      ) || null;

      const deepProv = await io.promptLine(
        `  Deep revise provider [llama_server/vllm/gemini/claude/grok] (${reviseProvider}): `,
        reviseProvider,
      );
      if (
        deepProv === 'llama_server' ||
        deepProv === 'vllm' ||
        deepProv === 'gemini' ||
        deepProv === 'claude' ||
        deepProv === 'grok'
      ) {
        reviseProvider = deepProv;
      }
      reviseModelId = await io.promptLine(
        `  Deep revise model ID (${reviseModelId ?? 'default'}): `,
        reviseModelId ?? '',
      ) || null;
    }
  }

  // -------------------------------------------------------------------------
  // Step 3: Verification Engine Check
  // -------------------------------------------------------------------------
  io.stdout(`\n${c.bold('Step 3 of 4 — Verification Engine Check')}\n`);
  let customSidecarPath: string | null = currentCfg.customSidecarPath ?? null;

  let sidecarDiag = getSidecarDiagnostics({
    ...services.discoveryHooks,
    customSidecarPath,
  });

  if (sidecarDiag.source === 'not_found' && !nonInteractiveDefaults) {
    io.stdout(`  ${c.yellow('!')} kytin-certifier binary not yet found in standard paths.\n`);
    const customInput = await io.promptLine(
      '  Optional custom path to kytin-certifier binary (or Enter to install later via `kytin engine install`): ',
      '',
    );
    if (customInput) {
      customSidecarPath = path.resolve(workspaceDir, customInput);
      sidecarDiag = getSidecarDiagnostics({
        ...services.discoveryHooks,
        customSidecarPath,
      });
    }
  }

  if (sidecarDiag.resolvedPath || overrides.engineClient || overrides.engineBaseUrl) {
    if (sidecarDiag.resolvedPath) {
      io.stdout(
        `  ${c.green('✓')} Located Verification Engine (${sidecarDiag.source}): ${sidecarDiag.resolvedPath}\n`,
      );
    }
    try {
      const updatedServices: ResolvedCliServices = {
        ...services,
        discoveryHooks: {
          ...services.discoveryHooks,
          customSidecarPath,
        },
      };
      const wsId = deriveStableWorkspaceId(workspaceDir);
      const checkResult = await withManagedOrInjectedEngine(
        updatedServices,
        overrides,
        async (client) => {
          const health = await client.health();
          const policy = await client.evaluatePolicy(wsId, {
            desire_goal: 'Kytin init readiness check',
            observation_count: 1,
          });
          return { health, policy };
        },
      );
      io.stdout(
        `  ${c.green('✓')} Engine Health: ${checkResult.health.status} (v${checkResult.health.version}, sandbox=${checkResult.health.sandbox_backend})\n`,
      );
      io.stdout(
        `  ${c.green('✓')} Policy & Safety Check: Ready (next step=${checkResult.policy.recommended_policy})\n`,
      );
    } catch (err) {
      io.stdout(
        `  ${c.yellow('!')} Engine live check skipped or failed: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    }
  } else {
    io.stdout(
      `  ${c.yellow('!')} Verification Engine not installed yet. Run \`kytin engine install\` anytime.\n`,
    );
  }

  // -------------------------------------------------------------------------
  // Step 4: Starter `.kytin/invariants.resin` & Team Extension Recommendation
  // -------------------------------------------------------------------------
  io.stdout(`\n${c.bold('Step 4 of 4 — Project Rules & Team Setup')}\n`);
  const resinPath = path.join(workspaceDir, '.kytin', 'invariants.resin');

  if (!fs.existsSync(resinPath)) {
    const createResin = nonInteractiveDefaults
      ? true
      : isAffirmative(
          await io.promptLine(
            '  Create starter .kytin/invariants.resin rules file in this workspace? [Y/n]: ',
            'y',
          ),
          true,
        );
    if (createResin) {
      fs.mkdirSync(path.dirname(resinPath), { recursive: true });
      fs.writeFileSync(resinPath, STARTER_RESIN_TEMPLATE, 'utf8');
      io.stdout(`  ${c.green('✓')} Created starter rules at ${resinPath}\n`);
    }
  } else {
    io.stdout(`  ${c.green('✓')} Existing rules found at ${resinPath}\n`);
  }

  const recommendAns = nonInteractiveDefaults
    ? false
    : isAffirmative(
        await io.promptLine(
          '  Recommend Kytin Harness to teammates who open this repo? (.vscode/extensions.json) [y/N]: ',
          'n',
        ),
        false,
      );
  if (recommendAns) {
    const recRes = recommendKytinExtension(workspaceDir);
    io.stdout(`  ${c.green('✓')} Updated ${recRes.filePath}\n`);
  }

  // Persist strictly non-secret configuration
  routingStore.updateConfig({
    defaultAutonomyMode: autonomyMode,
    terminalApprovalPolicy: terminalPolicy,
    strictAirGapMode,
    airGapAllowedLanCidrs,
    customSidecarPath,
    splitRouting: {
      enabled: splitEnabled,
      probeRoute: { provider: probeProvider, modelId: probeModelId },
      reviseRoute: { provider: reviseProvider, modelId: reviseModelId },
      defaultRoute: currentCfg.splitRouting.defaultRoute,
    },
    onboardingCompleted: true,
  });

  io.stdout(`\n${c.green('✓')} ${c.bold('Kytin setup complete!')} Try \`kytin demo\` or \`kytin chat\`.\n`);
  return 0;
}
