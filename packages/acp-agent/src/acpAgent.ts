/**
 * Kytin Harness ACP v1 JSON-RPC Agent Server (`acpAgent.ts`).
 *
 * Implements the full Agent Client Protocol (ACP v1) lifecycle for Zed, JetBrains, Cursor, & Neovim:
 *   - `initialize` + `authenticate` (explicit ACP Terminal Auth hook pointing to `kytin init`, zero cloud account)
 *   - `session/new` & `session/load` (`.kytin/sessions/<sessionId>.json` + cold-restart SHA-256 disk staleness)
 *   - `session/set_config_option` (`mode`: `ask` | `plan` | `certify`; `model`: `KytinModelEntry` / Split Routing, zero secrets)
 *   - `session/prompt` streaming `session/update` (`agent_message_chunk`, `agent_thought_chunk`, `tool_call`, `tool_call_update`, `plan`)
 *   - Bidirectional ACP Elicitation & Permission Mapping:
 *       * Tier-2 Shell Approval (`argv`, `cwd`, `riskSummary`) -> executes ONLY on explicit approval
 *       * `COURAGE_PIVOT` (`SUPPLY_FACT` / `PIVOT_STRATEGY` / `DEFER_REM`) -> never weakens tests
 *       * `WriteGateReceipt` (Manual Gate) -> per-hunk diff + 3-Key verification summary before disk
 *   - `session/cancel` -> aborts in-flight stream + calls `POST .../jobs/{job_id}/cancel`
 *   - `session/close` -> `enterSleep({ unload_local_vram: true, flush_wal: true })` (respecting sibling sessions)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assertOutboundUrlAllowed,
  BdiOrchestrator,
  BeliefLedger,
  buildDefaultModelCatalog,
  classifyShellCommand,
  createLocalBdiRuntime,
  GuardedShellExecutor,
  KYTIN_PLAIN_GLOSSARY,
  KytinActiveJobCoordinator,
  KytinCheckpointService,
  KytinEngineClient,
  KytinReceiptLedgerSigner,
  KytinRoutingConfigStore,
  KytinSecretVault,
  KytinSessionStore,
  KytinSidecarSupervisor,
  KytinVramMonitor,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  ProposerRelay,
  type BdiOrchestratorSnapshot,
  type ComposerMode,
  type CouragePivotUserAction,
  type IDisposable,
  type IKytinBdiRuntime,
  type IKytinMasterKeyStore,
  type KytinSidecarSupervisorOptions,
  type ProposerFetchFn,
  type ProviderChoice,
  type SidecarDiscoveryHooks,
} from '@kytin/core';
import {
  ACP_INVALID_PARAMS,
  ACP_METHOD_NOT_FOUND,
  AcpJsonRpcEndpoint,
  AcpRpcError,
  attachStdioAcpTransport,
  type AcpRpcPeer,
} from './acpJsonRpc.js';

export const KYTIN_ACP_PROTOCOL_VERSION = 1;
export const KYTIN_ACP_AGENT_NAME = 'kytin-harness';
export const KYTIN_ACP_AGENT_VERSION = '0.3.1';
export const KYTIN_ACP_HERO_DESCRIPTION =
  'Proof before disk. Deterministic verification for AI coding agents—in any editor.';

export interface AcpConfigOptionValue {
  readonly value: string;
  readonly name: string;
  readonly description?: string;
}

export interface AcpConfigOption {
  readonly id: 'mode' | 'model';
  readonly name: string;
  readonly category: 'mode' | 'model';
  readonly type: 'select';
  readonly currentValue: string;
  readonly options: readonly AcpConfigOptionValue[];
}

export interface KytinAcpAgentOptions {
  readonly defaultWorkspaceRoot?: string;
  readonly configPath?: string;
  readonly vaultPath?: string;
  readonly masterKeyPath?: string;
  readonly masterKeyStore?: IKytinMasterKeyStore;
  readonly routingStore?: KytinRoutingConfigStore;
  readonly secretVault?: KytinSecretVault;
  readonly vramMonitor?: KytinVramMonitor;
  readonly engineClient?: KytinEngineClient;
  readonly engineBaseUrl?: string;
  readonly bdiRuntime?: IKytinBdiRuntime;
  readonly fetchImpl?: ProposerFetchFn;
  readonly discoveryHooks?: SidecarDiscoveryHooks;
  readonly sidecarSupervisorOptions?: KytinSidecarSupervisorOptions;
}

interface ManagedAcpSession {
  readonly acpSessionId: string;
  readonly workspaceRoot: string;
  readonly workspaceId: string;
  readonly orchestrator: BdiOrchestrator;
  selectedModelOptionId: string;
  cancelled: boolean;
}

function deriveWorkspaceId(workspaceRoot: string): string {
  const resolved = path.resolve(workspaceRoot);
  const stem = path
    .basename(resolved)
    .replace(/[^a-zA-Z0-9_-]+/g, '_')
    .replace(/^[^a-zA-Z0-9]+/, '')
    .slice(0, 28);
  const digest = crypto.createHash('sha256').update(resolved, 'utf8').digest('hex').slice(0, 10);
  return `${stem || 'ws'}_${digest}`;
}

function extractPromptText(rawPrompt: unknown): string {
  if (typeof rawPrompt === 'string') {
    return rawPrompt.trim();
  }
  if (Array.isArray(rawPrompt)) {
    const parts: string[] = [];
    for (const block of rawPrompt) {
      if (typeof block === 'string') {
        parts.push(block);
      } else if (block && typeof block === 'object') {
        const b = block as Record<string, unknown>;
        if (typeof b['text'] === 'string') {
          parts.push(b['text']);
        } else if (
          b['resource'] &&
          typeof b['resource'] === 'object' &&
          typeof (b['resource'] as Record<string, unknown>)['text'] === 'string'
        ) {
          parts.push(String((b['resource'] as Record<string, unknown>)['text']));
        }
      }
    }
    return parts.join('\n').trim();
  }
  return '';
}

export class KytinAcpAgent {
  private readonly _defaultWorkspaceRoot: string;
  public readonly routingStore: KytinRoutingConfigStore;
  public readonly secretVault: KytinSecretVault;
  public readonly receiptSigner: KytinReceiptLedgerSigner;
  public readonly vramMonitor: KytinVramMonitor;
  public readonly jobCoordinator = new KytinActiveJobCoordinator();

  private readonly _nodeFs = new NodeKytinFs();
  private readonly _injectedRuntime: IKytinBdiRuntime | null;
  private readonly _injectedEngineClient: KytinEngineClient | null;
  private readonly _engineBaseUrl: string | null;
  private readonly _fetchImpl?: ProposerFetchFn;
  private readonly _discoveryHooks?: SidecarDiscoveryHooks;
  private readonly _sidecarSupervisorOptions?: KytinSidecarSupervisorOptions;

  private _managedSupervisor: KytinSidecarSupervisor | null = null;
  private _tempDataRoot: string | null = null;
  private readonly _sessions = new Map<string, ManagedAcpSession>();

  public constructor(options: KytinAcpAgentOptions = {}) {
    this._defaultWorkspaceRoot = path.resolve(options.defaultWorkspaceRoot ?? process.cwd());
    const kytinHome = process.env['KYTIN_HOME']?.trim() || path.join(os.homedir(), '.kytin');
    this.routingStore =
      options.routingStore ??
      new KytinRoutingConfigStore({
        configPath: options.configPath ?? path.join(kytinHome, 'config.json'),
      });
    this.secretVault =
      options.secretVault ??
      new KytinSecretVault({
        storagePath: options.vaultPath ?? path.join(kytinHome, 'vault.enc.json'),
        legacyMasterKeyPath: options.masterKeyPath ?? path.join(kytinHome, 'vault.master.key'),
        ...(options.masterKeyStore ? { masterKeyStore: options.masterKeyStore } : {}),
      });
    this.receiptSigner = new KytinReceiptLedgerSigner({ secretVault: this.secretVault });
    this.vramMonitor = options.vramMonitor ?? new KytinVramMonitor();

    this._injectedRuntime = options.bdiRuntime ?? null;
    this._injectedEngineClient = options.engineClient ?? null;
    this._engineBaseUrl =
      options.engineBaseUrl?.trim() || process.env['KYTIN_ENGINE_URL']?.trim() || null;
    this._fetchImpl = options.fetchImpl;
    this._discoveryHooks = options.discoveryHooks;
    this._sidecarSupervisorOptions = options.sidecarSupervisorOptions;
  }

  public get activeSessionCount(): number {
    return this._sessions.size;
  }

  private async _getOrCreateRuntime(): Promise<IKytinBdiRuntime> {
    if (this._injectedRuntime) {
      return this._injectedRuntime;
    }

    let engineClient = this._injectedEngineClient;
    if (!engineClient) {
      if (this._engineBaseUrl) {
        assertOutboundUrlAllowed(
          this._engineBaseUrl,
          this.routingStore.getConfig(),
          'acp_engine_client',
        );
        engineClient = new KytinEngineClient({ baseUrl: this._engineBaseUrl });
      } else {
        if (!this._managedSupervisor || this._managedSupervisor.status !== 'healthy') {
          if (!this._tempDataRoot) {
            this._tempDataRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-acp-sidecar-'));
          }
          this._managedSupervisor = new KytinSidecarSupervisor({
            host: '127.0.0.1',
            port: 0,
            skipInitialSleep: true,
            dataRoot: this._tempDataRoot,
            discoveryHooks: this._discoveryHooks,
            customSidecarPath: this.routingStore.getConfig().customSidecarPath ?? null,
            ...this._sidecarSupervisorOptions,
          });
          await this._managedSupervisor.start();
        }
        engineClient = this._managedSupervisor.createClient();
      }
    }

    const proposerRelay = new ProposerRelay({
      secretVault: this.secretVault,
      fetchImpl: this._fetchImpl,
      getAirGapConfig: () => this.routingStore.getConfig(),
    });

    return createLocalBdiRuntime({
      engineClient,
      proposerRelay,
      shellExecutor: new GuardedShellExecutor(),
      vramMonitor: this.vramMonitor,
      receiptSigner: this.receiptSigner,
      secretVault: this.secretVault,
      routingConfigStore: this.routingStore,
    });
  }

  private _buildConfigOptions(session: ManagedAcpSession): AcpConfigOption[] {
    const cfg = this.routingStore.getConfig();
    const catalog = buildDefaultModelCatalog(
      (providerOrId) => this.secretVault.hasProviderKey(providerOrId),
      cfg.customModels,
    );

    const modelOptions: AcpConfigOptionValue[] = [
      ...catalog.map((entry) => ({
        value: entry.id,
        name: entry.label,
        description: `${entry.tierLabel} (${entry.provider})`,
      })),
      {
        value: 'split_routing',
        name: 'Split Fast / Deep Policy Routing',
        description: `Probe=${cfg.splitRouting.probeRoute.provider}, Revise=${cfg.splitRouting.reviseRoute.provider}`,
      },
    ];

    const currentMode = session.orchestrator.composerMode;
    const currentModelValue = modelOptions.some((o) => o.value === session.selectedModelOptionId)
      ? session.selectedModelOptionId
      : (modelOptions[0]?.value ?? 'local:llama_server:default');

    return [
      {
        id: 'mode',
        name: 'Verification Mode',
        category: 'mode',
        type: 'select',
        currentValue: currentMode,
        options: [
          {
            value: 'ask',
            name: 'Ask (Read-Only)',
            description: 'Explore files, symbols, and diagnostics without modifying disk.',
          },
          {
            value: 'plan',
            name: 'Plan (Rule Pre-Check)',
            description: 'Draft an implementation plan cross-checked against locked project rules.',
          },
          {
            value: 'certify',
            name: 'Certify (Proof Before Disk)',
            description: 'Verify edits against .resin rules, Z3/CBF, and Three-Key WriteGate.',
          },
        ],
      },
      {
        id: 'model',
        name: 'Model',
        category: 'model',
        type: 'select',
        currentValue: currentModelValue,
        options: modelOptions,
      },
    ];
  }

  private async _createManagedSession(
    workspaceRoot: string,
    explicitSessionId?: string,
  ): Promise<ManagedAcpSession> {
    const resolvedRoot = path.resolve(workspaceRoot);
    const workspaceId = deriveWorkspaceId(resolvedRoot);
    const runtime = await this._getOrCreateRuntime();
    const cfg = this.routingStore.getConfig();
    const catalog = buildDefaultModelCatalog(
      (p) => this.secretVault.hasProviderKey(p),
      cfg.customModels,
    );

    const ledger = new BeliefLedger();
    const checkpointService = new KytinCheckpointService({
      fs: this._nodeFs,
      ledger,
    });
    const writeGate = new KytinWriteGateInterceptor({
      fs: this._nodeFs,
      checkpointService,
      receiptSigner: this.receiptSigner,
    });

    const orchestrator = new BdiOrchestrator({
      runtime,
      writeGate,
      fs: this._nodeFs,
      ledger,
      checkpointService,
      sessionStore: new KytinSessionStore({ fs: this._nodeFs }),
      jobCoordinator: this.jobCoordinator,
      workspaceId,
      workspaceRootPath: resolvedRoot,
      initialAutonomyMode: cfg.defaultAutonomyMode,
      initialComposerMode: 'certify',
      initialProvider: catalog[0]?.provider ?? 'llama_server',
      modelId: catalog[0]?.modelId ?? null,
      splitRouting: cfg.splitRouting,
      terminalApprovalPolicy: cfg.terminalApprovalPolicy,
    });

    const acpSessionId = explicitSessionId ?? orchestrator.getSnapshot().sessionId;
    const managed: ManagedAcpSession = {
      acpSessionId,
      workspaceRoot: resolvedRoot,
      workspaceId,
      orchestrator,
      selectedModelOptionId: cfg.splitRouting.enabled
        ? 'split_routing'
        : (catalog[0]?.id ?? 'local:llama_server:default'),
      cancelled: false,
    };
    this._sessions.set(acpSessionId, managed);
    return managed;
  }

  private _requireSession(params: Record<string, unknown>): ManagedAcpSession {
    const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'].trim() : '';
    if (!sessionId) {
      throw new AcpRpcError(ACP_INVALID_PARAMS, 'Missing `sessionId`.');
    }
    const found = this._sessions.get(sessionId);
    if (!found) {
      throw new AcpRpcError(ACP_INVALID_PARAMS, `Unknown ACP session "${sessionId}".`);
    }
    return found;
  }

  public async handleRequest(
    method: string,
    params: Record<string, unknown>,
    peer: AcpRpcPeer,
  ): Promise<unknown> {
    switch (method) {
      case 'initialize': {
        return {
          protocolVersion: KYTIN_ACP_PROTOCOL_VERSION,
          agentInfo: {
            name: KYTIN_ACP_AGENT_NAME,
            title: 'Kytin Harness',
            version: KYTIN_ACP_AGENT_VERSION,
            description: KYTIN_ACP_HERO_DESCRIPTION,
          },
          agentCapabilities: {
            loadSession: true,
            closeSession: true,
            promptCapabilities: {
              embeddedContext: true,
            },
            sessionCapabilities: {
              configOptions: true,
              elicitation: true,
            },
          },
          authMethods: [
            {
              id: 'kytin-terminal-init',
              name: 'Kytin Local Setup',
              description:
                'Run local 4-step setup wizard (`kytin init`) or confirm local readiness (zero cloud account required).',
              type: 'terminal',
              command: 'kytin',
              args: ['init'],
            },
          ],
        };
      }

      case 'authenticate': {
        const cfg = this.routingStore.getConfig();
        return {
          authenticated: true,
          methodId:
            typeof params['methodId'] === 'string' ? params['methodId'] : 'kytin-terminal-init',
          onboardingCompleted: cfg.onboardingCompleted,
          strictAirGapMode: cfg.strictAirGapMode,
          terminalAuthCommand: 'kytin init',
        };
      }

      case 'session/new': {
        const cwd =
          typeof params['cwd'] === 'string' && params['cwd'].trim()
            ? path.resolve(this._defaultWorkspaceRoot, params['cwd'].trim())
            : this._defaultWorkspaceRoot;
        const session = await this._createManagedSession(cwd);
        const configOptions = this._buildConfigOptions(session);
        return {
          sessionId: session.acpSessionId,
          modes: {
            currentModeId: session.orchestrator.composerMode,
            availableModes: configOptions[0]?.options ?? [],
          },
          configOptions,
        };
      }

      case 'session/load': {
        const requestedSessionId =
          typeof params['sessionId'] === 'string' ? params['sessionId'].trim() : '';
        if (!requestedSessionId) {
          throw new AcpRpcError(ACP_INVALID_PARAMS, 'session/load requires `sessionId`.');
        }
        const cwd =
          typeof params['cwd'] === 'string' && params['cwd'].trim()
            ? path.resolve(this._defaultWorkspaceRoot, params['cwd'].trim())
            : this._defaultWorkspaceRoot;

        let session = this._sessions.get(requestedSessionId);
        if (!session) {
          session = await this._createManagedSession(cwd, requestedSessionId);
        }

        const rehydrated = await session.orchestrator.resumeSession(requestedSessionId);
        const staleCount = rehydrated.ledger.observations.filter(
          (o) => o.status === 'STALE',
        ).length;

        if (params['replayHistory'] !== false) {
          for (const turn of rehydrated.threadItems) {
            if (turn.role === 'assistant') {
              peer.sendNotification('session/update', {
                sessionId: session.acpSessionId,
                update: {
                  sessionUpdate: 'agent_message_chunk',
                  content: { type: 'text', text: turn.content },
                },
              });
            }
          }
        }

        const configOptions = this._buildConfigOptions(session);
        return {
          sessionId: session.acpSessionId,
          staleObservationCount: staleCount,
          modes: {
            currentModeId: session.orchestrator.composerMode,
            availableModes: configOptions[0]?.options ?? [],
          },
          configOptions,
        };
      }

      case 'session/set_config_option': {
        const session = this._requireSession(params);
        const configId = typeof params['configId'] === 'string' ? params['configId'].trim() : '';
        const value = typeof params['value'] === 'string' ? params['value'].trim() : '';
        this._applyConfigOption(session, configId, value);
        const configOptions = this._buildConfigOptions(session);
        peer.sendNotification('session/update', {
          sessionId: session.acpSessionId,
          update: {
            sessionUpdate: 'config_option_update',
            configOptions,
          },
        });
        return { configOptions };
      }

      case 'session/set_mode': {
        const session = this._requireSession(params);
        const modeId = typeof params['modeId'] === 'string' ? params['modeId'].trim() : '';
        this._applyConfigOption(session, 'mode', modeId);
        return {
          currentModeId: session.orchestrator.composerMode,
          configOptions: this._buildConfigOptions(session),
        };
      }

      case 'session/set_model': {
        const session = this._requireSession(params);
        const modelId = typeof params['modelId'] === 'string' ? params['modelId'].trim() : '';
        this._applyConfigOption(session, 'model', modelId);
        return {
          configOptions: this._buildConfigOptions(session),
        };
      }

      case 'session/prompt': {
        const session = this._requireSession(params);
        return this._handleSessionPrompt(session, params, peer);
      }

      case 'session/cancel': {
        const session = this._requireSession(params);
        await this._cancelSession(session);
        return {
          cancelled: true,
          sessionId: session.acpSessionId,
        };
      }

      case 'session/close': {
        const session = this._requireSession(params);
        return this._closeSession(session);
      }

      default:
        throw new AcpRpcError(ACP_METHOD_NOT_FOUND, `Unknown ACP v1 method "${method}".`);
    }
  }

  public async handleNotification(
    method: string,
    params: Record<string, unknown>,
  ): Promise<void> {
    if (method === 'session/cancel') {
      const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'].trim() : '';
      const session = this._sessions.get(sessionId);
      if (session) {
        await this._cancelSession(session);
      }
    }
  }

  private _applyConfigOption(
    session: ManagedAcpSession,
    configId: string,
    value: string,
  ): void {
    if (configId === 'mode') {
      if (value !== 'ask' && value !== 'plan' && value !== 'certify') {
        throw new AcpRpcError(
          ACP_INVALID_PARAMS,
          `Invalid mode "${value}". Expected ask | plan | certify.`,
        );
      }
      session.orchestrator.setComposerMode(value as ComposerMode);
      return;
    }

    if (configId === 'model') {
      const cfg = this.routingStore.getConfig();
      if (value === 'split_routing') {
        session.selectedModelOptionId = 'split_routing';
        session.orchestrator.setSplitRouting({
          ...cfg.splitRouting,
          enabled: true,
        });
        return;
      }

      const catalog = buildDefaultModelCatalog(
        (p) => this.secretVault.hasProviderKey(p),
        cfg.customModels,
      );
      const matched = catalog.find((m) => m.id === value || m.modelId === value);
      if (matched) {
        session.selectedModelOptionId = matched.id;
        session.orchestrator.setSplitRouting({
          ...cfg.splitRouting,
          enabled: false,
        });
        session.orchestrator.setProvider(
          matched.provider as ProviderChoice,
          matched.modelId,
          matched.endpointUrl ?? null,
        );
        return;
      }

      throw new AcpRpcError(ACP_INVALID_PARAMS, `Unknown model option "${value}".`);
    }

    throw new AcpRpcError(
      ACP_INVALID_PARAMS,
      `Unknown configId "${configId}". Expected "mode" or "model".`,
    );
  }

  private async _handleSessionPrompt(
    session: ManagedAcpSession,
    params: Record<string, unknown>,
    peer: AcpRpcPeer,
  ): Promise<Record<string, unknown>> {
    const promptText = extractPromptText(params['prompt']);
    if (!promptText) {
      throw new AcpRpcError(ACP_INVALID_PARAMS, 'session/prompt requires non-empty `prompt`.');
    }

    session.cancelled = false;
    const { orchestrator, acpSessionId } = session;
    const beforeSnap = orchestrator.getSnapshot();
    let seenThreadCount = beforeSnap.threadItems.length;
    let seenStepIds = new Set(beforeSnap.steps.map((s) => s.id));
    let seenStepStatuses = new Map(beforeSnap.steps.map((s) => [s.id, s.status]));
    let seenPlanCount = beforeSnap.planArtifacts.length;
    let activeChatStreamId = '';
    let activeChatOffset = 0;
    let activeProposalStreamId = '';
    let activeProposalOffset = 0;
    let emittedAssistantChunk = false;

    const sub: IDisposable = orchestrator.onDidChangeState((snap) => {
      // 1. Streaming Ask / Plan text chunks
      if (snap.streamingChat) {
        if (snap.streamingChat.streamId !== activeChatStreamId) {
          activeChatStreamId = snap.streamingChat.streamId;
          activeChatOffset = 0;
        }
        const delta = snap.streamingChat.text.slice(activeChatOffset);
        if (delta) {
          activeChatOffset = snap.streamingChat.text.length;
          emittedAssistantChunk = true;
          peer.sendNotification('session/update', {
            sessionId: acpSessionId,
            update: {
              sessionUpdate: 'agent_message_chunk',
              content: { type: 'text', text: delta },
            },
          });
        }
      }

      // 2. Streaming Certify proposer reasoning chunks
      if (snap.streamingProposal) {
        if (snap.streamingProposal.streamId !== activeProposalStreamId) {
          activeProposalStreamId = snap.streamingProposal.streamId;
          activeProposalOffset = 0;
        }
        const delta = snap.streamingProposal.text.slice(activeProposalOffset);
        if (delta) {
          activeProposalOffset = snap.streamingProposal.text.length;
          peer.sendNotification('session/update', {
            sessionId: acpSessionId,
            update: {
              sessionUpdate: 'agent_thought_chunk',
              content: { type: 'text', text: delta },
            },
          });
        }
      }

      // 3. Tool calls & BDI intention step cards
      for (const step of snap.steps) {
        if (!seenStepIds.has(step.id)) {
          seenStepIds.add(step.id);
          seenStepStatuses.set(step.id, step.status);
          peer.sendNotification('session/update', {
            sessionId: acpSessionId,
            update: {
              sessionUpdate: 'agent_thought_chunk',
              content: {
                type: 'text',
                text: `[${step.policyBadge}] ${step.title}: ${step.detail}`,
              },
            },
          });
          if (step.toolName) {
            peer.sendNotification('session/update', {
              sessionId: acpSessionId,
              update: {
                sessionUpdate: 'tool_call',
                toolCallId: step.id,
                title: step.title,
                kind:
                  step.toolName === 'run_terminal'
                    ? 'execute'
                    : step.toolName === 'draft_patch' || step.toolName === 'apply_certified_patch'
                      ? 'edit'
                      : 'read',
                status:
                  step.status === 'ok' || step.status === 'certified'
                    ? 'completed'
                    : step.status === 'conflict'
                      ? 'failed'
                      : 'in_progress',
              },
            });
          }
        } else if (seenStepStatuses.get(step.id) !== step.status && step.toolName) {
          seenStepStatuses.set(step.id, step.status);
          peer.sendNotification('session/update', {
            sessionId: acpSessionId,
            update: {
              sessionUpdate: 'tool_call_update',
              toolCallId: step.id,
              status:
                step.status === 'ok' || step.status === 'certified'
                  ? 'completed'
                  : step.status === 'conflict'
                    ? 'failed'
                    : 'in_progress',
            },
          });
        }
      }

      // 4. Drafted Plan artifacts
      if (snap.planArtifacts.length > seenPlanCount) {
        for (const plan of snap.planArtifacts.slice(seenPlanCount)) {
          peer.sendNotification('session/update', {
            sessionId: acpSessionId,
            update: {
              sessionUpdate: 'plan',
              planId: plan.planId,
              title: plan.title,
              entries: [
                {
                  content: plan.title,
                  priority: 'high',
                  status: 'pending',
                },
              ],
              checkedInvariantsCount: plan.checkedInvariants.length,
              conflictWarnings: plan.conflictWarnings,
            },
          });
        }
        seenPlanCount = snap.planArtifacts.length;
      }
    });

    try {
      const mode = orchestrator.composerMode;
      let snap: BdiOrchestratorSnapshot;

      if (mode === 'ask') {
        snap = await orchestrator.sendAskMessage(promptText);
      } else if (mode === 'plan') {
        snap = await orchestrator.sendPlanMessage(promptText);
      } else {
        snap = await orchestrator.startDesire({ goal: promptText });
        snap = await this._resolveInteractiveAcpGates(session, snap, peer);
      }

      // Emit final assistant message chunk if provider returned non-streaming text
      if (!emittedAssistantChunk && snap.threadItems.length > seenThreadCount) {
        for (const msg of snap.threadItems.slice(seenThreadCount)) {
          if (msg.role === 'assistant' && msg.content) {
            peer.sendNotification('session/update', {
              sessionId: acpSessionId,
              update: {
                sessionUpdate: 'agent_message_chunk',
                content: { type: 'text', text: msg.content },
              },
            });
          }
        }
        seenThreadCount = snap.threadItems.length;
      }

      return {
        stopReason: session.cancelled || snap.status === 'stopped' ? 'cancelled' : 'end_turn',
        sessionId: acpSessionId,
        status: snap.status,
        lastReceiptId: snap.lastApprovedReceipt?.receipt_id ?? null,
      };
    } finally {
      sub.dispose();
    }
  }

  private async _resolveInteractiveAcpGates(
    session: ManagedAcpSession,
    initialSnap: BdiOrchestratorSnapshot,
    peer: AcpRpcPeer,
  ): Promise<BdiOrchestratorSnapshot> {
    let snap = initialSnap;
    let guard = 0;

    while (
      !session.cancelled &&
      guard < 24 &&
      (snap.status === 'awaiting_tier2_approval' ||
        snap.status === 'awaiting_pivot' ||
        snap.status === 'awaiting_approval')
    ) {
      guard += 1;

      // 1. Tier-2 Shell Approval -> ACP `session/request_permission`
      if (snap.status === 'awaiting_tier2_approval') {
        const pending = snap.pendingTier2Command ?? snap.pendingTier2Action;
        const cmdText = pending?.command ?? '';
        let executable = cmdText;
        let argv: readonly string[] = [];
        try {
          const parsed = classifyShellCommand(cmdText, session.workspaceRoot);
          executable = parsed.executable;
          argv = [parsed.executable, ...parsed.args];
        } catch {
          argv = cmdText ? [cmdText] : [];
        }

        const resp = await peer
          .sendRequest<{
            outcome?: { outcome?: string; optionId?: string };
            optionId?: string;
            approved?: boolean;
          }>('session/request_permission', {
            sessionId: session.acpSessionId,
            kind: 'tier2_shell',
            toolCall: {
              toolCallId: `tier2-shell-${pending?.stepIndex ?? guard}`,
              title: `Approve terminal command: ${cmdText}`,
              kind: 'execute',
              rawInput: {
                command: cmdText,
                executable,
                argv,
                cwd: session.workspaceRoot,
                riskSummary:
                  pending?.riskSummary ?? 'Workspace mutation requires explicit developer approval.',
              },
            },
            options: [
              { optionId: 'allow_once', name: 'Approve Once', kind: 'allow_once' },
              { optionId: 'reject_once', name: 'Deny', kind: 'reject_once' },
            ],
          })
          .catch(() => null);

        const approved =
          resp?.approved === true ||
          resp?.optionId === 'allow_once' ||
          (resp?.outcome?.outcome === 'selected' && resp.outcome.optionId === 'allow_once');

        snap = await session.orchestrator.resolveTier2Approval(approved);
        continue;
      }

      // 2. `COURAGE_PIVOT` -> ACP `session/elicitation` (with `session/request_permission` fallback)
      if (snap.status === 'awaiting_pivot' && snap.pendingPivot) {
        const pivot = snap.pendingPivot;
        const promptMessage =
          pivot.probeRequest?.query ??
          pivot.couragePivot?.impasse_reason ??
          pivot.triggerReason ??
          KYTIN_PLAIN_GLOSSARY.courage_pivot.plainText;

        let elicitResp: {
          action?: string;
          fact?: string;
          content?: { action?: string; fact?: string };
          outcome?: { outcome?: string; optionId?: string };
        } | null = null;

        try {
          elicitResp = await peer.sendRequest('session/elicitation', {
            sessionId: session.acpSessionId,
            kind: 'courage_pivot',
            title: KYTIN_PLAIN_GLOSSARY.courage_pivot.label,
            message: promptMessage,
            missingVariables: pivot.probeRequest?.missing_variables ?? [],
            coreHash: pivot.coreHash,
            requestedSchema: {
              type: 'object',
              properties: {
                action: {
                  type: 'string',
                  enum: ['SUPPLY_FACT', 'PIVOT_STRATEGY', 'DEFER_REM'],
                },
                fact: {
                  type: 'string',
                  description: 'Clarification or project fact when action is SUPPLY_FACT.',
                },
              },
              required: ['action'],
            },
          });
        } catch {
          elicitResp = await peer
            .sendRequest<NonNullable<typeof elicitResp>>('session/request_permission', {
              sessionId: session.acpSessionId,
              kind: 'courage_pivot',
              toolCall: {
                toolCallId: `pivot-${guard}`,
                title: `${KYTIN_PLAIN_GLOSSARY.courage_pivot.label}: ${promptMessage}`,
                kind: 'think',
              },
              options: [
                { optionId: 'PIVOT_STRATEGY', name: 'Pivot Strategy', kind: 'allow_once' },
                { optionId: 'DEFER_REM', name: 'Defer & Pause', kind: 'reject_once' },
              ],
            })
            .catch(() => null);
        }

        const rawAction =
          elicitResp?.content?.action ??
          elicitResp?.action ??
          elicitResp?.outcome?.optionId ??
          'DEFER_REM';
        const rawFact = elicitResp?.content?.fact ?? elicitResp?.fact ?? '';

        let chosenAction: CouragePivotUserAction = 'DEFER_REM';
        if (rawAction === 'SUPPLY_FACT' && rawFact.trim()) {
          chosenAction = 'SUPPLY_FACT';
        } else if (rawAction === 'PIVOT_STRATEGY') {
          chosenAction = 'PIVOT_STRATEGY';
        }

        snap = await session.orchestrator.resolveCouragePivot(
          chosenAction,
          rawFact.trim() || undefined,
        );
        continue;
      }

      // 3. `WriteGateReceipt` (Manual Gate) -> ACP `session/request_permission` with per-hunk diff + 3-Key summary
      if (snap.status === 'awaiting_approval' && snap.pendingApproval) {
        const { candidate, candidateReceipt } = snap.pendingApproval;
        const resp = await peer
          .sendRequest<{
            outcome?: { outcome?: string; optionId?: string };
            optionId?: string;
            approved?: boolean;
            feedback?: string;
          }>('session/request_permission', {
            sessionId: session.acpSessionId,
            kind: 'write_gate_receipt',
            toolCall: {
              toolCallId: `writegate-${candidateReceipt.receipt_id}`,
              title: `Apply Verified Edit (${candidate.affectedPaths.join(', ')})`,
              kind: 'edit',
              rawInput: {
                receiptId: candidateReceipt.receipt_id,
                manifestSha256: candidate.manifestSha256,
                affectedPaths: candidate.affectedPaths,
                diffPreviews: candidate.diffPreviews,
                unifiedDiff: candidate.unifiedDiff,
                threeKeySummary: {
                  lockedRules: candidateReceipt.solver_verdict,
                  safetyMarginViable: Boolean(candidateReceipt.viability?.cbf_admissible),
                  empiricalVerified: candidateReceipt.empirical_verified,
                  checksRemaining: candidateReceipt.residual_tension,
                },
              },
            },
            options: [
              { optionId: 'allow_once', name: 'Approve & Apply', kind: 'allow_once' },
              { optionId: 'reject_once', name: 'Reject', kind: 'reject_once' },
            ],
          })
          .catch(() => null);

        const approved =
          resp?.approved === true ||
          resp?.optionId === 'allow_once' ||
          (resp?.outcome?.outcome === 'selected' && resp.outcome.optionId === 'allow_once');

        if (approved) {
          await session.orchestrator.approvePendingReceipt({ developerId: 'acp_user' });
          snap = session.orchestrator.getSnapshot();
        } else {
          snap = await session.orchestrator.rejectPendingReceipt(
            resp?.feedback ?? 'Rejected in ACP editor review',
            { resume: false },
          );
        }
      }
    }

    return snap;
  }

  private async _cancelSession(session: ManagedAcpSession): Promise<void> {
    session.cancelled = true;
    await session.orchestrator.stopAndSleep();
  }

  private async _closeSession(session: ManagedAcpSession): Promise<Record<string, unknown>> {
    this._sessions.delete(session.acpSessionId);
    const remainingOtherSessions = this._sessions.size;
    session.orchestrator.dispose();

    const runtime = await this._getOrCreateRuntime();
    let vramUnloaded = false;
    let walFlushed = false;
    if (typeof runtime.enterSleep === 'function') {
      const slept = await runtime
        .enterSleep({
          workspace_id: session.workspaceId,
          // Respect sibling active sessions: only unload local GPU weights when 0 sessions remain
          unload_local_vram: remainingOtherSessions === 0,
          flush_wal: true,
        })
        .catch(() => null);
      if (slept) {
        vramUnloaded = slept.vram_unloaded;
        walFlushed = slept.wal_flushed;
      }
    }

    return {
      closed: true,
      sessionId: session.acpSessionId,
      remainingSessions: remainingOtherSessions,
      walFlushed,
      vramUnloaded,
    };
  }

  public attachToEndpoint(
    attachFn: (handlers: {
      onRequest: (
        method: string,
        params: Record<string, unknown>,
        peer: AcpRpcPeer,
      ) => Promise<unknown>;
      onNotification: (method: string, params: Record<string, unknown>) => Promise<void>;
    }) => AcpJsonRpcEndpoint,
  ): AcpJsonRpcEndpoint {
    return attachFn({
      onRequest: (m, p, peer) => this.handleRequest(m, p, peer),
      onNotification: (m, p) => this.handleNotification(m, p),
    });
  }

  public startStdio(
    input: NodeJS.ReadableStream = process.stdin,
    output: NodeJS.WritableStream = process.stdout,
  ): Promise<void> {
    return new Promise<void>((resolve) => {
      attachStdioAcpTransport({
        input: input as import('node:stream').Readable,
        output: output as import('node:stream').Writable,
        onRequest: (m, p, peer) => this.handleRequest(m, p, peer),
        onNotification: (m, p) => this.handleNotification(m, p),
        onClose: () => {
          void this.close().finally(resolve);
        },
      });
    });
  }

  public async close(): Promise<void> {
    for (const [, sess] of this._sessions) {
      sess.orchestrator.dispose();
    }
    this._sessions.clear();
    if (this._managedSupervisor) {
      await this._managedSupervisor.shutdown().catch(() => {});
      this._managedSupervisor = null;
    }
    if (this._tempDataRoot) {
      fs.rmSync(this._tempDataRoot, { recursive: true, force: true });
      this._tempDataRoot = null;
    }
  }
}
