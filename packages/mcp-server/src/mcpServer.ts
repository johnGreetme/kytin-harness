/**
 * Kytin Harness Universal MCP Server (`mcpServer.ts`).
 *
 * Exposes Kytin's verification kernel, `.kytin/invariants.resin` predicates, Three-Key WriteGate,
 * 3-tier Guarded Shell, 4-lock Git Worktrees, Ed25519 Audit Ledger, and 0% VRAM Sleep over
 * MCP `2026-07-28` (and backwards-compatible `2025-06-18` / `2024-11-05`) stdio & loopback HTTP.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  appendKytinLiveEvent,
  assertNotProtectedGovernancePath,
  assertOutboundUrlAllowed,
  BeliefLedger,
  buildManifestDiff,
  classifyShellCommand,
  computeManifestSha256,
  computeResinRuleFingerprint,
  detectShellGovernanceTampering,
  evaluateResinPredicates,
  getSharedBeliefStatus,
  GovernanceSelfTamperingError,
  GuardedShellExecutor,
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
  parseResinFile,
  recordSharedFalsification,
  recordSharedResolution,
  renderManifestUnifiedDiff,
  sanitizeResinIdentifier,
  serializeResinWireRule,
  ShellWriteGateBypassError,
  upsertResinInvariant,
  validateResinAgainstCertifiedU,
  verifyReceiptLedger,
  WorktreeMergeGate,
  WorktreeSupervisor,
  WriteGateGovernanceLockError,
  type IKytinMasterKeyStore,
  type IPreApplyDiagnosticChecker,
  type KytinSidecarSupervisorOptions,
  type PatchManifest,
  type PreApplyDiagnosticError,
  type SidecarDiscoveryHooks,
  type WriteGateReceipt,
} from '@kytin/core';
import {
  issueStatelessCertificationHandle,
  issueTier2ShellConfirmationToken,
  reconstructReceiptFromHandleClaims,
  unifiedDiffToPatchManifest,
  verifyStatelessCertificationHandle,
  verifyTier2ShellConfirmationToken,
} from './certificationHandle.js';
import {
  attachStdioJsonRpcTransport,
  JSON_RPC_INVALID_PARAMS,
  JSON_RPC_METHOD_NOT_FOUND,
  JsonRpcEndpoint,
  JsonRpcError,
  startLoopbackHttpMcpServer,
  type JsonRpcPeer,
  type LoopbackHttpMcpServerHandle,
} from './jsonRpcTransport.js';

export const KYTIN_MCP_DEFAULT_PROTOCOL_VERSION = '2026-07-28';
export const KYTIN_MCP_SERVER_NAME = 'kytin-harness';
export const KYTIN_MCP_SERVER_VERSION = '0.3.1';

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface McpToolCallResult {
  readonly content: ReadonlyArray<{ readonly type: 'text'; readonly text: string }>;
  readonly structuredContent: Record<string, unknown>;
  readonly isError?: boolean;
}

export interface KytinMcpServerOptions {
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
  readonly discoveryHooks?: SidecarDiscoveryHooks;
  readonly sidecarSupervisorOptions?: KytinSidecarSupervisorOptions;
  readonly preApplyDiagnosticChecker?: IPreApplyDiagnosticChecker | null;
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

function makeToolResult(
  payload: Record<string, unknown>,
  isError = false,
): McpToolCallResult {
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify(payload, null, 2),
      },
    ],
    structuredContent: payload,
    ...(isError ? { isError: true } : {}),
  };
}

export const KYTIN_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'kytin_certify_patch',
    description:
      'Certifies a candidate PatchManifest (or unifiedDiff) against .kytin/invariants.resin predicates, pre-patch G(pi) & Z3 CBF viability, and pre-apply diagnostics BEFORE mutating disk. Returns SAT/UNSAT verdict, manifest_sha256, per-hunk diff, WriteGateReceipt, and a stateless Ed25519-signed certificationHandle (MCP 2026-07-28).',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: { type: 'string', description: 'Target workspace root directory.' },
        manifest: {
          type: 'object',
          description: 'PatchManifest ({ version: 1, operations: [...] }).',
        },
        unifiedDiff: {
          type: 'string',
          description: 'Unified Git diff string (alternative to manifest).',
        },
        claims: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional invariant/safety claims to verify alongside the diff.',
        },
        sandboxCode: {
          type: 'string',
          description: 'Optional isolated verification assertion snippet.',
        },
        candidateDiagnostics: {
          type: 'array',
          items: { type: 'object' },
          description: 'Optional pre-apply LSP diagnostic errors to gate on.',
        },
      },
    },
  },
  {
    name: 'kytin_apply_certified_manifest',
    description:
      'Atomically applies a previously certified PatchManifest (or unifiedDiff) to disk. Requires a valid Three-Key WriteGateReceipt, matching manifest_sha256, and stateless certificationHandle. Creates a 1-click rollback checkpoint and appends an Ed25519 signed hash-chained receipt.',
    inputSchema: {
      type: 'object',
      required: ['certificationHandle', 'manifestSha256'],
      properties: {
        workspaceRoot: { type: 'string' },
        manifest: { type: 'object' },
        unifiedDiff: { type: 'string' },
        manifestSha256: { type: 'string' },
        certificationHandle: { type: 'string' },
        receipt: { type: 'object' },
      },
    },
  },
  {
    name: 'kytin_rollback_checkpoint',
    description:
      '1-click reverse-order rollback of a previously applied certified checkpoint, restoring files byte-for-byte and appending a signed revocation tombstone.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: { type: 'string' },
        receiptId: {
          type: 'string',
          description: 'Receipt or checkpoint ID to roll back (defaults to latest active).',
        },
      },
    },
  },
  {
    name: 'kytin_rules_list',
    description:
      'Lists active .kytin/invariants.resin rules, parse diagnostics, and Certified U synchronization state.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: { type: 'string' },
      },
    },
  },
  {
    name: 'kytin_rules_lock',
    description:
      'Non-destructively appends a brand-new hard invariant block to .kytin/invariants.resin ONLY after explicit out-of-loop human confirmation (MCP elicitation). Never overwrites, weakens, supersedes, or deletes existing rules; direct rule edits must be performed by a human via CLI/UI.',
    inputSchema: {
      type: 'object',
      required: ['rule'],
      properties: {
        workspaceRoot: { type: 'string' },
        id: { type: 'string' },
        rule: { type: 'string' },
        scope: { type: 'string' },
        severity: { type: 'string', enum: ['hard', 'advisory'] },
        forbidPatterns: { type: 'array', items: { type: 'string' } },
        requirePatterns: { type: 'array', items: { type: 'string' } },
        forbidImports: { type: 'array', items: { type: 'string' } },
        expr: { type: 'string' },
      },
    },
  },
  {
    name: 'kytin_rules_sync',
    description:
      'Synchronizes local .kytin/invariants.resin rules into Certified U (read-only on disk unless explicit human MCP elicitation approves importing remote-only rules).',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: { type: 'string' },
      },
    },
  },
  {
    name: 'kytin_guarded_shell',
    description:
      'Executes a workspace command strictly through 3-tier ShellGuard (Tier-1 autonomous, hard_forbidden rejected, Tier-2 requires explicit human approval via MCP elicitation or signed confirmationToken).',
    inputSchema: {
      type: 'object',
      required: ['command'],
      properties: {
        workspaceRoot: { type: 'string' },
        command: { type: 'string' },
        timeoutMs: { type: 'number' },
        confirmationToken: { type: 'string' },
      },
    },
  },
  {
    name: 'kytin_worktree_manage',
    description:
      'Manages isolated parallel Git worktrees (.kytin/worktrees/<workerId>): create, inspect, check_merge, 4-lock certified merge, remove, or cleanup_all.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        workspaceRoot: { type: 'string' },
        action: {
          type: 'string',
          enum: ['create', 'inspect', 'check_merge', 'merge', 'remove', 'cleanup_all'],
        },
        workerId: { type: 'string' },
        baseRef: { type: 'string' },
        receipt: { type: 'object' },
        commitMessage: { type: 'string' },
        deleteBranch: { type: 'boolean' },
      },
    },
  },
  {
    name: 'kytin_verify_ledger',
    description:
      'Runs offline Ed25519 signature and GENESIS hash-chain audit verification on .kytin/receipts/.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: { type: 'string' },
        receiptsDir: { type: 'string' },
        pubkeyPem: { type: 'string' },
      },
    },
  },
  {
    name: 'kytin_vram_sleep',
    description:
      'Flushes SQLite WAL and unloads local GPU weights down to 0% VRAM dormancy.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: { type: 'string' },
        workspaceId: { type: 'string' },
        unloadLocalVram: { type: 'boolean' },
        flushWal: { type: 'boolean' },
      },
    },
  },
  {
    name: 'kytin_bdi_status',
    description:
      'Read-only cognitive BDI supervisor status: returns active .kytin/invariants.resin Certified U rules, active falsified core streaks (COURAGE_PIVOT loop detection), non-expired repo-wide PTSDAnchor failure traps, and recommended G(pi) next policy (EPISTEMIC_PROBE | SYMBOLIC_REVISE | COURAGE_PIVOT).',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceRoot: {
          type: 'string',
          description: 'Target workspace root directory.',
        },
        targetFiles: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional workspace-relative file paths to prioritize PTSDAnchor lookups.',
        },
      },
    },
  },
];

export const KYTIN_MCP_RESOURCES = [
  {
    uri: 'kytin://rules',
    name: 'Locked Project Rules (.resin & Certified U)',
    description: 'Read-only snapshot of active .kytin/invariants.resin rules and parse diagnostics.',
    mimeType: 'application/json',
  },
  {
    uri: 'kytin://ledger/status',
    name: 'Signed Audit Ledger Status',
    description: 'Read-only Ed25519 signature and GENESIS hash-chain verification report.',
    mimeType: 'application/json',
  },
  {
    uri: 'kytin://hardware/vram',
    name: 'Hardware GPU / Unified Memory Telemetry',
    description: 'Read-only GPU / Apple Silicon unified memory headroom snapshot.',
    mimeType: 'application/json',
  },
  {
    uri: 'kytin://session/latest',
    name: 'Latest BDI Verification Session',
    description: 'Read-only metadata and summary of the latest persisted .kytin/sessions/ state.',
    mimeType: 'application/json',
  },
  {
    uri: 'kytin://workspace/bdi-status',
    name: 'Workspace Cognitive BDI & COURAGE_PIVOT Status',
    description:
      'Read-only snapshot of Certified U rules, shared falsification streaks, PTSDAnchor traps, and G(pi) steering directive.',
    mimeType: 'application/json',
  },
] as const;

export class KytinMcpServer {
  private readonly _defaultWorkspaceRoot: string;
  public readonly routingStore: KytinRoutingConfigStore;
  public readonly secretVault: KytinSecretVault;
  public readonly receiptSigner: KytinReceiptLedgerSigner;
  public readonly vramMonitor: KytinVramMonitor;
  public readonly worktreeSupervisor: WorktreeSupervisor;

  private readonly _nodeFs = new NodeKytinFs();
  private readonly _sessionStore = new KytinSessionStore({ fs: this._nodeFs });
  private readonly _shellExecutor = new GuardedShellExecutor();
  private readonly _injectedEngineClient: KytinEngineClient | null;
  private readonly _engineBaseUrl: string | null;
  private readonly _discoveryHooks?: SidecarDiscoveryHooks;
  private readonly _sidecarSupervisorOptions?: KytinSidecarSupervisorOptions;
  private readonly _preApplyDiagnosticChecker: IPreApplyDiagnosticChecker | null;

  private _managedSupervisor: KytinSidecarSupervisor | null = null;
  private _tempDataRoot: string | null = null;
  private _clientSupportsElicitation = false;
  private _negotiatedProtocolVersion = KYTIN_MCP_DEFAULT_PROTOCOL_VERSION;

  public constructor(options: KytinMcpServerOptions = {}) {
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
    this.worktreeSupervisor = new WorktreeSupervisor();

    this._injectedEngineClient = options.engineClient ?? null;
    this._engineBaseUrl =
      options.engineBaseUrl?.trim() || process.env['KYTIN_ENGINE_URL']?.trim() || null;
    this._discoveryHooks = options.discoveryHooks;
    this._sidecarSupervisorOptions = options.sidecarSupervisorOptions;
    this._preApplyDiagnosticChecker = options.preApplyDiagnosticChecker ?? null;
  }

  public get negotiatedProtocolVersion(): string {
    return this._negotiatedProtocolVersion;
  }

  public issueTier2ConfirmationToken(workspaceRoot: string, command: string): string {
    return issueTier2ShellConfirmationToken(this.secretVault, {
      v: 1,
      workspaceRoot: path.resolve(workspaceRoot),
      command,
      issuedAt: new Date().toISOString(),
    });
  }

  private _resolveWorkspaceRoot(rawRoot?: unknown): string {
    if (typeof rawRoot === 'string' && rawRoot.trim().length > 0) {
      return path.resolve(this._defaultWorkspaceRoot, rawRoot.trim());
    }
    return this._defaultWorkspaceRoot;
  }

  private async _getEngineClient(): Promise<KytinEngineClient> {
    if (this._injectedEngineClient) {
      return this._injectedEngineClient;
    }
    if (this._engineBaseUrl) {
      assertOutboundUrlAllowed(
        this._engineBaseUrl,
        this.routingStore.getConfig(),
        'mcp_engine_client',
      );
      return new KytinEngineClient({ baseUrl: this._engineBaseUrl });
    }
    if (!this._managedSupervisor || this._managedSupervisor.status !== 'healthy') {
      if (!this._tempDataRoot) {
        this._tempDataRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-mcp-sidecar-'));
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
    return this._managedSupervisor.createClient();
  }

  private _resolveManifestFromParams(
    params: Record<string, unknown>,
    workspaceRoot: string,
  ): PatchManifest {
    if (params['manifest'] && typeof params['manifest'] === 'object') {
      const m = params['manifest'] as PatchManifest;
      return {
        version: 1,
        operations: Array.isArray(m.operations) ? m.operations : [],
      };
    }
    if (typeof params['unifiedDiff'] === 'string' && params['unifiedDiff'].trim().length > 0) {
      return unifiedDiffToPatchManifest(params['unifiedDiff'], workspaceRoot);
    }
    throw new JsonRpcError(
      JSON_RPC_INVALID_PARAMS,
      'Expected either `manifest` ({ version: 1, operations: [...] }) or non-empty `unifiedDiff`.',
    );
  }

  public async handleJsonRpcRequest(
    method: string,
    params: Record<string, unknown>,
    peer: JsonRpcPeer,
  ): Promise<unknown> {
    switch (method) {
      case 'initialize': {
        const requestedVersion =
          typeof params['protocolVersion'] === 'string' && params['protocolVersion'].trim()
            ? params['protocolVersion'].trim()
            : KYTIN_MCP_DEFAULT_PROTOCOL_VERSION;
        this._negotiatedProtocolVersion = requestedVersion;

        const clientCaps =
          params['capabilities'] && typeof params['capabilities'] === 'object'
            ? (params['capabilities'] as Record<string, unknown>)
            : {};
        this._clientSupportsElicitation = Boolean(clientCaps['elicitation']);

        return {
          protocolVersion: this._negotiatedProtocolVersion,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
          },
          serverInfo: {
            name: KYTIN_MCP_SERVER_NAME,
            version: KYTIN_MCP_SERVER_VERSION,
          },
          instructions:
            'Proof before disk. Always certify candidate edits via `kytin_certify_patch` first, then apply with `kytin_apply_certified_manifest` using the returned `certificationHandle` and `manifest_sha256`.',
        };
      }

      case 'ping':
        return {};

      case 'tools/list':
        return {
          tools: KYTIN_MCP_TOOLS,
        };

      case 'tools/call': {
        const toolName = typeof params['name'] === 'string' ? params['name'].trim() : '';
        const toolArgs =
          params['arguments'] && typeof params['arguments'] === 'object'
            ? (params['arguments'] as Record<string, unknown>)
            : {};
        if (!toolName) {
          throw new JsonRpcError(JSON_RPC_INVALID_PARAMS, 'Missing MCP tool `name`.');
        }
        return this._dispatchToolCall(toolName, toolArgs, peer);
      }

      case 'resources/list':
        return {
          resources: KYTIN_MCP_RESOURCES,
        };

      case 'resources/read': {
        const uri = typeof params['uri'] === 'string' ? params['uri'].trim() : '';
        if (!uri) {
          throw new JsonRpcError(JSON_RPC_INVALID_PARAMS, 'Missing resource `uri`.');
        }
        return this._readResource(uri);
      }

      default:
        throw new JsonRpcError(JSON_RPC_METHOD_NOT_FOUND, `Unknown MCP method "${method}".`);
    }
  }

  public handleJsonRpcNotification(
    _method: string,
    _params: Record<string, unknown>,
  ): void {
    // `notifications/initialized`, `notifications/cancelled`
  }

  private async _dispatchToolCall(
    toolName: string,
    args: Record<string, unknown>,
    peer: JsonRpcPeer,
  ): Promise<McpToolCallResult> {
    try {
      switch (toolName) {
        case 'kytin_certify_patch':
          return await this._toolCertifyPatch(args);
        case 'kytin_apply_certified_manifest':
          return await this._toolApplyCertifiedManifest(args);
        case 'kytin_rollback_checkpoint':
          return await this._toolRollbackCheckpoint(args);
        case 'kytin_rules_list':
          return await this._toolRulesList(args);
        case 'kytin_rules_lock':
          return await this._toolRulesLock(args, peer);
        case 'kytin_rules_sync':
          return await this._toolRulesSync(args, peer);
        case 'kytin_guarded_shell':
          return await this._toolGuardedShell(args, peer);
        case 'kytin_worktree_manage':
          return await this._toolWorktreeManage(args);
        case 'kytin_verify_ledger':
          return await this._toolVerifyLedger(args);
        case 'kytin_vram_sleep':
          return await this._toolVramSleep(args);
        case 'kytin_bdi_status':
          return await this._toolBdiStatus(args);
        default:
          throw new JsonRpcError(JSON_RPC_METHOD_NOT_FOUND, `Unknown tool "${toolName}".`);
      }
    } catch (err) {
      if (err instanceof JsonRpcError) {
        throw err;
      }
      return makeToolResult(
        {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          errorName: err instanceof Error ? err.name : 'Error',
        },
        true,
      );
    }
  }

  // -------------------------------------------------------------------------
  // Tool 1: `kytin_certify_patch`
  // -------------------------------------------------------------------------

  private async _toolCertifyPatch(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const wsId = deriveWorkspaceId(workspaceRoot);
    const manifest = this._resolveManifestFromParams(args, workspaceRoot);

    // Confinement, Self-Tampering Governance Lock & pre-snapshot originals
    const originals = new Map<string, string | null>();
    const candidateFiles: Array<{ path: string; content: string }> = [];

    try {
      for (const op of manifest.operations) {
        const safeSrc = assertNotProtectedGovernancePath(
          op.path,
          workspaceRoot,
          'mcp:kytin_certify_patch',
        );
        if (!originals.has(op.path)) {
          originals.set(
            op.path,
            fs.existsSync(safeSrc.absPath) ? fs.readFileSync(safeSrc.absPath, 'utf8') : null,
          );
        }
        if (op.op === 'rename' && op.newPath) {
          const safeDst = assertNotProtectedGovernancePath(
            op.newPath,
            workspaceRoot,
            'mcp:kytin_certify_patch',
          );
          if (!originals.has(op.newPath)) {
            originals.set(
              op.newPath,
              fs.existsSync(safeDst.absPath) ? fs.readFileSync(safeDst.absPath, 'utf8') : null,
            );
          }
          candidateFiles.push({
            path: op.newPath,
            content: op.content ?? originals.get(op.path) ?? '',
          });
        } else if (op.op === 'create' || op.op === 'modify') {
          candidateFiles.push({
            path: op.path,
            content: op.content ?? '',
          });
        }
      }
    } catch (err) {
      if (err instanceof GovernanceSelfTamperingError) {
        appendKytinLiveEvent(workspaceRoot, {
          source: 'mcp',
          engineState: 'blocked',
          failingJaw: 3,
          summary: `Self-Tampering Lock blocked MCP certification on ${err.targetPath}`,
          violation: {
            invariantId: 'kytin_governance_lock',
            file: err.targetPath,
            line: 1,
            rule: err.message,
            predicateKind: 'governance_lock',
          },
        });
        return makeToolResult(
          {
            verdict: 'UNSAT',
            reason: 'GOVERNANCE_PATH_LOCKED',
            code: err.code,
            governanceBlocked: true,
            targetPath: err.targetPath,
            error: err.message,
            certificationHandle: null,
          },
          true,
        );
      }
      throw err;
    }

    const manifestSha256 = await computeManifestSha256(manifest);
    const diffPreviews = buildManifestDiff(manifest, originals);
    const unifiedDiff = renderManifestUnifiedDiff(manifest, originals);

    // 1. Evaluate `.kytin/invariants.resin` deterministic predicates
    const resinPath = path.join(workspaceRoot, '.kytin', 'invariants.resin');
    const resinSource = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
    const parsedResin = parseResinFile(resinSource);
    const resinParseErrors = parsedResin.diagnostics.filter((d) => d.severity === 'error');
    if (resinParseErrors.length > 0) {
      return makeToolResult(
        {
          verdict: 'UNSAT',
          reason: 'RESIN_PARSE_ERROR',
          manifest_sha256: manifestSha256,
          resinDiagnostics: resinParseErrors,
          certificationHandle: null,
        },
        true,
      );
    }

    appendKytinLiveEvent(workspaceRoot, {
      source: 'mcp',
      engineState: 'verifying_rules',
      summary: `MCP certifying ${manifest.operations.length} file operation(s)...`,
    });

    const activeBlocks = parsedResin.blocks.filter((b) => !b.deprecated);
    const hardBlocks = activeBlocks.filter((b) => b.severity === 'hard');
    const hardViolations =
      hardBlocks.length > 0 && candidateFiles.length > 0
        ? evaluateResinPredicates(hardBlocks, candidateFiles, { workspaceRoot })
        : [];

    if (hardViolations.length > 0) {
      const firstV = hardViolations[0]!;
      const matchedBlock = hardBlocks.find((b) => b.id === firstV.invariantId);
      let streakCount = 1;
      let pivotTriggered = false;
      let steeringDirective: string | undefined;
      try {
        const recorded = recordSharedFalsification(workspaceRoot, {
          source: 'mcp',
          agent: 'mcp-client',
          invariantId: firstV.invariantId,
          file: firstV.filePath,
          line: firstV.line,
          predicateKind: firstV.predicateKind,
          rule: firstV.rule,
          matchedText: firstV.matchedText,
          ...(matchedBlock ? { ruleFingerprint: computeResinRuleFingerprint(matchedBlock) } : {}),
        });
        streakCount = recorded.streakCount;
        pivotTriggered = recorded.pivotTriggered;
        steeringDirective = recorded.directive;
      } catch {
        // Non-fatal shared belief ring write failure
      }

      appendKytinLiveEvent(workspaceRoot, {
        source: 'mcp',
        eventKind: pivotTriggered ? 'courage_pivot' : 'violation',
        engineState: 'blocked',
        failingJaw: 1,
        summary: pivotTriggered
          ? `COURAGE PIVOT (${streakCount}x) [${firstV.invariantId}] at ${firstV.filePath}:${firstV.line}`
          : `MCP blocked [${firstV.invariantId}] at ${firstV.filePath}:${firstV.line}`,
        violation: {
          invariantId: firstV.invariantId,
          file: firstV.filePath,
          line: firstV.line,
          rule: firstV.rule,
          predicateKind: firstV.predicateKind,
          matchedText: firstV.matchedText,
          streakCount,
          pivotTriggered,
        },
      });
      return makeToolResult(
        {
          verdict: 'UNSAT',
          reason: 'RESIN_PREDICATE_VIOLATION',
          manifest_sha256: manifestSha256,
          core_hash: null,
          v_score: null,
          streakCount,
          pivotTriggered,
          ...(steeringDirective ? { steeringDirective } : {}),
          hardPredicateViolations: hardViolations,
          diffPreviews,
          certificationHandle: null,
        },
        true,
      );
    }

    // 2. Pre-apply diagnostic check
    const inlineDiagnostics = Array.isArray(args['candidateDiagnostics'])
      ? (args['candidateDiagnostics'] as PreApplyDiagnosticError[])
      : [];
    let diagnosticErrors: readonly PreApplyDiagnosticError[] = inlineDiagnostics.filter(
      (d) => !d.severity || d.severity === 'error',
    );

    if (diagnosticErrors.length === 0 && this._preApplyDiagnosticChecker) {
      const checked = await this._preApplyDiagnosticChecker.checkCandidateDiagnostics({
        workspaceRoot,
        candidates: candidateFiles.map((cf) => ({
          relPath: cf.path,
          absPath: path.resolve(workspaceRoot, cf.path),
          op: originals.get(cf.path) === null ? 'create' : 'modify',
          content: cf.content,
          previousContent: originals.get(cf.path) ?? null,
        })),
        baselineErrorsByPath: new Map(),
      });
      diagnosticErrors = checked.filter((d) => !d.severity || d.severity === 'error');
    }

    if (diagnosticErrors.length > 0) {
      return makeToolResult(
        {
          verdict: 'UNSAT',
          reason: 'PRE_APPLY_DIAGNOSTIC_LOCK',
          manifest_sha256: manifestSha256,
          diagnosticErrors,
          diffPreviews,
          certificationHandle: null,
        },
        true,
      );
    }

    // 3. Engine `evaluatePolicy` (CBF-constrained deterministic policy controller G(pi)) & `certifyJob`
    const client = await this._getEngineClient();
    const vramMargins = await this.vramMonitor.buildCbfCustomMargins();

    for (const blk of activeBlocks) {
      await client.lockInvariant(wsId, {
        invariant_id: blk.id,
        rule: serializeResinWireRule(blk),
        commit: true,
        provider: 'deterministic',
      });
    }

    const policyEval = await client.evaluatePolicy(wsId, {
      desire_goal: 'MCP certify candidate patch manifest',
      observation_count: Math.max(1, manifest.operations.length),
      has_candidate_patch: true,
      custom_margins: vramMargins,
    });

    const userClaims = Array.isArray(args['claims'])
      ? args['claims'].filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
      : [];
    const claims =
      userClaims.length > 0
        ? userClaims
        : activeBlocks.length > 0
          ? activeBlocks.map((b) => b.rule)
          : ['Candidate manifest preserves workspace safety invariants'];

    const certJob = await client.certifyJob(wsId, {
      claims,
      patch: unifiedDiff || `# manifest ${manifestSha256}`,
      ...(typeof args['sandboxCode'] === 'string' ? { sandbox_code: args['sandboxCode'] } : {}),
      custom_margins: vramMargins,
      provider: 'deterministic',
    });

    const vScore = certJob.viability?.viability_v ?? policyEval.viability.v_score;
    const cbfAdmissible =
      Boolean(certJob.viability?.cbf_admissible ?? policyEval.cbf_admissible) && vScore >= 0;

    if (certJob.verdict !== 'SAT' || !cbfAdmissible || !certJob.receipt_ready || !certJob.receipt) {
      return makeToolResult(
        {
          verdict: certJob.verdict,
          core_hash: certJob.core_hash,
          unsat_core: certJob.unsat_core,
          v_score: vScore,
          cbf_admissible: cbfAdmissible,
          recommended_policy: policyEval.recommended_policy,
          manifest_sha256: manifestSha256,
          diffPreviews,
          pendingReceiptId: null,
          certificationHandle: null,
        },
        true,
      );
    }

    const approved = await client.approveJob(wsId, certJob.job_id, {
      developer_id: 'kytin_mcp_gate',
      note: `MCP certified manifest ${manifestSha256.slice(0, 12)}`,
    });

    const fullReceipt: WriteGateReceipt = {
      ...approved.receipt,
      job_id: certJob.job_id,
      workspace_id: wsId,
      patch_sha256: manifestSha256,
      manifest_sha256: manifestSha256,
      viability: certJob.viability,
      sandbox: certJob.sandbox,
      approved_at: approved.approved_at,
      receipt_sha256: approved.receipt_sha256,
      pr_badge_markdown: approved.pr_badge_markdown,
    };

    const certificationHandle = issueStatelessCertificationHandle(this.secretVault, {
      v: 1,
      workspaceRoot,
      workspaceId: wsId,
      jobId: certJob.job_id,
      receiptId: fullReceipt.receipt_id,
      frameId: fullReceipt.frame_id,
      rootCauseId: fullReceipt.root_cause_id,
      manifestSha256,
      solverVerdict: 'SAT',
      vScore,
      cbfAdmissible: true,
      empiricalVerified: true,
      residualTension: 0,
      issuedAt: approved.approved_at,
    });

    return makeToolResult({
      verdict: 'SAT',
      core_hash: certJob.core_hash,
      v_score: vScore,
      cbf_admissible: true,
      recommended_policy: policyEval.recommended_policy,
      manifest_sha256: manifestSha256,
      pendingReceiptId: fullReceipt.receipt_id,
      receipt: fullReceipt,
      certificationHandle,
      diffPreviews,
      unifiedDiff,
    });
  }

  // -------------------------------------------------------------------------
  // Tool 2: `kytin_apply_certified_manifest`
  // -------------------------------------------------------------------------

  private async _toolApplyCertifiedManifest(
    args: Record<string, unknown>,
  ): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const manifest = this._resolveManifestFromParams(args, workspaceRoot);

    try {
      for (const op of manifest.operations) {
        assertNotProtectedGovernancePath(
          op.path,
          workspaceRoot,
          'mcp:kytin_apply_certified_manifest',
        );
        if (op.op === 'rename' && op.newPath) {
          assertNotProtectedGovernancePath(
            op.newPath,
            workspaceRoot,
            'mcp:kytin_apply_certified_manifest',
          );
        }
      }
    } catch (err) {
      if (err instanceof GovernanceSelfTamperingError || err instanceof WriteGateGovernanceLockError) {
        const targetPath = err.targetPath;
        appendKytinLiveEvent(workspaceRoot, {
          source: 'mcp',
          engineState: 'blocked',
          failingJaw: 3,
          summary: `Self-Tampering Lock blocked MCP apply on ${targetPath}`,
          violation: {
            invariantId: 'kytin_governance_lock',
            file: targetPath,
            line: 1,
            rule: err.message,
            predicateKind: 'governance_lock',
          },
        });
        return makeToolResult(
          {
            applied: false,
            code: 'GOVERNANCE_PATH_LOCKED',
            governanceBlocked: true,
            targetPath,
            error: err.message,
          },
          true,
        );
      }
      throw err;
    }

    const requestedSha = String(
      args['manifestSha256'] ?? args['manifest_sha256'] ?? '',
    )
      .trim()
      .toLowerCase();
    const handle = String(args['certificationHandle'] ?? '').trim();

    if (!handle) {
      return makeToolResult(
        {
          applied: false,
          code: 'MISSING_CERTIFICATION_HANDLE',
          error: 'kytin_apply_certified_manifest requires a valid stateless certificationHandle.',
        },
        true,
      );
    }

    const handleClaims = verifyStatelessCertificationHandle(this.secretVault, handle);
    if (path.resolve(handleClaims.workspaceRoot) !== workspaceRoot) {
      return makeToolResult(
        {
          applied: false,
          code: 'WORKSPACE_MISMATCH',
          error: 'certificationHandle was issued for a different workspaceRoot.',
        },
        true,
      );
    }

    const actualSha = (await computeManifestSha256(manifest)).toLowerCase();
    if (
      !requestedSha ||
      requestedSha !== actualSha ||
      handleClaims.manifestSha256.toLowerCase() !== actualSha
    ) {
      return makeToolResult(
        {
          applied: false,
          code: 'DIGEST_MISMATCH',
          error: `Manifest SHA-256 tamper detected: actual=${actualSha}, handle=${handleClaims.manifestSha256}, requested=${requestedSha}.`,
        },
        true,
      );
    }

    const suppliedReceipt =
      args['receipt'] && typeof args['receipt'] === 'object'
        ? (args['receipt'] as WriteGateReceipt)
        : null;
    if (suppliedReceipt && suppliedReceipt.receipt_id !== handleClaims.receiptId) {
      return makeToolResult(
        {
          applied: false,
          code: 'RECEIPT_MISMATCH',
          error: 'Supplied WriteGateReceipt ID does not match certificationHandle.',
        },
        true,
      );
    }

    const effectiveReceipt = suppliedReceipt ?? reconstructReceiptFromHandleClaims(handleClaims);

    const checkpoints = new KytinCheckpointService({
      fs: this._nodeFs,
      ledger: new BeliefLedger(),
    });
    const writeGate = new KytinWriteGateInterceptor({
      fs: this._nodeFs,
      checkpointService: checkpoints,
      receiptSigner: this.receiptSigner,
      preApplyDiagnosticChecker: this._preApplyDiagnosticChecker,
    });

    const applied = await writeGate.applyCertifiedManifest(
      manifest,
      effectiveReceipt,
      workspaceRoot,
      {
        gPiAction: 'SANDBOX_COMMIT',
      },
    );

    for (const rel of applied.affectedPaths) {
      try {
        recordSharedResolution(workspaceRoot, {
          file: rel,
          source: 'mcp',
          agent: 'mcp-client',
          summary: `MCP certified manifest commit (${applied.receiptId}) resolved belief streaks on ${rel}`,
        });
      } catch {
        // Non-fatal
      }
    }

    return makeToolResult({
      applied: true,
      receiptId: applied.receiptId,
      checkpointId: applied.checkpoint?.checkpointId ?? null,
      manifest_sha256: applied.manifestSha256,
      affectedPaths: applied.affectedPaths,
      ledgerSequence: applied.signedEnvelope?.ledgerSequence ?? null,
      ed25519SignatureBase64: applied.signedEnvelope?.ed25519SignatureBase64 ?? null,
    });
  }

  // -------------------------------------------------------------------------
  // Tool 3: `kytin_rollback_checkpoint`
  // -------------------------------------------------------------------------

  private async _toolRollbackCheckpoint(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const checkpoints = new KytinCheckpointService({ fs: this._nodeFs });

    let receiptId = typeof args['receiptId'] === 'string' ? args['receiptId'].trim() : '';
    if (!receiptId) {
      const list = await checkpoints.listCheckpoints(workspaceRoot);
      const latestActive = list.find((c) => c.status === 'active');
      if (!latestActive) {
        return makeToolResult(
          { rolledBack: false, error: 'No active checkpoint available to roll back.' },
          true,
        );
      }
      receiptId = latestActive.receiptId;
    }

    const record = await checkpoints.rollbackCheckpoint(workspaceRoot, receiptId);
    const tombstone = await this.receiptSigner
      .revokeReceipt(
        workspaceRoot,
        record.receiptId,
        `Rolled back checkpoint ${record.checkpointId} via MCP kytin_rollback_checkpoint`,
      )
      .catch(() => null);

    return makeToolResult({
      rolledBack: true,
      checkpointId: record.checkpointId,
      receiptId: record.receiptId,
      restoredFiles: record.entries.map((e) => e.path),
      revocationSequence: tombstone?.ledgerSequence ?? null,
    });
  }

  // -------------------------------------------------------------------------
  // Tools 4, 5, 6: `kytin_rules_list` / `kytin_rules_lock` / `kytin_rules_sync`
  // -------------------------------------------------------------------------

  private async _toolRulesList(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const resinPath = path.join(workspaceRoot, '.kytin', 'invariants.resin');
    const source = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
    const parsed = parseResinFile(source);

    let certifiedU: readonly unknown[] = [];
    let syncEntries: readonly unknown[] = [];
    try {
      const client = await this._getEngineClient();
      const remote = await client.listInvariants(deriveWorkspaceId(workspaceRoot));
      certifiedU = remote.invariants;
      syncEntries = validateResinAgainstCertifiedU(parsed, remote.invariants).entries;
    } catch {
      // Offline-resilient listing of local .resin file
    }

    return makeToolResult({
      path: resinPath,
      exists: fs.existsSync(resinPath),
      valid: parsed.valid,
      blocks: parsed.blocks,
      diagnostics: parsed.diagnostics,
      certifiedU,
      syncEntries,
    });
  }

  private async _toolRulesLock(
    args: Record<string, unknown>,
    peer: JsonRpcPeer,
  ): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const rawRule = typeof args['rule'] === 'string' ? args['rule'].trim() : '';
    if (!rawRule) {
      return makeToolResult({ locked: false, error: 'Non-empty `rule` is required.' }, true);
    }

    if (args['deprecated'] === true || args['supersedes'] !== undefined) {
      return makeToolResult(
        {
          locked: false,
          code: 'GOVERNANCE_RULE_IMMUTABLE',
          governanceBlocked: true,
          error:
            'Autonomous deprecation or supersession of .kytin/invariants.resin rules over MCP is forbidden. Edit .kytin/invariants.resin directly via human CLI (`kytin rules`) or editor UI.',
        },
        true,
      );
    }

    if (args['severity'] === 'advisory') {
      return makeToolResult(
        {
          locked: false,
          code: 'GOVERNANCE_RULE_WEAKENING_FORBIDDEN',
          governanceBlocked: true,
          error:
            'MCP `kytin_rules_lock` only accepts non-destructive `severity: "hard"` rules after explicit human confirmation. Edit .kytin/invariants.resin directly via human CLI/UI for advisory rules.',
        },
        true,
      );
    }

    const id = sanitizeResinIdentifier(
      typeof args['id'] === 'string' && args['id'].trim() ? args['id'].trim() : rawRule.slice(0, 32),
    );
    const resinPath = path.join(workspaceRoot, '.kytin', 'invariants.resin');
    const existingSource = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
    const parsedExisting = parseResinFile(existingSource);
    const alreadyExists =
      parsedExisting.blocks.some((b) => b.id === id) ||
      (parsedExisting.declaredBlocks ?? []).some((b) => b.id === id);

    if (alreadyExists) {
      return makeToolResult(
        {
          locked: false,
          code: 'GOVERNANCE_RULE_IMMUTABLE',
          governanceBlocked: true,
          invariantId: id,
          error: `Kytin Self-Tampering Lock refused to overwrite existing invariant "${id}" in .kytin/invariants.resin. MCP callers cannot replace, weaken, or erase existing rules; modify rules directly via human CLI/UI.`,
        },
        true,
      );
    }

    const nextSource = upsertResinInvariant(existingSource, {
      id,
      rule: rawRule,
      scope: typeof args['scope'] === 'string' ? args['scope'] : null,
      severity: 'hard',
      forbidPatterns: Array.isArray(args['forbidPatterns'])
        ? (args['forbidPatterns'] as string[])
        : undefined,
      requirePatterns: Array.isArray(args['requirePatterns'])
        ? (args['requirePatterns'] as string[])
        : undefined,
      forbidImports: Array.isArray(args['forbidImports'])
        ? (args['forbidImports'] as string[])
        : undefined,
      expr: typeof args['expr'] === 'string' ? args['expr'] : null,
    });

    const validated = parseResinFile(nextSource);
    const errors = validated.diagnostics.filter((d) => d.severity === 'error');
    if (errors.length > 0) {
      return makeToolResult(
        { locked: false, error: 'Invalid .resin predicate syntax.', diagnostics: errors },
        true,
      );
    }

    if (!this._clientSupportsElicitation) {
      return makeToolResult(
        {
          locked: false,
          approvalRequired: true,
          code: 'GOVERNANCE_HUMAN_CONFIRMATION_REQUIRED',
          governanceBlocked: true,
          invariantId: id,
          error:
            'Modifying .kytin/invariants.resin over MCP requires explicit out-of-loop human confirmation (MCP `elicitation/create`). Use `kytin rules` CLI or the editor UI to lock or edit rules directly.',
        },
        true,
      );
    }

    try {
      const elicitResp = await peer.sendRequest<{
        action?: string;
        content?: { approve?: boolean };
      }>('elicitation/create', {
        message: `Kytin Governance Confirmation Required:\nAppend new hard rule [${id}] to .kytin/invariants.resin?\nRule: ${rawRule}\nWorkspace: ${workspaceRoot}`,
        requestedSchema: {
          type: 'object',
          properties: {
            approve: {
              type: 'boolean',
              title: `Append hard rule [${id}] to .kytin/invariants.resin`,
              description: rawRule,
            },
          },
          required: ['approve'],
        },
      });
      if (elicitResp?.action !== 'accept' || elicitResp.content?.approve !== true) {
        return makeToolResult(
          {
            locked: false,
            denied: true,
            code: 'GOVERNANCE_HUMAN_CONFIRMATION_DENIED',
            governanceBlocked: true,
            invariantId: id,
            error: 'Human declined appending rule to .kytin/invariants.resin.',
          },
          true,
        );
      }
    } catch {
      return makeToolResult(
        {
          locked: false,
          denied: true,
          code: 'GOVERNANCE_HUMAN_CONFIRMATION_DENIED',
          governanceBlocked: true,
          invariantId: id,
          error: 'MCP elicitation failed or timed out; refusing autonomous .resin mutation.',
        },
        true,
      );
    }

    fs.mkdirSync(path.dirname(resinPath), { recursive: true });
    fs.writeFileSync(resinPath, nextSource, 'utf8');

    const block = validated.blocks.find((b) => b.id === id)!;
    let committedToEngine = false;
    try {
      const client = await this._getEngineClient();
      const locked = await client.lockInvariant(deriveWorkspaceId(workspaceRoot), {
        invariant_id: id,
        rule: serializeResinWireRule(block),
        commit: true,
      });
      committedToEngine = locked.committed;
    } catch {
      committedToEngine = false;
    }

    return makeToolResult({
      locked: true,
      invariantId: id,
      committedToEngine,
      path: resinPath,
      block,
    });
  }

  private async _toolRulesSync(
    args: Record<string, unknown>,
    peer: JsonRpcPeer,
  ): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const wsId = deriveWorkspaceId(workspaceRoot);
    const resinPath = path.join(workspaceRoot, '.kytin', 'invariants.resin');
    const source = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
    const parsed = parseResinFile(source);

    const parseErrors = parsed.diagnostics.filter((d) => d.severity === 'error');
    if (parseErrors.length > 0) {
      return makeToolResult({ synced: false, diagnostics: parseErrors }, true);
    }

    const client = await this._getEngineClient();
    const remote = await client.listInvariants(wsId);
    const report = validateResinAgainstCertifiedU(parsed, remote.invariants);
    const conflicts = report.entries.filter((e) => e.state === 'conflict');
    if (conflicts.length > 0) {
      return makeToolResult({ synced: false, conflicts, entries: report.entries }, true);
    }

    let lockedCount = 0;
    for (const entry of report.entries) {
      if (entry.state === 'pending_lock') {
        const blk = parsed.blocks.find((b) => b.id === entry.id);
        if (blk && !blk.deprecated) {
          await client.lockInvariant(wsId, {
            invariant_id: blk.id,
            rule: serializeResinWireRule(blk),
            commit: true,
          });
          lockedCount += 1;
        }
      }
    }

    let updatedSource = source;
    let pendingImportCount = 0;
    for (const entry of report.entries) {
      if (entry.state === 'remote_only') {
        const inv = remote.invariants.find((r) => r.invariant_id === entry.id);
        const existsLocally =
          parsed.blocks.some((b) => b.id === entry.id) ||
          (parsed.declaredBlocks ?? []).some((b) => b.id === entry.id);
        if (inv && !inv.superseded_by && !existsLocally) {
          updatedSource = upsertResinInvariant(updatedSource, {
            id: inv.invariant_id,
            rule: inv.statement,
          });
          pendingImportCount += 1;
        }
      }
    }

    let importedCount = 0;
    if (pendingImportCount > 0) {
      if (!this._clientSupportsElicitation) {
        return makeToolResult({
          synced: true,
          lockedCount,
          importedCount: 0,
          pendingRemoteOnlyCount: pendingImportCount,
          path: resinPath,
          note: 'Skipped autonomous disk write to .kytin/invariants.resin; run `kytin rules sync` in CLI to import remote rules.',
        });
      }
      const elicitResp = await peer
        .sendRequest<{ action?: string; content?: { approve?: boolean } }>('elicitation/create', {
          message: `Approve importing ${pendingImportCount} Certified U rule(s) into .kytin/invariants.resin?`,
          requestedSchema: {
            type: 'object',
            properties: {
              approve: { type: 'boolean', title: 'Approve non-destructive rule import' },
            },
            required: ['approve'],
          },
        })
        .catch(() => null);
      if (elicitResp?.action === 'accept' && elicitResp.content?.approve === true) {
        fs.mkdirSync(path.dirname(resinPath), { recursive: true });
        fs.writeFileSync(resinPath, updatedSource, 'utf8');
        importedCount = pendingImportCount;
      }
    }

    return makeToolResult({
      synced: true,
      lockedCount,
      importedCount,
      path: resinPath,
    });
  }

  // -------------------------------------------------------------------------
  // Tool 7: `kytin_guarded_shell`
  // -------------------------------------------------------------------------

  private async _toolGuardedShell(
    args: Record<string, unknown>,
    peer: JsonRpcPeer,
  ): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const command = typeof args['command'] === 'string' ? args['command'].trim() : '';
    const timeoutMs = typeof args['timeoutMs'] === 'number' ? args['timeoutMs'] : undefined;
    const confirmationToken =
      typeof args['confirmationToken'] === 'string' ? args['confirmationToken'].trim() : '';

    if (!command) {
      return makeToolResult({ executed: false, error: 'Non-empty `command` is required.' }, true);
    }

    const tamperedGovernanceTarget = detectShellGovernanceTampering(command);
    if (tamperedGovernanceTarget) {
      return makeToolResult(
        {
          executed: false,
          tier: 'hard_forbidden',
          code: 'GOVERNANCE_PATH_LOCKED',
          governanceBlocked: true,
          targetPath: tamperedGovernanceTarget,
          error: `Kytin Self-Tampering Lock blocked shell command targeting protected governance path "${tamperedGovernanceTarget}".`,
          command,
        },
        true,
      );
    }

    let classification;
    try {
      classification = classifyShellCommand(command, workspaceRoot);
    } catch (err) {
      if (err instanceof ShellWriteGateBypassError) {
        return makeToolResult(
          {
            executed: false,
            tier: 'hard_forbidden',
            code: err.code,
            error: err.message,
            command,
          },
          true,
        );
      }
      throw err;
    }

    let tier2Approved = false;
    if (classification.tier === 'tier2_approval') {
      if (confirmationToken) {
        verifyTier2ShellConfirmationToken(
          this.secretVault,
          confirmationToken,
          workspaceRoot,
          command,
        );
        tier2Approved = true;
      } else if (this._clientSupportsElicitation) {
        try {
          const elicitResp = await peer.sendRequest<{
            action?: string;
            content?: { approve?: boolean };
          }>('elicitation/create', {
            message: `Kytin Tier-2 Terminal Approval Required:\nCommand: ${classification.executable} ${classification.args.join(' ')}\nDirectory: ${workspaceRoot}\nReason: ${classification.riskSummary}`,
            requestedSchema: {
              type: 'object',
              properties: {
                approve: {
                  type: 'boolean',
                  title: 'Approve command execution once',
                  description: classification.riskSummary,
                },
              },
              required: ['approve'],
            },
          });
          if (elicitResp?.action === 'accept' && elicitResp.content?.approve === true) {
            tier2Approved = true;
          } else {
            return makeToolResult(
              {
                executed: false,
                denied: true,
                tier: 'tier2_approval',
                command,
                executable: classification.executable,
                args: classification.args,
                riskSummary: classification.riskSummary,
                error: 'User declined or cancelled Tier-2 terminal approval.',
              },
              true,
            );
          }
        } catch {
          return makeToolResult(
            {
              executed: false,
              denied: true,
              tier: 'tier2_approval',
              command,
              error: 'Tier-2 MCP elicitation failed or timed out; refusing silent execution.',
            },
            true,
          );
        }
      } else {
        return makeToolResult(
          {
            executed: false,
            approvalRequired: true,
            tier: 'tier2_approval',
            command,
            executable: classification.executable,
            args: classification.args,
            cwd: workspaceRoot,
            riskSummary: classification.riskSummary,
            error:
              'Tier-2 shell command requires explicit human approval (MCP elicitation or signed confirmationToken).',
          },
          true,
        );
      }
    }

    const result = await this._shellExecutor.execute({
      command,
      workspaceRoot,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(tier2Approved ? { tier2Approved: true, approvedCommand: command } : {}),
    });

    return makeToolResult({
      executed: true,
      tier: classification.tier,
      ...result,
    });
  }

  // -------------------------------------------------------------------------
  // Tool 8: `kytin_worktree_manage`
  // -------------------------------------------------------------------------

  private async _toolWorktreeManage(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const action = typeof args['action'] === 'string' ? args['action'].trim() : '';
    const workerId = typeof args['workerId'] === 'string' ? args['workerId'].trim() : '';

    if (action === 'cleanup_all') {
      await this.worktreeSupervisor.cleanupAll();
      return makeToolResult({ action, cleanedUp: true });
    }

    if (!workerId) {
      return makeToolResult({ ok: false, error: '`workerId` is required.' }, true);
    }

    if (action === 'create') {
      const baseRef = typeof args['baseRef'] === 'string' ? args['baseRef'] : undefined;
      const rec = await this.worktreeSupervisor.createWorktree(workspaceRoot, workerId, baseRef);
      return makeToolResult({ action, worktree: rec });
    }

    if (action === 'inspect') {
      const inspection = await this.worktreeSupervisor.inspectWorktreeChanges(
        workspaceRoot,
        workerId,
      );
      return makeToolResult({ action, inspection });
    }

    if (action === 'check_merge') {
      const check = await this.worktreeSupervisor.checkWorktreeMerge(workspaceRoot, workerId);
      return makeToolResult({ action, check });
    }

    if (action === 'remove') {
      const removed = await this.worktreeSupervisor.removeWorktree(workspaceRoot, workerId, {
        deleteBranch: args['deleteBranch'] !== false,
      });
      return makeToolResult({ action, removed });
    }

    if (action === 'merge') {
      const receipt =
        args['receipt'] && typeof args['receipt'] === 'object'
          ? (args['receipt'] as WriteGateReceipt)
          : null;
      const mergeGate = new WorktreeMergeGate({
        worktreeSupervisor: this.worktreeSupervisor,
        fs: this._nodeFs,
        checkpointService: new KytinCheckpointService({
          fs: this._nodeFs,
          ledger: new BeliefLedger(),
        }),
        receiptSigner: this.receiptSigner,
      });
      const merged = await mergeGate.mergeCertifiedWorktree({
        repoRoot: workspaceRoot,
        workerId,
        receipt,
        commitMessage:
          typeof args['commitMessage'] === 'string' ? args['commitMessage'] : undefined,
      });
      return makeToolResult({ action, merged });
    }

    return makeToolResult({ ok: false, error: `Unknown worktree action "${action}".` }, true);
  }

  // -------------------------------------------------------------------------
  // Tool 9: `kytin_verify_ledger`
  // -------------------------------------------------------------------------

  private async _toolVerifyLedger(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const receiptsDir =
      typeof args['receiptsDir'] === 'string' && args['receiptsDir'].trim()
        ? path.resolve(workspaceRoot, args['receiptsDir'].trim())
        : undefined;
    const pubkeyPem =
      typeof args['pubkeyPem'] === 'string' && args['pubkeyPem'].trim()
        ? args['pubkeyPem']
        : undefined;

    const report = verifyReceiptLedger(
      workspaceRoot,
      pubkeyPem,
      receiptsDir ? { receiptsDir } : undefined,
    );
    return makeToolResult(
      report as unknown as Record<string, unknown>,
      !report.valid,
    );
  }

  // -------------------------------------------------------------------------
  // Tool 10: `kytin_vram_sleep`
  // -------------------------------------------------------------------------

  private async _toolVramSleep(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const workspaceId =
      typeof args['workspaceId'] === 'string' && args['workspaceId'].trim()
        ? args['workspaceId'].trim()
        : deriveWorkspaceId(workspaceRoot);
    const client = await this._getEngineClient();
    const slept = await client.enterSleep({
      workspace_id: workspaceId,
      unload_local_vram: args['unloadLocalVram'] !== false,
      flush_wal: args['flushWal'] !== false,
    });
    return makeToolResult(slept as unknown as Record<string, unknown>);
  }

  // -------------------------------------------------------------------------
  // Tool 11: `kytin_bdi_status`
  // -------------------------------------------------------------------------

  private _buildBdiStatusPayload(
    workspaceRoot: string,
    targetFiles?: readonly string[],
  ): Record<string, unknown> {
    const resinPath = path.join(workspaceRoot, '.kytin', 'invariants.resin');
    const resinSource = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
    const parsedResin = parseResinFile(resinSource, { expandIncludes: true });
    const activeRules = parsedResin.blocks.filter((b) => !b.deprecated);

    const shared = getSharedBeliefStatus(workspaceRoot, {
      ...(targetFiles && targetFiles.length > 0 ? { targetFiles } : {}),
      resinBlocks: activeRules,
    });

    return {
      workspaceRoot,
      certifiedRulesCount: activeRules.length,
      certifiedRules: activeRules.map((b) => ({
        id: b.id,
        severity: b.severity,
        scope: b.scope,
        rule: b.rule,
      })),
      activeStreaks: shared.activeStreaks,
      ptsdAnchors: shared.ptsdAnchors,
      maxStreakCount: shared.maxStreakCount,
      pivotActive: shared.pivotActive,
      hardImpasseActive: shared.hardImpasseActive,
      recommendedPolicy: shared.recommendedPolicy,
      steeringDirective: shared.steeringDirective,
    };
  }

  private async _toolBdiStatus(args: Record<string, unknown>): Promise<McpToolCallResult> {
    const workspaceRoot = this._resolveWorkspaceRoot(args['workspaceRoot']);
    const targetFiles = Array.isArray(args['targetFiles'])
      ? args['targetFiles'].filter((f): f is string => typeof f === 'string' && f.trim().length > 0)
      : undefined;
    return makeToolResult(this._buildBdiStatusPayload(workspaceRoot, targetFiles));
  }

  // -------------------------------------------------------------------------
  // MCP Read-Only Resources (`kytin://...`)
  // -------------------------------------------------------------------------

  private async _readResource(uri: string): Promise<{
    readonly contents: ReadonlyArray<{
      readonly uri: string;
      readonly mimeType: 'application/json';
      readonly text: string;
    }>;
  }> {
    let payload: unknown;

    if (uri === 'kytin://rules') {
      const resinPath = path.join(this._defaultWorkspaceRoot, '.kytin', 'invariants.resin');
      const source = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
      const parsed = parseResinFile(source);
      payload = {
        workspaceRoot: this._defaultWorkspaceRoot,
        path: resinPath,
        exists: fs.existsSync(resinPath),
        valid: parsed.valid,
        blocks: parsed.blocks,
        diagnostics: parsed.diagnostics,
      };
    } else if (uri === 'kytin://ledger/status') {
      payload = verifyReceiptLedger(this._defaultWorkspaceRoot);
    } else if (uri === 'kytin://hardware/vram') {
      payload = await this.vramMonitor.getTelemetry({ forceRefresh: true });
    } else if (uri === 'kytin://session/latest') {
      const summaries = await this._sessionStore.listSessions(this._defaultWorkspaceRoot);
      const latest = summaries[0] ?? null;
      payload = {
        workspaceRoot: this._defaultWorkspaceRoot,
        latestSession: latest,
        totalSessions: summaries.length,
      };
    } else if (uri === 'kytin://workspace/bdi-status') {
      payload = this._buildBdiStatusPayload(this._defaultWorkspaceRoot);
    } else {
      throw new JsonRpcError(JSON_RPC_INVALID_PARAMS, `Unknown Kytin MCP resource URI "${uri}".`);
    }

    return {
      contents: [
        {
          uri,
          mimeType: 'application/json',
          text: JSON.stringify(payload, null, 2),
        },
      ],
    };
  }

  // -------------------------------------------------------------------------
  // Transport Bindings & Clean Shutdown
  // -------------------------------------------------------------------------

  public attachToEndpoint(attachFn: (handlers: {
    onRequest: (method: string, params: Record<string, unknown>, peer: JsonRpcPeer) => Promise<unknown>;
    onNotification: (method: string, params: Record<string, unknown>) => void;
  }) => JsonRpcEndpoint): JsonRpcEndpoint {
    return attachFn({
      onRequest: (m, p, peer) => this.handleJsonRpcRequest(m, p, peer),
      onNotification: (m, p) => this.handleJsonRpcNotification(m, p),
    });
  }

  public startStdio(
    input: NodeJS.ReadableStream = process.stdin,
    output: NodeJS.WritableStream = process.stdout,
  ): Promise<void> {
    return new Promise<void>((resolve) => {
      attachStdioJsonRpcTransport({
        input: input as import('node:stream').Readable,
        output: output as import('node:stream').Writable,
        onRequest: (m, p, peer) => this.handleJsonRpcRequest(m, p, peer),
        onNotification: (m, p) => this.handleJsonRpcNotification(m, p),
        onClose: () => {
          void this.close().finally(resolve);
        },
      });
    });
  }

  public startLoopbackHttp(port = 0, host = '127.0.0.1'): Promise<LoopbackHttpMcpServerHandle> {
    return startLoopbackHttpMcpServer({
      port,
      host,
      onRequest: (m, p, peer) => this.handleJsonRpcRequest(m, p, peer),
      onNotification: (m, p) => this.handleJsonRpcNotification(m, p),
    });
  }

  public async close(): Promise<void> {
    await this.worktreeSupervisor.cleanupAll().catch(() => {});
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
