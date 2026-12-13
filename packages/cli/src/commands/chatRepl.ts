/**
 * `kytin` / `kytin chat` — Interactive Ask / Plan / Certify Verification REPL
 * (`commands/chatRepl.ts`).
 *
 * Features:
 *   - Supports `--mode ask|plan|certify`, `--model <id>`, `--air-gap`, `--resume <sessionId>`
 *   - Streaming terminal output + `@file:` / `@git` / `@invariants` grounding
 *   - Inline slash commands: `/ask`, `/plan`, `/certify`, `/lock <rule>`, `/worktree <task>`,
 *     `/rollback`, `/sleep`, `/rules`, `/status`, `/help`, `/exit`
 *   - Clean interactive prompts for Tier-2 Shell Approval (`[a] Approve Once / [d] Deny`),
 *     `COURAGE_PIVOT` (`[s] Supply missing fact / [p] Pivot / [d] Defer`), and
 *     Per-Hunk Colored Diff Review (`[a] Approve & Apply / [r] Reject`).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  BdiOrchestrator,
  BeliefLedger,
  buildDefaultModelCatalog,
  createLocalBdiRuntime,
  getSidecarDiagnostics,
  GuardedShellExecutor,
  KytinCheckpointService,
  KytinEngineClient,
  KytinSessionStore,
  KytinSidecarSupervisor,
  KytinWriteGateInterceptor,
  NodeKytinFs,
  parseResinFile,
  ProposerRelay,
  sanitizeResinIdentifier,
  upsertResinInvariant,
  WorktreeSupervisor,
  type BdiOrchestratorSnapshot,
  type ComposerMode,
  type IKytinBdiRuntime,
  type ProviderChoice,
} from '@kytin/core';
import {
  deriveStableWorkspaceId,
  type CliServicesOverrides,
  type ResolvedCliServices,
} from '../context.js';
import {
  createAnsiPalette,
  formatReceiptSummary,
  formatSafetyMarginStatus,
  formatTensionStatus,
  renderColoredFileDiffPreviews,
  renderHeroBanner,
} from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';

function parseComposerMode(raw: string | undefined, fallback: ComposerMode = 'certify'): ComposerMode {
  const norm = (raw ?? '').trim().toLowerCase();
  if (norm === 'ask' || norm === 'plan' || norm === 'certify') {
    return norm;
  }
  return fallback;
}

export async function runChatReplCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
  overrides: CliServicesOverrides = {},
): Promise<number> {
  const { io, routingStore, secretVault, receiptSigner, vramMonitor } = services;
  const c = createAnsiPalette(io.colorEnabled);
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? io.cwd);
  const wsId = deriveStableWorkspaceId(workspaceDir);

  if (getBooleanFlag(args.flags, 'air-gap')) {
    routingStore.updateConfig({ strictAirGapMode: true });
  }

  const cfg = routingStore.getConfig();
  const technical = getBooleanFlag(args.flags, 'technical') || cfg.showTechnicalTelemetry;
  const initialMode = parseComposerMode(getStringFlag(args.flags, 'mode'), 'certify');
  const requestedModel = getStringFlag(args.flags, 'model');
  const requestedProvider = getStringFlag(args.flags, 'provider') as ProviderChoice | undefined;
  const resumeSessionId = getStringFlag(args.flags, 'resume');

  const catalog = buildDefaultModelCatalog(
    (p) => secretVault.hasProviderKey(p),
    cfg.customModels,
  );
  const matchedEntry = requestedModel
    ? catalog.find((m) => m.id === requestedModel || m.modelId === requestedModel)
    : undefined;
  const initialProvider: ProviderChoice =
    requestedProvider ?? matchedEntry?.provider ?? 'llama_server';
  const initialModelId: string | null = matchedEntry?.modelId ?? requestedModel ?? null;

  let managedSupervisor: KytinSidecarSupervisor | null = null;
  let tempDataRoot: string | null = null;

  const buildRuntime = async (): Promise<IKytinBdiRuntime> => {
    if (overrides.bdiRuntime) {
      return overrides.bdiRuntime;
    }

    let engineClient = overrides.engineClient ?? null;
    if (!engineClient) {
      const explicitUrl = overrides.engineBaseUrl ?? io.env['KYTIN_ENGINE_URL']?.trim() ?? '';
      if (explicitUrl) {
        engineClient = new KytinEngineClient({ baseUrl: explicitUrl });
      } else {
        const diag = getSidecarDiagnosticsSafe(services);
        if (diag.resolvedPath || overrides.sidecarSupervisorOptions?.command) {
          tempDataRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kytin-repl-sidecar-'));
          managedSupervisor = new KytinSidecarSupervisor({
            host: '127.0.0.1',
            port: 0,
            llmBackend: 'mock',
            skipInitialSleep: true,
            dataRoot: tempDataRoot,
            discoveryHooks: services.discoveryHooks,
            customSidecarPath: cfg.customSidecarPath ?? null,
            ...overrides.sidecarSupervisorOptions,
          });
          await managedSupervisor.start();
          engineClient = managedSupervisor.createClient();
        } else {
          engineClient = new KytinEngineClient({ baseUrl: 'http://127.0.0.1:8090' });
        }
      }
    }

    const proposerRelay = new ProposerRelay({
      secretVault,
      fetchImpl: io.fetchImpl,
      getAirGapConfig: () => routingStore.getConfig(),
    });

    return createLocalBdiRuntime({
      engineClient,
      proposerRelay,
      shellExecutor: new GuardedShellExecutor(),
      vramMonitor,
      receiptSigner,
      secretVault,
      routingConfigStore: routingStore,
    });
  };

  const nodeFs = new NodeKytinFs();
  const ledger = new BeliefLedger();
  const checkpointService = new KytinCheckpointService({ fs: nodeFs, ledger });
  const writeGate = new KytinWriteGateInterceptor({
    fs: nodeFs,
    checkpointService,
    receiptSigner,
  });
  const worktreeSupervisor = new WorktreeSupervisor();

  const runtime = await buildRuntime();
  const orchestrator = new BdiOrchestrator({
    runtime,
    writeGate,
    fs: nodeFs,
    ledger,
    checkpointService,
    sessionStore: new KytinSessionStore({ fs: nodeFs }),
    workspaceId: wsId,
    workspaceRootPath: workspaceDir,
    initialAutonomyMode: cfg.defaultAutonomyMode,
    initialComposerMode: initialMode,
    initialProvider,
    modelId: initialModelId,
    splitRouting: cfg.splitRouting,
    terminalApprovalPolicy: cfg.terminalApprovalPolicy,
  });

  // Stream incremental chat / proposal text to terminal
  let lastPrintedChatStreamId = '';
  let lastPrintedChatLen = 0;
  const sub = orchestrator.onDidChangeState((snap) => {
    if (snap.streamingChat) {
      if (snap.streamingChat.streamId !== lastPrintedChatStreamId) {
        lastPrintedChatStreamId = snap.streamingChat.streamId;
        lastPrintedChatLen = 0;
      }
      const nextSlice = snap.streamingChat.text.slice(lastPrintedChatLen);
      if (nextSlice) {
        io.stdout(nextSlice);
        lastPrintedChatLen = snap.streamingChat.text.length;
      }
    }
  });

  const drainInteractiveGates = async (
    initialSnap: BdiOrchestratorSnapshot,
  ): Promise<BdiOrchestratorSnapshot> => {
    let snap = initialSnap;
    let guard = 0;

    while (
      guard < 24 &&
      (snap.status === 'awaiting_tier2_approval' ||
        snap.status === 'awaiting_pivot' ||
        snap.status === 'awaiting_approval')
    ) {
      guard += 1;

      if (snap.status === 'awaiting_tier2_approval') {
        const pendingCmd = snap.pendingTier2Command ?? snap.pendingTier2Action;
        io.stdout(
          `\n${c.yellow('⚠ Tier-2 Terminal Approval Required')}\n` +
            `  Command: ${c.bold(pendingCmd?.command ?? '')}\n` +
            `  Summary: ${pendingCmd?.riskSummary ?? 'Workspace mutation requires sign-off'}\n`,
        );
        const ans = (
          await io.promptLine('  Action — [a] Approve Once / [d] Deny (d): ', 'd')
        ).toLowerCase();
        const approved = ans === 'a' || ans === 'approve';
        snap = await orchestrator.resolveTier2Approval(approved);
        continue;
      }

      if (snap.status === 'awaiting_pivot' && snap.pendingPivot) {
        const reason =
          snap.pendingPivot.probeRequest?.query ??
          snap.pendingPivot.couragePivot?.impasse_reason ??
          snap.pendingPivot.triggerReason ??
          'Rule conflict or missing project detail requires clarification.';
        io.stdout(
          `\n${c.yellow('⚠ Needs Clarification (COURAGE_PIVOT)')}\n` +
            `  Reason: ${reason}\n`,
        );
        const choice = (
          await io.promptLine(
            '  Action — [s] Supply missing fact / [p] Pivot strategy / [d] Defer (d): ',
            'd',
          )
        ).toLowerCase();

        if (choice === 's' || choice === 'supply') {
          const fact = await io.promptLine('  Enter project fact or clarification: ', '');
          if (fact.trim()) {
            snap = await orchestrator.resolveCouragePivot('SUPPLY_FACT', fact.trim());
          } else {
            snap = await orchestrator.resolveCouragePivot('DEFER_REM');
          }
        } else if (choice === 'p' || choice === 'pivot') {
          const note = await io.promptLine('  Optional pivot guidance (Enter to auto-pivot): ', '');
          snap = await orchestrator.resolveCouragePivot('PIVOT_STRATEGY', note);
        } else {
          snap = await orchestrator.resolveCouragePivot('DEFER_REM');
        }
        continue;
      }

      if (snap.status === 'awaiting_approval' && snap.pendingApproval) {
        const { candidate, candidateReceipt } = snap.pendingApproval;
        io.stdout(`\n${c.bold('Proposed Verified Patch Diff')}\n`);
        io.stdout(`${renderColoredFileDiffPreviews(candidate.diffPreviews, io.colorEnabled)}\n\n`);
        io.stdout(`${formatReceiptSummary(candidateReceipt, technical, io.colorEnabled)}\n`);

        const decision = (
          await io.promptLine('  Review — [a] Approve & Apply / [r] Reject (a): ', 'a')
        ).toLowerCase();
        if (decision === 'a' || decision === 'approve') {
          const applied = await orchestrator.approvePendingReceipt({
            developerId: 'cli_user',
          });
          io.stdout(
            `${c.green('✓')} Applied verified change (${applied.signedReceipt.receipt_id}, checkpoint ${applied.checkpoint.checkpointId})\n`,
          );
          snap = orchestrator.getSnapshot();
        } else {
          const feedback = await io.promptLine('  Optional rejection reason: ', 'Rejected in CLI review');
          snap = await orchestrator.rejectPendingReceipt(feedback, { resume: false });
          io.stdout(`${c.yellow('!')} Rejected candidate patch (zero files modified on disk).\n`);
        }
      }
    }

    return snap;
  };

  const dispatchPromptForMode = async (
    mode: ComposerMode,
    promptText: string,
  ): Promise<void> => {
    orchestrator.setComposerMode(mode);
    if (mode === 'ask') {
      const prevChatLen = lastPrintedChatLen;
      const snap = await orchestrator.sendAskMessage(promptText);
      const lastMsg = snap.threadItems.at(-1);
      if (lastMsg && lastMsg.role === 'assistant' && lastPrintedChatLen === prevChatLen) {
        io.stdout(`${lastMsg.content}\n`);
      } else {
        io.stdout('\n');
      }
      return;
    }

    if (mode === 'plan') {
      const prevChatLen = lastPrintedChatLen;
      const snap = await orchestrator.sendPlanMessage(promptText);
      if (lastPrintedChatLen === prevChatLen && snap.latestPlan) {
        io.stdout(`${snap.latestPlan.markdown}\n`);
      } else {
        io.stdout('\n');
      }
      if (snap.latestPlan) {
        io.stdout(
          `${c.green('✓')} Drafted plan "${snap.latestPlan.title}" (${snap.latestPlan.checkedInvariants.length} locked rule(s) checked, ${snap.latestPlan.conflictWarnings.length} conflict warning(s)). Run ${c.cyan('/certify')} to build & verify.\n`,
        );
      }
      return;
    }

    let snap = await orchestrator.startDesire({ goal: promptText });
    snap = await drainInteractiveGates(snap);
    if (snap.status === 'completed' && snap.lastApprovedReceipt) {
      io.stdout(
        `${c.green('✓')} Verified & applied (${snap.lastApprovedReceipt.receipt_id}).\n`,
      );
    } else if (snap.lastError) {
      io.stderr(`${c.red('✗')} ${snap.lastError}\n`);
    }
  };

  try {
    io.stdout(`${renderHeroBanner(io.colorEnabled)}\n`);
    if (resumeSessionId) {
      const resumed = await orchestrator.resumeSession(resumeSessionId);
      const staleCount = resumed.ledger.observations.filter((o) => o.status === 'STALE').length;
      io.stdout(
        `${c.green('✓')} Resumed session ${resumed.sessionId} (${staleCount} modified disk file(s) marked stale).\n`,
      );
    }
    io.stdout(
      `${c.dim(`Mode: ${orchestrator.composerMode} • Type /help for slash commands or /exit to quit.`)}\n`,
    );

    let keepRunning = true;
    let emptyGuard = 0;
    while (keepRunning) {
      const modeBadge = orchestrator.composerMode;
      const line = await io.promptLine(`\nkytin (${modeBadge})> `, '__EOF__');
      if (line === '__EOF__') {
        emptyGuard += 1;
        if (!io.isTTY || emptyGuard >= 2) {
          break;
        }
        continue;
      }
      emptyGuard = 0;
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }

      if (trimmed.startsWith('/')) {
        const spaceIdx = trimmed.indexOf(' ');
        const cmd = (spaceIdx === -1 ? trimmed : trimmed.slice(0, spaceIdx)).toLowerCase();
        const rest = spaceIdx === -1 ? '' : trimmed.slice(spaceIdx + 1).trim();

        if (cmd === '/exit' || cmd === '/quit') {
          keepRunning = false;
          break;
        }

        if (cmd === '/help') {
          io.stdout(
            [
              'Slash Commands:',
              '  /ask [question]       Switch to read-only Ask mode (or send a question)',
              '  /plan [goal]          Switch to Plan mode with locked-rule pre-check',
              '  /certify [goal]       Switch to Certify mode (or build & verify latest plan)',
              '  /lock <rule>          Lock a new project rule into Certified U & .resin',
              '  /worktree <task>      Launch an isolated Git worktree for a parallel task',
              '  /rollback [receiptId] Roll back the latest or specified verified checkpoint',
              '  /sleep                Flush WAL and return local GPU memory to 0% VRAM',
              '  /rules                List active locked project rules',
              '  /status               Show current mode, model, safety margin & Air-Gap status',
              '  /exit                 Close REPL cleanly',
            ].join('\n') + '\n',
          );
          continue;
        }

        if (cmd === '/ask') {
          orchestrator.setComposerMode('ask');
          if (rest) {
            await dispatchPromptForMode('ask', rest);
          } else {
            io.stdout('Switched to Ask mode (read-only).\n');
          }
          continue;
        }

        if (cmd === '/plan') {
          orchestrator.setComposerMode('plan');
          if (rest) {
            await dispatchPromptForMode('plan', rest);
          } else {
            io.stdout('Switched to Plan mode (rule pre-check).\n');
          }
          continue;
        }

        if (cmd === '/certify') {
          orchestrator.setComposerMode('certify');
          if (rest) {
            await dispatchPromptForMode('certify', rest);
          } else if (orchestrator.getSnapshot().latestPlan) {
            const snap = await orchestrator.executePlanInCertify();
            await drainInteractiveGates(snap);
          } else {
            io.stdout('Switched to Certify mode (Proof before disk).\n');
          }
          continue;
        }

        if (cmd === '/lock') {
          if (!rest) {
            io.stderr('Usage: /lock <plain-English project rule>\n');
            continue;
          }
          const ruleId = sanitizeResinIdentifier(rest.slice(0, 32));
          try {
            const locked = await runtime.lockInvariant(wsId, {
              invariant_id: ruleId,
              rule: rest,
              commit: true,
              provider: 'mock',
            });
            if (locked.invariant) {
              orchestrator.ledger.hydrateCertifiedU([
                ...orchestrator.ledger.certifiedU,
                locked.invariant,
              ]);
            }
          } catch {
            // Offline resilient: still record in local .kytin/invariants.resin
          }
          const resinPath = path.join(workspaceDir, '.kytin', 'invariants.resin');
          const prevResin = fs.existsSync(resinPath) ? fs.readFileSync(resinPath, 'utf8') : '';
          const nextResin = upsertResinInvariant(prevResin, { id: ruleId, rule: rest });
          fs.mkdirSync(path.dirname(resinPath), { recursive: true });
          fs.writeFileSync(resinPath, nextResin, 'utf8');
          io.stdout(`${c.green('✓')} Locked rule [${ruleId}]: "${rest}"\n`);
          continue;
        }

        if (cmd === '/worktree') {
          if (!rest) {
            io.stderr('Usage: /worktree <task description>\n');
            continue;
          }
          const slug =
            rest
              .toLowerCase()
              .replace(/[^a-z0-9]+/g, '-')
              .replace(/^-+|-+$/g, '')
              .slice(0, 20) || 'task';
          const workerId = `${slug}-${Date.now().toString(36).slice(-4)}`;
          const wt = await worktreeSupervisor.createWorktree(workspaceDir, workerId);
          io.stdout(
            `${c.green('✓')} Created isolated worktree ${c.bold(wt.workerId)} at ${wt.worktreePath} (${wt.branchName})\n`,
          );
          continue;
        }

        if (cmd === '/rollback') {
          const cp = await orchestrator.rollbackAppliedReceipt(rest || undefined);
          io.stdout(
            `${c.green('✓')} Rolled back checkpoint ${cp.checkpointId} (receipt ${cp.receiptId}).\n`,
          );
          continue;
        }

        if (cmd === '/sleep') {
          await orchestrator.stopAndSleep();
          io.stdout(`${c.green('✓')} GPU Sleep complete (WAL flushed, local VRAM unloaded).\n`);
          continue;
        }

        if (cmd === '/rules') {
          const resinPath = path.join(workspaceDir, '.kytin', 'invariants.resin');
          const localBlocks = fs.existsSync(resinPath)
            ? parseResinFile(fs.readFileSync(resinPath, 'utf8')).blocks.filter((b) => !b.deprecated)
            : [];
          io.stdout(`${c.bold('Locked Project Rules')} (${localBlocks.length} in .resin)\n`);
          for (const blk of localBlocks) {
            io.stdout(`  • [${blk.id}] (${blk.severity}) ${blk.rule}\n`);
          }
          continue;
        }

        if (cmd === '/status') {
          const snap = orchestrator.getSnapshot();
          const currentCfg = routingStore.getConfig();
          io.stdout(
            [
              `Session: ${snap.sessionId} • Mode: ${snap.composerMode} • Status: ${snap.status}`,
              `Model: ${snap.provider}${snap.modelId ? ` (${snap.modelId})` : ''} • Air-Gap: ${currentCfg.strictAirGapMode ? 'ON' : 'OFF'}`,
              `${formatSafetyMarginStatus(snap.desire?.viability, technical)} • ${formatTensionStatus(snap.desire?.eliminationTension, technical)}`,
            ].join('\n') + '\n',
          );
          continue;
        }

        io.stderr(`Unknown slash command "${cmd}". Type /help for options.\n`);
        continue;
      }

      await dispatchPromptForMode(orchestrator.composerMode, trimmed);
    }

    return 0;
  } finally {
    sub.dispose();
    orchestrator.dispose();
    await worktreeSupervisor.cleanupAll().catch(() => {});
    if (managedSupervisor) {
      await (managedSupervisor as KytinSidecarSupervisor).shutdown().catch(() => {});
    }
    if (tempDataRoot) {
      fs.rmSync(tempDataRoot, { recursive: true, force: true });
    }
  }
}

function getSidecarDiagnosticsSafe(services: ResolvedCliServices): { resolvedPath: string | null } {
  try {
    return getSidecarDiagnostics(services.discoveryHooks);
  } catch {
    return { resolvedPath: null };
  }
}
