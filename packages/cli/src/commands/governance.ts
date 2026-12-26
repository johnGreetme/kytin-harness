/**
 * Workspace & Governance Subcommands (`commands/governance.ts`):
 *   - `kytin rules sync | export | check`
 *   - `kytin worktree launch <goal> | list | merge <workerId> | stop <workerId|--all>`
 *   - `kytin rollback [receiptId]`
 *   - `kytin sleep`
 *   - `kytin doctor`
 *   - `kytin verify-ledger`
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  addResinPolicyPackToSource,
  BeliefLedger,
  buildDefaultModelCatalog,
  ensureKytinGitignoreSync,
  exportCertifiedUToResinSource,
  getSidecarDiagnostics,
  inferResinFromWorkspace,
  KYTIN_PLAIN_GLOSSARY,
  KytinCheckpointService,
  listBuiltInResinPacks,
  NodeKytinFs,
  parseResinFile,
  serializeResinWireRule,
  upsertResinInvariant,
  validateResinAgainstCertifiedU,
  verifyReceiptLedger,
  WorktreeMergeGate,
  WorktreeSupervisor,
  type WriteGateReceipt,
} from '@kytin/core';
import {
  deriveStableWorkspaceId,
  withManagedOrInjectedEngine,
  type CliServicesOverrides,
  type ResolvedCliServices,
} from '../context.js';
import { createAnsiPalette, formatSafetyMarginStatus } from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';

// ---------------------------------------------------------------------------
// 1. `kytin verify-ledger [--receipts-dir <dir>] [--pubkey <path>] [--json]`
// ---------------------------------------------------------------------------

export async function runVerifyLedgerCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const receiptsDirFlag = getStringFlag(args.flags, 'receipts-dir');
  const pubkeyFlag = getStringFlag(args.flags, 'pubkey');
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);

  let pubkeyPem: string | undefined;
  if (pubkeyFlag) {
    const resolvedPubkey = path.resolve(services.io.cwd, pubkeyFlag);
    if (!fs.existsSync(resolvedPubkey)) {
      const msg = `Public key file not found: ${resolvedPubkey}`;
      if (asJson) {
        services.io.stdout(`${JSON.stringify({ valid: false, error: msg }, null, 2)}\n`);
      } else {
        services.io.stderr(`${c.red('✗')} ${msg}\n`);
      }
      return 1;
    }
    pubkeyPem = fs.readFileSync(resolvedPubkey, 'utf8');
  }

  const resolvedReceiptsDir = receiptsDirFlag
    ? path.resolve(services.io.cwd, receiptsDirFlag)
    : undefined;

  const result = verifyReceiptLedger(
    workspaceDir,
    pubkeyPem,
    resolvedReceiptsDir ? { receiptsDir: resolvedReceiptsDir } : undefined,
  );

  if (asJson) {
    services.io.stdout(`${JSON.stringify(result, null, 2)}\n`);
    return result.valid ? 0 : 1;
  }

  if (result.valid) {
    services.io.stdout(
      `${c.green('✓')} ${c.bold(KYTIN_PLAIN_GLOSSARY.audit_ledger.label)}: VALID (${result.verifiedCount} receipt(s) verified, head=#${result.headSequence})\n`,
    );
    if (result.revokedReceiptIds.length > 0) {
      services.io.stdout(`  Revoked receipts: ${result.revokedReceiptIds.join(', ')}\n`);
    }
    return 0;
  }

  services.io.stderr(
    `${c.red('✗')} ${c.bold(KYTIN_PLAIN_GLOSSARY.audit_ledger.label)}: TAMPERED [${result.tamperDetail?.code ?? 'INVALID'}]\n` +
      `  Sequence #${result.tamperDetail?.ledgerSequence ?? 0}: ${result.tamperDetail?.message ?? 'Verification failed'}\n`,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// 2. `kytin rules check | sync | export`
// ---------------------------------------------------------------------------

export async function runRulesCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
  overrides: CliServicesOverrides = {},
): Promise<number> {
  const sub = (args.positionals[1] ?? 'check').toLowerCase();
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const invariantsPath = path.resolve(
    workspaceDir,
    getStringFlag(args.flags, 'invariants') ?? path.join('.kytin', 'invariants.resin'),
  );
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);
  const wsId = deriveStableWorkspaceId(workspaceDir);

  if (sub === 'check') {
    if (!fs.existsSync(invariantsPath)) {
      const payload = {
        valid: true,
        exists: false,
        path: invariantsPath,
        ruleCount: 0,
        diagnostics: [],
      };
      if (asJson) {
        services.io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
      } else {
        services.io.stdout(
          `${c.yellow('!')} No .resin rules file found at ${invariantsPath} (0 locked rules).\n`,
        );
      }
      return 0;
    }

    const source = fs.readFileSync(invariantsPath, 'utf8');
    const parsed = parseResinFile(source);
    const errors = parsed.diagnostics.filter((d) => d.severity === 'error');
    const activeBlocks = parsed.blocks.filter((b) => !b.deprecated);

    if (asJson) {
      services.io.stdout(
        `${JSON.stringify(
          {
            valid: errors.length === 0,
            exists: true,
            path: invariantsPath,
            ruleCount: activeBlocks.length,
            totalBlocks: parsed.blocks.length,
            diagnostics: parsed.diagnostics,
          },
          null,
          2,
        )}\n`,
      );
      return errors.length === 0 ? 0 : 1;
    }

    if (errors.length > 0) {
      services.io.stderr(
        `${c.red('✗')} Found ${errors.length} error(s) in ${invariantsPath}:\n`,
      );
      for (const diag of parsed.diagnostics) {
        services.io.stderr(
          `  ${invariantsPath}:${diag.startLineNumber}:${diag.startColumn} [${diag.code}] ${diag.message}\n`,
        );
      }
      return 1;
    }

    services.io.stdout(
      `${c.green('✓')} ${KYTIN_PLAIN_GLOSSARY.certified_u.label}: ${activeBlocks.length} active rule(s) valid in ${invariantsPath}\n`,
    );
    return 0;
  }

  if (sub === 'export') {
    return withManagedOrInjectedEngine(services, overrides, async (client) => {
      const invList = await client.listInvariants(wsId);
      const existingSource = fs.existsSync(invariantsPath)
        ? fs.readFileSync(invariantsPath, 'utf8')
        : '';
      const exported = exportCertifiedUToResinSource(existingSource, invList.invariants);
      fs.mkdirSync(path.dirname(invariantsPath), { recursive: true });
      fs.writeFileSync(invariantsPath, exported, 'utf8');

      if (asJson) {
        services.io.stdout(
          `${JSON.stringify({ exportedCount: invList.invariants.length, path: invariantsPath }, null, 2)}\n`,
        );
      } else {
        services.io.stdout(
          `${c.green('✓')} Exported ${invList.invariants.length} locked rule(s) to ${invariantsPath}\n`,
        );
      }
      return 0;
    });
  }

  if (sub === 'sync') {
    const source = fs.existsSync(invariantsPath)
      ? fs.readFileSync(invariantsPath, 'utf8')
      : '';
    const parsed = parseResinFile(source);
    const parseErrors = parsed.diagnostics.filter((d) => d.severity === 'error');
    if (parseErrors.length > 0) {
      if (asJson) {
        services.io.stdout(
          `${JSON.stringify({ synced: false, diagnostics: parsed.diagnostics }, null, 2)}\n`,
        );
      } else {
        for (const diag of parseErrors) {
          services.io.stderr(
            `${c.red('✗')} ${invariantsPath}:${diag.startLineNumber}:${diag.startColumn} [${diag.code}] ${diag.message}\n`,
          );
        }
      }
      return 1;
    }

    return withManagedOrInjectedEngine(services, overrides, async (client) => {
      const remoteList = await client.listInvariants(wsId);
      const syncReport = validateResinAgainstCertifiedU(parsed, remoteList.invariants);
      const conflicts = syncReport.entries.filter((e) => e.state === 'conflict');

      if (conflicts.length > 0) {
        if (asJson) {
          services.io.stdout(
            `${JSON.stringify({ synced: false, conflicts, entries: syncReport.entries }, null, 2)}\n`,
          );
        } else {
          services.io.stderr(
            `${c.red('✗')} ${conflicts.length} rule conflict(s) detected between ${invariantsPath} and Certified U:\n`,
          );
          for (const item of conflicts) {
            services.io.stderr(`  • [${item.id}] local rule diverges from locked Certified U statement\n`);
          }
        }
        return 1;
      }

      let lockedCount = 0;
      for (const entry of syncReport.entries) {
        if (entry.state === 'pending_lock') {
          const blk = parsed.blocks.find((b) => b.id === entry.id);
          if (blk && !blk.deprecated) {
            await client.lockInvariant(wsId, {
              invariant_id: blk.id,
              rule: serializeResinWireRule(blk),
              commit: true,
              provider: 'deterministic',
            });
            lockedCount += 1;
          }
        }
      }

      let updatedSource = source;
      let importedCount = 0;
      for (const entry of syncReport.entries) {
        if (entry.state === 'remote_only') {
          const remote = remoteList.invariants.find((r) => r.invariant_id === entry.id);
          if (remote && !remote.superseded_by) {
            updatedSource = upsertResinInvariant(updatedSource, {
              id: remote.invariant_id,
              rule: remote.statement,
            });
            importedCount += 1;
          }
        }
      }

      if (importedCount > 0) {
        fs.mkdirSync(path.dirname(invariantsPath), { recursive: true });
        fs.writeFileSync(invariantsPath, updatedSource, 'utf8');
      }

      if (asJson) {
        services.io.stdout(
          `${JSON.stringify({ synced: true, lockedCount, importedCount, path: invariantsPath }, null, 2)}\n`,
        );
      } else {
        services.io.stdout(
          `${c.green('✓')} Synced ${KYTIN_PLAIN_GLOSSARY.certified_u.label} (${lockedCount} locked, ${importedCount} imported)\n`,
        );
      }
      return 0;
    });
  }

  if (sub === 'packs') {
    const packs = listBuiltInResinPacks();
    if (asJson) {
      services.io.stdout(`${JSON.stringify({ packs }, null, 2)}\n`);
    } else {
      services.io.stdout(`${c.bold('Built-In Kytin Policy Packs')}\n`);
      for (const p of packs) {
        services.io.stdout(`  • ${c.cyan(p.id)} — ${p.title}\n    ${c.dim(p.description)}\n`);
      }
    }
    return 0;
  }

  if (sub === 'add') {
    const packArg = args.positionals[2]?.trim();
    if (!packArg) {
      services.io.stderr(
        'Usage: kytin rules add <pack> (e.g., @kytin/zero-secrets | @kytin/ts-strict-safety | @kytin/web-security | @kytin/clean-layers)\n',
      );
      return 1;
    }
    const existingSource = fs.existsSync(invariantsPath)
      ? fs.readFileSync(invariantsPath, 'utf8')
      : '';
    const updated = addResinPolicyPackToSource(existingSource, packArg);
    ensureKytinGitignoreSync(workspaceDir);
    fs.mkdirSync(path.dirname(invariantsPath), { recursive: true });
    fs.writeFileSync(invariantsPath, updated.nextSource, 'utf8');

    if (asJson) {
      services.io.stdout(
        `${JSON.stringify({ ok: true, packId: updated.packId, added: updated.added, path: invariantsPath }, null, 2)}\n`,
      );
    } else {
      services.io.stdout(
        `${c.green('✓')} ${updated.added ? `Added policy pack ${c.bold(updated.packId)} to` : `Policy pack ${c.bold(updated.packId)} already active in`} ${invariantsPath}\n`,
      );
    }
    return 0;
  }

  if (sub === 'infer') {
    const shouldWrite = getBooleanFlag(args.flags, 'write');
    const inferred = inferResinFromWorkspace(workspaceDir);

    if (!shouldWrite) {
      if (asJson) {
        services.io.stdout(
          `${JSON.stringify(
            {
              written: false,
              path: invariantsPath,
              scannedFiles: inferred.scannedFiles,
              includes: inferred.includes,
              inferredCount: inferred.inferred.length,
              resinSource: inferred.resinSource,
            },
            null,
            2,
          )}\n`,
        );
      } else {
        services.io.stdout(inferred.resinSource);
      }
      return 0;
    }

    ensureKytinGitignoreSync(workspaceDir);
    fs.mkdirSync(path.dirname(invariantsPath), { recursive: true });

    let finalSource = inferred.resinSource;
    if (fs.existsSync(invariantsPath)) {
      let merged = fs.readFileSync(invariantsPath, 'utf8');
      for (const inc of inferred.includes) {
        merged = addResinPolicyPackToSource(merged, inc).nextSource;
      }
      const existingIds = new Set(parseResinFile(merged).blocks.map((b) => b.id));
      for (const item of inferred.inferred) {
        if (!existingIds.has(item.draft.id)) {
          merged = upsertResinInvariant(merged, item.draft);
          existingIds.add(item.draft.id);
        }
      }
      finalSource = merged;
    }

    fs.writeFileSync(invariantsPath, finalSource, 'utf8');

    if (asJson) {
      services.io.stdout(
        `${JSON.stringify(
          {
            written: true,
            path: invariantsPath,
            scannedFiles: inferred.scannedFiles,
            includes: inferred.includes,
            inferredCount: inferred.inferred.length,
          },
          null,
          2,
        )}\n`,
      );
    } else {
      services.io.stdout(
        `${c.green('✓')} Compiled ${inferred.inferred.length} rule(s) + ${inferred.includes.length} pack(s) from [${inferred.scannedFiles.join(', ') || 'workspace topology'}] into ${invariantsPath}\n`,
      );
    }
    return 0;
  }

  services.io.stderr(
    `Unknown rules subcommand "${sub}". Expected check | sync | export | add | packs | infer.\n`,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// 3. `kytin worktree launch <goal> | list | merge <workerId> | stop <workerId|--all>`
// ---------------------------------------------------------------------------

interface PersistedWorktreeMeta {
  readonly workerId: string;
  readonly goal: string;
  readonly worktreePath: string;
  readonly branchName: string;
  readonly createdAt: string;
}

function getWorktreeRegistryPath(workspaceDir: string): string {
  return path.join(workspaceDir, '.kytin', 'worktrees', 'registry.json');
}

function loadWorktreeRegistry(workspaceDir: string): PersistedWorktreeMeta[] {
  const regPath = getWorktreeRegistryPath(workspaceDir);
  let records: PersistedWorktreeMeta[] = [];
  if (fs.existsSync(regPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(regPath, 'utf8')) as unknown;
      if (Array.isArray(parsed)) {
        records = parsed.filter(
          (item): item is PersistedWorktreeMeta =>
            Boolean(item && typeof item === 'object' && typeof (item as PersistedWorktreeMeta).workerId === 'string'),
        );
      }
    } catch {
      records = [];
    }
  }
  const worktreesDir = path.join(workspaceDir, '.kytin', 'worktrees');
  if (fs.existsSync(worktreesDir)) {
    const known = new Set(records.map((r) => r.workerId));
    for (const entry of fs.readdirSync(worktreesDir, { withFileTypes: true })) {
      if (entry.isDirectory() && !known.has(entry.name)) {
        records.push({
          workerId: entry.name,
          goal: 'Isolated worktree task',
          worktreePath: path.join(worktreesDir, entry.name),
          branchName: `kytin/desire-${entry.name}`,
          createdAt: new Date().toISOString(),
        });
      }
    }
  }
  return records.filter((r) => fs.existsSync(r.worktreePath));
}

function saveWorktreeRegistry(workspaceDir: string, records: readonly PersistedWorktreeMeta[]): void {
  const regPath = getWorktreeRegistryPath(workspaceDir);
  fs.mkdirSync(path.dirname(regPath), { recursive: true });
  fs.writeFileSync(regPath, `${JSON.stringify(records, null, 2)}\n`, 'utf8');
}

export async function runWorktreeCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const sub = (args.positionals[1] ?? 'list').toLowerCase();
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);
  const supervisor = new WorktreeSupervisor();

  if (sub === 'list') {
    const items = loadWorktreeRegistry(workspaceDir);
    saveWorktreeRegistry(workspaceDir, items);
    if (asJson) {
      services.io.stdout(`${JSON.stringify({ worktrees: items }, null, 2)}\n`);
    } else if (items.length === 0) {
      services.io.stdout('No active isolated worktrees.\n');
    } else {
      services.io.stdout(`${c.bold('Active Isolated Worktrees')}\n`);
      for (const item of items) {
        services.io.stdout(`  • ${c.cyan(item.workerId)} (${item.branchName}) — ${item.goal}\n    ${item.worktreePath}\n`);
      }
    }
    return 0;
  }

  if (sub === 'launch') {
    const goal = args.positionals.slice(2).join(' ').trim();
    if (!goal) {
      services.io.stderr('Usage: kytin worktree launch <goal>\n');
      return 1;
    }
    const slug = goal
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 24) || 'task';
    const workerId = getStringFlag(args.flags, 'worker-id') ?? `${slug}-${Date.now().toString(36).slice(-4)}`;
    const record = await supervisor.createWorktree(workspaceDir, workerId);
    const existing = loadWorktreeRegistry(workspaceDir).filter((r) => r.workerId !== record.workerId);
    const meta: PersistedWorktreeMeta = {
      workerId: record.workerId,
      goal,
      worktreePath: record.worktreePath,
      branchName: record.branchName,
      createdAt: new Date().toISOString(),
    };
    saveWorktreeRegistry(workspaceDir, [...existing, meta]);

    if (asJson) {
      services.io.stdout(`${JSON.stringify(meta, null, 2)}\n`);
    } else {
      services.io.stdout(
        `${c.green('✓')} Launched isolated worktree ${c.bold(record.workerId)} on branch ${record.branchName}\n  Path: ${record.worktreePath}\n`,
      );
    }
    return 0;
  }

  if (sub === 'stop') {
    const stopAll = getBooleanFlag(args.flags, 'all');
    const targetWorker = args.positionals[2]?.trim();
    const current = loadWorktreeRegistry(workspaceDir);

    if (!stopAll && !targetWorker) {
      services.io.stderr('Usage: kytin worktree stop <workerId | --all>\n');
      return 1;
    }

    const targets = stopAll ? current.map((r) => r.workerId) : [targetWorker!];
    const stopped: string[] = [];
    for (const id of targets) {
      await supervisor.removeWorktree(workspaceDir, id, { deleteBranch: true });
      stopped.push(id);
    }
    const remaining = current.filter((r) => !stopped.includes(r.workerId));
    saveWorktreeRegistry(workspaceDir, remaining);

    if (asJson) {
      services.io.stdout(`${JSON.stringify({ stopped }, null, 2)}\n`);
    } else {
      services.io.stdout(`${c.green('✓')} Stopped worktree(s): ${stopped.join(', ') || 'none'}\n`);
    }
    return 0;
  }

  if (sub === 'merge') {
    const workerId = args.positionals[2]?.trim();
    const receiptPath = getStringFlag(args.flags, 'receipt');
    if (!workerId || !receiptPath) {
      services.io.stderr('Usage: kytin worktree merge <workerId> --receipt <receipt.json>\n');
      return 1;
    }
    const resolvedReceipt = path.resolve(services.io.cwd, receiptPath);
    if (!fs.existsSync(resolvedReceipt)) {
      services.io.stderr(`${c.red('✗')} Receipt file not found: ${resolvedReceipt}\n`);
      return 1;
    }
    const receipt = JSON.parse(fs.readFileSync(resolvedReceipt, 'utf8')) as WriteGateReceipt;
    const nodeFs = new NodeKytinFs();
    const mergeGate = new WorktreeMergeGate({
      worktreeSupervisor: supervisor,
      fs: nodeFs,
      checkpointService: new KytinCheckpointService({
        fs: nodeFs,
        ledger: new BeliefLedger(),
      }),
      receiptSigner: services.receiptSigner,
    });

    const merged = await mergeGate.mergeCertifiedWorktree({
      repoRoot: workspaceDir,
      workerId,
      receipt,
    });
    const remaining = loadWorktreeRegistry(workspaceDir).filter((r) => r.workerId !== workerId);
    saveWorktreeRegistry(workspaceDir, remaining);

    if (asJson) {
      services.io.stdout(`${JSON.stringify(merged, null, 2)}\n`);
    } else {
      services.io.stdout(
        `${c.green('✓')} Merged certified worktree ${c.bold(workerId)} (${merged.mergeCommitSha.slice(0, 8)})\n` +
          `  Checkpoint: ${merged.checkpointId} • Receipt: ${merged.receiptPath}\n`,
      );
    }
    return 0;
  }

  services.io.stderr(`Unknown worktree subcommand "${sub}". Expected launch | list | merge | stop.\n`);
  return 1;
}

// ---------------------------------------------------------------------------
// 4. `kytin rollback [receiptId]`
// ---------------------------------------------------------------------------

export async function runRollbackCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);
  const nodeFs = new NodeKytinFs();
  const checkpointService = new KytinCheckpointService({ fs: nodeFs });

  let targetReceiptId = args.positionals[1]?.trim() || '';
  if (!targetReceiptId) {
    const all = await checkpointService.listCheckpoints(workspaceDir);
    const active = all.find((cp) => cp.status === 'active');
    if (!active) {
      if (asJson) {
        services.io.stdout(`${JSON.stringify({ rolledBack: false, error: 'No active checkpoints' }, null, 2)}\n`);
      } else {
        services.io.stderr(`${c.red('✗')} No active checkpoint available to roll back.\n`);
      }
      return 1;
    }
    targetReceiptId = active.receiptId;
  }

  const record = await checkpointService.rollbackCheckpoint(workspaceDir, targetReceiptId);
  await services.receiptSigner
    .revokeReceipt(
      workspaceDir,
      record.receiptId,
      `Rolled back checkpoint ${record.checkpointId} via kytin rollback`,
    )
    .catch(() => {});

  if (asJson) {
    services.io.stdout(`${JSON.stringify({ rolledBack: true, checkpoint: record }, null, 2)}\n`);
  } else {
    services.io.stdout(
      `${c.green('✓')} Rolled back checkpoint ${c.bold(record.checkpointId)} (receipt ${record.receiptId}, ${record.entries.length} file(s) restored)\n`,
    );
  }
  return 0;
}

// ---------------------------------------------------------------------------
// 5. `kytin sleep`
// ---------------------------------------------------------------------------

export async function runSleepCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
  overrides: CliServicesOverrides = {},
): Promise<number> {
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const wsId = getStringFlag(args.flags, 'workspace-id') ?? deriveStableWorkspaceId(workspaceDir);
  const asJson = getBooleanFlag(args.flags, 'json');
  const c = createAnsiPalette(services.io.colorEnabled);

  return withManagedOrInjectedEngine(services, overrides, async (client) => {
    const sleepResp = await client.enterSleep({
      workspace_id: wsId,
      unload_local_vram: true,
      flush_wal: true,
    });
    if (asJson) {
      services.io.stdout(`${JSON.stringify(sleepResp, null, 2)}\n`);
    } else {
      services.io.stdout(
        `${c.green('✓')} ${c.bold(KYTIN_PLAIN_GLOSSARY.gpu_sleep.label)}: WAL flushed=${String(sleepResp.wal_flushed)}, local GPU VRAM unloaded=${String(sleepResp.vram_unloaded)}\n`,
      );
    }
    return 0;
  });
}

// ---------------------------------------------------------------------------
// 6. `kytin doctor [--workspace <dir>] [--technical] [--json]`
// ---------------------------------------------------------------------------

export async function runDoctorCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const workspaceDir = path.resolve(getStringFlag(args.flags, 'workspace') ?? services.io.cwd);
  const asJson = getBooleanFlag(args.flags, 'json');
  const cfg = services.routingStore.getConfig();
  const technical = getBooleanFlag(args.flags, 'technical') || cfg.showTechnicalTelemetry;
  const c = createAnsiPalette(services.io.colorEnabled);

  const sidecar = getSidecarDiagnostics(services.discoveryHooks);
  const vram = await services.vramMonitor.getTelemetry({ forceRefresh: true });
  const models = buildDefaultModelCatalog(
    (providerOrId) => services.secretVault.hasProviderKey(providerOrId),
    cfg.customModels,
  );

  const resinPath = path.join(workspaceDir, '.kytin', 'invariants.resin');
  const resinExists = fs.existsSync(resinPath);
  const resinParsed = resinExists ? parseResinFile(fs.readFileSync(resinPath, 'utf8')) : null;
  const resinErrors = resinParsed
    ? resinParsed.diagnostics.filter((d) => d.severity === 'error').length
    : 0;
  const activeRulesCount = resinParsed
    ? resinParsed.blocks.filter((b) => !b.deprecated).length
    : 0;

  const ledgerStatus = verifyReceiptLedger(workspaceDir);

  const report = {
    workspace: workspaceDir,
    onboardingCompleted: cfg.onboardingCompleted,
    sidecar: {
      source: sidecar.source,
      resolvedPath: sidecar.resolvedPath,
      platform: sidecar.platform,
      arch: sidecar.arch,
      checkedCandidates: sidecar.checkedCandidates,
    },
    hardwareVram: vram,
    airGap: {
      strictAirGapMode: cfg.strictAirGapMode,
      allowedLanCidrs: cfg.airGapAllowedLanCidrs,
    },
    models: models.map((m) => ({
      id: m.id,
      label: m.label,
      provider: m.provider,
      modelId: m.modelId,
      tierLabel: m.tierLabel,
      configured: m.configured,
    })),
    splitRouting: cfg.splitRouting,
    rules: {
      path: resinPath,
      exists: resinExists,
      activeRulesCount,
      parseErrorCount: resinErrors,
    },
    ledger: {
      valid: ledgerStatus.valid,
      totalEntries: ledgerStatus.totalEntries,
      verifiedCount: ledgerStatus.verifiedCount,
      headSequence: ledgerStatus.headSequence,
      tamperCode: ledgerStatus.tamperDetail?.code ?? null,
    },
  };

  if (asJson) {
    services.io.stdout(`${JSON.stringify(report, null, 2)}\n`);
    return ledgerStatus.valid && resinErrors === 0 ? 0 : 1;
  }

  services.io.stdout(`${c.bold('Kytin Doctor — Workspace & Runtime Health')}\n\n`);
  services.io.stdout(
    `  ${sidecar.resolvedPath ? c.green('✓') : c.yellow('!')} ${c.bold(KYTIN_PLAIN_GLOSSARY.verification_engine.label)}: ` +
      `${sidecar.resolvedPath ? `${sidecar.resolvedPath} (${sidecar.source})` : 'Not found (run `kytin engine install`)'}\n`,
  );

  const vramPct = Math.round(vram.vramHeadroomMargin * 100);
  services.io.stdout(
    `  ${c.green('✓')} ${c.bold('GPU / Unified Memory Headroom')}: ` +
      `${vram.available ? `${vramPct}% free (${vram.deviceName ?? vram.backend}, ${vram.freeMemoryMb ?? 0}/${vram.totalMemoryMb ?? 0} MB)` : 'CPU / Headless fallback (100% headroom)'}\n`,
  );
  if (technical) {
    services.io.stdout(
      `    ${c.dim(formatSafetyMarginStatus({ viability_v: vram.vramHeadroomMargin, is_viable: true, bottleneck_margin: 'host_vram_headroom_margin', margins: { host_vram_headroom_margin: vram.vramHeadroomMargin }, cbf_admissible: true, cbf_unsat_core: [] }, true))}\n`,
    );
  }

  services.io.stdout(
    `  ${c.green('✓')} ${c.bold(KYTIN_PLAIN_GLOSSARY.air_gap_lock.label)}: ` +
      `${cfg.strictAirGapMode ? `ENABLED (LAN allowlist: ${cfg.airGapAllowedLanCidrs.join(', ') || 'loopback only'})` : 'Disabled (standard BYOK + local)'}\n`,
  );

  const configuredModels = models.filter((m) => m.configured);
  services.io.stdout(
    `  ${c.green('✓')} ${c.bold(KYTIN_PLAIN_GLOSSARY.byok_models.label)}: ` +
      `${configuredModels.length} ready (${configuredModels.map((m) => m.label).join(', ')})\n`,
  );

  services.io.stdout(
    `  ${resinErrors === 0 ? c.green('✓') : c.red('✗')} ${c.bold(KYTIN_PLAIN_GLOSSARY.certified_u.label)}: ` +
      `${resinExists ? `${activeRulesCount} active rule(s), ${resinErrors} parse error(s)` : 'No .kytin/invariants.resin file yet'}\n`,
  );

  services.io.stdout(
    `  ${ledgerStatus.valid ? c.green('✓') : c.red('✗')} ${c.bold(KYTIN_PLAIN_GLOSSARY.audit_ledger.label)}: ` +
      `${ledgerStatus.valid ? `Valid (${ledgerStatus.verifiedCount} signed receipt(s))` : `TAMPERED (${ledgerStatus.tamperDetail?.code ?? 'INVALID'})`}\n`,
  );

  return ledgerStatus.valid && resinErrors === 0 ? 0 : 1;
}
