/**
 * `kytin-harness` VS Code / Cursor / Windsurf Extension Entrypoint (`index.ts`).
 *
 * "Proof before disk. Deterministic verification for AI coding agents—in any editor."
 */

import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type * as vscodeTypes from 'vscode';
import {
  KytinExtensionController,
} from './extensionController.js';
import {
  SecretStorageMasterKeyStore,
} from './secretStorageKeyStore.js';
import {
  computeResinEditorDiagnostics,
} from './lspDiagnosticBridge.js';
import {
  registerNativeMcpProviderIfSupported,
} from './mcpProvider.js';
import {
  KytinStatusBarController,
} from './statusBar.js';
import {
  renderOnboardingWebviewHtml,
  type OnboardingWebviewAction,
} from './views/onboardingWebview.js';
import {
  renderReceiptInspectorWebviewHtml,
  type ReceiptInspectorAction,
} from './views/receiptInspectorWebview.js';
import {
  renderSettingsWebviewHtml,
  type SettingsWebviewAction,
} from './views/settingsWebview.js';
import {
  renderSidebarWebviewHtml,
  type SidebarWebviewAction,
} from './views/sidebarWebview.js';

export * from './extensionController.js';
export * from './lspDiagnosticBridge.js';
export * from './mcpProvider.js';
export * from './secretStorageKeyStore.js';
export * from './statusBar.js';
export * from './views/domTypes.js';
export * from './views/onboardingWebview.js';
export * from './views/receiptInspectorWebview.js';
export * from './views/settingsWebview.js';
export * from './views/sidebarWebview.js';
export * from './views/triLockStage.js';

let activeStatusBar: KytinStatusBarController | null = null;

declare const __filename: string | undefined;

function loadVsCodeApi(): typeof vscodeTypes {
  const cjsRequire = (globalThis as { require?: NodeRequire }).require;
  if (typeof cjsRequire === 'function') {
    return cjsRequire('vscode') as typeof vscodeTypes;
  }
  const metaUrl =
    typeof import.meta?.url === 'string' && import.meta.url.length > 0
      ? import.meta.url
      : typeof __filename === 'string' && __filename.length > 0
        ? pathToFileURL(__filename).href
        : pathToFileURL(path.join(process.cwd(), 'index.cjs')).href;
  const req = createRequire(metaUrl);
  return req('vscode') as typeof vscodeTypes;
}

function resolveWritableWorkspaceFolder(vscode: typeof vscodeTypes): string {
  const openFolder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  if (openFolder && openFolder.trim().length > 0) {
    return openFolder;
  }
  const cwd = process.cwd();
  if (cwd && cwd !== '/' && cwd !== '\\') {
    return cwd;
  }
  const fallbackDir = path.join(os.homedir(), '.kytin', 'workspace');
  try {
    fs.mkdirSync(fallbackDir, { recursive: true });
  } catch {
    // Ignore fallback mkdir error if homedir is restricted
  }
  return fallbackDir;
}

export async function activate(context: vscodeTypes.ExtensionContext): Promise<void> {
  const vscode = loadVsCodeApi();
  const workspaceFolder = resolveWritableWorkspaceFolder(vscode);
  const kytinHome = process.env['KYTIN_HOME']?.trim() || path.join(os.homedir(), '.kytin');
  const vaultPath = path.join(kytinHome, 'vault.enc.json');
  const legacyMasterKeyPath = path.join(kytinHome, 'vault.master.key');
  const masterKeyStore = context.secrets
    ? await SecretStorageMasterKeyStore.initialize(context.secrets, {
        legacyMasterKeyPath,
        vaultStoragePath: vaultPath,
      })
    : undefined;

  const controller = new KytinExtensionController({
    workspaceRoot: workspaceFolder,
    extensionPath: context.extensionPath,
    globalState: context.globalState,
    vaultPath,
    masterKeyPath: legacyMasterKeyPath,
    ...(masterKeyStore ? { masterKeyStore } : {}),
    onClipboardWrite: async (text) => {
      await vscode.env.clipboard.writeText(text);
    },
    onPickBinaryPath: async () => {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        canSelectFiles: true,
        canSelectFolders: false,
        openLabel: 'Select kytin-certifier binary',
      });
      return picked?.[0]?.fsPath ?? null;
    },
  });

  // 1. Quiet Status Bar Pill
  const rawItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  activeStatusBar = new KytinStatusBarController(rawItem);
  activeStatusBar.update( {
    strictAirGapMode: controller.routingStore.getConfig().strictAirGapMode,
    vramSleeping: false,
    lockedRulesCount: 0,
    ledgerValid: true,
    ledgerVerifiedCount: 0,
  });
  context.subscriptions.push({ dispose: () => activeStatusBar?.dispose() });

  const refreshStatusBar = (): void => {
    const pres = controller.getStatusBarPresentation();
    rawItem.text = pres.text;
    rawItem.tooltip = pres.tooltip;
  };
  refreshStatusBar();

  // 2. Native MCP Server Definition Provider (with clean guard for older forks)
  const mcpReg = registerNativeMcpProviderIfSupported(
    vscode as unknown as Parameters<typeof registerNativeMcpProviderIfSupported>[0],
    {
      extensionPath: context.extensionPath,
      workspaceRoot: workspaceFolder,
    },
  );
  context.subscriptions.push(mcpReg.disposable);

  // 3. Live `.resin` 1-based line/column DiagnosticCollection (`kytin-resin`)
  const resinDiagCollection = vscode.languages.createDiagnosticCollection('kytin-resin');
  context.subscriptions.push(resinDiagCollection);

  const publishResinDiagnostics = (doc: vscodeTypes.TextDocument): void => {
    const isResin =
      doc.languageId === 'resin' ||
      doc.fileName.endsWith('.resin') ||
      path.basename(doc.fileName) === 'invariants.resin';
    if (!isResin) {
      return;
    }
    const items = computeResinEditorDiagnostics(doc.getText()).map((d) => {
      const range = new vscode.Range(d.startLine0, d.startCol0, d.endLine0, d.endCol0);
      const diag = new vscode.Diagnostic(
        range,
        d.message,
        d.isError ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning,
      );
      diag.code = d.code;
      diag.source = 'kytin-resin';
      return diag;
    });
    resinDiagCollection.set(doc.uri, items);
  };

  for (const doc of vscode.workspace.textDocuments) {
    publishResinDiagnostics(doc);
  }
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(publishResinDiagnostics),
    vscode.workspace.onDidChangeTextDocument((e) => publishResinDiagnostics(e.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => resinDiagCollection.delete(doc.uri)),
  );

  // Helper to resolve bundled `dist/webview-client.js` URI
  const resolveClientScriptUri = (webview: vscodeTypes.Webview): string => {
    const scriptUri = vscode.Uri.file(
      path.join(context.extensionPath, 'dist', 'webview-client.js'),
    );
    return webview.asWebviewUri(scriptUri).toString();
  };

  // 4. Webview Panels (Onboarding, Unified Kytin Settings, Diff & Receipt Inspector)
  let onboardingPanel: vscodeTypes.WebviewPanel | null = null;
  let settingsPanel: vscodeTypes.WebviewPanel | null = null;
  let sidebarWebviewView: vscodeTypes.WebviewView | null = null;

  const refreshSidebarView = async (): Promise<void> => {
    refreshStatusBar();
    if (sidebarWebviewView) {
      const model = await controller.getSidebarViewModel();
      void sidebarWebviewView.webview.postMessage({ type: 'updateModel', model });
    }
  };

  const openOnboardingPanel = (): void => {
    controller.openOnboarding();
    if (onboardingPanel) {
      onboardingPanel.reveal();
      return;
    }
    onboardingPanel = vscode.window.createWebviewPanel(
      'kytin.onboarding',
      'Welcome to Kytin',
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        localResourceRoots: [vscode.Uri.file(path.join(context.extensionPath, 'dist'))],
      },
    );
    onboardingPanel.webview.html = renderOnboardingWebviewHtml({
      cspSource: onboardingPanel.webview.cspSource,
      clientScriptUri: resolveClientScriptUri(onboardingPanel.webview),
      initialModel: controller.getOnboardingViewModel(),
    });
    onboardingPanel.webview.onDidReceiveMessage(async (msg: OnboardingWebviewAction) => {
      const nextModel = await controller.handleOnboardingAction(msg);
      if (!controller.isOnboardingOpen) {
        onboardingPanel?.dispose();
        onboardingPanel = null;
      } else {
        void onboardingPanel?.webview.postMessage({ type: 'updateModel', model: nextModel });
      }
      await refreshSidebarView();
    });
    onboardingPanel.onDidDispose(() => {
      onboardingPanel = null;
    });
  };

  const openSettingsPanel = async (): Promise<void> => {
    if (settingsPanel) {
      settingsPanel.reveal();
      const model = await controller.getSettingsViewModel();
      void settingsPanel.webview.postMessage({ type: 'updateModel', model });
      return;
    }
    settingsPanel = vscode.window.createWebviewPanel(
      'kytin.settings',
      'Kytin Settings',
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        localResourceRoots: [vscode.Uri.file(path.join(context.extensionPath, 'dist'))],
      },
    );
    settingsPanel.webview.html = renderSettingsWebviewHtml({
      cspSource: settingsPanel.webview.cspSource,
      clientScriptUri: resolveClientScriptUri(settingsPanel.webview),
      initialModel: await controller.getSettingsViewModel(),
    });
    settingsPanel.webview.onDidReceiveMessage(async (msg: SettingsWebviewAction) => {
      const nextModel = await controller.handleSettingsAction(msg);
      if (msg.type === 'rerunOnboarding') {
        openOnboardingPanel();
      }
      void settingsPanel?.webview.postMessage({ type: 'updateModel', model: nextModel });
      await refreshSidebarView();
    });
    settingsPanel.onDidDispose(() => {
      settingsPanel = null;
    });
  };

  const openReceiptInspectorPanel = async (receiptId?: string): Promise<void> => {
    const model = await controller.getReceiptInspectorViewModel(receiptId);
    const panel = vscode.window.createWebviewPanel(
      'kytin.receiptInspector',
      `Kytin Receipt — ${model.receiptId}`,
      vscode.ViewColumn.Active,
      {
        enableScripts: true,
        localResourceRoots: [vscode.Uri.file(path.join(context.extensionPath, 'dist'))],
      },
    );
    panel.webview.html = renderReceiptInspectorWebviewHtml({
      cspSource: panel.webview.cspSource,
      clientScriptUri: resolveClientScriptUri(panel.webview),
      initialModel: model,
    });
    panel.webview.onDidReceiveMessage(async (msg: ReceiptInspectorAction) => {
      const updated = await controller.handleReceiptInspectorAction(msg);
      void panel.webview.postMessage({ type: 'updateModel', model: updated });
      await refreshSidebarView();
    });
  };

  // 5. Minimalist Sidebar Webview View (`kytin.sidebarView`)
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider('kytin.sidebarView', {
      resolveWebviewView: async (webviewView) => {
        sidebarWebviewView = webviewView;
        webviewView.webview.options = {
          enableScripts: true,
          localResourceRoots: [vscode.Uri.file(path.join(context.extensionPath, 'dist'))],
        };
        webviewView.webview.html = renderSidebarWebviewHtml({
          cspSource: webviewView.webview.cspSource,
          clientScriptUri: resolveClientScriptUri(webviewView.webview),
          initialModel: await controller.getSidebarViewModel(),
        });
        webviewView.webview.onDidReceiveMessage(async (msg: SidebarWebviewAction) => {
          switch (msg.type) {
            case 'openSettings':
              await openSettingsPanel();
              break;
            case 'openRulesFile': {
              const resinFile = path.join(workspaceFolder, '.kytin', 'invariants.resin');
              if (!fs.existsSync(resinFile)) {
                await controller.handleOnboardingAction({ type: 'createStarterRules' });
              }
              const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(resinFile));
              await vscode.window.showTextDocument(doc);
              break;
            }
            case 'inferRulesFromDocs':
              await vscode.commands.executeCommand('kytin.inferRulesFromDocs');
              break;
            case 'enforceAgentHooks':
              await vscode.commands.executeCommand('kytin.installAgentHooks');
              break;
            case 'openViolationLocation': {
              const targetAbs = path.resolve(workspaceFolder, msg.file);
              if (fs.existsSync(targetAbs)) {
                const line0 = Math.max(0, (msg.line || 1) - 1);
                const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(targetAbs));
                await vscode.window.showTextDocument(doc, {
                  selection: new vscode.Range(line0, 0, line0, 0),
                });
              }
              break;
            }
            case 'autoFixViolation':
              await vscode.commands.executeCommand('kytin.autoFixLastViolation', {
                file: msg.file,
                line: msg.line,
                invariantId: msg.invariantId,
              });
              break;
            case 'clearViolationPivot':
              controller.clearViolationPivot(msg.file);
              await refreshSidebarView();
              break;
            case 'dismissLastViolation':
              controller.dismissLastViolation();
              await refreshSidebarView();
              break;
            case 'rollbackLastCheckpoint':
              await vscode.commands.executeCommand('kytin.rollbackLastCheckpoint');
              break;
            case 'verifyAuditLedger':
              await vscode.commands.executeCommand('kytin.verifyAuditLedger');
              break;
            case 'freeGpuMemory':
              await vscode.commands.executeCommand('kytin.freeGpuMemory');
              break;
            case 'openReceiptInspector':
              await openReceiptInspectorPanel(msg.receiptId);
              break;
            case 'approvePending':
            case 'denyPending':
              controller.setLiveTriLockState(null, null);
              await refreshSidebarView();
              break;
          }
        });
      },
    }),
  );

  // 6. Register all 10 Kytin commands
  context.subscriptions.push(
    vscode.commands.registerCommand('kytin.openSettings', () => openSettingsPanel()),
    vscode.commands.registerCommand('kytin.openOnboarding', () => openOnboardingPanel()),
    vscode.commands.registerCommand('kytin.openReceiptInspector', (receiptId?: string) =>
      openReceiptInspectorPanel(receiptId),
    ),
    vscode.commands.registerCommand('kytin.syncRules', async () => {
      const resinFile = path.join(workspaceFolder, '.kytin', 'invariants.resin');
      if (!fs.existsSync(resinFile)) {
        await controller.handleOnboardingAction({ type: 'createStarterRules' });
      }
      await refreshSidebarView();
      void vscode.window.showInformationMessage('Kytin: Locked rules (.resin) refreshed.');
    }),
    vscode.commands.registerCommand('kytin.rollbackLastCheckpoint', async () => {
      const list = await controller.checkpointService.listCheckpoints(workspaceFolder);
      const active = list.find((c) => c.status === 'active');
      if (!active) {
        void vscode.window.showWarningMessage('Kytin: No active checkpoint available to roll back.');
        return;
      }
      await controller.handleReceiptInspectorAction({
        type: 'rollbackReceipt',
        receiptId: active.receiptId,
      });
      await refreshSidebarView();
      void vscode.window.showInformationMessage(
        `Kytin: Rolled back checkpoint ${active.checkpointId}.`,
      );
    }),
    vscode.commands.registerCommand('kytin.verifyAuditLedger', async () => {
      const next = await controller.handleSettingsAction({ type: 'verifyAuditLedger' });
      await refreshSidebarView();
      void vscode.window.showInformationMessage(`Kytin: ${next.statusBanner ?? next.ledgerSummary}`);
    }),
    vscode.commands.registerCommand('kytin.freeGpuMemory', async () => {
      await controller.freeGpuMemory();
      await refreshSidebarView();
      void vscode.window.showInformationMessage('Kytin: GPU memory released (0% VRAM).');
    }),
    vscode.commands.registerCommand('kytin.toggleAirGapLock', async () => {
      const nextVal = !controller.routingStore.getConfig().strictAirGapMode;
      await controller.handleSettingsAction({
        type: 'patchConfig',
        patch: { strictAirGapMode: nextVal },
      });
      await refreshSidebarView();
      void vscode.window.showInformationMessage(
        `Kytin: Strict Air-Gap Mode ${nextVal ? 'ENABLED' : 'DISABLED'}.`,
      );
    }),
    vscode.commands.registerCommand('kytin.configureWorkspaceMcp', async () => {
      await controller.handleSettingsAction({ type: 'configureWorkspaceMcp' });
      void vscode.window.showInformationMessage('Kytin: Configured .mcp.json in workspace.');
    }),
    vscode.commands.registerCommand('kytin.recommendExtensionToTeam', async () => {
      await controller.handleSettingsAction({ type: 'recommendExtensionToTeam' });
      void vscode.window.showInformationMessage(
        'Kytin: Added kytin.kytin-harness to .vscode/extensions.json.',
      );
    }),
    vscode.commands.registerCommand('kytin.installAgentHooks', async () => {
      const installed = controller.enforceLocalAgentHooks();
      await refreshSidebarView();
      void vscode.window.showInformationMessage(
        `Kytin: Enforced local PreToolUse hooks (${installed.map((i) => i.agent).join(', ')}).`,
      );
    }),
    vscode.commands.registerCommand('kytin.inferRulesFromDocs', async () => {
      const res = await controller.inferWorkspaceRules();
      await refreshSidebarView();
      if (fs.existsSync(res.path)) {
        const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(res.path));
        await vscode.window.showTextDocument(doc);
      }
      void vscode.window.showInformationMessage(
        `Kytin: Inferred ${res.inferredCount} rule(s) into .kytin/invariants.resin.`,
      );
    }),
    vscode.commands.registerCommand(
      'kytin.autoFixLastViolation',
      async (target?: { file?: string; line?: number; invariantId?: string }) => {
        if (!controller.isProposerConfigured()) {
          await openSettingsPanel();
          void vscode.window.showInformationMessage(
            'Kytin: Connect a local model or BYOK API key in Kytin Settings to enable Auto-Fix with Kytin BDI.',
          );
          return;
        }
        const runRepair = () => controller.autoFixBlockedViolation(target);
        const withProg = (
          vscode.window as typeof vscode.window & {
            withProgress?: typeof vscode.window.withProgress;
          }
        ).withProgress;
        const result: Awaited<ReturnType<typeof runRepair>> =
          typeof withProg === 'function'
            ? ((await withProg.call(
                vscode.window,
                {
                  location: vscode.ProgressLocation?.Notification ?? 15,
                  title: 'Kytin BDI: Repairing blocked .resin violation...',
                  cancellable: false,
                },
                runRepair,
              )) as Awaited<ReturnType<typeof runRepair>>)
            : await runRepair();
        await refreshSidebarView();
        if (result.fixed) {
          void vscode.window.showInformationMessage(`Kytin: ${result.summary}`);
        } else {
          void vscode.window.showWarningMessage(
            `Kytin Auto-Fix: ${result.error ?? result.summary}`,
          );
        }
      },
    ),
  );

  // 6.5 Live FileSystemWatcher for external `kytin hook-eval` / `kytin mcp` / `.resin` updates
  const createWatcher = (
    vscode.workspace as typeof vscodeTypes.workspace & {
      createFileSystemWatcher?: typeof vscodeTypes.workspace.createFileSystemWatcher;
    }
  ).createFileSystemWatcher;
  if (typeof createWatcher === 'function') {
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    const scheduleLiveRefresh = (): void => {
      if (debounceTimer !== null) {
        clearTimeout(debounceTimer);
      }
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        void refreshSidebarView();
      }, 80);
    };

    try {
      const watcher = createWatcher.call(
        vscode.workspace,
        '**/.kytin/{runtime/live-events.jsonl,runtime/shared-beliefs.jsonl,invariants.resin,receipts/ledger-index.json}',
      );
      watcher.onDidChange(scheduleLiveRefresh);
      watcher.onDidCreate(scheduleLiveRefresh);
      watcher.onDidDelete(scheduleLiveRefresh);
      context.subscriptions.push({
        dispose: () => {
          if (debounceTimer !== null) {
            clearTimeout(debounceTimer);
            debounceTimer = null;
          }
          watcher.dispose();
        },
      });
    } catch {
      // Ignore if host fork lacks glob FileSystemWatcher support
    }
  }

  // 7. Auto-launch 4-step Onboarding Wizard once on fresh install
  const bootResult = controller.boot();
  if (bootResult.autoLaunchedOnboarding) {
    openOnboardingPanel();
  }
}

export function deactivate(): void {
  activeStatusBar?.dispose();
  activeStatusBar = null;
}
