/**
 * Ultra-Clean Minimalist Sidebar View (`views/sidebarWebview.ts`).
 *
 * Contains ONLY calm, plain-English sections:
 *   1. Compact Header: Plain status dot (`Protected • N Locked Rules`) + prominent `Settings` button.
 *   2. Live Tri-Lock Aperture Stage (`mountTriLockStage`).
 *   3. 4 Quiet Quick Cards (each with `(i)` info icon):
 *        - `Locked Project Rules (.resin)`
 *        - `Checkpoints & 1-Click Rollback`
 *        - `Signed Audit Ledger`
 *        - `Free GPU Memory (0% VRAM)`
 *   4. Contextual Approval Card (rendered ONLY when a patch diff, Tier-2 command, or rule
 *      clarification requires explicit human sign-off: `Approve`, `Inspect Diff`, `Deny`).
 */

import { KYTIN_PLAIN_GLOSSARY } from '@kytin/core';
import {
  buildCspWebviewHtmlShell,
  createInfoBubble,
  generateCspNonce,
  SHARED_VSCODE_THEME_CSS,
  type DomDocumentLike,
  type DomElementLike,
} from './domTypes.js';
import {
  mountTriLockStage,
  TRI_LOCK_STAGE_CSS,
  type TriLockStageViewModel,
} from './triLockStage.js';

export interface SidebarContextualApproval {
  readonly kind: 'patch_diff' | 'tier2_shell' | 'courage_pivot';
  readonly title: string;
  readonly summary: string;
  readonly receiptId?: string;
}

export interface SidebarBlockedViolationBanner {
  readonly invariantId: string;
  readonly file: string;
  readonly line: number;
  readonly rule: string;
  readonly summary: string;
  readonly streakCount?: number;
  readonly pivotTriggered?: boolean;
}

export interface SidebarViewModel {
  readonly lockedRulesCount: number;
  readonly activeCheckpointsCount: number;
  readonly ledgerVerifiedCount: number;
  readonly ledgerValid: boolean;
  readonly vramFreePercent: number | null;
  readonly vramSleeping: boolean;
  readonly showTechnicalTelemetry: boolean;
  readonly technicalSummary?: string | null;
  readonly triLock: TriLockStageViewModel;
  readonly pendingApproval: SidebarContextualApproval | null;
  readonly lastBlockedViolation?: SidebarBlockedViolationBanner | null;
  readonly agentHooksEnforced?: boolean;
  readonly proposerConfigured?: boolean;
}

export type SidebarWebviewAction =
  | { readonly type: 'openSettings' }
  | { readonly type: 'openRulesFile' }
  | { readonly type: 'inferRulesFromDocs' }
  | { readonly type: 'enforceAgentHooks' }
  | { readonly type: 'openViolationLocation'; readonly file: string; readonly line: number }
  | {
      readonly type: 'autoFixViolation';
      readonly file: string;
      readonly line: number;
      readonly invariantId: string;
      readonly rule: string;
    }
  | { readonly type: 'clearViolationPivot'; readonly file?: string }
  | { readonly type: 'dismissLastViolation' }
  | { readonly type: 'rollbackLastCheckpoint' }
  | { readonly type: 'verifyAuditLedger' }
  | { readonly type: 'freeGpuMemory' }
  | { readonly type: 'openReceiptInspector'; readonly receiptId?: string }
  | { readonly type: 'approvePending' }
  | { readonly type: 'denyPending' };

export const SIDEBAR_CSS = `
.kytin-sb-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 10px;
}
.kytin-sb-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
}
.kytin-sb-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--vscode-testing-iconPassed, #3fb950);
}
.kytin-quick-card {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.kytin-approval-card {
  border-color: var(--vscode-button-background);
}
.kytin-approval-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 8px;
}
.kytin-violation-card {
  border-color: var(--vscode-errorForeground, #d9534f);
}
.kytin-pivot-card {
  border-color: var(--vscode-editorWarning-foreground, #e3b341);
}
.kytin-violation-title {
  color: var(--vscode-errorForeground, #d9534f);
  font-size: 12px;
}
.kytin-pivot-title {
  color: var(--vscode-editorWarning-foreground, #e3b341);
  font-size: 12px;
}
.kytin-btn-unconfigured {
  opacity: 0.72;
}
.kytin-autofix-hint {
  font-size: 11px;
  margin-top: 6px;
}
`;

export function mountSidebarDom(
  doc: DomDocumentLike,
  container: DomElementLike,
  initialModel: SidebarViewModel,
  sendAction: (action: SidebarWebviewAction) => void,
): {
  readonly element: DomElementLike;
  update(nextModel: SidebarViewModel): void;
} {
  const root = doc.createElement('div');
  root.classList.add('kytin-sidebar-wrap');

  const render = (model: SidebarViewModel): void => {
    const nodes: DomElementLike[] = [];

    // 1. Compact Header
    const header = doc.createElement('header');
    header.classList.add('kytin-sb-header');

    const statusWrap = doc.createElement('div');
    statusWrap.classList.add('kytin-sb-status');
    const dot = doc.createElement('span');
    dot.classList.add('kytin-sb-dot');
    const statusText = doc.createElement('span');
    statusText.textContent = `Protected • ${model.lockedRulesCount} Locked Rule${model.lockedRulesCount === 1 ? '' : 's'}`;
    statusWrap.appendChild(dot);
    statusWrap.appendChild(statusText);
    header.appendChild(statusWrap);

    const settingsBtn = doc.createElement('button');
    settingsBtn.setAttribute('type', 'button');
    settingsBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
    settingsBtn.setAttribute('data-action', 'openSettings');
    settingsBtn.textContent = '⚙ Settings';
    settingsBtn.addEventListener('click', () => sendAction({ type: 'openSettings' }));
    header.appendChild(settingsBtn);
    nodes.push(header);

    // 2. Live Tri-Lock Aperture Stage
    const stageMountHost = doc.createElement('div');
    mountTriLockStage(doc, stageMountHost, model.triLock, {
      onSelectReceipt: (receiptId) => sendAction({ type: 'openReceiptInspector', receiptId }),
    });
    nodes.push(stageMountHost);

    // Optional technical telemetry line ONLY when opted in inside Kytin Settings
    if (model.showTechnicalTelemetry && model.technicalSummary) {
      const techLine = doc.createElement('div');
      techLine.classList.add('kytin-card', 'kytin-muted');
      techLine.textContent = model.technicalSummary;
      nodes.push(techLine);
    }

    // 2.5 Clickable Last Blocked Violation / COURAGE_PIVOT Banner
    if (model.lastBlockedViolation) {
      const v = model.lastBlockedViolation;
      const streak = typeof v.streakCount === 'number' && v.streakCount >= 1 ? v.streakCount : 1;
      const isPivot = v.pivotTriggered === true || streak >= 2;
      const proposerReady = model.proposerConfigured === true;

      const vCard = doc.createElement('section');
      vCard.classList.add('kytin-card', 'kytin-violation-card');
      if (isPivot) {
        vCard.classList.add('kytin-pivot-card');
        vCard.setAttribute('data-courage-pivot', 'true');
      }
      vCard.setAttribute('data-blocked-violation', v.invariantId);
      vCard.setAttribute('data-streak-count', String(streak));

      const vTitle = doc.createElement('strong');
      vTitle.classList.add(isPivot ? 'kytin-pivot-title' : 'kytin-violation-title');
      vTitle.textContent = isPivot
        ? `⚠ COURAGE PIVOT • ${streak}× Blocked [${v.invariantId}]`
        : `✕ Blocked [${v.invariantId}]`;
      vCard.appendChild(vTitle);

      const vRule = doc.createElement('p');
      vRule.classList.add('kytin-muted');
      vRule.textContent = `${v.file}:${v.line} — ${v.rule}`;
      vCard.appendChild(vRule);

      const vActions = doc.createElement('div');
      vActions.classList.add('kytin-approval-actions');

      if (v.file) {
        const jumpBtn = doc.createElement('button');
        jumpBtn.setAttribute('type', 'button');
        jumpBtn.classList.add('kytin-btn');
        jumpBtn.setAttribute('data-action', 'openViolationLocation');
        jumpBtn.textContent = `Open ${v.file}:${v.line}`;
        jumpBtn.addEventListener('click', () =>
          sendAction({ type: 'openViolationLocation', file: v.file, line: v.line }),
        );
        vActions.appendChild(jumpBtn);
      }

      const autoFixBtn = doc.createElement('button');
      autoFixBtn.setAttribute('type', 'button');
      if (proposerReady) {
        autoFixBtn.classList.add('kytin-btn');
        autoFixBtn.setAttribute('data-action', 'autoFixViolation');
        autoFixBtn.setAttribute(
          'title',
          'Run a checkpointed, scoped Kytin BDI repair on this blocked rule violation',
        );
        autoFixBtn.textContent = 'Auto-Fix with Kytin BDI';
        autoFixBtn.addEventListener('click', () =>
          sendAction({
            type: 'autoFixViolation',
            file: v.file,
            line: v.line,
            invariantId: v.invariantId,
            rule: v.rule,
          }),
        );
      } else {
        autoFixBtn.classList.add('kytin-btn', 'kytin-btn-secondary', 'kytin-btn-unconfigured');
        autoFixBtn.setAttribute('data-action', 'autoFixSetupRequired');
        autoFixBtn.setAttribute('aria-disabled', 'true');
        autoFixBtn.setAttribute(
          'title',
          'Connect a local model or BYOK key in Settings to enable Auto-Fix',
        );
        autoFixBtn.textContent = 'Auto-Fix with Kytin BDI';
        autoFixBtn.addEventListener('click', () => sendAction({ type: 'openSettings' }));
      }
      vActions.appendChild(autoFixBtn);

      if (isPivot) {
        const clearPivotBtn = doc.createElement('button');
        clearPivotBtn.setAttribute('type', 'button');
        clearPivotBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
        clearPivotBtn.setAttribute('data-action', 'clearViolationPivot');
        clearPivotBtn.textContent = 'Clear Pivot';
        clearPivotBtn.addEventListener('click', () =>
          sendAction({ type: 'clearViolationPivot', ...(v.file ? { file: v.file } : {}) }),
        );
        vActions.appendChild(clearPivotBtn);
      }

      const dismissBtn = doc.createElement('button');
      dismissBtn.setAttribute('type', 'button');
      dismissBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      dismissBtn.setAttribute('data-action', 'dismissLastViolation');
      dismissBtn.textContent = 'Dismiss';
      dismissBtn.addEventListener('click', () => sendAction({ type: 'dismissLastViolation' }));
      vActions.appendChild(dismissBtn);

      vCard.appendChild(vActions);

      if (!proposerReady) {
        const setupHint = doc.createElement('p');
        setupHint.classList.add('kytin-muted', 'kytin-autofix-hint');
        setupHint.setAttribute('data-autofix-setup-hint', 'true');
        setupHint.textContent =
          'Connect a local model or BYOK key in Settings to enable Auto-Fix';
        vCard.appendChild(setupHint);
      }

      nodes.push(vCard);
    }

    // 3. Contextual Approval Card (Hidden Until Needed)
    if (model.pendingApproval) {
      const appCard = doc.createElement('section');
      appCard.classList.add('kytin-card', 'kytin-approval-card');
      appCard.setAttribute('data-contextual-approval', model.pendingApproval.kind);

      const appTitle = doc.createElement('strong');
      appTitle.textContent = model.pendingApproval.title;
      appCard.appendChild(appTitle);

      const appDesc = doc.createElement('p');
      appDesc.classList.add('kytin-muted');
      appDesc.textContent = model.pendingApproval.summary;
      appCard.appendChild(appDesc);

      const actBar = doc.createElement('div');
      actBar.classList.add('kytin-approval-actions');

      const approveBtn = doc.createElement('button');
      approveBtn.setAttribute('type', 'button');
      approveBtn.classList.add('kytin-btn');
      approveBtn.textContent = 'Approve';
      approveBtn.addEventListener('click', () => sendAction({ type: 'approvePending' }));

      const inspectBtn = doc.createElement('button');
      inspectBtn.setAttribute('type', 'button');
      inspectBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      inspectBtn.textContent = 'Inspect Diff';
      inspectBtn.addEventListener('click', () =>
        sendAction({
          type: 'openReceiptInspector',
          receiptId: model.pendingApproval?.receiptId,
        }),
      );

      const denyBtn = doc.createElement('button');
      denyBtn.setAttribute('type', 'button');
      denyBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      denyBtn.textContent = 'Deny';
      denyBtn.addEventListener('click', () => sendAction({ type: 'denyPending' }));

      actBar.appendChild(approveBtn);
      actBar.appendChild(inspectBtn);
      actBar.appendChild(denyBtn);
      appCard.appendChild(actBar);
      nodes.push(appCard);
    }

    // 4. Four Quiet Quick Cards (each with `(i)` info icon)
    const quickSpecs: ReadonlyArray<{
      readonly title: string;
      readonly subtitle: string;
      readonly buttonText: string;
      readonly action: SidebarWebviewAction;
      readonly info: { readonly label: string; readonly plainText: string; readonly technicalNote?: string };
    }> = [
      {
        title: 'Locked Project Rules (.resin)',
        subtitle: `${model.lockedRulesCount} active rule${model.lockedRulesCount === 1 ? '' : 's'} watching workspace`,
        buttonText: 'Open Rules',
        action: { type: 'openRulesFile' },
        info: KYTIN_PLAIN_GLOSSARY.certified_u,
      },
      {
        title: 'Pre-Write Agent Hooks',
        subtitle: model.agentHooksEnforced
          ? 'Active • Antigravity, Claude & Cursor guarded'
          : 'Enforce mandatory pre-write checks on native edits',
        buttonText: model.agentHooksEnforced ? 'Refresh Hooks' : 'Enforce Hooks',
        action: { type: 'enforceAgentHooks' },
        info: {
          label: 'Mandatory Pre-Write Agent Hooks',
          plainText:
            'Installs local PreToolUse hooks for Antigravity, Claude Code, and Cursor so native file edits and shell commands cannot bypass your .resin rules.',
        },
      },
      {
        title: 'Checkpoints & 1-Click Rollback',
        subtitle: `${model.activeCheckpointsCount} saved checkpoint${model.activeCheckpointsCount === 1 ? '' : 's'}`,
        buttonText: 'Rollback Last',
        action: { type: 'rollbackLastCheckpoint' },
        info: {
          label: 'Checkpoints & 1-Click Rollback',
          plainText:
            'Every verified edit saves a pre-apply snapshot so you can revert multi-file edits in a single click.',
        },
      },
      {
        title: 'Signed Audit Ledger',
        subtitle: model.ledgerValid
          ? `Valid • ${model.ledgerVerifiedCount} signed receipt${model.ledgerVerifiedCount === 1 ? '' : 's'}`
          : 'Attention • Ledger check failed',
        buttonText: 'Verify Ledger',
        action: { type: 'verifyAuditLedger' },
        info: KYTIN_PLAIN_GLOSSARY.audit_ledger,
      },
      {
        title: 'Free GPU Memory (0% VRAM)',
        subtitle: model.vramSleeping
          ? 'Resting at 0% local GPU VRAM'
          : model.vramFreePercent !== null
            ? `${model.vramFreePercent}% memory headroom free`
            : 'Ready to release local GPU weights',
        buttonText: 'Sleep GPU',
        action: { type: 'freeGpuMemory' },
        info: KYTIN_PLAIN_GLOSSARY.gpu_sleep,
      },
    ];

    for (const q of quickSpecs) {
      const card = doc.createElement('section');
      card.classList.add('kytin-card', 'kytin-quick-card');

      const top = doc.createElement('div');
      top.classList.add('kytin-row');
      const titleSpan = doc.createElement('strong');
      titleSpan.textContent = q.title;
      top.appendChild(titleSpan);
      top.appendChild(createInfoBubble(doc, q.info));
      card.appendChild(top);

      const bottom = doc.createElement('div');
      bottom.classList.add('kytin-row');
      const subSpan = doc.createElement('span');
      subSpan.classList.add('kytin-muted');
      subSpan.textContent = q.subtitle;
      const btn = doc.createElement('button');
      btn.setAttribute('type', 'button');
      btn.classList.add('kytin-btn', 'kytin-btn-secondary');
      btn.textContent = q.buttonText;
      btn.addEventListener('click', () => sendAction(q.action));
      bottom.appendChild(subSpan);
      bottom.appendChild(btn);
      card.appendChild(bottom);

      nodes.push(card);
    }

    root.replaceChildren(...nodes);
  };

  render(initialModel);
  container.replaceChildren(root);

  return {
    element: root,
    update: render,
  };
}

export function renderSidebarWebviewHtml(options: {
  readonly cspSource: string;
  readonly clientScriptUri: string;
  readonly initialModel: SidebarViewModel;
  readonly nonce?: string;
}): string {
  const nonce = options.nonce ?? generateCspNonce();
  const safeJson = JSON.stringify(options.initialModel).replace(/</g, '\\u003c');
  return buildCspWebviewHtmlShell({
    nonce,
    cspSource: options.cspSource,
    title: 'Kytin Protection',
    bodyClass: 'kytin-sidebar-body',
    stylesText: `${SHARED_VSCODE_THEME_CSS}\n${TRI_LOCK_STAGE_CSS}\n${SIDEBAR_CSS}`,
    bootScriptText: `window.__KYTIN_VIEW_KIND__="sidebar";window.__KYTIN_INITIAL_STATE__=${safeJson};`,
  }).replace(
    '</body>',
    `  <script nonce="${nonce}" src="${options.clientScriptUri}"></script>\n</body>`,
  );
}
