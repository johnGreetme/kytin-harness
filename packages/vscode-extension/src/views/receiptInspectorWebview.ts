/**
 * CSP-Locked Diff & Receipt Inspector Webview (`views/receiptInspectorWebview.ts`).
 *
 * Displays per-hunk unified diffs, Ed25519 signature & hash-chain verification status,
 * and 1-click Checkpoint Rollback strictly via `createElement` + `textContent`.
 */

import { KYTIN_PLAIN_GLOSSARY, type FileDiffPreview } from '@kytin/core';
import {
  buildCspWebviewHtmlShell,
  createInfoBubble,
  generateCspNonce,
  SHARED_VSCODE_THEME_CSS,
  type DomDocumentLike,
  type DomElementLike,
} from './domTypes.js';

export interface ReceiptInspectorViewModel {
  readonly receiptId: string;
  readonly ledgerSequence: number | null;
  readonly prevReceiptSha256: string | null;
  readonly manifestSha256: string;
  readonly signerKeyFingerprint: string | null;
  readonly ed25519Valid: boolean;
  readonly hashChainValid: boolean;
  readonly revoked: boolean;
  readonly canRollback: boolean;
  readonly diffPreviews: readonly FileDiffPreview[];
}

export type ReceiptInspectorAction = {
  readonly type: 'rollbackReceipt';
  readonly receiptId: string;
};

export const RECEIPT_INSPECTOR_CSS = `
.kytin-inspector-shell {
  max-width: 820px;
  margin: 0 auto;
}
.kytin-hunk-box {
  font-family: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 12px;
  background: var(--vscode-editor-background);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.25));
  border-radius: 6px;
  padding: 8px;
  margin-top: 8px;
  overflow-x: auto;
}
.kytin-diff-line {
  white-space: pre;
  padding: 1px 4px;
}
.kytin-diff-add {
  color: var(--vscode-testing-iconPassed, #3fb950);
}
.kytin-diff-del {
  color: var(--vscode-errorForeground, #d9534f);
}
.kytin-diff-hdr {
  color: var(--vscode-descriptionForeground);
  font-weight: 600;
}
`;

export function mountReceiptInspectorDom(
  doc: DomDocumentLike,
  container: DomElementLike,
  initialModel: ReceiptInspectorViewModel,
  sendAction: (action: ReceiptInspectorAction) => void,
): {
  readonly element: DomElementLike;
  update(nextModel: ReceiptInspectorViewModel): void;
} {
  const shell = doc.createElement('div');
  shell.classList.add('kytin-inspector-shell');

  const render = (model: ReceiptInspectorViewModel): void => {
    const nodes: DomElementLike[] = [];

    const summaryCard = doc.createElement('section');
    summaryCard.classList.add('kytin-card');

    const topRow = doc.createElement('div');
    topRow.classList.add('kytin-row');

    const titleWrap = doc.createElement('div');
    titleWrap.classList.add('kytin-row');
    const h2 = doc.createElement('strong');
    h2.textContent = `Receipt ${model.receiptId}${model.ledgerSequence !== null ? ` (#${model.ledgerSequence})` : ''}`;
    titleWrap.appendChild(h2);
    titleWrap.appendChild(createInfoBubble(doc, KYTIN_PLAIN_GLOSSARY.audit_ledger));
    topRow.appendChild(titleWrap);

    if (model.canRollback && !model.revoked) {
      const rbBtn = doc.createElement('button');
      rbBtn.setAttribute('type', 'button');
      rbBtn.classList.add('kytin-btn');
      rbBtn.setAttribute('data-action', 'rollbackReceipt');
      rbBtn.textContent = '1-Click Rollback Checkpoint';
      rbBtn.addEventListener('click', () =>
        sendAction({ type: 'rollbackReceipt', receiptId: model.receiptId }),
      );
      topRow.appendChild(rbBtn);
    }

    summaryCard.appendChild(topRow);

    const metaList = doc.createElement('div');
    metaList.classList.add('kytin-muted');
    metaList.textContent = [
      `Ed25519 Signature: ${model.ed25519Valid ? '✓ Verified' : '✗ Invalid'}`,
      `Hash Chain: ${model.hashChainValid ? '✓ Intact' : '✗ Broken'} (prev=${(model.prevReceiptSha256 ?? 'GENESIS').slice(0, 16)})`,
      `Manifest SHA-256: ${model.manifestSha256.slice(0, 20)}…`,
      model.revoked ? 'Status: Revoked (Rolled Back)' : 'Status: Active',
    ].join(' • ');
    summaryCard.appendChild(metaList);
    nodes.push(summaryCard);

    for (const file of model.diffPreviews) {
      const fileCard = doc.createElement('section');
      fileCard.classList.add('kytin-card');

      const fileHead = doc.createElement('div');
      fileHead.classList.add('kytin-row');
      const pathEl = doc.createElement('strong');
      pathEl.textContent = `[${file.op.toUpperCase()}] ${file.path}`;
      const statsEl = doc.createElement('span');
      statsEl.classList.add('kytin-muted');
      statsEl.textContent = `+${file.additions} / -${file.deletions}`;
      fileHead.appendChild(pathEl);
      fileHead.appendChild(statsEl);
      fileCard.appendChild(fileHead);

      for (const hunk of file.hunks) {
        const hunkBox = doc.createElement('div');
        hunkBox.classList.add('kytin-hunk-box');

        const hdrLine = doc.createElement('div');
        hdrLine.classList.add('kytin-diff-line', 'kytin-diff-hdr');
        hdrLine.textContent = hunk.header;
        hunkBox.appendChild(hdrLine);

        for (const line of hunk.lines) {
          const lineEl = doc.createElement('div');
          lineEl.classList.add('kytin-diff-line');
          if (line.kind === 'add') {
            lineEl.classList.add('kytin-diff-add');
            lineEl.textContent = `+${line.text}`;
          } else if (line.kind === 'del') {
            lineEl.classList.add('kytin-diff-del');
            lineEl.textContent = `-${line.text}`;
          } else {
            lineEl.textContent = ` ${line.text}`;
          }
          hunkBox.appendChild(lineEl);
        }

        fileCard.appendChild(hunkBox);
      }

      nodes.push(fileCard);
    }

    shell.replaceChildren(...nodes);
  };

  render(initialModel);
  container.replaceChildren(shell);

  return {
    element: shell,
    update: render,
  };
}

export function renderReceiptInspectorWebviewHtml(options: {
  readonly cspSource: string;
  readonly clientScriptUri: string;
  readonly initialModel: ReceiptInspectorViewModel;
  readonly nonce?: string;
}): string {
  const nonce = options.nonce ?? generateCspNonce();
  const safeJson = JSON.stringify(options.initialModel).replace(/</g, '\\u003c');
  return buildCspWebviewHtmlShell({
    nonce,
    cspSource: options.cspSource,
    title: `Kytin Receipt — ${options.initialModel.receiptId}`,
    stylesText: `${SHARED_VSCODE_THEME_CSS}\n${RECEIPT_INSPECTOR_CSS}`,
    bootScriptText: `window.__KYTIN_VIEW_KIND__="inspector";window.__KYTIN_INITIAL_STATE__=${safeJson};`,
  }).replace(
    '</body>',
    `  <script nonce="${nonce}" src="${options.clientScriptUri}"></script>\n</body>`,
  );
}
