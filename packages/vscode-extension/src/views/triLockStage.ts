/**
 * Live Tri-Lock Aperture Stage (`views/triLockStage.ts`).
 *
 * Compact (~130px) real-time verification stage positioned beneath the Sidebar header:
 *   - Built strictly via `document.createElementNS('http://www.w3.org/2000/svg', ...)` and
 *     nonce-scoped CSS `transform` / `opacity` transitions (60fps, zero animation libraries,
 *     100% `--vscode-*` theme-reactive, strictly honoring `@media (prefers-reduced-motion: reduce)`).
 *   - 3 Visual Layers:
 *       1. Live Three-Key Aperture (`d="M51.3 76H109.1L90 109H38L35.1 104Z"` rotated 0, 120, 240 deg)
 *          translating Jaw 1 (Locked Rules), Jaw 2 (Code Health), and Jaw 3 (Disk Gate) radially.
 *       2. 3-Node "Proof Before Disk" Rail (`Diff` -> `Verify` -> `Disk`) with `(i)` info bubble.
 *       3. GitLens-Style Mini Receipt Chain (`#12 — #13 — #14`) navigating to Diff & Receipt Inspector.
 *   - 8 Truthful Real-Time Engine States wired 1:1 to `@kytin/core` / `kytin-certifier` SSE events.
 */

import {
  KYTIN_PLAIN_GLOSSARY,
  type BdiOrchestratorSnapshot,
  type CertifierStreamEvent,
} from '@kytin/core';
import {
  createInfoBubble,
  SVG_NS,
  TRI_LOCK_JAW_PATH_D,
  type DomDocumentLike,
  type DomElementLike,
} from './domTypes.js';

export const ALL_TRI_LOCK_ENGINE_STATES = [
  'idle',
  'verifying_rules',
  'checking_lsp',
  'awaiting_approval',
  'blocked',
  'certified',
  'vram_sleep',
  'air_gap_locked',
] as const;

export type TriLockEngineState = (typeof ALL_TRI_LOCK_ENGINE_STATES)[number];

export interface MiniReceiptChainNode {
  readonly receiptId: string;
  readonly ledgerSequence: number;
}

export interface TriLockStageViewModel {
  readonly state: TriLockEngineState;
  readonly airGapOverlayActive: boolean;
  readonly lockedRulesCount: number;
  readonly failingJaw?: 1 | 2 | 3;
  readonly statusCaption?: string;
  readonly recentReceipts: readonly MiniReceiptChainNode[];
}

export interface TriLockStageCallbacks {
  onSelectReceipt?(receiptId: string): void;
}

export interface RadialJawOffsets {
  readonly jaw1OffsetPx: number;
  readonly jaw2OffsetPx: number;
  readonly jaw3OffsetPx: number;
  readonly activeRailStep: 'none' | 'diff' | 'verify' | 'disk';
}

/**
 * Computes radial jaw translations along each jaw's outward normal (`0`, `120`, `240` deg):
 *   `0px` = clamped shut (certified), positive = expanded outward.
 */
export function computeRadialJawOffsets(
  state: TriLockEngineState,
  failingJaw: 1 | 2 | 3 = 1,
): RadialJawOffsets {
  switch (state) {
    case 'idle':
    case 'air_gap_locked':
      return { jaw1OffsetPx: 6, jaw2OffsetPx: 6, jaw3OffsetPx: 6, activeRailStep: 'none' };
    case 'verifying_rules':
      return { jaw1OffsetPx: 1, jaw2OffsetPx: 6, jaw3OffsetPx: 6, activeRailStep: 'diff' };
    case 'checking_lsp':
      return { jaw1OffsetPx: 1, jaw2OffsetPx: 1, jaw3OffsetPx: 6, activeRailStep: 'verify' };
    case 'awaiting_approval':
      return { jaw1OffsetPx: 2.5, jaw2OffsetPx: 2.5, jaw3OffsetPx: 3.5, activeRailStep: 'verify' };
    case 'blocked':
      return {
        jaw1OffsetPx: failingJaw === 1 ? 10 : 2,
        jaw2OffsetPx: failingJaw === 2 ? 10 : 6,
        jaw3OffsetPx: failingJaw === 3 ? 10 : 6,
        activeRailStep: 'verify',
      };
    case 'certified':
      return { jaw1OffsetPx: 0, jaw2OffsetPx: 0, jaw3OffsetPx: 0, activeRailStep: 'disk' };
    case 'vram_sleep':
      return { jaw1OffsetPx: 7, jaw2OffsetPx: 7, jaw3OffsetPx: 7, activeRailStep: 'none' };
  }
}

export function describeTriLockStateCaption(model: TriLockStageViewModel): string {
  if (model.statusCaption) {
    return model.statusCaption;
  }
  switch (model.state) {
    case 'idle':
      return `Ready • Watching ${model.lockedRulesCount} locked rule${model.lockedRulesCount === 1 ? '' : 's'}`;
    case 'verifying_rules':
      return 'Checking project rules...';
    case 'checking_lsp':
      return 'Checking for new code errors...';
    case 'awaiting_approval':
      return 'Paused • Waiting for your approval';
    case 'blocked':
      return 'Blocked before disk • Rule conflict caught';
    case 'certified':
      return 'Verified & saved • Checkpoint ready';
    case 'vram_sleep':
      return 'Engine resting • 0% GPU VRAM';
    case 'air_gap_locked':
      return 'Air-Gap Locked • Local only';
  }
}

/**
 * 1:1 mapper from live `@kytin/core` `BdiOrchestratorSnapshot` & `kytin-certifier` SSE events
 * into `TriLockStageViewModel` (zero synthetic/fake timers).
 */
export function mapCoreEventsToTriLockState(input: {
  readonly orchestrator?: Pick<
    BdiOrchestratorSnapshot,
    'status' | 'pendingApproval' | 'pendingTier2Command' | 'pendingPivot' | 'lastError' | 'appliedReceipts'
  > | null;
  readonly latestSseEvent?: Pick<CertifierStreamEvent, 'event_type' | 'fsm_state' | 'verdict'> | null;
  readonly checkingLsp?: boolean;
  readonly vramSleeping?: boolean;
  readonly strictAirGapMode?: boolean;
  readonly lockedRulesCount?: number;
  readonly recentReceipts?: readonly MiniReceiptChainNode[];
}): TriLockStageViewModel {
  const lockedRulesCount = input.lockedRulesCount ?? 0;
  const airGapOverlayActive = Boolean(input.strictAirGapMode);
  const recentReceipts: MiniReceiptChainNode[] =
    input.recentReceipts
      ? [...input.recentReceipts].slice(-3)
      : (input.orchestrator?.appliedReceipts ?? [])
          .slice(-3)
          .map((r, idx) => ({
            receiptId: r.receiptId,
            ledgerSequence: r.ledgerSequence ?? idx + 1,
          }));

  if (input.checkingLsp) {
    return {
      state: 'checking_lsp',
      airGapOverlayActive,
      lockedRulesCount,
      recentReceipts,
    };
  }

  const sse = input.latestSseEvent;
  if (sse) {
    if (
      sse.event_type === 'anti_shortcut_violation' ||
      sse.event_type === 'viability_violation' ||
      sse.verdict === 'UNSAT'
    ) {
      return {
        state: 'blocked',
        airGapOverlayActive,
        lockedRulesCount,
        failingJaw: 1,
        recentReceipts,
      };
    }
    if (sse.event_type === 'dormant' || sse.fsm_state === 'CERTIFY_SLEEP') {
      return {
        state: 'vram_sleep',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
    if (sse.event_type === 'job_approved') {
      return {
        state: 'certified',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
    if (sse.event_type === 'probe_required' || sse.event_type === 'receipt_ready') {
      return {
        state: 'awaiting_approval',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
    if (sse.event_type === 'fsm_transition' || sse.event_type === 'solver_verdict') {
      return {
        state: 'verifying_rules',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
  }

  const orch = input.orchestrator;
  if (orch) {
    if (
      orch.status === 'awaiting_approval' ||
      orch.status === 'awaiting_tier2_approval' ||
      orch.status === 'awaiting_pivot'
    ) {
      return {
        state: 'awaiting_approval',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
    if (orch.status === 'faulted' || orch.lastError) {
      return {
        state: 'blocked',
        airGapOverlayActive,
        lockedRulesCount,
        failingJaw: orch.lastError?.includes('Diagnostic') ? 2 : 1,
        recentReceipts,
      };
    }
    if (orch.status === 'running') {
      return {
        state: 'verifying_rules',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
    if (orch.status === 'completed') {
      return {
        state: 'certified',
        airGapOverlayActive,
        lockedRulesCount,
        recentReceipts,
      };
    }
  }

  if (input.vramSleeping) {
    return {
      state: 'vram_sleep',
      airGapOverlayActive,
      lockedRulesCount,
      recentReceipts,
    };
  }

  if (airGapOverlayActive) {
    return {
      state: 'air_gap_locked',
      airGapOverlayActive: true,
      lockedRulesCount,
      recentReceipts,
    };
  }

  return {
    state: 'idle',
    airGapOverlayActive: false,
    lockedRulesCount,
    recentReceipts,
  };
}

export const TRI_LOCK_STAGE_CSS = `
.kytin-trilock-stage {
  min-height: 128px;
  max-height: 146px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--vscode-editorWidget-background, var(--vscode-sideBar-background));
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.25));
  margin-bottom: 10px;
}
.kytin-trilock-top {
  display: flex;
  align-items: center;
  gap: 12px;
}
.kytin-trilock-aperture {
  width: 54px;
  height: 54px;
  flex-shrink: 0;
  color: var(--vscode-foreground);
  transition: opacity 220ms ease, color 220ms ease;
}
.kytin-trilock-jaw {
  transition: transform 240ms cubic-bezier(0.22, 1, 0.36, 1), opacity 220ms ease;
}
.kytin-trilock-stage[data-engine-state="idle"] .kytin-trilock-aperture {
  opacity: 0.72;
}
.kytin-trilock-stage[data-engine-state="verifying_rules"] .kytin-jaw-1,
.kytin-trilock-stage[data-engine-state="checking_lsp"] .kytin-jaw-1,
.kytin-trilock-stage[data-engine-state="checking_lsp"] .kytin-jaw-2 {
  color: var(--vscode-button-background);
}
.kytin-trilock-stage[data-engine-state="awaiting_approval"] .kytin-trilock-aperture {
  animation: kytinCalmPulse 2.2s ease-in-out infinite;
}
.kytin-trilock-stage[data-engine-state="blocked"] .kytin-trilock-stage-border,
.kytin-trilock-stage[data-engine-state="blocked"] {
  border-color: var(--vscode-errorForeground, #d9534f);
}
.kytin-trilock-stage[data-engine-state="blocked"] .kytin-jaw-failed {
  color: var(--vscode-errorForeground, #d9534f);
}
.kytin-trilock-stage[data-engine-state="certified"] .kytin-trilock-aperture {
  color: var(--vscode-testing-iconPassed, #3fb950);
}
.kytin-trilock-stage[data-engine-state="vram_sleep"] .kytin-trilock-jaw path {
  fill: none;
  stroke: currentColor;
  stroke-width: 3.5;
  stroke-dasharray: 6 4;
}
.kytin-airgap-ring {
  fill: none;
  stroke: var(--vscode-button-background);
  stroke-width: 2.5;
  stroke-dasharray: 4 3;
  opacity: 0.85;
}
.kytin-trilock-meta {
  flex: 1;
  min-width: 0;
}
.kytin-trilock-caption {
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.kytin-rail-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-top: 5px;
}
.kytin-rail-track {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: var(--vscode-descriptionForeground);
}
.kytin-rail-node {
  padding: 1px 6px;
  border-radius: 999px;
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.25));
  transition: background-color 180ms ease, color 180ms ease;
}
.kytin-rail-node.is-active {
  background: var(--vscode-button-background);
  color: var(--vscode-button-foreground, var(--vscode-foreground));
}
.kytin-mini-chain {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-top: 8px;
  padding-top: 6px;
  border-top: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.18));
  font-size: 11px;
}
.kytin-chain-nodes {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.kytin-chain-btn {
  background: var(--vscode-input-background);
  color: var(--vscode-foreground);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.35));
  border-radius: 999px;
  padding: 1px 7px;
  font-size: 10.5px;
  cursor: pointer;
}
@keyframes kytinCalmPulse {
  0%, 100% { opacity: 0.96; }
  50% { opacity: 0.62; }
}
@media (prefers-reduced-motion: reduce) {
  .kytin-trilock-aperture,
  .kytin-trilock-jaw,
  .kytin-rail-node {
    transition: none !important;
    animation: none !important;
  }
}
`;

/**
 * Mounts the Three-Layer Live Tri-Lock Aperture Stage into `container` strictly via
 * `createElement` and `createElementNS` (zero dynamic HTML string assignment).
 */
export function mountTriLockStage(
  doc: DomDocumentLike,
  container: DomElementLike,
  initialModel: TriLockStageViewModel,
  callbacks: TriLockStageCallbacks = {},
): {
  readonly element: DomElementLike;
  update(nextModel: TriLockStageViewModel): void;
} {
  const stageEl = doc.createElement('section');
  stageEl.classList.add('kytin-trilock-stage');
  stageEl.setAttribute('aria-label', 'Kytin Tri-Lock Verification Stage');

  // Top Row: SVG Aperture + Caption + 3-Node "Proof Before Disk" Rail
  const topRow = doc.createElement('div');
  topRow.classList.add('kytin-trilock-top');

  const svg = doc.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 128 128');
  svg.setAttribute('width', '54');
  svg.setAttribute('height', '54');
  svg.classList.add('kytin-trilock-aperture');

  const shieldRing = doc.createElementNS(SVG_NS, 'circle');
  shieldRing.setAttribute('cx', '64');
  shieldRing.setAttribute('cy', '64');
  shieldRing.setAttribute('r', '60');
  shieldRing.classList.add('kytin-airgap-ring');
  svg.appendChild(shieldRing);

  const jawSpecs: ReadonlyArray<{
    readonly index: 1 | 2 | 3;
    readonly angleDeg: number;
    readonly label: string;
  }> = [
    { index: 1, angleDeg: 0, label: 'Jaw 1: Locked Rules' },
    { index: 2, angleDeg: 120, label: 'Jaw 2: Code Health' },
    { index: 3, angleDeg: 240, label: 'Jaw 3: Disk Gate' },
  ];

  const jawGroups: DomElementLike[] = [];
  for (const spec of jawSpecs) {
    const rotGroup = doc.createElementNS(SVG_NS, 'g');
    if (spec.angleDeg !== 0) {
      rotGroup.setAttribute('transform', `rotate(${spec.angleDeg} 64 64)`);
    }
    const radialGroup = doc.createElementNS(SVG_NS, 'g');
    radialGroup.classList.add('kytin-trilock-jaw', `kytin-jaw-${spec.index}`);
    radialGroup.setAttribute('data-jaw', String(spec.index));
    radialGroup.setAttribute('aria-label', spec.label);

    const pathEl = doc.createElementNS(SVG_NS, 'path');
    pathEl.setAttribute('fill', 'currentColor');
    pathEl.setAttribute('d', TRI_LOCK_JAW_PATH_D);
    radialGroup.appendChild(pathEl);
    rotGroup.appendChild(radialGroup);
    svg.appendChild(rotGroup);
    jawGroups.push(radialGroup);
  }

  topRow.appendChild(svg);

  const metaCol = doc.createElement('div');
  metaCol.classList.add('kytin-trilock-meta');

  const captionEl = doc.createElement('div');
  captionEl.classList.add('kytin-trilock-caption');
  metaCol.appendChild(captionEl);

  // Layer 2: 3-Node "Proof Before Disk" Rail (`Diff` -> `Verify` -> `Disk`) + `(i)` bubble
  const railRow = doc.createElement('div');
  railRow.classList.add('kytin-rail-row');

  const railTrack = doc.createElement('div');
  railTrack.classList.add('kytin-rail-track');

  const diffNode = doc.createElement('span');
  diffNode.classList.add('kytin-rail-node');
  diffNode.setAttribute('data-rail-step', 'diff');
  diffNode.textContent = 'Diff';

  const arrow1 = doc.createElement('span');
  arrow1.textContent = '→';

  const verifyNode = doc.createElement('span');
  verifyNode.classList.add('kytin-rail-node');
  verifyNode.setAttribute('data-rail-step', 'verify');
  verifyNode.textContent = 'Verify';

  const arrow2 = doc.createElement('span');
  arrow2.textContent = '→';

  const diskNode = doc.createElement('span');
  diskNode.classList.add('kytin-rail-node');
  diskNode.setAttribute('data-rail-step', 'disk');
  diskNode.textContent = 'Disk';

  railTrack.appendChild(diffNode);
  railTrack.appendChild(arrow1);
  railTrack.appendChild(verifyNode);
  railTrack.appendChild(arrow2);
  railTrack.appendChild(diskNode);
  railRow.appendChild(railTrack);

  railRow.appendChild(
    createInfoBubble(doc, {
      label: 'Proof Before Disk',
      plainText:
        'Every AI edit moves through Diff, Verify (project rules & editor health), and Disk (atomic checkpoint & signed receipt).',
      technicalNote: KYTIN_PLAIN_GLOSSARY.edit_approval.technicalNote,
    }),
  );

  metaCol.appendChild(railRow);
  topRow.appendChild(metaCol);
  stageEl.appendChild(topRow);

  // Layer 3: GitLens-Style Mini Receipt Chain (`#12 — #13 — #14`)
  const chainBar = doc.createElement('div');
  chainBar.classList.add('kytin-mini-chain');

  const chainLabel = doc.createElement('span');
  chainLabel.classList.add('kytin-muted');
  chainLabel.textContent = 'Receipts';
  chainBar.appendChild(chainLabel);

  const chainNodesWrap = doc.createElement('div');
  chainNodesWrap.classList.add('kytin-chain-nodes');
  chainBar.appendChild(chainNodesWrap);

  stageEl.appendChild(chainBar);

  const applyModel = (model: TriLockStageViewModel): void => {
    stageEl.setAttribute('data-engine-state', model.state);
    stageEl.setAttribute(
      'data-air-gap-overlay',
      model.airGapOverlayActive || model.state === 'air_gap_locked' ? 'true' : 'false',
    );

    if (model.airGapOverlayActive || model.state === 'air_gap_locked') {
      shieldRing.removeAttribute('hidden');
      shieldRing.style['display'] = '';
    } else {
      shieldRing.setAttribute('hidden', 'true');
      shieldRing.style['display'] = 'none';
    }

    const offsets = computeRadialJawOffsets(model.state, model.failingJaw ?? 1);
    const jawOffsets = [offsets.jaw1OffsetPx, offsets.jaw2OffsetPx, offsets.jaw3OffsetPx];
    jawGroups.forEach((grp, i) => {
      const dy = jawOffsets[i] ?? 0;
      grp.setAttribute('transform', `translate(0 ${dy})`);
      grp.style['transform'] = `translateY(${dy}px)`;
      const isFailed = model.state === 'blocked' && (model.failingJaw ?? 1) === i + 1;
      grp.classList.toggle('kytin-jaw-failed', isFailed);
    });

    captionEl.textContent = describeTriLockStateCaption(model);
    diskNode.textContent = model.state === 'blocked' ? '🔒 Disk' : 'Disk';

    diffNode.classList.toggle('is-active', offsets.activeRailStep === 'diff');
    verifyNode.classList.toggle('is-active', offsets.activeRailStep === 'verify');
    diskNode.classList.toggle('is-active', offsets.activeRailStep === 'disk');

    const latestThree = model.recentReceipts.slice(-3);
    if (latestThree.length === 0) {
      const emptyEl = doc.createElement('span');
      emptyEl.classList.add('kytin-muted');
      emptyEl.textContent = 'GENESIS (no edits yet)';
      chainNodesWrap.replaceChildren(emptyEl);
    } else {
      const children: DomElementLike[] = [];
      latestThree.forEach((node, idx) => {
        if (idx > 0) {
          const sep = doc.createElement('span');
          sep.classList.add('kytin-muted');
          sep.textContent = '—';
          children.push(sep);
        }
        const btn = doc.createElement('button');
        btn.setAttribute('type', 'button');
        btn.classList.add('kytin-chain-btn');
        btn.setAttribute('data-receipt-id', node.receiptId);
        btn.setAttribute('title', `Inspect receipt ${node.receiptId}`);
        btn.textContent = `#${node.ledgerSequence}`;
        btn.addEventListener('click', () => {
          callbacks.onSelectReceipt?.(node.receiptId);
        });
        children.push(btn);
      });
      chainNodesWrap.replaceChildren(...children);
    }
  };

  applyModel(initialModel);
  container.replaceChildren(stageEl);

  return {
    element: stageEl,
    update: applyModel,
  };
}
