/**
 * Quiet Minimalist Status Bar Pill (`statusBar.ts`).
 *
 * Renders a single calm pill (`Kytin • Ready`, `Kytin • Air-Gap`, or `Kytin • 0% VRAM`)
 * with a plain-English hover tooltip (active locked rules count, audit ledger status,
 * GPU sleep state). Clicking opens `Kytin Settings` (`kytin.openSettings`).
 */

export interface StatusBarStateInput {
  readonly strictAirGapMode: boolean;
  readonly vramSleeping: boolean;
  readonly lockedRulesCount: number;
  readonly ledgerValid: boolean;
  readonly ledgerVerifiedCount: number;
}

export interface ComputedStatusBarPresentation {
  readonly text: string;
  readonly tooltip: string;
  readonly command: 'kytin.openSettings';
}

export function formatKytinStatusBar(input: StatusBarStateInput): ComputedStatusBarPresentation {
  const pillLabel = input.strictAirGapMode
    ? 'Kytin • Air-Gap'
    : input.vramSleeping
      ? 'Kytin • 0% VRAM'
      : 'Kytin • Ready';

  const rulesLine = `Locked Rules: ${input.lockedRulesCount} active rule${input.lockedRulesCount === 1 ? '' : 's'}`;
  const ledgerLine = input.ledgerValid
    ? `Signed Audit Ledger: Valid (${input.ledgerVerifiedCount} verified receipt${input.ledgerVerifiedCount === 1 ? '' : 's'})`
    : 'Signed Audit Ledger: Attention needed (tamper or missing key detected)';
  const gpuLine = input.vramSleeping
    ? 'GPU Sleep: Resting at 0% local GPU VRAM'
    : 'GPU Sleep: Ready (auto-sleeps when idle)';
  const airGapLine = input.strictAirGapMode
    ? 'Air-Gap Lock: Enabled (local & allowlisted LAN only)'
    : 'Air-Gap Lock: Off';

  return {
    text: `$(shield) ${pillLabel}`,
    tooltip: [
      'Kytin Harness — Proof before disk.',
      rulesLine,
      ledgerLine,
      gpuLine,
      airGapLine,
      'Click to open Kytin Settings.',
    ].join('\n'),
    command: 'kytin.openSettings',
  };
}

export interface MinimalStatusBarItemLike {
  text: string;
  tooltip: string | object | undefined;
  command: string | object | undefined;
  show(): void;
  dispose(): void;
}

export class KytinStatusBarController {
  private readonly _item: MinimalStatusBarItemLike;

  public constructor(item: MinimalStatusBarItemLike) {
    this._item = item;
    this._item.command = 'kytin.openSettings';
    this._item.show();
  }

  public update(state: StatusBarStateInput): ComputedStatusBarPresentation {
    const formatted = formatKytinStatusBar(state);
    this._item.text = formatted.text;
    this._item.tooltip = formatted.tooltip;
    this._item.command = formatted.command;
    return formatted;
  }

  public dispose(): void {
    this._item.dispose();
  }
}
