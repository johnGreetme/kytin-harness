/**
 * Auto-Launching 4-Step First-Install Onboarding Wizard (`views/onboardingWebview.ts`).
 *
 * Rules:
 *   1. Auto-launch ONLY when BOTH `globalState.get('kytin.onboardingCompleted')` AND
 *      `routingStore.onboardingCompleted` are `false`. Once completed or skipped, never interrupt
 *      startup again (reopenable anytime via `Kytin: Run Onboarding Wizard` or `Kytin Settings`).
 *   2. Single source of truth: reads from and writes directly to `KytinRoutingConfigStore` +
 *      `KytinSecretVault` so onboarding and `Kytin Settings` never drift.
 *   3. 4 clean steps, each option paired with `createInfoBubble` `(i)` + `Back` / `Next` / `Skip Setup`.
 */

import {
  KYTIN_PLAIN_GLOSSARY,
  type BdiAutonomyMode,
  type SidecarResolutionReport,
  type TerminalApprovalPolicy,
} from '@kytin/core';
import {
  buildCspWebviewHtmlShell,
  createInfoBubble,
  createTriLockIconSvg,
  generateCspNonce,
  SHARED_VSCODE_THEME_CSS,
  type DomDocumentLike,
  type DomElementLike,
} from './domTypes.js';

export const ONBOARDING_GLOBAL_STATE_KEY = 'kytin.onboardingCompleted';
export const ONBOARDING_HERO_SLOGAN = 'Proof before disk.';
export const ONBOARDING_HERO_SUBHEADING =
  'Deterministic verification for AI coding agents—in any editor.';

export function shouldAutoLaunchOnboarding(
  globalStateCompleted: boolean | undefined,
  routingStoreCompleted: boolean,
): boolean {
  return !globalStateCompleted && !routingStoreCompleted;
}

export type OnboardingStepNumber = 1 | 2 | 3 | 4;

export interface OnboardingViewModel {
  readonly step: OnboardingStepNumber;
  readonly editApprovalMode: BdiAutonomyMode;
  readonly terminalApprovalPolicy: TerminalApprovalPolicy;
  readonly strictAirGapMode: boolean;
  readonly useEditorMcpGate: boolean;
  readonly localLlamaUrl: string;
  readonly configuredByokProviders: Readonly<Record<'gemini' | 'claude' | 'grok', boolean>>;
  readonly sidecarReport: SidecarResolutionReport;
  readonly quickCheckPassed: boolean | null;
  readonly quickCheckSummary: string | null;
  readonly starterRulesCreated: boolean;
  readonly demoPassed: boolean | null;
  readonly demoSummary: string | null;
  readonly recommendToTeammates: boolean;
}

export type OnboardingWebviewAction =
  | { readonly type: 'setStep'; readonly step: OnboardingStepNumber }
  | { readonly type: 'updateStep1'; readonly editApprovalMode: BdiAutonomyMode; readonly terminalApprovalPolicy: TerminalApprovalPolicy; readonly strictAirGapMode: boolean }
  | { readonly type: 'configureMcpGate'; readonly localLlamaUrl: string }
  | { readonly type: 'saveByokKey'; readonly provider: 'gemini' | 'claude' | 'grok'; readonly apiKey: string }
  | { readonly type: 'installEngine' }
  | { readonly type: 'locateEngineBinary' }
  | { readonly type: 'runQuickCheck' }
  | { readonly type: 'createStarterRules' }
  | { readonly type: 'inferRulesFromDocs' }
  | { readonly type: 'runSampleViolationDemo' }
  | { readonly type: 'completeOnboarding'; readonly recommendToTeammates: boolean }
  | { readonly type: 'skipOnboarding' };

export const ONBOARDING_CSS = `
.kytin-onboard-shell {
  max-width: 680px;
  margin: 12px auto;
}
.kytin-onboard-header {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}
.kytin-onboard-slogan {
  font-size: 18px;
  font-weight: 700;
  margin: 0;
}
.kytin-onboard-sub {
  margin: 2px 0 0 0;
  color: var(--vscode-descriptionForeground);
  font-size: 12.5px;
}
.kytin-step-dots {
  display: flex;
  gap: 8px;
  margin-bottom: 14px;
}
.kytin-step-dot {
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 11px;
  background: var(--vscode-input-background);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.25));
}
.kytin-step-dot.is-current {
  background: var(--vscode-button-background);
  color: var(--vscode-button-foreground, var(--vscode-foreground));
}
.kytin-field-group {
  margin-bottom: 12px;
}
.kytin-field-label {
  display: flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
  margin-bottom: 6px;
}
.kytin-nav-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 16px;
}
.kytin-nav-right {
  display: flex;
  gap: 8px;
}
`;

export function mountOnboardingDom(
  doc: DomDocumentLike,
  container: DomElementLike,
  initialModel: OnboardingViewModel,
  sendAction: (action: OnboardingWebviewAction) => void,
): {
  readonly element: DomElementLike;
  update(nextModel: OnboardingViewModel): void;
} {
  const shell = doc.createElement('div');
  shell.classList.add('kytin-onboard-shell');

  const render = (model: OnboardingViewModel): void => {
    const nodes: DomElementLike[] = [];

    // Header with Tri-Lock SVG + Locked Hero Slogan & Subheading
    const header = doc.createElement('header');
    header.classList.add('kytin-onboard-header');
    header.appendChild(createTriLockIconSvg(doc, 36));

    const headerText = doc.createElement('div');
    const h1 = doc.createElement('h1');
    h1.classList.add('kytin-onboard-slogan');
    h1.textContent = `Welcome to Kytin — ${ONBOARDING_HERO_SLOGAN}`;
    const sub = doc.createElement('p');
    sub.classList.add('kytin-onboard-sub');
    sub.textContent = ONBOARDING_HERO_SUBHEADING;
    headerText.appendChild(h1);
    headerText.appendChild(sub);
    header.appendChild(headerText);
    nodes.push(header);

    // Step indicator pills
    const stepBar = doc.createElement('div');
    stepBar.classList.add('kytin-step-dots');
    for (const s of [1, 2, 3, 4] as const) {
      const dot = doc.createElement('span');
      dot.classList.add('kytin-step-dot');
      if (s === model.step) {
        dot.classList.add('is-current');
      }
      dot.textContent = `Step ${s} of 4`;
      stepBar.appendChild(dot);
    }
    nodes.push(stepBar);

    const card = doc.createElement('section');
    card.classList.add('kytin-card');

    if (model.step === 1) {
      let approvalMode = model.editApprovalMode;
      let termPolicy = model.terminalApprovalPolicy;
      let airGap = model.strictAirGapMode;

      const title = doc.createElement('h2');
      title.textContent = 'Step 1 — Safety & Approval Style';
      card.appendChild(title);

      // Edit approval select
      const g1 = doc.createElement('div');
      g1.classList.add('kytin-field-group');
      const l1 = doc.createElement('div');
      l1.classList.add('kytin-field-label');
      const l1Text = doc.createElement('span');
      l1Text.textContent = 'Edit Approval Style';
      l1.appendChild(l1Text);
      l1.appendChild(createInfoBubble(doc, KYTIN_PLAIN_GLOSSARY.edit_approval));
      g1.appendChild(l1);

      const editSelect = doc.createElement('select');
      editSelect.classList.add('kytin-select');
      editSelect.setAttribute('data-field', 'editApprovalMode');
      for (const optSpec of [
        { val: 'manual', text: 'Review Every Edit (Recommended)' },
        { val: 'auto_certified', text: 'Auto-Apply Verified Edits' },
      ]) {
        const opt = doc.createElement('option');
        opt.value = optSpec.val;
        opt.textContent = optSpec.text;
        editSelect.appendChild(opt);
      }
      editSelect.value = approvalMode;
      editSelect.addEventListener('change', () => {
        approvalMode = editSelect.value === 'auto_certified' ? 'auto_certified' : 'manual';
        sendAction({
          type: 'updateStep1',
          editApprovalMode: approvalMode,
          terminalApprovalPolicy: termPolicy,
          strictAirGapMode: airGap,
        });
      });
      g1.appendChild(editSelect);
      card.appendChild(g1);

      // Terminal policy select
      const g2 = doc.createElement('div');
      g2.classList.add('kytin-field-group');
      const l2 = doc.createElement('div');
      l2.classList.add('kytin-field-label');
      const l2Text = doc.createElement('span');
      l2Text.textContent = 'Safe Terminal Policy';
      l2.appendChild(l2Text);
      l2.appendChild(
        createInfoBubble(doc, {
          label: 'Safe Terminal Policy',
          plainText:
            'Safe read-only checks run automatically while workspace-changing commands ask for your sign-off.',
          technicalNote: '3-tier ShellGuard (Tier-1 autonomous, Tier-2 approval, hard-forbidden blocked).',
        }),
      );
      g2.appendChild(l2);

      const termSelect = doc.createElement('select');
      termSelect.classList.add('kytin-select');
      termSelect.setAttribute('data-field', 'terminalApprovalPolicy');
      for (const optSpec of [
        { val: 'tier1_auto_tier2_ask', text: 'Auto-run safe checks, ask before changes' },
        { val: 'always_ask', text: 'Always ask' },
      ]) {
        const opt = doc.createElement('option');
        opt.value = optSpec.val;
        opt.textContent = optSpec.text;
        termSelect.appendChild(opt);
      }
      termSelect.value = termPolicy;
      termSelect.addEventListener('change', () => {
        termPolicy = termSelect.value === 'always_ask' ? 'always_ask' : 'tier1_auto_tier2_ask';
        sendAction({
          type: 'updateStep1',
          editApprovalMode: approvalMode,
          terminalApprovalPolicy: termPolicy,
          strictAirGapMode: airGap,
        });
      });
      g2.appendChild(termSelect);
      card.appendChild(g2);
    } else if (model.step === 2) {
      const title = doc.createElement('h2');
      title.textContent = 'Step 2 — Connect Your Editor & AI';
      card.appendChild(title);

      const mcpGroup = doc.createElement('div');
      mcpGroup.classList.add('kytin-field-group');
      const mcpLabel = doc.createElement('div');
      mcpLabel.classList.add('kytin-field-label');
      const mcpSpan = doc.createElement('span');
      mcpSpan.textContent = 'Use My Existing Editor AI (MCP Gate — Recommended)';
      mcpLabel.appendChild(mcpSpan);
      mcpLabel.appendChild(
        createInfoBubble(doc, {
          label: 'Editor MCP Gate',
          plainText:
            'Connects Kytin directly to VS Code Copilot, Cursor, or Windsurf via Model Context Protocol so your existing AI verifies edits before disk.',
        }),
      );
      mcpGroup.appendChild(mcpLabel);

      const urlInput = doc.createElement('input');
      urlInput.classList.add('kytin-input');
      urlInput.type = 'text';
      urlInput.value = model.localLlamaUrl;
      urlInput.placeholder = 'http://127.0.0.1:8080';
      urlInput.setAttribute('data-field', 'localLlamaUrl');
      mcpGroup.appendChild(urlInput);

      const connectBtn = doc.createElement('button');
      connectBtn.setAttribute('type', 'button');
      connectBtn.classList.add('kytin-btn');
      connectBtn.textContent = 'Connect Editor MCP Gate';
      connectBtn.addEventListener('click', () => {
        sendAction({ type: 'configureMcpGate', localLlamaUrl: urlInput.value ?? 'http://127.0.0.1:8080' });
      });
      mcpGroup.appendChild(connectBtn);
      card.appendChild(mcpGroup);

      // BYOK encrypted key entry
      const byokGroup = doc.createElement('div');
      byokGroup.classList.add('kytin-field-group');
      const byokLabel = doc.createElement('div');
      byokLabel.classList.add('kytin-field-label');
      const byokText = doc.createElement('span');
      byokText.textContent = 'Optional Encrypted BYOK API Key (Gemini / Claude / Grok)';
      byokLabel.appendChild(byokText);
      byokLabel.appendChild(createInfoBubble(doc, KYTIN_PLAIN_GLOSSARY.byok_models));
      byokGroup.appendChild(byokLabel);

      const provSelect = doc.createElement('select');
      provSelect.classList.add('kytin-select');
      provSelect.setAttribute('data-field', 'byokProvider');
      for (const p of ['gemini', 'claude', 'grok'] as const) {
        const o = doc.createElement('option');
        o.value = p;
        o.textContent = `${p.toUpperCase()} (${model.configuredByokProviders[p] ? 'Configured' : 'Not Set'})`;
        provSelect.appendChild(o);
      }
      provSelect.value = 'gemini';
      byokGroup.appendChild(provSelect);

      const keyInput = doc.createElement('input');
      keyInput.classList.add('kytin-input');
      keyInput.type = 'password';
      keyInput.placeholder = 'Enter official developer API key (encrypted at rest)';
      keyInput.setAttribute('data-field', 'byokApiKey');
      byokGroup.appendChild(keyInput);

      const saveKeyBtn = doc.createElement('button');
      saveKeyBtn.setAttribute('type', 'button');
      saveKeyBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      saveKeyBtn.setAttribute('data-action', 'saveByokKey');
      saveKeyBtn.textContent = 'Save Encrypted Key';
      saveKeyBtn.addEventListener('click', () => {
        const val = (keyInput.value ?? '').trim();
        if (val) {
          const p = (provSelect.value as 'gemini' | 'claude' | 'grok') || 'gemini';
          keyInput.value = '';
          sendAction({ type: 'saveByokKey', provider: p, apiKey: val });
        }
      });
      byokGroup.appendChild(saveKeyBtn);
      card.appendChild(byokGroup);
    } else if (model.step === 3) {
      const title = doc.createElement('h2');
      title.textContent = 'Step 3 — Verification Engine Check';
      card.appendChild(title);

      const infoRow = doc.createElement('div');
      infoRow.classList.add('kytin-field-label');
      const statusSpan = doc.createElement('span');
      statusSpan.textContent = model.sidecarReport.resolvedPath
        ? `✓ Found (${model.sidecarReport.source}): ${model.sidecarReport.resolvedPath}`
        : 'Verification Engine not yet installed';
      infoRow.appendChild(statusSpan);
      infoRow.appendChild(createInfoBubble(doc, KYTIN_PLAIN_GLOSSARY.verification_engine));
      card.appendChild(infoRow);

      const btnRow = doc.createElement('div');
      btnRow.classList.add('kytin-row');

      const installBtn = doc.createElement('button');
      installBtn.setAttribute('type', 'button');
      installBtn.classList.add('kytin-btn');
      installBtn.setAttribute('data-action', 'installEngine');
      installBtn.textContent = 'Install Verification Engine';
      installBtn.addEventListener('click', () => sendAction({ type: 'installEngine' }));

      const locateBtn = doc.createElement('button');
      locateBtn.setAttribute('type', 'button');
      locateBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      locateBtn.setAttribute('data-action', 'locateEngineBinary');
      locateBtn.textContent = 'Locate Binary...';
      locateBtn.addEventListener('click', () => sendAction({ type: 'locateEngineBinary' }));

      const checkBtn = doc.createElement('button');
      checkBtn.setAttribute('type', 'button');
      checkBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      checkBtn.setAttribute('data-action', 'runQuickCheck');
      checkBtn.textContent = 'Run Quick Check';
      checkBtn.addEventListener('click', () => sendAction({ type: 'runQuickCheck' }));

      btnRow.appendChild(installBtn);
      btnRow.appendChild(locateBtn);
      btnRow.appendChild(checkBtn);
      card.appendChild(btnRow);

      if (model.quickCheckSummary) {
        const resP = doc.createElement('p');
        resP.classList.add('kytin-muted');
        resP.textContent = `${model.quickCheckPassed ? '✓' : '!'} ${model.quickCheckSummary}`;
        card.appendChild(resP);
      }
    } else {
      const title = doc.createElement('h2');
      title.textContent = 'Step 4 — Lock Your First Project Rule (Optional)';
      card.appendChild(title);

      const descRow = doc.createElement('div');
      descRow.classList.add('kytin-field-label');
      const descText = doc.createElement('span');
      descText.textContent =
        'Store plain-English project rules and machine-checked patterns in .kytin/invariants.resin.';
      descRow.appendChild(descText);
      descRow.appendChild(createInfoBubble(doc, KYTIN_PLAIN_GLOSSARY.certified_u));
      card.appendChild(descRow);

      const actionRow = doc.createElement('div');
      actionRow.classList.add('kytin-row');

      const starterBtn = doc.createElement('button');
      starterBtn.setAttribute('type', 'button');
      starterBtn.classList.add('kytin-btn');
      starterBtn.setAttribute('data-action', 'createStarterRules');
      starterBtn.textContent = model.starterRulesCreated
        ? '✓ Starter Rules Created'
        : 'Create Starter Rules File';
      starterBtn.addEventListener('click', () => sendAction({ type: 'createStarterRules' }));

      const demoBtn = doc.createElement('button');
      demoBtn.setAttribute('type', 'button');
      demoBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      demoBtn.setAttribute('data-action', 'runSampleViolationDemo');
      demoBtn.textContent = 'Test Kytin on a Sample Rule Violation';
      demoBtn.addEventListener('click', () => sendAction({ type: 'runSampleViolationDemo' }));

      const inferBtn = doc.createElement('button');
      inferBtn.setAttribute('type', 'button');
      inferBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      inferBtn.setAttribute('data-action', 'inferRulesFromDocs');
      inferBtn.textContent = 'Infer from CLAUDE.md / .cursorrules';
      inferBtn.addEventListener('click', () => sendAction({ type: 'inferRulesFromDocs' }));

      actionRow.appendChild(starterBtn);
      actionRow.appendChild(inferBtn);
      actionRow.appendChild(demoBtn);
      card.appendChild(actionRow);

      if (model.demoSummary) {
        const demoP = doc.createElement('p');
        demoP.classList.add('kytin-muted');
        demoP.textContent = model.demoSummary;
        card.appendChild(demoP);
      }

      // Opt-in checkbox: Recommend Kytin Harness to teammates
      const recWrap = doc.createElement('div');
      recWrap.classList.add('kytin-field-group');
      const recLabel = doc.createElement('label');
      recLabel.classList.add('kytin-field-label');

      const recCheckbox = doc.createElement('input');
      recCheckbox.type = 'checkbox';
      recCheckbox.checked = model.recommendToTeammates;
      recCheckbox.setAttribute('data-field', 'recommendToTeammates');
      recLabel.appendChild(recCheckbox);

      const recSpan = doc.createElement('span');
      recSpan.textContent = 'Recommend Kytin Harness to teammates who open this repo';
      recLabel.appendChild(recSpan);
      recLabel.appendChild(
        createInfoBubble(doc, {
          label: 'Team Extension Recommendation',
          plainText:
            'Adds "kytin.kytin-harness" to .vscode/extensions.json without overwriting existing recommendations so teammates receive a 1-click install prompt.',
        }),
      );
      recWrap.appendChild(recLabel);
      card.appendChild(recWrap);

      // Finish button stored on Step 4 nav bar reads checkbox state
      card.dataset['recommendChecked'] = recCheckbox.checked ? 'true' : 'false';
      recCheckbox.addEventListener('change', () => {
        card.dataset['recommendChecked'] = recCheckbox.checked ? 'true' : 'false';
      });
    }

    nodes.push(card);

    // Navigation Footer (`Skip Setup` | `Back` / `Next` or `Finish Setup`)
    const nav = doc.createElement('footer');
    nav.classList.add('kytin-nav-bar');

    const skipBtn = doc.createElement('button');
    skipBtn.setAttribute('type', 'button');
    skipBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
    skipBtn.setAttribute('data-action', 'skipOnboarding');
    skipBtn.textContent = 'Skip Setup';
    skipBtn.addEventListener('click', () => sendAction({ type: 'skipOnboarding' }));
    nav.appendChild(skipBtn);

    const navRight = doc.createElement('div');
    navRight.classList.add('kytin-nav-right');

    if (model.step > 1) {
      const backBtn = doc.createElement('button');
      backBtn.setAttribute('type', 'button');
      backBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      backBtn.setAttribute('data-action', 'prevStep');
      backBtn.textContent = 'Back';
      backBtn.addEventListener('click', () =>
        sendAction({ type: 'setStep', step: (model.step - 1) as OnboardingStepNumber }),
      );
      navRight.appendChild(backBtn);
    }

    if (model.step < 4) {
      const nextBtn = doc.createElement('button');
      nextBtn.setAttribute('type', 'button');
      nextBtn.classList.add('kytin-btn');
      nextBtn.setAttribute('data-action', 'nextStep');
      nextBtn.textContent = 'Next';
      nextBtn.addEventListener('click', () =>
        sendAction({ type: 'setStep', step: (model.step + 1) as OnboardingStepNumber }),
      );
      navRight.appendChild(nextBtn);
    } else {
      const finishBtn = doc.createElement('button');
      finishBtn.setAttribute('type', 'button');
      finishBtn.classList.add('kytin-btn');
      finishBtn.setAttribute('data-action', 'completeOnboarding');
      finishBtn.textContent = 'Finish Setup';
      finishBtn.addEventListener('click', () =>
        sendAction({
          type: 'completeOnboarding',
          recommendToTeammates: card.dataset['recommendChecked'] === 'true',
        }),
      );
      navRight.appendChild(finishBtn);
    }

    nav.appendChild(navRight);
    nodes.push(nav);

    shell.replaceChildren(...nodes);
  };

  render(initialModel);
  container.replaceChildren(shell);

  return {
    element: shell,
    update: render,
  };
}

export function renderOnboardingWebviewHtml(options: {
  readonly cspSource: string;
  readonly clientScriptUri: string;
  readonly initialModel: OnboardingViewModel;
  readonly nonce?: string;
}): string {
  const nonce = options.nonce ?? generateCspNonce();
  const safeJson = JSON.stringify(options.initialModel).replace(/</g, '\\u003c');
  return buildCspWebviewHtmlShell({
    nonce,
    cspSource: options.cspSource,
    title: 'Welcome to Kytin',
    stylesText: `${SHARED_VSCODE_THEME_CSS}\n${ONBOARDING_CSS}`,
    bootScriptText: `window.__KYTIN_VIEW_KIND__="onboarding";window.__KYTIN_INITIAL_STATE__=${safeJson};`,
  }).replace(
    '</body>',
    `  <script nonce="${nonce}" src="${options.clientScriptUri}"></script>\n</body>`,
  );
}
