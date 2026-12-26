/**
 * Unified `Kytin Settings` Tab (`views/settingsWebview.ts`).
 *
 * Full-width categorized Settings Webview (`Kytin: Open Settings`) with a plain-English
 * `(i)` info bubble next to EVERY setting across 4 categories:
 *   1. General & Display
 *   2. Safety & Verification
 *   3. Models & Local GPU
 *   4. Editor, CI & Engine Integration
 */

import {
  KYTIN_PLAIN_GLOSSARY,
  type BdiAutonomyMode,
  type CustomModelConfigEntry,
  type HardwareTelemetrySnapshot,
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

export interface SettingsViewModel {
  readonly showTechnicalTelemetry: boolean;
  readonly defaultAutonomyMode: BdiAutonomyMode;
  readonly terminalApprovalPolicy: TerminalApprovalPolicy;
  readonly preApplyDiagnosticGateEnabled: boolean;
  readonly strictAirGapMode: boolean;
  readonly airGapAllowedLanCidrs: readonly string[];
  readonly autoGpuSleepEnabled: boolean;
  readonly splitRoutingEnabled: boolean;
  readonly customModels: readonly CustomModelConfigEntry[];
  readonly byokConfigured: Readonly<Record<'gemini' | 'claude' | 'grok', boolean>>;
  readonly hardwareVram: HardwareTelemetrySnapshot;
  readonly sidecarReport: SidecarResolutionReport;
  readonly ledgerSummary: string;
  readonly statusBanner?: string | null;
}

export type SettingsWebviewAction =
  | {
      readonly type: 'patchConfig';
      readonly patch: {
        readonly showTechnicalTelemetry?: boolean;
        readonly defaultAutonomyMode?: BdiAutonomyMode;
        readonly terminalApprovalPolicy?: TerminalApprovalPolicy;
        readonly preApplyDiagnosticGateEnabled?: boolean;
        readonly strictAirGapMode?: boolean;
        readonly airGapAllowedLanCidrs?: readonly string[];
        readonly autoGpuSleepEnabled?: boolean;
        readonly splitRoutingEnabled?: boolean;
      };
    }
  | { readonly type: 'rerunOnboarding' }
  | { readonly type: 'saveByokKey'; readonly provider: 'gemini' | 'claude' | 'grok'; readonly apiKey: string }
  | {
      readonly type: 'addCustomModel';
      readonly label: string;
      readonly provider: 'llama_server' | 'vllm';
      readonly modelId: string;
      readonly endpointUrl: string;
    }
  | { readonly type: 'configureWorkspaceMcp' }
  | { readonly type: 'enforceAgentHooks' }
  | { readonly type: 'inferRulesFromDocs' }
  | { readonly type: 'copyAcpSetup' }
  | { readonly type: 'exportGithubCiGate' }
  | { readonly type: 'recommendExtensionToTeam' }
  | { readonly type: 'locateEngineBinary' }
  | { readonly type: 'verifyAuditLedger' };

export const SETTINGS_CSS = `
.kytin-settings-shell {
  max-width: 780px;
  margin: 0 auto;
}
.kytin-settings-header {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 16px;
}
.kytin-cat-title {
  font-size: 14px;
  font-weight: 700;
  margin: 0 0 10px 0;
}
.kytin-setting-item {
  padding: 10px 0;
  border-top: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.2));
}
.kytin-setting-item:first-of-type {
  border-top: none;
}
.kytin-setting-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 4px;
}
.kytin-setting-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
}
.kytin-btn-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 8px;
}
`;

function createSettingHeader(
  doc: DomDocumentLike,
  title: string,
  info: { readonly label: string; readonly plainText: string; readonly technicalNote?: string },
  control?: DomElementLike,
): DomElementLike {
  const head = doc.createElement('div');
  head.classList.add('kytin-setting-head');

  const left = doc.createElement('div');
  left.classList.add('kytin-setting-title');
  const span = doc.createElement('span');
  span.textContent = title;
  left.appendChild(span);
  left.appendChild(createInfoBubble(doc, info));
  head.appendChild(left);

  if (control) {
    head.appendChild(control);
  }
  return head;
}

export function mountSettingsDom(
  doc: DomDocumentLike,
  container: DomElementLike,
  initialModel: SettingsViewModel,
  sendAction: (action: SettingsWebviewAction) => void,
): {
  readonly element: DomElementLike;
  update(nextModel: SettingsViewModel): void;
} {
  const shell = doc.createElement('div');
  shell.classList.add('kytin-settings-shell');

  const render = (model: SettingsViewModel): void => {
    const sections: DomElementLike[] = [];

    const header = doc.createElement('header');
    header.classList.add('kytin-settings-header');
    header.appendChild(createTriLockIconSvg(doc, 28));
    const h1 = doc.createElement('h1');
    h1.textContent = 'Kytin Settings';
    header.appendChild(h1);
    sections.push(header);

    if (model.statusBanner) {
      const banner = doc.createElement('div');
      banner.classList.add('kytin-card');
      banner.textContent = model.statusBanner;
      sections.push(banner);
    }

    // -----------------------------------------------------------------------
    // Category 1: General & Display
    // -----------------------------------------------------------------------
    const cat1 = doc.createElement('section');
    cat1.classList.add('kytin-card');
    const c1Title = doc.createElement('h2');
    c1Title.classList.add('kytin-cat-title');
    c1Title.textContent = '1. General & Display';
    cat1.appendChild(c1Title);

    const sTech = doc.createElement('div');
    sTech.classList.add('kytin-setting-item');
    const techChk = doc.createElement('input');
    techChk.type = 'checkbox';
    techChk.checked = model.showTechnicalTelemetry;
    techChk.setAttribute('data-setting', 'showTechnicalTelemetry');
    techChk.addEventListener('change', () =>
      sendAction({
        type: 'patchConfig',
        patch: { showTechnicalTelemetry: Boolean(techChk.checked) },
      }),
    );
    sTech.appendChild(
      createSettingHeader(
        doc,
        'Show Technical Telemetry (V(s) / D(c) / G(pi))',
        {
          label: 'Plain English vs Technical Telemetry',
          plainText:
            'Keep the interface in calm plain English by default, or show CBF safety-margin V(s), tension D(c), and deterministic policy controller G(pi) numbers alongside status labels.',
          technicalNote: `${KYTIN_PLAIN_GLOSSARY.viability.technicalNote} ${KYTIN_PLAIN_GLOSSARY.policy.technicalNote}`,
        },
        techChk,
      ),
    );
    cat1.appendChild(sTech);

    const sOnboard = doc.createElement('div');
    sOnboard.classList.add('kytin-setting-item');
    const rerunBtn = doc.createElement('button');
    rerunBtn.setAttribute('type', 'button');
    rerunBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
    rerunBtn.setAttribute('data-action', 'rerunOnboarding');
    rerunBtn.textContent = 'Re-run Onboarding Wizard';
    rerunBtn.addEventListener('click', () => sendAction({ type: 'rerunOnboarding' }));
    sOnboard.appendChild(
      createSettingHeader(
        doc,
        'Guided Setup Wizard',
        {
          label: 'Re-run Onboarding Wizard',
          plainText: 'Reopen the 4-step Welcome to Kytin setup guide anytime.',
        },
        rerunBtn,
      ),
    );
    cat1.appendChild(sOnboard);
    sections.push(cat1);

    // -----------------------------------------------------------------------
    // Category 2: Safety & Verification
    // -----------------------------------------------------------------------
    const cat2 = doc.createElement('section');
    cat2.classList.add('kytin-card');
    const c2Title = doc.createElement('h2');
    c2Title.classList.add('kytin-cat-title');
    c2Title.textContent = '2. Safety & Verification';
    cat2.appendChild(c2Title);

    // Edit Approval Style
    const sEdit = doc.createElement('div');
    sEdit.classList.add('kytin-setting-item');
    const editSel = doc.createElement('select');
    editSel.classList.add('kytin-select');
    editSel.setAttribute('data-setting', 'defaultAutonomyMode');
    for (const o of [
      { v: 'manual', t: 'Review Every Edit' },
      { v: 'auto_certified', t: 'Auto-Apply Verified Edits' },
    ]) {
      const opt = doc.createElement('option');
      opt.value = o.v;
      opt.textContent = o.t;
      editSel.appendChild(opt);
    }
    editSel.value = model.defaultAutonomyMode;
    editSel.addEventListener('change', () =>
      sendAction({
        type: 'patchConfig',
        patch: {
          defaultAutonomyMode: editSel.value === 'auto_certified' ? 'auto_certified' : 'manual',
        },
      }),
    );
    sEdit.appendChild(createSettingHeader(doc, 'Edit Approval Style', KYTIN_PLAIN_GLOSSARY.edit_approval));
    sEdit.appendChild(editSel);
    cat2.appendChild(sEdit);

    // Terminal Permissions
    const sTerm = doc.createElement('div');
    sTerm.classList.add('kytin-setting-item');
    const termSel = doc.createElement('select');
    termSel.classList.add('kytin-select');
    termSel.setAttribute('data-setting', 'terminalApprovalPolicy');
    for (const o of [
      { v: 'tier1_auto_tier2_ask', t: 'Auto-run safe checks, ask before changes' },
      { v: 'always_ask', t: 'Always ask' },
    ]) {
      const opt = doc.createElement('option');
      opt.value = o.v;
      opt.textContent = o.t;
      termSel.appendChild(opt);
    }
    termSel.value = model.terminalApprovalPolicy;
    termSel.addEventListener('change', () =>
      sendAction({
        type: 'patchConfig',
        patch: {
          terminalApprovalPolicy:
            termSel.value === 'always_ask' ? 'always_ask' : 'tier1_auto_tier2_ask',
        },
      }),
    );
    sTerm.appendChild(
      createSettingHeader(doc, 'Terminal Permissions', {
        label: 'Terminal Permissions',
        plainText: 'Controls when terminal commands pause for your confirmation.',
      }),
    );
    sTerm.appendChild(termSel);
    cat2.appendChild(sTerm);

    // Block Edits That Introduce Code Errors
    const sLsp = doc.createElement('div');
    sLsp.classList.add('kytin-setting-item');
    const lspChk = doc.createElement('input');
    lspChk.type = 'checkbox';
    lspChk.checked = model.preApplyDiagnosticGateEnabled;
    lspChk.setAttribute('data-setting', 'preApplyDiagnosticGateEnabled');
    lspChk.addEventListener('change', () =>
      sendAction({
        type: 'patchConfig',
        patch: { preApplyDiagnosticGateEnabled: Boolean(lspChk.checked) },
      }),
    );
    sLsp.appendChild(
      createSettingHeader(
        doc,
        'Block Edits That Introduce Code Errors',
        {
          label: 'Live Editor Error Lock',
          plainText:
            'Checks live VS Code language-server diagnostics and blocks edits that introduce new code errors before disk.',
        },
        lspChk,
      ),
    );
    cat2.appendChild(sLsp);

    // Strict Air-Gap Lock + LAN allowlist
    const sAir = doc.createElement('div');
    sAir.classList.add('kytin-setting-item');
    const airChk = doc.createElement('input');
    airChk.type = 'checkbox';
    airChk.checked = model.strictAirGapMode;
    airChk.setAttribute('data-setting', 'strictAirGapMode');
    sAir.appendChild(
      createSettingHeader(
        doc,
        'Strict Zero-Egress Air-Gap Lock',
        KYTIN_PLAIN_GLOSSARY.air_gap_lock,
        airChk,
      ),
    );

    const lanInput = doc.createElement('input');
    lanInput.classList.add('kytin-input');
    lanInput.type = 'text';
    lanInput.placeholder = 'Optional private LAN CIDRs (e.g. 192.168.1.0/24, 100.64.0.0/10)';
    lanInput.value = model.airGapAllowedLanCidrs.join(', ');
    lanInput.setAttribute('data-setting', 'airGapAllowedLanCidrs');

    const emitAirGapPatch = (): void => {
      const cidrs = (lanInput.value ?? '')
        .split(',')
        .map((c) => c.trim())
        .filter(Boolean);
      sendAction({
        type: 'patchConfig',
        patch: {
          strictAirGapMode: Boolean(airChk.checked),
          airGapAllowedLanCidrs: cidrs,
        },
      });
    };
    airChk.addEventListener('change', emitAirGapPatch);
    lanInput.addEventListener('change', emitAirGapPatch);
    sAir.appendChild(lanInput);
    cat2.appendChild(sAir);
    sections.push(cat2);

    // -----------------------------------------------------------------------
    // Category 3: Models & Local GPU
    // -----------------------------------------------------------------------
    const cat3 = doc.createElement('section');
    cat3.classList.add('kytin-card');
    const c3Title = doc.createElement('h2');
    c3Title.classList.add('kytin-cat-title');
    c3Title.textContent = '3. Models & Local GPU';
    cat3.appendChild(c3Title);

    for (const provider of ['gemini', 'claude', 'grok'] as const) {
      const item = doc.createElement('div');
      item.classList.add('kytin-setting-item');
      const pill = doc.createElement('span');
      pill.classList.add('kytin-pill');
      pill.setAttribute('data-byok-pill', provider);
      pill.textContent = model.byokConfigured[provider] ? 'Configured' : 'Not Set';

      item.appendChild(
        createSettingHeader(
          doc,
          `${provider.toUpperCase()} API Key`,
          KYTIN_PLAIN_GLOSSARY.byok_models,
          pill,
        ),
      );

      const row = doc.createElement('div');
      row.classList.add('kytin-row');
      const inp = doc.createElement('input');
      inp.classList.add('kytin-input');
      inp.type = 'password';
      inp.placeholder = 'Encrypted at rest — never echoed back';
      const saveBtn = doc.createElement('button');
      saveBtn.setAttribute('type', 'button');
      saveBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
      saveBtn.textContent = 'Save';
      saveBtn.addEventListener('click', () => {
        const val = (inp.value ?? '').trim();
        if (val) {
          inp.value = '';
          sendAction({ type: 'saveByokKey', provider, apiKey: val });
        }
      });
      row.appendChild(inp);
      row.appendChild(saveBtn);
      item.appendChild(row);
      cat3.appendChild(item);
    }

    // Add Custom / Local Model form
    const sCustom = doc.createElement('div');
    sCustom.classList.add('kytin-setting-item');
    sCustom.appendChild(
      createSettingHeader(doc, '+ Add Custom / Local Model', {
        label: 'Local & LAN AI Models',
        plainText: 'Connect a local or private LAN llama-server or vLLM endpoint with $0 API cost.',
      }),
    );
    const cmId = doc.createElement('input');
    cmId.classList.add('kytin-input');
    cmId.type = 'text';
    cmId.placeholder = 'Model ID (e.g. qwen2.5-coder-14b)';
    const cmUrl = doc.createElement('input');
    cmUrl.classList.add('kytin-input');
    cmUrl.type = 'text';
    cmUrl.value = 'http://127.0.0.1:8080';
    const addCmBtn = doc.createElement('button');
    addCmBtn.setAttribute('type', 'button');
    addCmBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
    addCmBtn.textContent = 'Add Local Model';
    addCmBtn.addEventListener('click', () => {
      const idVal = (cmId.value ?? '').trim();
      if (idVal) {
        sendAction({
          type: 'addCustomModel',
          label: `Local (${idVal})`,
          provider: 'llama_server',
          modelId: idVal,
          endpointUrl: (cmUrl.value ?? 'http://127.0.0.1:8080').trim(),
        });
      }
    });
    sCustom.appendChild(cmId);
    sCustom.appendChild(cmUrl);
    sCustom.appendChild(addCmBtn);
    cat3.appendChild(sCustom);

    // Split Fast / Deep Routing toggle
    const sSplit = doc.createElement('div');
    sSplit.classList.add('kytin-setting-item');
    const splitChk = doc.createElement('input');
    splitChk.type = 'checkbox';
    splitChk.checked = model.splitRoutingEnabled;
    splitChk.setAttribute('data-setting', 'splitRoutingEnabled');
    splitChk.addEventListener('change', () =>
      sendAction({
        type: 'patchConfig',
        patch: { splitRoutingEnabled: Boolean(splitChk.checked) },
      }),
    );
    sSplit.appendChild(
      createSettingHeader(
        doc,
        'Split Fast / Deep Routing',
        {
          label: 'Split Fast / Deep Routing',
          plainText:
            'Uses a fast lightweight model when reading files and a deep reasoning model when drafting verified edits.',
          technicalNote: KYTIN_PLAIN_GLOSSARY.policy.technicalNote,
        },
        splitChk,
      ),
    );
    cat3.appendChild(sSplit);

    // Automatic 0% VRAM GPU Sleep toggle + live GPU headroom display
    const sVram = doc.createElement('div');
    sVram.classList.add('kytin-setting-item');
    const vramChk = doc.createElement('input');
    vramChk.type = 'checkbox';
    vramChk.checked = model.autoGpuSleepEnabled;
    vramChk.setAttribute('data-setting', 'autoGpuSleepEnabled');
    vramChk.addEventListener('change', () =>
      sendAction({
        type: 'patchConfig',
        patch: { autoGpuSleepEnabled: Boolean(vramChk.checked) },
      }),
    );
    sVram.appendChild(
      createSettingHeader(
        doc,
        'Automatic 0% VRAM GPU Sleep',
        KYTIN_PLAIN_GLOSSARY.gpu_sleep,
        vramChk,
      ),
    );
    const vramText = doc.createElement('p');
    vramText.classList.add('kytin-muted');
    vramText.textContent = model.hardwareVram.available
      ? `Live GPU Headroom: ${Math.round(model.hardwareVram.vramHeadroomMargin * 100)}% free (${model.hardwareVram.deviceName ?? model.hardwareVram.backend})`
      : 'Live GPU Headroom: CPU / Unified fallback (100% headroom)';
    sVram.appendChild(vramText);
    cat3.appendChild(sVram);
    sections.push(cat3);

    // -----------------------------------------------------------------------
    // Category 4: Editor, CI & Engine Integration
    // -----------------------------------------------------------------------
    const cat4 = doc.createElement('section');
    cat4.classList.add('kytin-card');
    const c4Title = doc.createElement('h2');
    c4Title.classList.add('kytin-cat-title');
    c4Title.textContent = '4. Editor, CI & Engine Integration';
    cat4.appendChild(c4Title);

    const sIntegrations = doc.createElement('div');
    sIntegrations.classList.add('kytin-setting-item');
    sIntegrations.appendChild(
      createSettingHeader(doc, 'Workspace MCP, ACP & CI Workflows', {
        label: 'Universal Editor & CI Integration',
        plainText:
          'Generate .mcp.json (top-level "mcpServers"), copy Zed/JetBrains/Cursor ACP config, export GitHub Actions ci-gate, or recommend Kytin Harness to teammates.',
      }),
    );

    const grid = doc.createElement('div');
    grid.classList.add('kytin-btn-grid');
    for (const btnSpec of [
      { label: 'Enforce Pre-Write Agent Hooks (Local)', act: { type: 'enforceAgentHooks' as const } },
      { label: 'Infer Rules from CLAUDE.md / .cursorrules', act: { type: 'inferRulesFromDocs' as const } },
      { label: 'Configure MCP in Workspace (.mcp.json)', act: { type: 'configureWorkspaceMcp' as const } },
      { label: 'Copy ACP Setup (Zed / JetBrains / Cursor)', act: { type: 'copyAcpSetup' as const } },
      { label: 'Export GitHub Actions ci-gate Workflow', act: { type: 'exportGithubCiGate' as const } },
      { label: 'Recommend Extension to Team (.vscode/extensions.json)', act: { type: 'recommendExtensionToTeam' as const } },
    ]) {
      const b = doc.createElement('button');
      b.setAttribute('type', 'button');
      b.classList.add('kytin-btn', 'kytin-btn-secondary');
      b.setAttribute('data-action', btnSpec.act.type);
      b.textContent = btnSpec.label;
      b.addEventListener('click', () => sendAction(btnSpec.act));
      grid.appendChild(b);
    }
    sIntegrations.appendChild(grid);
    cat4.appendChild(sIntegrations);

    // Engine Diagnostics + Locate Binary
    const sEngine = doc.createElement('div');
    sEngine.classList.add('kytin-setting-item');
    const locBtn = doc.createElement('button');
    locBtn.setAttribute('type', 'button');
    locBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
    locBtn.setAttribute('data-action', 'locateEngineBinary');
    locBtn.textContent = 'Locate Binary...';
    locBtn.addEventListener('click', () => sendAction({ type: 'locateEngineBinary' }));
    sEngine.appendChild(
      createSettingHeader(
        doc,
        'Verification Engine Diagnostics (6-Tier Discovery)',
        KYTIN_PLAIN_GLOSSARY.verification_engine,
        locBtn,
      ),
    );
    const engP = doc.createElement('p');
    engP.classList.add('kytin-muted');
    engP.textContent = model.sidecarReport.resolvedPath
      ? `Resolved (${model.sidecarReport.source}): ${model.sidecarReport.resolvedPath}`
      : 'Binary not found across 6-tier discovery paths.';
    sEngine.appendChild(engP);
    cat4.appendChild(sEngine);

    // Verify Signed Audit Ledger
    const sLedger = doc.createElement('div');
    sLedger.classList.add('kytin-setting-item');
    const verBtn = doc.createElement('button');
    verBtn.setAttribute('type', 'button');
    verBtn.classList.add('kytin-btn', 'kytin-btn-secondary');
    verBtn.setAttribute('data-action', 'verifyAuditLedger');
    verBtn.textContent = 'Verify Signed Audit Ledger';
    verBtn.addEventListener('click', () => sendAction({ type: 'verifyAuditLedger' }));
    sLedger.appendChild(
      createSettingHeader(
        doc,
        'Signed Audit Ledger Verification',
        KYTIN_PLAIN_GLOSSARY.audit_ledger,
        verBtn,
      ),
    );
    const ledP = doc.createElement('p');
    ledP.classList.add('kytin-muted');
    ledP.textContent = model.ledgerSummary;
    sLedger.appendChild(ledP);
    cat4.appendChild(sLedger);

    sections.push(cat4);
    shell.replaceChildren(...sections);
  };

  render(initialModel);
  container.replaceChildren(shell);

  return {
    element: shell,
    update: render,
  };
}

export function renderSettingsWebviewHtml(options: {
  readonly cspSource: string;
  readonly clientScriptUri: string;
  readonly initialModel: SettingsViewModel;
  readonly nonce?: string;
}): string {
  const nonce = options.nonce ?? generateCspNonce();
  const safeJson = JSON.stringify(options.initialModel).replace(/</g, '\\u003c');
  return buildCspWebviewHtmlShell({
    nonce,
    cspSource: options.cspSource,
    title: 'Kytin Settings',
    stylesText: `${SHARED_VSCODE_THEME_CSS}\n${SETTINGS_CSS}`,
    bootScriptText: `window.__KYTIN_VIEW_KIND__="settings";window.__KYTIN_INITIAL_STATE__=${safeJson};`,
  }).replace(
    '</body>',
    `  <script nonce="${nonce}" src="${options.clientScriptUri}"></script>\n</body>`,
  );
}
