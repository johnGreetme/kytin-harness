/**
 * Browser Webview Client Bootloader (`views/webviewClientBoot.ts`).
 *
 * Bundled into `dist/webview-client.js` and loaded via `<script nonce="..." src="...">`
 * inside Onboarding, Sidebar, Settings, and Diff & Receipt Inspector Webviews.
 */

import type { DomDocumentLike, DomElementLike } from './domTypes.js';
import { mountOnboardingDom, type OnboardingViewModel } from './onboardingWebview.js';
import {
  mountReceiptInspectorDom,
  type ReceiptInspectorViewModel,
} from './receiptInspectorWebview.js';
import { mountSettingsDom, type SettingsViewModel } from './settingsWebview.js';
import { mountSidebarDom, type SidebarViewModel } from './sidebarWebview.js';

interface VsCodeWebviewApi {
  postMessage(message: unknown): void;
}

interface BrowserGlobalScope {
  readonly document?: DomDocumentLike & {
    getElementById(id: string): DomElementLike | null;
  };
  readonly acquireVsCodeApi?: () => VsCodeWebviewApi;
  readonly addEventListener?: (
    type: 'message',
    handler: (ev: { readonly data?: { readonly type?: string; readonly model?: unknown } }) => void,
  ) => void;
  readonly __KYTIN_VIEW_KIND__?: 'onboarding' | 'sidebar' | 'settings' | 'inspector';
  readonly __KYTIN_INITIAL_STATE__?: unknown;
}

const g = globalThis as unknown as BrowserGlobalScope;

if (g.document && typeof g.document.getElementById === 'function') {
  const root = g.document.getElementById('kytin-root');
  const vscodeApi: VsCodeWebviewApi =
    typeof g.acquireVsCodeApi === 'function'
      ? g.acquireVsCodeApi()
      : { postMessage: () => {} };

  if (root && g.__KYTIN_VIEW_KIND__ && g.__KYTIN_INITIAL_STATE__) {
    let updateFn: ((next: unknown) => void) | null = null;

    if (g.__KYTIN_VIEW_KIND__ === 'onboarding') {
      const mounted = mountOnboardingDom(
        g.document,
        root,
        g.__KYTIN_INITIAL_STATE__ as OnboardingViewModel,
        (action) => vscodeApi.postMessage(action),
      );
      updateFn = (next) => mounted.update(next as OnboardingViewModel);
    } else if (g.__KYTIN_VIEW_KIND__ === 'sidebar') {
      const mounted = mountSidebarDom(
        g.document,
        root,
        g.__KYTIN_INITIAL_STATE__ as SidebarViewModel,
        (action) => vscodeApi.postMessage(action),
      );
      updateFn = (next) => mounted.update(next as SidebarViewModel);
    } else if (g.__KYTIN_VIEW_KIND__ === 'settings') {
      const mounted = mountSettingsDom(
        g.document,
        root,
        g.__KYTIN_INITIAL_STATE__ as SettingsViewModel,
        (action) => vscodeApi.postMessage(action),
      );
      updateFn = (next) => mounted.update(next as SettingsViewModel);
    } else if (g.__KYTIN_VIEW_KIND__ === 'inspector') {
      const mounted = mountReceiptInspectorDom(
        g.document,
        root,
        g.__KYTIN_INITIAL_STATE__ as ReceiptInspectorViewModel,
        (action) => vscodeApi.postMessage(action),
      );
      updateFn = (next) => mounted.update(next as ReceiptInspectorViewModel);
    }

    g.addEventListener?.('message', (ev) => {
      if (ev.data?.type === 'updateModel' && ev.data.model && updateFn) {
        updateFn(ev.data.model);
      }
    });
  }
}
