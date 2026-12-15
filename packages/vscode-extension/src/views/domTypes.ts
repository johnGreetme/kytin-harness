/**
 * Strict-CSP Webview DOM Primitives, Reusable `(i)` Info Bubbles, Pure SVG Tri-Lock Mark,
 * and Lightweight Headless `VirtualDomDocument` (`views/domTypes.ts`).
 *
 * Security Invariants:
 *   - All DOM nodes are constructed strictly via `createElement` / `createElementNS` + `textContent`.
 *   - Zero dynamic HTML string injection and zero inline event attributes.
 *   - Styled exclusively via `--vscode-*` theme variables for automatic Dark, Light, & Solarized themes.
 */

export const SVG_NS = 'http://www.w3.org/2000/svg';
export const TRI_LOCK_JAW_PATH_D = 'M51.3 76H109.1L90 109H38L35.1 104Z';

export type DomEventHandler = (event?: { preventDefault?(): void; stopPropagation?(): void; target?: unknown }) => void;

export interface DomClassListLike {
  add(...tokens: string[]): void;
  remove(...tokens: string[]): void;
  toggle(token: string, force?: boolean): boolean;
  contains(token: string): boolean;
}

export interface DomElementLike {
  readonly tagName: string;
  readonly namespaceURI: string | null;
  textContent: string | null;
  value?: string;
  checked?: boolean;
  type?: string;
  placeholder?: string;
  disabled?: boolean;
  readonly style: Record<string, string>;
  readonly dataset: Record<string, string>;
  readonly classList: DomClassListLike;
  readonly children: readonly DomElementLike[];
  setAttribute(name: string, value: string): void;
  getAttribute(name: string): string | null;
  removeAttribute(name: string): void;
  appendChild<T extends DomElementLike>(child: T): T;
  replaceChildren(...nodes: DomElementLike[]): void;
  addEventListener(type: string, listener: DomEventHandler): void;
  dispatchEvent?(type: string): void;
  querySelector?(selector: string): DomElementLike | null;
  querySelectorAll?(selector: string): DomElementLike[];
}

export interface DomDocumentLike {
  createElement(tagName: string): DomElementLike;
  createElementNS(namespaceURI: string, qualifiedName: string): DomElementLike;
}

export interface InfoBubbleOptions {
  readonly label: string;
  readonly plainText: string;
  readonly technicalNote?: string;
  readonly showTechnicalByDefault?: boolean;
}

/**
 * Shared `16px` circular `(i)` button that toggles a rounded plain-English explanation popover
 * (with optional muted `Under the hood:` line).
 */
export function createInfoBubble(
  doc: DomDocumentLike,
  options: InfoBubbleOptions,
): DomElementLike {
  const wrapper = doc.createElement('span');
  wrapper.classList.add('kytin-info-wrap');

  const btn = doc.createElement('button');
  btn.setAttribute('type', 'button');
  btn.classList.add('kytin-info-btn');
  btn.setAttribute('aria-label', `About ${options.label}`);
  btn.setAttribute('aria-expanded', 'false');
  btn.textContent = 'i';

  const popover = doc.createElement('div');
  popover.classList.add('kytin-info-popover');
  popover.setAttribute('role', 'tooltip');
  popover.setAttribute('hidden', 'true');

  const titleEl = doc.createElement('strong');
  titleEl.classList.add('kytin-info-title');
  titleEl.textContent = options.label;
  popover.appendChild(titleEl);

  const bodyEl = doc.createElement('p');
  bodyEl.classList.add('kytin-info-body');
  bodyEl.textContent = options.plainText;
  popover.appendChild(bodyEl);

  if (options.technicalNote) {
    const techEl = doc.createElement('p');
    techEl.classList.add('kytin-info-tech');
    techEl.textContent = `Under the hood: ${options.technicalNote}`;
    popover.appendChild(techEl);
  }

  let open = false;
  btn.addEventListener('click', (ev) => {
    ev?.stopPropagation?.();
    open = !open;
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    popover.classList.toggle('is-open', open);
    if (open) {
      popover.removeAttribute('hidden');
    } else {
      popover.setAttribute('hidden', 'true');
    }
  });

  wrapper.appendChild(btn);
  wrapper.appendChild(popover);
  return wrapper;
}

/**
 * Renders the unframed Three-Key Aperture (Tri-Lock) SVG strictly via `createElementNS`.
 */
export function createTriLockIconSvg(doc: DomDocumentLike, sizePx = 24): DomElementLike {
  const svg = doc.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 128 128');
  svg.setAttribute('width', String(sizePx));
  svg.setAttribute('height', String(sizePx));
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('kytin-trilock-icon');

  for (const angle of [0, 120, 240]) {
    const pathEl = doc.createElementNS(SVG_NS, 'path');
    pathEl.setAttribute('fill', 'currentColor');
    pathEl.setAttribute('d', TRI_LOCK_JAW_PATH_D);
    if (angle !== 0) {
      pathEl.setAttribute('transform', `rotate(${angle} 64 64)`);
    }
    svg.appendChild(pathEl);
  }

  return svg;
}

const NONCE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function generateCspNonce(): string {
  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  let out = '';
  for (const b of bytes) {
    out += NONCE_ALPHABET[b & 63];
  }
  return out;
}

export const SHARED_VSCODE_THEME_CSS = `
:root {
  color-scheme: light dark;
}
* {
  box-sizing: border-box;
}
body {
  margin: 0;
  padding: 16px;
  background: var(--vscode-editor-background);
  color: var(--vscode-foreground);
  font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
  font-size: var(--vscode-font-size, 13px);
  line-height: 1.5;
}
body.kytin-sidebar-body {
  padding: 12px;
  background: var(--vscode-sideBar-background, var(--vscode-editor-background));
}
.kytin-card {
  background: var(--vscode-editorWidget-background, var(--vscode-editor-background));
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.25));
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 10px;
}
.kytin-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.kytin-muted {
  color: var(--vscode-descriptionForeground);
  font-size: 12px;
}
.kytin-btn {
  background: var(--vscode-button-background);
  color: var(--vscode-button-foreground, var(--vscode-foreground));
  border: 1px solid var(--vscode-widget-border, transparent);
  border-radius: 6px;
  padding: 6px 12px;
  font-size: 12px;
  cursor: pointer;
}
.kytin-btn-secondary {
  background: var(--vscode-input-background);
  color: var(--vscode-foreground);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.35));
}
.kytin-input, .kytin-select {
  width: 100%;
  background: var(--vscode-input-background);
  color: var(--vscode-foreground);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.35));
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 12px;
}
.kytin-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  background: var(--vscode-input-background);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.3));
}
.kytin-info-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
}
.kytin-info-btn {
  width: 16px;
  height: 16px;
  border-radius: 50%;
  border: 1px solid var(--vscode-widget-border, var(--vscode-descriptionForeground));
  background: var(--vscode-editorWidget-background);
  color: var(--vscode-descriptionForeground);
  font-size: 10px;
  font-weight: 600;
  line-height: 1;
  padding: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}
.kytin-info-popover {
  position: absolute;
  top: 22px;
  right: 0;
  z-index: 40;
  width: 240px;
  padding: 10px;
  border-radius: 8px;
  background: var(--vscode-editorWidget-background);
  color: var(--vscode-foreground);
  border: 1px solid var(--vscode-widget-border, rgba(128, 128, 128, 0.4));
}
.kytin-info-popover[hidden] {
  display: none;
}
.kytin-info-title {
  display: block;
  font-size: 12px;
  margin-bottom: 4px;
}
.kytin-info-body {
  margin: 0;
  font-size: 11.5px;
  color: var(--vscode-foreground);
}
.kytin-info-tech {
  margin: 6px 0 0 0;
  font-size: 11px;
  color: var(--vscode-descriptionForeground);
}
`;

export function buildCspWebviewHtmlShell(options: {
  readonly nonce: string;
  readonly cspSource: string;
  readonly title: string;
  readonly bodyClass?: string;
  readonly stylesText: string;
  readonly bootScriptText: string;
}): string {
  const safeTitle = options.title.replace(/[<>&"]/g, '');
  const safeBodyClass = (options.bodyClass ?? '').replace(/[^a-zA-Z0-9_-]/g, '');
  const csp = [
    "default-src 'none'",
    `img-src ${options.cspSource} data:`,
    `font-src ${options.cspSource}`,
    `style-src 'nonce-${options.nonce}' ${options.cspSource}`,
    `script-src 'nonce-${options.nonce}' ${options.cspSource}`,
  ].join('; ');

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '  <meta charset="UTF-8" />',
    `  <meta http-equiv="Content-Security-Policy" content="${csp}" />`,
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0" />',
    `  <title>${safeTitle}</title>`,
    `  <style nonce="${options.nonce}">${options.stylesText}</style>`,
    '</head>',
    `<body${safeBodyClass ? ` class="${safeBodyClass}"` : ''}>`,
    '  <div id="kytin-root"></div>',
    `  <script nonce="${options.nonce}">${options.bootScriptText}</script>`,
    '</body>',
    '</html>',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Headless `VirtualDomDocument` for Deterministic Node 20 Unit & E2E Tests
// ---------------------------------------------------------------------------

class VirtualDomElement implements DomElementLike {
  public readonly tagName: string;
  public readonly namespaceURI: string | null;
  public textContent: string | null = null;
  public value?: string;
  public checked?: boolean;
  public type?: string;
  public placeholder?: string;
  public disabled?: boolean;
  public readonly style: Record<string, string> = {};
  public readonly dataset: Record<string, string> = {};
  private readonly _attrs = new Map<string, string>();
  private readonly _classes = new Set<string>();
  private _children: VirtualDomElement[] = [];
  private readonly _listeners = new Map<string, DomEventHandler[]>();

  public readonly classList: DomClassListLike = {
    add: (...tokens: string[]) => {
      for (const t of tokens) {
        if (t) {
          this._classes.add(t);
        }
      }
    },
    remove: (...tokens: string[]) => {
      for (const t of tokens) {
        this._classes.delete(t);
      }
    },
    toggle: (token: string, force?: boolean): boolean => {
      const shouldHave = force !== undefined ? force : !this._classes.has(token);
      if (shouldHave) {
        this._classes.add(token);
      } else {
        this._classes.delete(token);
      }
      return shouldHave;
    },
    contains: (token: string): boolean => this._classes.has(token),
  };

  public constructor(tagName: string, namespaceURI: string | null = null) {
    this.tagName = namespaceURI ? tagName : tagName.toUpperCase();
    this.namespaceURI = namespaceURI;
  }

  public get children(): readonly DomElementLike[] {
    return this._children;
  }

  public setAttribute(name: string, value: string): void {
    this._attrs.set(name, value);
    if (name === 'class') {
      this._classes.clear();
      for (const part of value.split(/\s+/)) {
        if (part) {
          this._classes.add(part);
        }
      }
    }
    if (name.startsWith('data-')) {
      const camel = name
        .slice(5)
        .replace(/-([a-z])/g, (_, ch: string) => ch.toUpperCase());
      this.dataset[camel] = value;
    }
  }

  public getAttribute(name: string): string | null {
    if (name === 'class' && this._classes.size > 0) {
      return Array.from(this._classes).join(' ');
    }
    return this._attrs.get(name) ?? null;
  }

  public removeAttribute(name: string): void {
    this._attrs.delete(name);
  }

  public appendChild<T extends DomElementLike>(child: T): T {
    this._children.push(child as unknown as VirtualDomElement);
    return child;
  }

  public replaceChildren(...nodes: DomElementLike[]): void {
    this._children = nodes.map((n) => n as unknown as VirtualDomElement);
  }

  public addEventListener(type: string, listener: DomEventHandler): void {
    const existing = this._listeners.get(type) ?? [];
    existing.push(listener);
    this._listeners.set(type, existing);
  }

  public dispatchEvent(type: string): void {
    const handlers = this._listeners.get(type) ?? [];
    for (const h of handlers) {
      h({
        target: this,
        preventDefault: () => {},
        stopPropagation: () => {},
      });
    }
  }

  private _matchesSimpleSelector(selector: string): boolean {
    const sel = selector.trim();
    if (sel.startsWith('.')) {
      return this._classes.has(sel.slice(1));
    }
    if (sel.startsWith('#')) {
      return this._attrs.get('id') === sel.slice(1);
    }
    const attrMatch = /^\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]$/.exec(sel);
    if (attrMatch) {
      const attrName = attrMatch[1]!;
      const expectedVal = attrMatch[2];
      if (!this._attrs.has(attrName)) {
        return false;
      }
      return expectedVal === undefined || this._attrs.get(attrName) === expectedVal;
    }
    return this.tagName.toLowerCase() === sel.toLowerCase();
  }

  public querySelectorAll(selector: string): DomElementLike[] {
    const matches: DomElementLike[] = [];
    const visit = (node: VirtualDomElement): void => {
      if (node._matchesSimpleSelector(selector)) {
        matches.push(node);
      }
      for (const child of node._children) {
        visit(child);
      }
    };
    for (const child of this._children) {
      visit(child);
    }
    return matches;
  }

  public querySelector(selector: string): DomElementLike | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

export class VirtualDomDocument implements DomDocumentLike {
  public readonly root: DomElementLike = new VirtualDomElement('div');
  public createElementCalls = 0;
  public createElementNSCalls = 0;

  public createElement(tagName: string): DomElementLike {
    this.createElementCalls += 1;
    return new VirtualDomElement(tagName, null);
  }

  public createElementNS(namespaceURI: string, qualifiedName: string): DomElementLike {
    this.createElementNSCalls += 1;
    return new VirtualDomElement(qualifiedName, namespaceURI);
  }
}
