#!/usr/bin/env node
/**
 * Release Readiness, Marketplace Metadata & IP Boundary Verifier (`scripts/verify-release-readiness.mjs`).
 *
 * Enforces all Phase 1–4 release invariants across `kytin-harness` in one deterministic command:
 *   1. Zero `.py` or `.wasm` files anywhere in `kytin-harness`
 *   2. Zero telemetry URLs and zero licensing/paywall/billing gates across all 5 packages
 *   3. Zero `vs/*` or `DOMException` references inside headless packages (`core`, `cli`, `mcp-server`, `acp-agent`)
 *   4. Zero `innerHTML` occurrences anywhere across `packages/vscode-extension/src/`
 *   5. Valid `packages/vscode-extension/package.json` Marketplace metadata, features, `.resin` language,
 *      `mcpServerDefinitionProviders`, and 256x256 `.png` icon (`media/icon-harness.png`)
 *   6. Valid `registry/kytin-harness.json`, `server.json`, `templates/github-actions/kytin-ci-gate.yml`,
 *      and `.github/workflows/publish-extension.yml`
 *   7. Non-empty `README.md`, `CHANGELOG.md`, `LICENSE`, and `SUPPORT.md` in `packages/vscode-extension/`
 *   8. Clean ESM & VSIX bundles across all 5 packages (`core`, `cli`, `mcp-server`, `acp-agent`, `vscode-extension`)
 *   9. Verified `.vsix` file tree via `vsce ls --tree --no-dependencies`
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const IGNORED_DIRS = new Set(['.git', 'node_modules', 'dist', 'dist-esm', 'dist-tests']);

const ALLOWED_VSCODE_CATEGORIES = new Set([
  'Programming Languages',
  'Snippets',
  'Linters',
  'Themes',
  'Debuggers',
  'Formatters',
  'Keymaps',
  'SCM Providers',
  'Other',
  'Extension Packs',
  'Language Packs',
  'Data Science',
  'Machine Learning',
  'Visualization',
  'Notebooks',
  'Education',
  'Testing',
  'AI',
  'Chat',
]);

const errors = [];

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) {
    return out;
  }
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Zero `.py`, `.pyc`, or `.wasm` files anywhere in `kytin-harness`
// ---------------------------------------------------------------------------
const allFiles = walkFiles(repoRoot);
for (const file of allFiles) {
  const rel = path.relative(repoRoot, file);
  if (file.endsWith('.py') || file.endsWith('.pyc') || file.endsWith('.wasm')) {
    errors.push(`Forbidden solver binary/source artifact found: ${rel}`);
  }
}

// Validate staged Nuitka `--standalone` bundle layout if `resources/kytin-certifier` is present
const stagedCertifierDir = path.join(
  repoRoot,
  'packages',
  'vscode-extension',
  'resources',
  'kytin-certifier',
);
if (fs.existsSync(stagedCertifierDir)) {
  const stagedCandidates = [
    path.join(stagedCertifierDir, 'kytin-certifier'),
    path.join(stagedCertifierDir, 'kytin-certifier.exe'),
    path.join(stagedCertifierDir, 'kytin-certifier.dist', 'kytin-certifier'),
    path.join(stagedCertifierDir, 'kytin-certifier.dist', 'kytin-certifier.exe'),
    path.join(stagedCertifierDir, 'bin', 'kytin-certifier'),
    path.join(stagedCertifierDir, 'bin', 'kytin-certifier.exe'),
  ];
  const hasExecutable = stagedCandidates.some(
    (cand) => fs.existsSync(cand) && fs.statSync(cand).isFile() && fs.statSync(cand).size > 0,
  );
  if (!hasExecutable) {
    errors.push(
      'packages/vscode-extension/resources/kytin-certifier exists on disk without a valid standalone kytin-certifier(.exe) executable',
    );
  }
}

// ---------------------------------------------------------------------------
// 2 & 3. Source audits across headless packages & vscode-extension
// ---------------------------------------------------------------------------
const headlessTsDirs = [
  path.join(repoRoot, 'packages', 'core', 'src'),
  path.join(repoRoot, 'packages', 'cli', 'src'),
  path.join(repoRoot, 'packages', 'mcp-server', 'src'),
  path.join(repoRoot, 'packages', 'acp-agent', 'src'),
];

const extSrcDir = path.join(repoRoot, 'packages', 'vscode-extension', 'src');
const allPackageSrcDirs = [...headlessTsDirs, extSrcDir];

const TELEMETRY_RE =
  /https?:\/\/[^\s'"]*(?:segment\.io|mixpanel|posthog|sentry\.io|google-analytics|applicationinsights|telemetry)/i;
const PAYWALL_RE =
  /\b(?:stripeCheckout|verifyLicenseKey|paywallGate|subscriptionRequired|trialExpired)\b/i;

for (const pkgSrcDir of headlessTsDirs) {
  for (const file of walkFiles(pkgSrcDir)) {
    if (!file.endsWith('.ts')) {
      continue;
    }
    const rel = path.relative(repoRoot, file);
    const text = fs.readFileSync(file, 'utf8');
    if (/\bDOMException\b/.test(text)) {
      errors.push(`Browser-only DOMException reference found in ${rel}`);
    }
    if (/from\s+['"](?:vs\/|vscode)/.test(text)) {
      errors.push(`Forbidden VS Code coupling found in ${rel}`);
    }
  }
}

for (const pkgSrcDir of allPackageSrcDirs) {
  for (const file of walkFiles(pkgSrcDir)) {
    if (!file.endsWith('.ts')) {
      continue;
    }
    const rel = path.relative(repoRoot, file);
    const text = fs.readFileSync(file, 'utf8');
    if (TELEMETRY_RE.test(text)) {
      errors.push(`Forbidden telemetry endpoint found in ${rel}`);
    }
    if (PAYWALL_RE.test(text)) {
      errors.push(`Forbidden licensing/paywall gate found in ${rel}`);
    }
  }
}

// ---------------------------------------------------------------------------
// 4. Zero `innerHTML` calls across `packages/vscode-extension/src/`
// ---------------------------------------------------------------------------
for (const file of walkFiles(extSrcDir)) {
  if (!file.endsWith('.ts')) {
    continue;
  }
  const rel = path.relative(repoRoot, file);
  const text = fs.readFileSync(file, 'utf8');
  if (/\binnerHTML\b/.test(text)) {
    errors.push(`Forbidden innerHTML occurrence found in ${rel}`);
  }
}

// ---------------------------------------------------------------------------
// 5. Validate `packages/vscode-extension/package.json` & 256x256 PNG icon
// ---------------------------------------------------------------------------
const extRoot = path.join(repoRoot, 'packages', 'vscode-extension');
const extPkgPath = path.join(extRoot, 'package.json');

if (!fs.existsSync(extPkgPath)) {
  errors.push('Missing packages/vscode-extension/package.json');
} else {
  let pkg = null;
  try {
    pkg = JSON.parse(fs.readFileSync(extPkgPath, 'utf8'));
  } catch (err) {
    errors.push(
      `Invalid JSON in packages/vscode-extension/package.json: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (pkg) {
    if (pkg.name !== 'kytin-harness') {
      errors.push(`Expected extension name "kytin-harness", got "${String(pkg.name)}"`);
    }
    if (pkg.publisher !== 'kytin') {
      errors.push(`Expected publisher "kytin", got "${String(pkg.publisher)}"`);
    }
    if (pkg.pricing !== 'Free') {
      errors.push(`Expected pricing "Free", got "${String(pkg.pricing)}"`);
    }
    const expectedDesc =
      'Proof before disk. Deterministic verification for AI coding agents—in any editor.';
    if (pkg.description !== expectedDesc) {
      errors.push(`Extension description must equal "${expectedDesc}"`);
    }
    if (typeof pkg.icon !== 'string' || !pkg.icon.endsWith('.png')) {
      errors.push(`Extension "icon" must point to a .png file, got "${String(pkg.icon)}"`);
    } else {
      const iconAbs = path.join(extRoot, pkg.icon);
      if (!fs.existsSync(iconAbs)) {
        errors.push(`Extension PNG icon not found on disk: ${pkg.icon}`);
      } else {
        const buf = fs.readFileSync(iconAbs);
        const pngSig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
        if (buf.length < 24 || !buf.subarray(0, 8).equals(pngSig)) {
          errors.push(`Extension icon ${pkg.icon} does not have a valid PNG header`);
        } else {
          const width = buf.readUInt32BE(16);
          const height = buf.readUInt32BE(20);
          if (width !== 256 || height !== 256) {
            errors.push(`Extension PNG icon must be 256x256, got ${width}x${height}`);
          }
        }
      }
    }

    if (!pkg.galleryBanner || typeof pkg.galleryBanner.color !== 'string') {
      errors.push('Missing galleryBanner configuration in extension package.json');
    }
    if (!pkg.qna) {
      errors.push('Missing "qna" field in extension package.json');
    }
    if (pkg.homepage !== 'https://kytinltd.com') {
      errors.push(`Expected homepage "https://kytinltd.com", got "${String(pkg.homepage)}"`);
    }
    if (!pkg.repository?.url) {
      errors.push('Missing "repository.url" in extension package.json');
    }
    if (!pkg.bugs?.url) {
      errors.push('Missing "bugs.url" in extension package.json');
    }

    if (!Array.isArray(pkg.categories) || pkg.categories.length === 0) {
      errors.push('Missing "categories" array in extension package.json');
    } else {
      for (const cat of pkg.categories) {
        if (!ALLOWED_VSCODE_CATEGORIES.has(cat)) {
          errors.push(`Disallowed VS Code Marketplace category: "${String(cat)}"`);
        }
      }
    }

    if (!Array.isArray(pkg.keywords) || pkg.keywords.length === 0 || pkg.keywords.length > 30) {
      errors.push(
        `Extension "keywords" must contain between 1 and 30 tags, got ${Array.isArray(pkg.keywords) ? pkg.keywords.length : 'non-array'}`,
      );
    }

    if (!Array.isArray(pkg.activationEvents) || pkg.activationEvents.length === 0) {
      errors.push('Extension must declare explicit "activationEvents"');
    } else if (pkg.activationEvents.includes('*')) {
      errors.push('Wildcard "*" is forbidden in extension "activationEvents"');
    }

    const contributes = pkg.contributes ?? {};
    const providers = contributes.mcpServerDefinitionProviders;
    if (
      !Array.isArray(providers) ||
      !providers.some((p) => p && p.id === 'kytin.mcpProvider')
    ) {
      errors.push('Missing contributes.mcpServerDefinitionProviders entry "kytin.mcpProvider"');
    }

    const languages = contributes.languages;
    const resinLang = Array.isArray(languages)
      ? languages.find((l) => l && l.id === 'resin')
      : null;
    if (!resinLang) {
      errors.push('Missing contributes.languages entry for "resin"');
    } else {
      if (!Array.isArray(resinLang.extensions) || !resinLang.extensions.includes('.resin')) {
        errors.push('contributes.languages("resin") must include extension ".resin"');
      }
      if (
        !Array.isArray(resinLang.filenames) ||
        !resinLang.filenames.includes('invariants.resin')
      ) {
        errors.push('contributes.languages("resin") must include filename "invariants.resin"');
      }
    }

    const grammars = contributes.grammars;
    const resinGrammar = Array.isArray(grammars)
      ? grammars.find((g) => g && g.language === 'resin')
      : null;
    if (!resinGrammar || typeof resinGrammar.path !== 'string') {
      errors.push('Missing contributes.grammars entry for "resin"');
    } else {
      const grammarAbs = path.join(extRoot, resinGrammar.path);
      if (!fs.existsSync(grammarAbs)) {
        errors.push(`Missing TextMate grammar file: ${resinGrammar.path}`);
      } else {
        const grammarRaw = fs.readFileSync(grammarAbs, 'utf8');
        JSON.parse(grammarRaw);
        for (const kw of [
          'forbid_pattern',
          'require_pattern',
          'forbid_import',
          'forbid_layer_import',
          'forbid_secret_literal',
          'max_lines',
          'ignore_comments',
          'expr',
        ]) {
          if (!grammarRaw.includes(kw)) {
            errors.push(`syntaxes/resin.tmLanguage.json missing predicate keyword "${kw}"`);
          }
        }
      }
    }

    const commands = contributes.commands;
    if (!Array.isArray(commands) || commands.length === 0) {
      errors.push('Missing contributes.commands in extension package.json');
    } else {
      for (const cmd of commands) {
        if (cmd.category !== 'Kytin') {
          errors.push(`Command "${String(cmd.command)}" must have category "Kytin"`);
        }
      }
    }

    const configProps = contributes.configuration?.properties;
    if (!configProps || typeof configProps !== 'object') {
      errors.push('Missing contributes.configuration.properties in extension package.json');
    } else {
      const propKeys = Object.keys(configProps);
      if (propKeys.length === 0) {
        errors.push('contributes.configuration.properties must not be empty');
      }
      for (const key of propKeys) {
        const entry = configProps[key];
        if (!entry || typeof entry.markdownDescription !== 'string' || !entry.markdownDescription.trim()) {
          errors.push(`Configuration property "${key}" is missing markdownDescription`);
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// 6. Validate protocol manifests & CI workflows
// ---------------------------------------------------------------------------
for (const manifestRel of ['server.json', path.join('registry', 'kytin-harness.json')]) {
  const absManifest = path.join(repoRoot, manifestRel);
  if (!fs.existsSync(absManifest)) {
    errors.push(`Missing required protocol registry manifest: ${manifestRel}`);
  } else {
    try {
      JSON.parse(fs.readFileSync(absManifest, 'utf8'));
    } catch (err) {
      errors.push(
        `Invalid JSON in ${manifestRel}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
}

for (const workflowRel of [
  'action.yml',
  path.join('templates', 'github-actions', 'kytin-ci-gate.yml'),
  path.join('.github', 'workflows', 'publish-extension.yml'),
  path.join('.github', 'workflows', 'publish-npm.yml'),
]) {
  const absWf = path.join(repoRoot, workflowRel);
  if (!fs.existsSync(absWf) || fs.statSync(absWf).size === 0) {
    errors.push(`Missing or empty workflow template: ${workflowRel}`);
  }
}

// ---------------------------------------------------------------------------
// 7. Confirm non-empty Marketplace trust docs in `packages/vscode-extension/`
// ---------------------------------------------------------------------------
for (const docName of ['README.md', 'CHANGELOG.md', 'LICENSE', 'SUPPORT.md']) {
  const absDoc = path.join(extRoot, docName);
  if (!fs.existsSync(absDoc) || fs.readFileSync(absDoc, 'utf8').trim().length === 0) {
    errors.push(`Missing or empty packages/vscode-extension/${docName}`);
  }
}

// ---------------------------------------------------------------------------
// 8. Confirm clean builds across all 5 packages
// ---------------------------------------------------------------------------
const requiredBuildOutputs = [
  path.join('packages', 'core', 'dist', 'index.js'),
  path.join('packages', 'cli', 'dist', 'index.js'),
  path.join('packages', 'cli', 'dist', 'bin.js'),
  path.join('packages', 'mcp-server', 'dist', 'index.js'),
  path.join('packages', 'acp-agent', 'dist', 'index.js'),
  path.join('packages', 'vscode-extension', 'dist-esm', 'index.js'),
  path.join('packages', 'vscode-extension', 'dist', 'extension.cjs'),
  path.join('packages', 'vscode-extension', 'dist', 'kytin-cli.mjs'),
  path.join('packages', 'vscode-extension', 'dist', 'webview-client.js'),
];

for (const relOut of requiredBuildOutputs) {
  const absOut = path.join(repoRoot, relOut);
  if (!fs.existsSync(absOut) || fs.statSync(absOut).size === 0) {
    errors.push(`Missing compiled build artifact: ${relOut} (run "npm run build" first)`);
  }
}

const compiledExtCjs = path.join(repoRoot, 'packages', 'vscode-extension', 'dist', 'extension.cjs');
if (fs.existsSync(compiledExtCjs)) {
  const extCjsText = fs.readFileSync(compiledExtCjs, 'utf8');
  if (/\bvar\s+import_meta\d*\s*=\s*\{\s*\}/.test(extCjsText)) {
    errors.push(
      'packages/vscode-extension/dist/extension.cjs contains unshimmed CJS import_meta = {} (breaks createRequire/fileURLToPath at runtime)',
    );
  }
}

// ---------------------------------------------------------------------------
// 9. Verify packaged `.vsix` file tree cleanly via `vsce ls --tree`
// ---------------------------------------------------------------------------
const vsceEntry = path.join(repoRoot, 'node_modules', '@vscode', 'vsce', 'vsce');
const vsceRes = spawnSync(
  process.execPath,
  [vsceEntry, 'ls', '--tree', '--no-dependencies'],
  {
    cwd: extRoot,
    encoding: 'utf8',
  },
);

if (vsceRes.status !== 0) {
  errors.push(
    `vsce ls --tree failed (exit ${String(vsceRes.status)}): ${(vsceRes.stderr || vsceRes.stdout || '').trim()}`,
  );
} else {
  const treeOut = vsceRes.stdout ?? '';
  const requiredInVsix = [
    'CHANGELOG.md',
    'LICENSE',
    'README.md',
    'SUPPORT.md',
    'language-configuration.json',
    'package.json',
    'extension.cjs',
    'kytin-cli.mjs',
    'webview-client.js',
    'icon-harness.png',
    'icon-harness.svg',
    'resin.tmLanguage.json',
  ];
  for (const expectedName of requiredInVsix) {
    if (!treeOut.includes(expectedName)) {
      errors.push(`vsce ls --tree is missing expected VSIX entry: ${expectedName}`);
    }
  }
  if (/\.py\b|\.wasm\b|node_modules/i.test(treeOut)) {
    errors.push(`vsce ls --tree contains forbidden artifact (.py, .wasm, or node_modules):\n${treeOut}`);
  }
}

if (errors.length > 0) {
  console.error('verify-release-readiness FAILED:');
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(
  `verify-release-readiness OK (${allFiles.length} workspace files audited, all 5 package builds & VSIX tree verified, 0 violations).`,
);
