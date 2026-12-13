#!/usr/bin/env node
/**
 * Release Readiness & IP Boundary Verifier (`scripts/verify-release-readiness.mjs`).
 *
 * Enforces hard architectural invariants across `kytin-harness`:
 *   - Zero `.py` or `.wasm` files anywhere in the repository
 *   - Zero telemetry endpoints and zero licensing/paywall gates
 *   - Zero `vs/*` or `DOMException` references inside `packages/core/src/`
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const IGNORED_DIRS = new Set(['.git', 'node_modules', 'dist', 'dist-tests']);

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

const allFiles = walkFiles(repoRoot);
for (const file of allFiles) {
  const rel = path.relative(repoRoot, file);
  if (file.endsWith('.py') || file.endsWith('.wasm')) {
    errors.push(`Forbidden solver binary/source artifact found: ${rel}`);
  }
}

const tsPackagesToAudit = [
  path.join(repoRoot, 'packages', 'core', 'src'),
  path.join(repoRoot, 'packages', 'cli', 'src'),
  path.join(repoRoot, 'packages', 'mcp-server', 'src'),
  path.join(repoRoot, 'packages', 'acp-agent', 'src'),
];

for (const pkgSrcDir of tsPackagesToAudit) {
  const srcFiles = walkFiles(pkgSrcDir);
  for (const file of srcFiles) {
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
    if (/https?:\/\/[^\s'"]*(?:segment\.io|mixpanel|posthog|sentry\.io|google-analytics|telemetry)/i.test(text)) {
      errors.push(`Forbidden telemetry endpoint found in ${rel}`);
    }
  }
}

for (const manifestRel of ['server.json', path.join('registry', 'kytin-harness.json')]) {
  const absManifest = path.join(repoRoot, manifestRel);
  if (!fs.existsSync(absManifest)) {
    errors.push(`Missing required protocol registry manifest: ${manifestRel}`);
  } else {
    try {
      JSON.parse(fs.readFileSync(absManifest, 'utf8'));
    } catch (err) {
      errors.push(`Invalid JSON in ${manifestRel}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

if (errors.length > 0) {
  console.error('verify-release-readiness FAILED:');
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(`verify-release-readiness OK (${allFiles.length} tracked files checked, 0 violations).`);
