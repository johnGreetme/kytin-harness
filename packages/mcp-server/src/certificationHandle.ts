/**
 * Cryptographic Stateless `certificationHandle` (MCP `2026-07-28` Specification),
 * Tier-2 Shell Confirmation Token, & Unified-Diff-to-PatchManifest Converter
 * (`certificationHandle.ts`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  canonicalJsonStringify,
  normalizePosixPath,
  type KytinSecretVault,
  type PatchFileOperation,
  type PatchManifest,
  type WriteGateReceipt,
} from '@kytin/core';

export const CERTIFICATION_HANDLE_PREFIX = 'kytin_ch_v1';
export const SHELL_CONFIRM_TOKEN_PREFIX = 'kytin_sh_v1';

export interface StatelessCertificationClaims {
  readonly v: 1;
  readonly workspaceRoot: string;
  readonly workspaceId: string;
  readonly jobId: string;
  readonly receiptId: string;
  readonly frameId: string;
  readonly rootCauseId: string;
  readonly manifestSha256: string;
  readonly solverVerdict: 'SAT';
  readonly vScore: number;
  readonly cbfAdmissible: true;
  readonly empiricalVerified: true;
  readonly residualTension: 0;
  readonly issuedAt: string;
}

export interface Tier2ShellConfirmationClaims {
  readonly v: 1;
  readonly workspaceRoot: string;
  readonly command: string;
  readonly issuedAt: string;
}

export function issueStatelessCertificationHandle(
  vault: KytinSecretVault,
  claims: StatelessCertificationClaims,
): string {
  const keypair = vault.getOrCreateDeviceEd25519Keypair();
  const canonicalJson = canonicalJsonStringify(claims);
  const payloadB64 = Buffer.from(canonicalJson, 'utf8').toString('base64url');
  const privKey = crypto.createPrivateKey(keypair.privateKeyPem);
  const sigB64 = crypto
    .sign(null, Buffer.from(`${CERTIFICATION_HANDLE_PREFIX}.${payloadB64}`, 'utf8'), privKey)
    .toString('base64url');
  return `${CERTIFICATION_HANDLE_PREFIX}.${payloadB64}.${sigB64}`;
}

export function verifyStatelessCertificationHandle(
  vault: KytinSecretVault,
  handle: string,
): StatelessCertificationClaims {
  if (typeof handle !== 'string' || !handle.trim()) {
    throw new Error('Missing stateless certificationHandle.');
  }
  const parts = handle.trim().split('.');
  if (parts.length !== 3 || parts[0] !== CERTIFICATION_HANDLE_PREFIX) {
    throw new Error('Malformed certificationHandle format.');
  }
  const [, payloadB64, sigB64] = parts as [string, string, string];
  const keypair = vault.getOrCreateDeviceEd25519Keypair();
  const pubKey = crypto.createPublicKey(keypair.publicKeyPem);

  const sigBuf = Buffer.from(sigB64, 'base64url');
  const verified = crypto.verify(
    null,
    Buffer.from(`${CERTIFICATION_HANDLE_PREFIX}.${payloadB64}`, 'utf8'),
    pubKey,
    sigBuf,
  );
  if (!verified) {
    throw new Error('Invalid or forged Ed25519 signature on certificationHandle.');
  }

  const parsed = JSON.parse(
    Buffer.from(payloadB64, 'base64url').toString('utf8'),
  ) as StatelessCertificationClaims;

  if (
    !parsed ||
    parsed.v !== 1 ||
    parsed.solverVerdict !== 'SAT' ||
    parsed.cbfAdmissible !== true ||
    parsed.empiricalVerified !== true ||
    parsed.residualTension !== 0 ||
    typeof parsed.manifestSha256 !== 'string' ||
    parsed.manifestSha256.length !== 64
  ) {
    throw new Error('Stateless certificationHandle claims violate Three-Key WriteGate invariants.');
  }

  return parsed;
}

export function reconstructReceiptFromHandleClaims(
  claims: StatelessCertificationClaims,
): WriteGateReceipt {
  return {
    receipt_id: claims.receiptId,
    frame_id: claims.frameId,
    root_cause_id: claims.rootCauseId,
    job_id: claims.jobId,
    workspace_id: claims.workspaceId,
    patch_sha256: claims.manifestSha256,
    manifest_sha256: claims.manifestSha256,
    solver_verdict: 'SAT',
    viability: {
      viability_v: claims.vScore,
      is_viable: claims.vScore >= 0,
      bottleneck_margin: 'vram_headroom_margin',
      margins: { vram_headroom_margin: claims.vScore },
      cbf_admissible: true,
      cbf_unsat_core: [],
    },
    empirical_verified: true,
    residual_tension: 0.0,
    approved_at: claims.issuedAt,
    issued_at: claims.issuedAt,
  };
}

export function issueTier2ShellConfirmationToken(
  vault: KytinSecretVault,
  claims: Tier2ShellConfirmationClaims,
): string {
  const keypair = vault.getOrCreateDeviceEd25519Keypair();
  const payloadB64 = Buffer.from(canonicalJsonStringify(claims), 'utf8').toString('base64url');
  const privKey = crypto.createPrivateKey(keypair.privateKeyPem);
  const sigB64 = crypto
    .sign(null, Buffer.from(`${SHELL_CONFIRM_TOKEN_PREFIX}.${payloadB64}`, 'utf8'), privKey)
    .toString('base64url');
  return `${SHELL_CONFIRM_TOKEN_PREFIX}.${payloadB64}.${sigB64}`;
}

export function verifyTier2ShellConfirmationToken(
  vault: KytinSecretVault,
  token: string,
  expectedWorkspaceRoot: string,
  expectedCommand: string,
): Tier2ShellConfirmationClaims {
  const parts = (token ?? '').trim().split('.');
  if (parts.length !== 3 || parts[0] !== SHELL_CONFIRM_TOKEN_PREFIX) {
    throw new Error('Malformed Tier-2 confirmationToken.');
  }
  const [, payloadB64, sigB64] = parts as [string, string, string];
  const keypair = vault.getOrCreateDeviceEd25519Keypair();
  const pubKey = crypto.createPublicKey(keypair.publicKeyPem);
  const valid = crypto.verify(
    null,
    Buffer.from(`${SHELL_CONFIRM_TOKEN_PREFIX}.${payloadB64}`, 'utf8'),
    pubKey,
    Buffer.from(sigB64, 'base64url'),
  );
  if (!valid) {
    throw new Error('Invalid Ed25519 signature on Tier-2 confirmationToken.');
  }
  const parsed = JSON.parse(
    Buffer.from(payloadB64, 'base64url').toString('utf8'),
  ) as Tier2ShellConfirmationClaims;
  if (
    path.resolve(parsed.workspaceRoot) !== path.resolve(expectedWorkspaceRoot) ||
    parsed.command !== expectedCommand
  ) {
    throw new Error('Tier-2 confirmationToken does not match requested workspaceRoot or command.');
  }
  return parsed;
}

/**
 * Reconstructs a `PatchManifest` from a unified diff string applied in-memory against
 * `<workspaceRoot>` baseline files (without mutating disk).
 */
export function unifiedDiffToPatchManifest(
  diffText: string,
  workspaceRoot: string,
): PatchManifest {
  const normalized = diffText.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const operations: PatchFileOperation[] = [];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    let oldPath: string | null = null;
    let newPath: string | null = null;

    if (line.startsWith('diff --git ')) {
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      if (m) {
        oldPath = m[1]!;
        newPath = m[2]!;
      }
      i += 1;
      while (i < lines.length && !lines[i]!.startsWith('@@') && !lines[i]!.startsWith('diff --git ')) {
        const hdr = lines[i]!;
        if (hdr.startsWith('--- ')) {
          const raw = hdr.slice(4).trim();
          oldPath = raw === '/dev/null' ? '/dev/null' : raw.replace(/^a\//, '');
        } else if (hdr.startsWith('+++ ')) {
          const raw = hdr.slice(4).trim();
          newPath = raw === '/dev/null' ? '/dev/null' : raw.replace(/^b\//, '');
        }
        i += 1;
      }
    } else if (line.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ ')) {
      const rawOld = line.slice(4).trim();
      const rawNew = lines[i + 1]!.slice(4).trim();
      oldPath = rawOld === '/dev/null' ? '/dev/null' : rawOld.replace(/^a\//, '');
      newPath = rawNew === '/dev/null' ? '/dev/null' : rawNew.replace(/^b\//, '');
      i += 2;
    } else {
      i += 1;
      continue;
    }

    const hunks: Array<{ readonly oldStart: number; readonly hunkLines: readonly string[] }> = [];
    while (i < lines.length && lines[i]!.startsWith('@@')) {
      const hm = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(lines[i]!);
      const oldStart = hm ? Number.parseInt(hm[1]!, 10) : 1;
      i += 1;
      const hunkLines: string[] = [];
      while (
        i < lines.length &&
        !lines[i]!.startsWith('@@') &&
        !lines[i]!.startsWith('diff --git ') &&
        !(lines[i]!.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ '))
      ) {
        const hl = lines[i]!;
        if (hl.startsWith('\\ No newline at end of file')) {
          i += 1;
          continue;
        }
        if (hl.startsWith('+') || hl.startsWith('-') || hl.startsWith(' ')) {
          hunkLines.push(hl);
          i += 1;
        } else if (hl === '' && i === lines.length - 1) {
          i += 1;
        } else {
          break;
        }
      }
      hunks.push({ oldStart, hunkLines });
    }

    if (newPath === '/dev/null' && oldPath && oldPath !== '/dev/null') {
      operations.push({ op: 'delete', path: normalizePosixPath(oldPath) });
      continue;
    }

    const relTarget = normalizePosixPath(
      (newPath && newPath !== '/dev/null' ? newPath : oldPath) ?? '',
    );
    if (!relTarget) {
      continue;
    }

    const isCreate = oldPath === '/dev/null';
    const baseRel = normalizePosixPath(
      oldPath && oldPath !== '/dev/null' ? oldPath : relTarget,
    );
    const absBase = path.resolve(workspaceRoot, baseRel);
    const existedOnDisk = !isCreate && fs.existsSync(absBase);
    const baseText = existedOnDisk ? fs.readFileSync(absBase, 'utf8') : '';
    const baseLines = baseText.length > 0 ? baseText.replace(/\r\n/g, '\n').split('\n') : [];
    if (baseLines.length > 0 && baseLines.at(-1) === '') {
      baseLines.pop();
    }

    const outLines: string[] = [];
    let cursor = 0;
    for (const hunk of hunks) {
      const targetIdx = Math.max(0, hunk.oldStart - 1);
      while (cursor < targetIdx && cursor < baseLines.length) {
        outLines.push(baseLines[cursor]!);
        cursor += 1;
      }
      for (const hl of hunk.hunkLines) {
        const p = hl[0];
        const body = hl.slice(1);
        if (p === ' ') {
          outLines.push(body);
          cursor += 1;
        } else if (p === '-') {
          cursor += 1;
        } else if (p === '+') {
          outLines.push(body);
        }
      }
    }
    while (cursor < baseLines.length) {
      outLines.push(baseLines[cursor]!);
      cursor += 1;
    }

    const finalContent = outLines.length > 0 ? `${outLines.join('\n')}\n` : '';
    if (!isCreate && baseRel !== relTarget) {
      operations.push({
        op: 'rename',
        path: baseRel,
        newPath: relTarget,
        content: finalContent,
      });
    } else {
      operations.push({
        op: isCreate || !existedOnDisk ? 'create' : 'modify',
        path: relTarget,
        content: finalContent,
      });
    }
  }

  if (operations.length === 0) {
    throw new Error('Unified diff produced zero valid file operations.');
  }
  return {
    version: 1,
    operations,
  };
}
