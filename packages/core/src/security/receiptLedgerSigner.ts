/**
 * Ed25519 Cryptographic Receipt Ledger Signer & Offline Verifier (`security/receiptLedgerSigner.ts`).
 *
 * Guarantees:
 *   1. Real `node:crypto` Ed25519 signing keypair stored encrypted inside `KytinSecretVault`.
 *   2. Append-only hash-chained `SignedReceiptEnvelope` (`ledgerSequence`, `prevReceiptSha256`
 *      starting at `"GENESIS"`, `canonicalPayloadSha256`, `ed25519SignatureBase64`, `signerKeyFingerprint`).
 *   3. Signed revocation tombstones (`revokeReceipt`) without mutating or deleting historical receipts.
 *   4. Public key export (`.kytin/receipts/public-key.pem`) and standalone offline audit verifier
 *      `verifyReceiptLedger(workspaceRoot, pubkeyPem?)` detecting any 1-byte tamper, missing receipt,
 *      sequence gap, broken hash chain, or forged signature.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  canonicalJsonStringify,
  type ReceiptLedgerEntryKind,
  type ReceiptLedgerTamperDetail,
  type ReceiptLedgerVerificationResult,
  type ReceiptSignInput,
  type SignedReceiptEnvelope,
  type Tier2ApprovalAuditRecord,
} from '../common/types.js';
import { stripForbiddenSecretFields } from './routingConfigStore.js';
import type { DeviceEd25519Keypair, KytinSecretVault } from './secretVault.js';
import { ensureKytinGitignoreSync } from '../workspace/kytinGitignore.js';

export const GENESIS_PREV_RECEIPT_HASH = 'GENESIS';
export const RECEIPTS_SUBDIR = path.join('.kytin', 'receipts');
export const PUBLIC_KEY_FILENAME = 'public-key.pem';
export const LEDGER_INDEX_FILENAME = 'ledger-index.json';

const PRIVATE_KEY_PEM_MARKER_RE = /-----BEGIN(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----/;

interface PersistedLedgerIndexEntry {
  readonly ledgerSequence: number;
  readonly receiptId: string;
  readonly fileName: string;
  readonly entryKind: ReceiptLedgerEntryKind;
  readonly envelopeSha256: string;
}

interface PersistedLedgerIndex {
  readonly schemaVersion: 1;
  readonly signerKeyFingerprint: string;
  readonly headSequence: number;
  readonly headSha256: string;
  readonly updatedAt: string;
  readonly entries: readonly PersistedLedgerIndexEntry[];
}

export interface KytinReceiptLedgerSignerOptions {
  readonly secretVault: KytinSecretVault;
  readonly allowEphemeralRamKeyWhenVaultUnavailable?: boolean;
}

function sha256HexNode(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function computePublicKeyFingerprintSha256(publicKeyPem: string): string {
  return sha256HexNode(publicKeyPem.trim());
}

export function sanitizeReceiptFilenameId(rawId: string): string {
  const trimmed = (rawId ?? '').trim();
  if (!trimmed) {
    throw new Error('Receipt ID must be non-empty.');
  }
  if (
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0')
  ) {
    throw new Error(`Unsafe receipt ID "${rawId}": path traversal characters are forbidden.`);
  }
  const cleaned = trimmed.replace(/[^a-zA-Z0-9._-]+/g, '_');
  if (!cleaned || cleaned === '.' || cleaned === '..' || cleaned === LEDGER_INDEX_FILENAME) {
    throw new Error(`Invalid sanitized receipt filename for ID "${rawId}".`);
  }
  return cleaned;
}

function stripEnvelopeProofFields(envelope: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(envelope)) {
    if (
      k === 'canonicalPayloadSha256' ||
      k === 'ed25519SignatureBase64' ||
      k === 'receiptFilePath' ||
      k === 'publicKeyPath' ||
      v === undefined
    ) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

function stripTransientPathFields(envelope: SignedReceiptEnvelope): Record<string, unknown> {
  const rec = envelope as unknown as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (k === 'receiptFilePath' || k === 'publicKeyPath' || v === undefined) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

export function computeCanonicalReceiptPayloadSha256(
  envelopeOrUnsigned: Record<string, unknown>,
): string {
  const unsigned = stripEnvelopeProofFields(envelopeOrUnsigned);
  return sha256HexNode(canonicalJsonStringify(unsigned));
}

export function computeSignedEnvelopeChainSha256(
  envelope: SignedReceiptEnvelope | Record<string, unknown>,
): string {
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(envelope as Record<string, unknown>)) {
    if (k === 'receiptFilePath' || k === 'publicKeyPath' || v === undefined) {
      continue;
    }
    cleaned[k] = v;
  }
  return sha256HexNode(canonicalJsonStringify(cleaned));
}

function writeAtomicUtf8File(filePath: string, content: string, mode = 0o644): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode });
  fs.renameSync(tmpPath, filePath);
}

function normalizeTier2Approvals(
  items?: readonly Tier2ApprovalAuditRecord[],
): Tier2ApprovalAuditRecord[] {
  if (!Array.isArray(items)) {
    return [];
  }
  const out: Tier2ApprovalAuditRecord[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    out.push({
      actionKind: item.actionKind,
      commandOrAction: String(item.commandOrAction ?? ''),
      approvedAt: String(item.approvedAt ?? new Date().toISOString()),
      ...(typeof item.stepIndex === 'number' ? { stepIndex: item.stepIndex } : {}),
    });
  }
  return out;
}

/**
 * Pure offline cryptographic audit verifier for `<workspaceRoot>/.kytin/receipts/`.
 * Accepts an optional pinned `pubkeyPem` override; otherwise reads `.kytin/receipts/public-key.pem`.
 */
export function verifyReceiptLedger(
  workspaceRoot: string,
  pubkeyPem?: string,
  options?: { readonly receiptsDir?: string },
): ReceiptLedgerVerificationResult {
  const resolvedRoot = path.resolve(workspaceRoot);
  const receiptsDir = options?.receiptsDir
    ? path.resolve(options.receiptsDir)
    : path.join(resolvedRoot, RECEIPTS_SUBDIR);
  const publicKeyPath = path.join(receiptsDir, PUBLIC_KEY_FILENAME);
  const indexPath = path.join(receiptsDir, LEDGER_INDEX_FILENAME);
  const verifiedAt = new Date().toISOString();

  const failResult = (
    tamperDetail: ReceiptLedgerTamperDetail,
    ctx: {
      publicKeyPath?: string | null;
      signerKeyFingerprint?: string | null;
      totalEntries?: number;
      verifiedCount?: number;
      revokedReceiptIds?: readonly string[];
      headSequence?: number;
      headSha256?: string | null;
    } = {},
  ): ReceiptLedgerVerificationResult => ({
    valid: false,
    workspaceRoot: resolvedRoot,
    receiptsDir,
    publicKeyPath: ctx.publicKeyPath ?? (fs.existsSync(publicKeyPath) ? publicKeyPath : null),
    signerKeyFingerprint: ctx.signerKeyFingerprint ?? null,
    totalEntries: ctx.totalEntries ?? 0,
    verifiedCount: ctx.verifiedCount ?? 0,
    revokedReceiptIds: ctx.revokedReceiptIds ?? [],
    headSequence: ctx.headSequence ?? 0,
    headSha256: ctx.headSha256 ?? null,
    tamperDetail,
    verifiedAt,
  });

  if (!fs.existsSync(receiptsDir)) {
    return {
      valid: true,
      workspaceRoot: resolvedRoot,
      receiptsDir,
      publicKeyPath: null,
      signerKeyFingerprint: pubkeyPem ? computePublicKeyFingerprintSha256(pubkeyPem) : null,
      totalEntries: 0,
      verifiedCount: 0,
      revokedReceiptIds: [],
      headSequence: 0,
      headSha256: null,
      tamperDetail: null,
      verifiedAt,
    };
  }

  const dirEntries = fs.readdirSync(receiptsDir, { withFileTypes: true });
  const diskJsonFiles: string[] = [];
  for (const dirent of dirEntries) {
    if (!dirent.isFile()) {
      continue;
    }
    const absFile = path.join(receiptsDir, dirent.name);
    const rawContent = fs.readFileSync(absFile, 'utf8');
    if (PRIVATE_KEY_PEM_MARKER_RE.test(rawContent)) {
      return failResult({
        code: 'PRIVATE_KEY_LEAK_DETECTED',
        ledgerSequence: 0,
        receiptId: null,
        fileName: dirent.name,
        field: 'file',
        message: `Forbidden private key PEM detected inside workspace receipts directory: ${dirent.name}.`,
      });
    }
    if (dirent.name.endsWith('.json') && dirent.name !== LEDGER_INDEX_FILENAME) {
      diskJsonFiles.push(dirent.name);
    }
  }

  const hasDiskPublicKey = fs.existsSync(publicKeyPath);
  const hasIndex = fs.existsSync(indexPath);

  if (diskJsonFiles.length === 0 && !hasIndex) {
    const resolvedPem =
      pubkeyPem ?? (hasDiskPublicKey ? fs.readFileSync(publicKeyPath, 'utf8') : null);
    return {
      valid: true,
      workspaceRoot: resolvedRoot,
      receiptsDir,
      publicKeyPath: hasDiskPublicKey ? publicKeyPath : null,
      signerKeyFingerprint: resolvedPem ? computePublicKeyFingerprintSha256(resolvedPem) : null,
      totalEntries: 0,
      verifiedCount: 0,
      revokedReceiptIds: [],
      headSequence: 0,
      headSha256: null,
      tamperDetail: null,
      verifiedAt,
    };
  }

  if (!pubkeyPem && !hasDiskPublicKey) {
    return failResult({
      code: 'MISSING_PUBLIC_KEY',
      ledgerSequence: 0,
      receiptId: null,
      fileName: PUBLIC_KEY_FILENAME,
      field: 'public-key.pem',
      message: `Missing Ed25519 verification public key at ${publicKeyPath}.`,
    });
  }

  const effectivePublicKeyPem = pubkeyPem ?? fs.readFileSync(publicKeyPath, 'utf8');
  let publicKeyObj: crypto.KeyObject;
  try {
    publicKeyObj = crypto.createPublicKey(effectivePublicKeyPem);
    if (publicKeyObj.asymmetricKeyType !== 'ed25519') {
      throw new Error(
        `Expected ed25519 public key, found "${String(publicKeyObj.asymmetricKeyType)}".`,
      );
    }
  } catch (err) {
    return failResult({
      code: 'INVALID_PUBLIC_KEY',
      ledgerSequence: 0,
      receiptId: null,
      fileName: pubkeyPem ? '<supplied-pubkey>' : PUBLIC_KEY_FILENAME,
      field: 'public-key.pem',
      message: `Invalid Ed25519 public key PEM: ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  const expectedKeyFingerprint = computePublicKeyFingerprintSha256(effectivePublicKeyPem);

  let orderedFileSpecs: Array<{
    readonly fileName: string;
    readonly expectedSeq?: number;
    readonly expectedReceiptId?: string;
    readonly expectedEnvelopeSha256?: string;
  }> = [];

  if (hasIndex) {
    let parsedIndex: PersistedLedgerIndex;
    try {
      parsedIndex = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as PersistedLedgerIndex;
      if (
        !parsedIndex ||
        parsedIndex.schemaVersion !== 1 ||
        !Array.isArray(parsedIndex.entries)
      ) {
        throw new Error('Malformed schemaVersion or entries[]');
      }
    } catch (err) {
      return failResult(
        {
          code: 'INVALID_INDEX',
          ledgerSequence: 0,
          receiptId: null,
          fileName: LEDGER_INDEX_FILENAME,
          field: 'ledger-index.json',
          message: `Corrupted ledger index: ${err instanceof Error ? err.message : String(err)}`,
        },
        { signerKeyFingerprint: expectedKeyFingerprint },
      );
    }

    const indexedNames = new Set<string>();
    for (const entry of parsedIndex.entries) {
      const targetPath = path.join(receiptsDir, entry.fileName);
      if (!fs.existsSync(targetPath)) {
        return failResult(
          {
            code: 'MISSING_RECEIPT',
            ledgerSequence: entry.ledgerSequence,
            receiptId: entry.receiptId,
            fileName: entry.fileName,
            field: 'file',
            expected: entry.fileName,
            actual: 'MISSING',
            message: `Receipt ledger sequence #${entry.ledgerSequence} (${entry.receiptId}) file "${entry.fileName}" was deleted or is missing.`,
          },
          {
            signerKeyFingerprint: expectedKeyFingerprint,
            totalEntries: parsedIndex.entries.length,
          },
        );
      }
      indexedNames.add(entry.fileName);
      orderedFileSpecs.push({
        fileName: entry.fileName,
        expectedSeq: entry.ledgerSequence,
        expectedReceiptId: entry.receiptId,
        expectedEnvelopeSha256: entry.envelopeSha256,
      });
    }

    for (const diskName of diskJsonFiles) {
      if (!indexedNames.has(diskName)) {
        return failResult(
          {
            code: 'UNINDEXED_RECEIPT',
            ledgerSequence: parsedIndex.entries.length + 1,
            receiptId: null,
            fileName: diskName,
            field: 'file',
            message: `Unindexed receipt JSON file "${diskName}" found inside .kytin/receipts/.`,
          },
          {
            signerKeyFingerprint: expectedKeyFingerprint,
            totalEntries: diskJsonFiles.length,
          },
        );
      }
    }
  } else {
    const preParsed: Array<{ fileName: string; seq: number }> = [];
    for (const fileName of diskJsonFiles) {
      try {
        const parsed = JSON.parse(
          fs.readFileSync(path.join(receiptsDir, fileName), 'utf8'),
        ) as Record<string, unknown>;
        const seq = typeof parsed['ledgerSequence'] === 'number' ? parsed['ledgerSequence'] : -1;
        preParsed.push({ fileName, seq });
      } catch (err) {
        return failResult(
          {
            code: 'INVALID_JSON',
            ledgerSequence: 0,
            receiptId: null,
            fileName,
            field: 'json',
            message: `Failed to parse receipt file "${fileName}": ${err instanceof Error ? err.message : String(err)}`,
          },
          {
            signerKeyFingerprint: expectedKeyFingerprint,
            totalEntries: diskJsonFiles.length,
          },
        );
      }
    }
    preParsed.sort((a, b) => a.seq - b.seq || a.fileName.localeCompare(b.fileName));
    orderedFileSpecs = preParsed.map((item) => ({ fileName: item.fileName }));
  }

  let expectedPrevSha = GENESIS_PREV_RECEIPT_HASH;
  let verifiedCount = 0;
  let headSequence = 0;
  let headSha256: string | null = null;
  const revokedSet = new Set<string>();

  for (let i = 0; i < orderedFileSpecs.length; i++) {
    const spec = orderedFileSpecs[i]!;
    const expectedSeq = i + 1;
    const filePath = path.join(receiptsDir, spec.fileName);

    let parsed: Record<string, unknown>;
    try {
      const raw = fs.readFileSync(filePath, 'utf8');
      const obj = JSON.parse(raw) as unknown;
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('Receipt JSON root must be an object.');
      }
      parsed = obj as Record<string, unknown>;
    } catch (err) {
      return failResult(
        {
          code: 'INVALID_JSON',
          ledgerSequence: expectedSeq,
          receiptId: spec.expectedReceiptId ?? null,
          fileName: spec.fileName,
          field: 'json',
          message: `Receipt "${spec.fileName}" contains invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    const receiptId = typeof parsed['receiptId'] === 'string' ? parsed['receiptId'] : null;
    const actualSeq = parsed['ledgerSequence'];

    if (actualSeq !== expectedSeq) {
      return failResult(
        {
          code: 'SEQUENCE_GAP',
          ledgerSequence: expectedSeq,
          receiptId,
          fileName: spec.fileName,
          field: 'ledgerSequence',
          expected: String(expectedSeq),
          actual: String(actualSeq),
          message: `Ledger sequence gap/mismatch in "${spec.fileName}": expected ledgerSequence=${expectedSeq}, got ${String(actualSeq)}.`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    const actualPrevSha = parsed['prevReceiptSha256'];
    if (actualPrevSha !== expectedPrevSha) {
      return failResult(
        {
          code: 'BROKEN_HASH_CHAIN',
          ledgerSequence: expectedSeq,
          receiptId,
          fileName: spec.fileName,
          field: 'prevReceiptSha256',
          expected: expectedPrevSha,
          actual: String(actualPrevSha),
          message: `Hash-chain mismatch at ledgerSequence #${expectedSeq} ("${spec.fileName}"): prevReceiptSha256 does not match preceding receipt digest.`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    const actualFingerprint = parsed['signerKeyFingerprint'];
    if (actualFingerprint !== expectedKeyFingerprint) {
      return failResult(
        {
          code: 'KEY_FINGERPRINT_MISMATCH',
          ledgerSequence: expectedSeq,
          receiptId,
          fileName: spec.fileName,
          field: 'signerKeyFingerprint',
          expected: expectedKeyFingerprint,
          actual: String(actualFingerprint),
          message: `Signer key fingerprint mismatch at ledgerSequence #${expectedSeq} ("${spec.fileName}").`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    const recomputedPayloadSha = computeCanonicalReceiptPayloadSha256(parsed);
    const actualPayloadSha = parsed['canonicalPayloadSha256'];
    if (actualPayloadSha !== recomputedPayloadSha) {
      return failResult(
        {
          code: 'PAYLOAD_TAMPERED',
          ledgerSequence: expectedSeq,
          receiptId,
          fileName: spec.fileName,
          field: 'canonicalPayloadSha256',
          expected: recomputedPayloadSha,
          actual: String(actualPayloadSha),
          message: `Payload tamper detected at ledgerSequence #${expectedSeq} ("${spec.fileName}"): canonicalPayloadSha256 mismatch.`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    const sigBase64 = parsed['ed25519SignatureBase64'];
    let sigValid = false;
    if (typeof sigBase64 === 'string' && sigBase64.length > 0) {
      try {
        sigValid = crypto.verify(
          null,
          Buffer.from(recomputedPayloadSha, 'utf8'),
          publicKeyObj,
          Buffer.from(sigBase64, 'base64'),
        );
      } catch {
        sigValid = false;
      }
    }

    if (!sigValid) {
      return failResult(
        {
          code: 'INVALID_SIGNATURE',
          ledgerSequence: expectedSeq,
          receiptId,
          fileName: spec.fileName,
          field: 'ed25519SignatureBase64',
          message: `Ed25519 signature verification FAILED at ledgerSequence #${expectedSeq} ("${spec.fileName}").`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    const envelopeSha = computeSignedEnvelopeChainSha256(parsed);
    if (spec.expectedEnvelopeSha256 && envelopeSha !== spec.expectedEnvelopeSha256) {
      return failResult(
        {
          code: 'PAYLOAD_TAMPERED',
          ledgerSequence: expectedSeq,
          receiptId,
          fileName: spec.fileName,
          field: 'envelopeSha256',
          expected: spec.expectedEnvelopeSha256,
          actual: envelopeSha,
          message: `Envelope digest mismatch against ledger-index.json at ledgerSequence #${expectedSeq} ("${spec.fileName}").`,
        },
        {
          signerKeyFingerprint: expectedKeyFingerprint,
          totalEntries: orderedFileSpecs.length,
          verifiedCount,
          revokedReceiptIds: Array.from(revokedSet),
          headSequence,
          headSha256,
        },
      );
    }

    if (
      parsed['entryKind'] === 'revocation_tombstone' &&
      parsed['revoked'] === true &&
      typeof parsed['revokedTargetReceiptId'] === 'string' &&
      parsed['revokedTargetReceiptId'].trim().length > 0
    ) {
      revokedSet.add(parsed['revokedTargetReceiptId'].trim());
    }

    verifiedCount += 1;
    headSequence = expectedSeq;
    headSha256 = envelopeSha;
    expectedPrevSha = envelopeSha;
  }

  return {
    valid: true,
    workspaceRoot: resolvedRoot,
    receiptsDir,
    publicKeyPath: hasDiskPublicKey ? publicKeyPath : null,
    signerKeyFingerprint: expectedKeyFingerprint,
    totalEntries: orderedFileSpecs.length,
    verifiedCount,
    revokedReceiptIds: Array.from(revokedSet),
    headSequence,
    headSha256,
    tamperDetail: null,
    verifiedAt,
  };
}

export const verifyWorkspaceReceiptLedger = verifyReceiptLedger;

export class KytinReceiptLedgerSigner {
  private readonly _vault: KytinSecretVault;
  private readonly _allowEphemeralRamFallback: boolean;
  private _ephemeralRamKeypair: DeviceEd25519Keypair | null = null;
  private readonly _workspaceLocks = new Map<string, Promise<unknown>>();
  private readonly _virtualWorkspaceHeads = new Map<
    string,
    { headSequence: number; headSha256: string }
  >();

  public constructor(options: KytinReceiptLedgerSignerOptions) {
    this._vault = options.secretVault;
    this._allowEphemeralRamFallback = options.allowEphemeralRamKeyWhenVaultUnavailable ?? false;
  }

  private _getOrCreateDeviceKeypair(): DeviceEd25519Keypair {
    if (this._vault.isEncryptionAvailable()) {
      return this._vault.getOrCreateDeviceEd25519Keypair();
    }
    if (!this._allowEphemeralRamFallback) {
      return this._vault.getOrCreateDeviceEd25519Keypair();
    }
    if (!this._ephemeralRamKeypair) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });
      const publicKeyPem = `${String(publicKey).trim()}\n`;
      const privateKeyPem = `${String(privateKey).trim()}\n`;
      this._ephemeralRamKeypair = {
        algorithm: 'ed25519',
        privateKeyPem,
        publicKeyPem,
        fingerprintSha256: computePublicKeyFingerprintSha256(publicKeyPem),
        createdAt: new Date().toISOString(),
      };
    }
    return this._ephemeralRamKeypair;
  }

  private async _withWorkspaceLock<T>(
    workspaceRoot: string,
    fn: () => Promise<T> | T,
  ): Promise<T> {
    const key = path.resolve(workspaceRoot);
    const prior = this._workspaceLocks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const nextGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prior.catch(() => {}).then(() => nextGate);
    this._workspaceLocks.set(key, tail);

    await prior.catch(() => {});
    try {
      return await fn();
    } finally {
      release();
      if (this._workspaceLocks.get(key) === tail) {
        this._workspaceLocks.delete(key);
      }
    }
  }

  private _readExistingIndexOrReconstruct(
    receiptsDir: string,
    signerKeyFingerprint: string,
  ): PersistedLedgerIndex {
    const indexPath = path.join(receiptsDir, LEDGER_INDEX_FILENAME);
    if (fs.existsSync(indexPath)) {
      const parsed = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as PersistedLedgerIndex;
      if (parsed && parsed.schemaVersion === 1 && Array.isArray(parsed.entries)) {
        return parsed;
      }
    }
    return {
      schemaVersion: 1,
      signerKeyFingerprint,
      headSequence: 0,
      headSha256: GENESIS_PREV_RECEIPT_HASH,
      updatedAt: new Date().toISOString(),
      entries: [],
    };
  }

  private _ensurePublicKeyExported(
    receiptsDir: string,
    keypair: DeviceEd25519Keypair,
  ): string {
    fs.mkdirSync(receiptsDir, { recursive: true });
    const publicKeyPath = path.join(receiptsDir, PUBLIC_KEY_FILENAME);
    if (!fs.existsSync(publicKeyPath)) {
      writeAtomicUtf8File(publicKeyPath, keypair.publicKeyPem, 0o644);
    } else {
      const existingPem = fs.readFileSync(publicKeyPath, 'utf8').trim();
      if (existingPem !== keypair.publicKeyPem.trim()) {
        const indexPath = path.join(receiptsDir, LEDGER_INDEX_FILENAME);
        if (!fs.existsSync(indexPath)) {
          writeAtomicUtf8File(publicKeyPath, keypair.publicKeyPem, 0o644);
        }
      }
    }
    return publicKeyPath;
  }

  public async signAndAppendReceipt(
    workspaceRoot: string,
    payload: ReceiptSignInput,
  ): Promise<SignedReceiptEnvelope> {
    return this._withWorkspaceLock(workspaceRoot, () => {
      const cleanPayload = stripForbiddenSecretFields(payload);
      const resolvedRoot = path.resolve(workspaceRoot);
      const receiptsDir = path.join(resolvedRoot, RECEIPTS_SUBDIR);
      const keypair = this._getOrCreateDeviceKeypair();
      const workspaceExistsOnDisk = fs.existsSync(resolvedRoot);
      const publicKeyPath = workspaceExistsOnDisk
        ? this._ensurePublicKeyExported(receiptsDir, keypair)
        : path.join(receiptsDir, PUBLIC_KEY_FILENAME);

      const safeReceiptId = sanitizeReceiptFilenameId(cleanPayload.receiptId);
      const fileName = `${safeReceiptId}.json`;
      const receiptFilePath = path.join(receiptsDir, fileName);

      const index = workspaceExistsOnDisk
        ? this._readExistingIndexOrReconstruct(receiptsDir, keypair.fingerprintSha256)
        : null;
      const virtualState = !workspaceExistsOnDisk
        ? (this._virtualWorkspaceHeads.get(resolvedRoot) ?? {
            headSequence: 0,
            headSha256: GENESIS_PREV_RECEIPT_HASH,
          })
        : null;
      const ledgerSequence = (index ? index.headSequence : virtualState!.headSequence) + 1;
      const prevReceiptSha256 =
        ledgerSequence === 1
          ? GENESIS_PREV_RECEIPT_HASH
          : index
            ? index.headSha256
            : virtualState!.headSha256;
      const signedAt = new Date().toISOString();

      const raw = cleanPayload.rawReceipt;
      const affectedPaths = cleanPayload.affectedPaths ?? raw?.affected_paths;
      const patchSha256 =
        cleanPayload.patchSha256 ?? raw?.patch_sha256 ?? cleanPayload.manifestSha256;
      const checkpointId = cleanPayload.checkpointId ?? raw?.checkpoint_id ?? null;
      const approvedAt = cleanPayload.approvedAt ?? raw?.approved_at ?? signedAt;
      const receiptSha256 = cleanPayload.receiptSha256 ?? raw?.receipt_sha256 ?? null;
      const prBadgeMarkdown = cleanPayload.prBadgeMarkdown ?? raw?.pr_badge_markdown;
      const entryKind: ReceiptLedgerEntryKind = cleanPayload.entryKind ?? 'receipt';

      const unsignedBody: Record<string, unknown> = {
        schemaVersion: 1,
        entryKind,
        receiptId: cleanPayload.receiptId,
        jobId: cleanPayload.jobId,
        workspaceId: cleanPayload.workspaceId,
        ledgerSequence,
        prevReceiptSha256,
        manifestSha256: cleanPayload.manifestSha256,
        patchSha256,
        ...(affectedPaths ? { affectedPaths: [...affectedPaths] } : {}),
        ...(checkpointId !== undefined ? { checkpointId } : {}),
        symbolicVerdict: String(cleanPayload.symbolicVerdict),
        vScore:
          typeof cleanPayload.vScore === 'number' && Number.isFinite(cleanPayload.vScore)
            ? cleanPayload.vScore
            : null,
        gPiAction: String(cleanPayload.gPiAction),
        empiricalVerified: Boolean(cleanPayload.empiricalVerified),
        residualTension:
          typeof cleanPayload.residualTension === 'number' &&
          Number.isFinite(cleanPayload.residualTension)
            ? cleanPayload.residualTension
            : 0,
        tier2Approvals: normalizeTier2Approvals(cleanPayload.tier2Approvals),
        revoked: false,
        revokedTargetReceiptId: null,
        revocationReason: null,
        signedAt,
        signerKeyFingerprint: keypair.fingerprintSha256,
        receipt_id: cleanPayload.receiptId,
        job_id: cleanPayload.jobId,
        workspace_id: cleanPayload.workspaceId,
        patch_sha256: patchSha256,
        manifest_sha256: cleanPayload.manifestSha256,
        ...(affectedPaths ? { affected_paths: [...affectedPaths] } : {}),
        ...(checkpointId ? { checkpoint_id: checkpointId } : {}),
        approved_at: approvedAt,
        ...(receiptSha256 ? { receipt_sha256: receiptSha256 } : {}),
        ...(prBadgeMarkdown ? { pr_badge_markdown: prBadgeMarkdown } : {}),
        ...(raw?.viability !== undefined ? { viability: raw.viability } : {}),
        ...(raw?.sandbox !== undefined ? { sandbox: raw.sandbox } : {}),
      };

      if (PRIVATE_KEY_PEM_MARKER_RE.test(JSON.stringify(unsignedBody))) {
        throw new Error(
          'Security violation: refusing to sign or persist receipt containing private key PEM material.',
        );
      }

      const canonicalPayloadSha256 = computeCanonicalReceiptPayloadSha256(unsignedBody);
      const privateKeyObj = crypto.createPrivateKey(keypair.privateKeyPem);
      const ed25519SignatureBase64 = crypto
        .sign(null, Buffer.from(canonicalPayloadSha256, 'utf8'), privateKeyObj)
        .toString('base64');

      const signedEnvelope: SignedReceiptEnvelope = {
        ...(unsignedBody as unknown as SignedReceiptEnvelope),
        canonicalPayloadSha256,
        ed25519SignatureBase64,
      };

      const persistedObj = stripTransientPathFields(signedEnvelope);
      const envelopeSha256 = computeSignedEnvelopeChainSha256(persistedObj);
      if (workspaceExistsOnDisk && index) {
        ensureKytinGitignoreSync(resolvedRoot);
        writeAtomicUtf8File(receiptFilePath, `${JSON.stringify(persistedObj, null, 2)}\n`, 0o644);

        const nextIndex: PersistedLedgerIndex = {
          schemaVersion: 1,
          signerKeyFingerprint: keypair.fingerprintSha256,
          headSequence: ledgerSequence,
          headSha256: envelopeSha256,
          updatedAt: signedAt,
          entries: [
            ...index.entries,
            {
              ledgerSequence,
              receiptId: cleanPayload.receiptId,
              fileName,
              entryKind,
              envelopeSha256,
            },
          ],
        };
        writeAtomicUtf8File(
          path.join(receiptsDir, LEDGER_INDEX_FILENAME),
          `${JSON.stringify(nextIndex, null, 2)}\n`,
          0o644,
        );
      } else {
        this._virtualWorkspaceHeads.set(resolvedRoot, {
          headSequence: ledgerSequence,
          headSha256: envelopeSha256,
        });
      }

      return {
        ...signedEnvelope,
        receiptFilePath,
        publicKeyPath,
      };
    });
  }

  public async revokeReceipt(
    workspaceRoot: string,
    receiptId: string,
    reason: string,
  ): Promise<SignedReceiptEnvelope> {
    return this._withWorkspaceLock(workspaceRoot, () => {
      const resolvedRoot = path.resolve(workspaceRoot);
      const receiptsDir = path.join(resolvedRoot, RECEIPTS_SUBDIR);
      const keypair = this._getOrCreateDeviceKeypair();
      const workspaceExistsOnDisk = fs.existsSync(resolvedRoot);
      const publicKeyPath = workspaceExistsOnDisk
        ? this._ensurePublicKeyExported(receiptsDir, keypair)
        : path.join(receiptsDir, PUBLIC_KEY_FILENAME);

      const targetSafeId = sanitizeReceiptFilenameId(receiptId);
      const index = workspaceExistsOnDisk
        ? this._readExistingIndexOrReconstruct(receiptsDir, keypair.fingerprintSha256)
        : null;
      const virtualState = !workspaceExistsOnDisk
        ? (this._virtualWorkspaceHeads.get(resolvedRoot) ?? {
            headSequence: 0,
            headSha256: GENESIS_PREV_RECEIPT_HASH,
          })
        : null;
      const ledgerSequence = (index ? index.headSequence : virtualState!.headSequence) + 1;
      const prevReceiptSha256 =
        ledgerSequence === 1
          ? GENESIS_PREV_RECEIPT_HASH
          : index
            ? index.headSha256
            : virtualState!.headSha256;

      let origJobId = 'revocation';
      let origWorkspaceId = path.basename(resolvedRoot) || 'workspace';
      let origManifestSha = sha256HexNode(`revocation:${receiptId}`);
      let origVerdict = 'REVOKED';
      let origVScore: number | null = null;
      let origGPi = 'SANDBOX_COMMIT';
      let origEmpirical = false;
      let origResidual = 0;

      const originalFile = path.join(receiptsDir, `${targetSafeId}.json`);
      if (fs.existsSync(originalFile)) {
        try {
          const orig = JSON.parse(fs.readFileSync(originalFile, 'utf8')) as Record<string, unknown>;
          if (typeof orig['jobId'] === 'string') {
            origJobId = orig['jobId'];
          }
          if (typeof orig['workspaceId'] === 'string') {
            origWorkspaceId = orig['workspaceId'];
          }
          if (typeof orig['manifestSha256'] === 'string') {
            origManifestSha = orig['manifestSha256'];
          }
          if (typeof orig['symbolicVerdict'] === 'string') {
            origVerdict = orig['symbolicVerdict'];
          }
          if (typeof orig['vScore'] === 'number') {
            origVScore = orig['vScore'];
          }
          if (typeof orig['gPiAction'] === 'string') {
            origGPi = orig['gPiAction'];
          }
          if (typeof orig['empiricalVerified'] === 'boolean') {
            origEmpirical = orig['empiricalVerified'];
          }
          if (typeof orig['residualTension'] === 'number') {
            origResidual = orig['residualTension'];
          }
        } catch {
          // Proceed appending tombstone with safe metadata
        }
      }

      const tombstoneReceiptId = `revoke_${targetSafeId}_seq${ledgerSequence}`;
      const fileName = `${tombstoneReceiptId}.json`;
      const receiptFilePath = path.join(receiptsDir, fileName);
      const signedAt = new Date().toISOString();
      const cleanedReason = stripForbiddenSecretFields((reason ?? '').trim() || 'Revoked by user');

      const unsignedBody: Record<string, unknown> = {
        schemaVersion: 1,
        entryKind: 'revocation_tombstone',
        receiptId: tombstoneReceiptId,
        jobId: origJobId,
        workspaceId: origWorkspaceId,
        ledgerSequence,
        prevReceiptSha256,
        manifestSha256: origManifestSha,
        symbolicVerdict: origVerdict,
        vScore: origVScore,
        gPiAction: origGPi,
        empiricalVerified: origEmpirical,
        residualTension: origResidual,
        tier2Approvals: [],
        revoked: true,
        revokedTargetReceiptId: receiptId,
        revocationReason: cleanedReason,
        signedAt,
        signerKeyFingerprint: keypair.fingerprintSha256,
      };

      const canonicalPayloadSha256 = computeCanonicalReceiptPayloadSha256(unsignedBody);
      const privateKeyObj = crypto.createPrivateKey(keypair.privateKeyPem);
      const ed25519SignatureBase64 = crypto
        .sign(null, Buffer.from(canonicalPayloadSha256, 'utf8'), privateKeyObj)
        .toString('base64');

      const tombstoneEnvelope: SignedReceiptEnvelope = {
        ...(unsignedBody as unknown as SignedReceiptEnvelope),
        canonicalPayloadSha256,
        ed25519SignatureBase64,
      };

      const persistedObj = stripTransientPathFields(tombstoneEnvelope);
      const envelopeSha256 = computeSignedEnvelopeChainSha256(persistedObj);
      if (workspaceExistsOnDisk && index) {
        ensureKytinGitignoreSync(resolvedRoot);
        writeAtomicUtf8File(receiptFilePath, `${JSON.stringify(persistedObj, null, 2)}\n`, 0o644);

        const nextIndex: PersistedLedgerIndex = {
          schemaVersion: 1,
          signerKeyFingerprint: keypair.fingerprintSha256,
          headSequence: ledgerSequence,
          headSha256: envelopeSha256,
          updatedAt: signedAt,
          entries: [
            ...index.entries,
            {
              ledgerSequence,
              receiptId: tombstoneReceiptId,
              fileName,
              entryKind: 'revocation_tombstone',
              envelopeSha256,
            },
          ],
        };
        writeAtomicUtf8File(
          path.join(receiptsDir, LEDGER_INDEX_FILENAME),
          `${JSON.stringify(nextIndex, null, 2)}\n`,
          0o644,
        );
      } else {
        this._virtualWorkspaceHeads.set(resolvedRoot, {
          headSequence: ledgerSequence,
          headSha256: envelopeSha256,
        });
      }

      return {
        ...tombstoneEnvelope,
        receiptFilePath,
        publicKeyPath,
      };
    });
  }

  public async verifyReceiptLedger(
    workspaceRoot: string,
    pubkeyPem?: string,
  ): Promise<ReceiptLedgerVerificationResult> {
    return verifyReceiptLedger(workspaceRoot, pubkeyPem);
  }
}

export { KytinReceiptLedgerSigner as ReceiptLedgerSigner };
