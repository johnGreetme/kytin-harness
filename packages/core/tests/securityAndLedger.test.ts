import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  GENESIS_PREV_RECEIPT_HASH,
  InvalidBYOKKeyError,
  KytinReceiptLedgerSigner,
  KytinRoutingConfigStore,
  KytinSecretVault,
  redactSecretValue,
  stripForbiddenSecretFields,
  verifyReceiptLedger,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('KytinSecretVault encrypts BYOK keys and Ed25519 signing keys at rest with AES-256-GCM and rejects web cookies', () => {
  const tmpDir = makeTempDir('kytin-vault-test-');
  try {
    const vaultPath = path.join(tmpDir, 'vault.enc.json');
    const keyPath = path.join(tmpDir, 'vault.master.key');
    const vault = new KytinSecretVault({
      storagePath: vaultPath,
      masterKeyPath: keyPath,
    });

    const geminiSecret = 'AIzaSyTestOfficialDeveloperKey987654321';
    const customSecret = 'sk-proj-CustomOpenAiCompatibleKey123456';
    vault.setProviderKey('gemini', geminiSecret);
    vault.setProviderKey('openai_compatible', customSecret);

    assert.equal(vault.hasProviderKey('gemini'), true);
    assert.equal(vault.resolveProviderKey('gemini'), geminiSecret);
    assert.equal(vault.resolveProviderKey('openai_compatible'), customSecret);

    const keypair = vault.getOrCreateDeviceEd25519Keypair();
    assert.equal(keypair.algorithm, 'ed25519');
    assert.match(keypair.publicKeyPem, /BEGIN PUBLIC KEY/);
    assert.match(keypair.privateKeyPem, /BEGIN PRIVATE KEY/);

    // Verify raw vault file on disk contains ZERO plaintext API keys or private key PEM
    const rawVaultJson = fs.readFileSync(vaultPath, 'utf8');
    assert.equal(rawVaultJson.includes(geminiSecret), false);
    assert.equal(rawVaultJson.includes(customSecret), false);
    assert.equal(rawVaultJson.includes('BEGIN PRIVATE KEY'), false);

    // Reloading vault from disk with same master key recovers keys identically
    const reloaded = new KytinSecretVault({
      storagePath: vaultPath,
      masterKeyPath: keyPath,
    });
    assert.equal(reloaded.resolveProviderKey('gemini'), geminiSecret);
    assert.equal(
      reloaded.getOrCreateDeviceEd25519Keypair().fingerprintSha256,
      keypair.fingerprintSha256,
    );

    // Consumer cookies / browser tokens strictly rejected
    assert.throws(
      () => vault.setProviderKey('claude', 'sk-ant-valid12345678', 'session_cookie'),
      InvalidBYOKKeyError,
    );
    assert.throws(
      () => vault.setProviderKey('grok', '__Secure-sessionid=abc123; Path=/'),
      InvalidBYOKKeyError,
    );

    // Redaction scrubs API keys and PEM private keys
    const leaked = `Bearer ${geminiSecret} and ${keypair.privateKeyPem}`;
    const scrubbed = redactSecretValue(leaked, geminiSecret);
    assert.equal(scrubbed.includes(geminiSecret), false);
    assert.equal(scrubbed.includes('BEGIN PRIVATE KEY'), false);
    assert.match(scrubbed, /\[REDACTED_API_KEY\]/);
    assert.match(scrubbed, /\[REDACTED_PRIVATE_KEY\]/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('KytinRoutingConfigStore persists non-secret preferences and recursively strips secret fields', () => {
  const tmpDir = makeTempDir('kytin-config-test-');
  try {
    const configPath = path.join(tmpDir, 'config.json');
    const store = new KytinRoutingConfigStore({ configPath });

    const dirtyInput = {
      defaultAutonomyMode: 'auto_certified',
      strictAirGapMode: true,
      airGapAllowedLanCidrs: ['192.168.1.0/24'],
      apiKey: 'sk-ant-secretShouldNeverPersist123456',
      nested: {
        privateKeyPem: '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----',
        safeLabel: 'keep-me',
      },
    };
    const stripped = stripForbiddenSecretFields(dirtyInput);
    assert.equal('apiKey' in stripped, false);
    assert.deepEqual(stripped['nested'], { safeLabel: 'keep-me' });

    // Pre-seed a polluted config file on disk and confirm load strips secrets
    fs.writeFileSync(configPath, JSON.stringify(dirtyInput, null, 2), 'utf8');
    const store2 = new KytinRoutingConfigStore({ configPath });
    const cfg = store2.getConfig();
    assert.equal(cfg.defaultAutonomyMode, 'auto_certified');
    assert.equal(cfg.strictAirGapMode, true);
    assert.deepEqual(cfg.airGapAllowedLanCidrs, ['192.168.1.0/24']);

    store.updateConfig({
      strictAirGapMode: true,
      customSidecarPath: '/opt/kytin/kytin-certifier',
      onboardingCompleted: true,
    });
    const rawSaved = fs.readFileSync(configPath, 'utf8');
    assert.equal(rawSaved.includes('sk-ant-'), false);
    assert.equal(rawSaved.includes('PRIVATE KEY'), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Ed25519 ReceiptLedgerSigner hash-chains from GENESIS, signs revocation tombstones, and detects 1-byte tamper', async () => {
  const tmpDir = makeTempDir('kytin-ledger-test-');
  try {
    const workspaceRoot = path.join(tmpDir, 'workspace');
    fs.mkdirSync(workspaceRoot, { recursive: true });

    const vault = new KytinSecretVault({
      storagePath: path.join(tmpDir, 'vault.enc.json'),
      masterKeyPath: path.join(tmpDir, 'vault.key'),
    });
    const signer = new KytinReceiptLedgerSigner({ secretVault: vault });

    const env1 = await signer.signAndAppendReceipt(workspaceRoot, {
      receiptId: 'rcpt_001',
      workspaceId: 'ws_ledger',
      jobId: 'job_1',
      manifestSha256: '1'.repeat(64),
      symbolicVerdict: 'SAT',
      vScore: 0.91,
      gPiAction: 'SANDBOX_COMMIT',
      empiricalVerified: true,
      residualTension: 0.0,
      affectedPaths: ['src/ledger.ts'],
      tier2Approvals: [
        {
          actionKind: 'shell',
          commandOrAction: 'npm test',
          approvedAt: '2026-01-01T00:00:00Z',
          stepIndex: 2,
        },
      ],
    });
    assert.equal(env1.ledgerSequence, 1);
    assert.equal(env1.prevReceiptSha256, GENESIS_PREV_RECEIPT_HASH);
    assert.ok(fs.existsSync(path.join(workspaceRoot, '.kytin', 'receipts', 'public-key.pem')));

    const env2 = await signer.signAndAppendReceipt(workspaceRoot, {
      receiptId: 'rcpt_002',
      workspaceId: 'ws_ledger',
      jobId: 'job_2',
      manifestSha256: '2'.repeat(64),
      symbolicVerdict: 'SAT',
      vScore: 0.74,
      gPiAction: 'SANDBOX_COMMIT',
      empiricalVerified: true,
      residualTension: 0.0,
      affectedPaths: ['src/account.ts'],
    });
    assert.equal(env2.ledgerSequence, 2);
    assert.notEqual(env2.prevReceiptSha256, GENESIS_PREV_RECEIPT_HASH);

    // Revoke rcpt_001 via append-only signed tombstone
    const tombstone = await signer.revokeReceipt(
      workspaceRoot,
      'rcpt_001',
      'Superseded by stricter overdraft invariant',
    );
    assert.equal(tombstone.entryKind, 'revocation_tombstone');
    assert.equal(tombstone.ledgerSequence, 3);
    assert.equal(tombstone.revokedTargetReceiptId, 'rcpt_001');

    // Verify full hash chain & Ed25519 signatures (both on-disk pubkey and pinned pubkey)
    const pinnedPubKey = vault.getOrCreateDeviceEd25519Keypair().publicKeyPem;
    const verified = verifyReceiptLedger(workspaceRoot, pinnedPubKey);
    assert.equal(verified.valid, true);
    assert.equal(verified.totalEntries, 3);
    assert.equal(verified.verifiedCount, 3);
    assert.deepEqual(verified.revokedReceiptIds, ['rcpt_001']);
    assert.equal(verified.tamperDetail, null);

    // Verify pinned wrong public key fails deterministically
    const wrongKeyPair = crypto.generateKeyPairSync('ed25519');
    const wrongPubPem = wrongKeyPair.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const wrongKeyResult = verifyReceiptLedger(workspaceRoot, wrongPubPem);
    assert.equal(wrongKeyResult.valid, false);

    // 1-byte tamper inside rcpt_002.json payload -> PAYLOAD_TAMPERED
    const rcpt2Path = env2.receiptFilePath!;
    const originalRcpt2Raw = fs.readFileSync(rcpt2Path, 'utf8');
    const mutatedJson = JSON.parse(originalRcpt2Raw) as Record<string, unknown>;
    mutatedJson['vScore'] = 0.99; // 1-field tamper without valid re-signature
    fs.writeFileSync(rcpt2Path, JSON.stringify(mutatedJson, null, 2), 'utf8');

    const tamperedCheck = verifyReceiptLedger(workspaceRoot);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.tamperDetail?.code, 'PAYLOAD_TAMPERED');
    assert.equal(tamperedCheck.tamperDetail?.ledgerSequence, 2);

    // Restore payload, then corrupt 1 byte of Ed25519 signature -> INVALID_SIGNATURE
    const sigCorrupted = JSON.parse(originalRcpt2Raw) as Record<string, unknown>;
    const origSigBuf = Buffer.from(String(sigCorrupted['ed25519SignatureBase64']), 'base64');
    origSigBuf[0] = origSigBuf[0]! ^ 0xff;
    sigCorrupted['ed25519SignatureBase64'] = origSigBuf.toString('base64');
    fs.writeFileSync(rcpt2Path, JSON.stringify(sigCorrupted, null, 2), 'utf8');

    const forgedSigCheck = verifyReceiptLedger(workspaceRoot);
    assert.equal(forgedSigCheck.valid, false);
    assert.equal(forgedSigCheck.tamperDetail?.code, 'INVALID_SIGNATURE');

    // Restore, then delete receipt #2 -> MISSING_RECEIPT
    fs.unlinkSync(rcpt2Path);
    const missingCheck = verifyReceiptLedger(workspaceRoot);
    assert.equal(missingCheck.valid, false);
    assert.equal(missingCheck.tamperDetail?.code, 'MISSING_RECEIPT');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
