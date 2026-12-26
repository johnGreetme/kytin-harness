import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  encryptBufferWithMasterSecret,
  GENESIS_PREV_RECEIPT_HASH,
  InMemoryMasterKeyStore,
  InvalidBYOKKeyError,
  KytinReceiptLedgerSigner,
  KytinRoutingConfigStore,
  KytinSecretVault,
  OsKeychainMasterKeyStore,
  redactSecretValue,
  SecretVaultUnavailableError,
  stripForbiddenSecretFields,
  verifyReceiptLedger,
  type KeychainCommandRunner,
} from '../src/index.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('KytinSecretVault encrypts BYOK keys and Ed25519 signing keys at rest with AES-256-GCM and rejects web cookies', () => {
  const tmpDir = makeTempDir('kytin-vault-test-');
  try {
    const vaultPath = path.join(tmpDir, 'vault.enc.json');
    const sharedKeyStore = new InMemoryMasterKeyStore();
    const vault = new KytinSecretVault({
      storagePath: vaultPath,
      masterKeyStore: sharedKeyStore,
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

    // Reloading vault from disk with same master key store recovers keys identically
    const reloaded = new KytinSecretVault({
      storagePath: vaultPath,
      masterKeyStore: sharedKeyStore,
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
      masterKeyStore: new InMemoryMasterKeyStore(),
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

test('P0-B Master-Key Custody: stdin-only OsKeychainMasterKeyStore, fail-closed headless default, KYTIN_VAULT_MASTER_KEY, and verified legacy vault.master.key migration + unlink', () => {
  const tmpDir = makeTempDir('kytin-keycustody-test-');
  try {
    const sampleKeyHex = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    // 1. OsKeychainMasterKeyStore passes secrets strictly via stdin across darwin, linux, and win32 (NEVER in argv!)
    for (const platform of ['darwin', 'linux', 'win32'] as const) {
      let storedSecret: string | null = null;
      const recordedCalls: Array<{
        command: string;
        args: readonly string[];
        input: string | undefined;
      }> = [];

      const mockRunner: KeychainCommandRunner = (command, args, opts) => {
        recordedCalls.push({ command, args, input: opts.input });
        // CRITICAL: Master key must NEVER appear in argv (`ps` process listing)!
        for (const arg of args) {
          assert.equal(
            arg.includes(sampleKeyHex),
            false,
            `Master key leaked into ${platform} argv: ${command} ${args.join(' ')}`,
          );
        }

        if (platform === 'darwin') {
          assert.deepEqual(args, ['-i'], 'macOS security CLI must run in interactive stdin -i mode');
          const inp = opts.input ?? '';
          if (inp.includes('default-keychain')) {
            return { status: 0, stdout: '"/Users/test/Library/Keychains/login.keychain-db"\n', stderr: '' };
          }
          if (inp.includes('add-generic-password')) {
            const m = /-w "([0-9a-f]{64})"/i.exec(inp);
            storedSecret = m?.[1] ?? null;
            return { status: 0, stdout: '', stderr: '' };
          }
          if (inp.includes('find-generic-password')) {
            return storedSecret
              ? { status: 0, stdout: `${storedSecret}\n`, stderr: '' }
              : { status: 44, stdout: '', stderr: 'SecKeychainSearchCopyNext: The specified item could not be found.' };
          }
          if (inp.includes('delete-generic-password')) {
            storedSecret = null;
            return { status: 0, stdout: '', stderr: '' };
          }
        }

        if (platform === 'linux') {
          if (args.includes('--version')) {
            return { status: 0, stdout: 'secret-tool 0.21', stderr: '' };
          }
          if (args[0] === 'store') {
            storedSecret = (opts.input ?? '').trim();
            return { status: 0, stdout: '', stderr: '' };
          }
          if (args[0] === 'lookup') {
            if (args.includes('__kytin_probe__')) {
              return { status: 1, stdout: '', stderr: '' };
            }
            return storedSecret
              ? { status: 0, stdout: `${storedSecret}\n`, stderr: '' }
              : { status: 1, stdout: '', stderr: '' };
          }
          if (args[0] === 'clear') {
            storedSecret = null;
            return { status: 0, stdout: '', stderr: '' };
          }
        }

        if (platform === 'win32') {
          const psScript = args.at(-1) ?? '';
          if (psScript.includes('System.Security') && psScript.includes('WriteLine("OK")')) {
            return { status: 0, stdout: 'OK\n', stderr: '' };
          }
          if (psScript.includes('ProtectedData]::Protect')) {
            storedSecret = (opts.input ?? '').trim();
            return { status: 0, stdout: '', stderr: '' };
          }
          if (psScript.includes('ProtectedData]::Unprotect')) {
            return storedSecret
              ? { status: 0, stdout: `${storedSecret}\n`, stderr: '' }
              : { status: 3, stdout: '', stderr: '' };
          }
          if (psScript.includes('Remove-Item')) {
            storedSecret = null;
            return { status: 0, stdout: '', stderr: '' };
          }
        }

        return { status: 1, stdout: '', stderr: 'Unhandled mock command' };
      };

      const store = new OsKeychainMasterKeyStore({
        platform,
        service: 'com.kytin.test',
        account: 'acct-test',
        win32DpapiBlobPath: path.join(tmpDir, 'win32.dpapi'),
        env: platform === 'linux' ? { DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' } : {},
        runner: mockRunner,
      });
      assert.equal(store.isAvailable(), true);
      assert.equal(store.getMasterKeyHex(), null);
      store.setMasterKeyHex(sampleKeyHex);

      // Read back via a fresh OsKeychainMasterKeyStore instance (bypassing in-memory cache)
      const readerStore = new OsKeychainMasterKeyStore({
        platform,
        service: 'com.kytin.test',
        account: 'acct-test',
        win32DpapiBlobPath: path.join(tmpDir, 'win32.dpapi'),
        env: platform === 'linux' ? { DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' } : {},
        runner: mockRunner,
      });
      assert.equal(readerStore.getMasterKeyHex(), sampleKeyHex);
      store.deleteMasterKey();
      assert.ok(recordedCalls.length >= 3);
    }

    // 2. Fail-Closed Headless Default: no keychain + no KYTIN_VAULT_MASTER_KEY -> throws & creates ZERO keyfile!
    const headlessVaultPath = path.join(tmpDir, 'headless', 'vault.enc.json');
    const headlessKeyPath = path.join(tmpDir, 'headless', 'vault.master.key');
    const unavailableKeychainRunner: KeychainCommandRunner = () => ({
      status: 127,
      stdout: '',
      stderr: 'secret-tool: not found',
      error: new Error('ENOENT'),
    });

    const failClosedVault = new KytinSecretVault({
      storagePath: headlessVaultPath,
      legacyMasterKeyPath: headlessKeyPath,
      platform: 'linux',
      env: {}, // No DBUS_SESSION_BUS_ADDRESS, no KYTIN_VAULT_MASTER_KEY, no KYTIN_ALLOW_INSECURE_KEYFILE
      keychainCommandRunner: unavailableKeychainRunner,
    });
    assert.equal(failClosedVault.isEncryptionAvailable(), false);
    assert.throws(
      () => failClosedVault.setProviderKey('gemini', 'AIzaSyFailClosedHeadlessKey123456'),
      SecretVaultUnavailableError,
    );
    assert.equal(
      fs.existsSync(headlessKeyPath),
      false,
      'Fail-closed headless vault must NEVER create a plaintext vault.master.key',
    );

    // 3. Headless `KYTIN_VAULT_MASTER_KEY` env var works cleanly without creating any keyfile on disk
    const envVault = new KytinSecretVault({
      storagePath: headlessVaultPath,
      legacyMasterKeyPath: headlessKeyPath,
      platform: 'linux',
      env: { KYTIN_VAULT_MASTER_KEY: sampleKeyHex },
      keychainCommandRunner: unavailableKeychainRunner,
    });
    envVault.setProviderKey('claude', 'sk-ant-api03-headlessEnvMasterKey987654321');
    assert.equal(fs.existsSync(headlessKeyPath), false);
    const envReloaded = new KytinSecretVault({
      storagePath: headlessVaultPath,
      legacyMasterKeyPath: headlessKeyPath,
      platform: 'linux',
      env: { KYTIN_VAULT_MASTER_KEY: sampleKeyHex },
      keychainCommandRunner: unavailableKeychainRunner,
    });
    assert.equal(
      envReloaded.resolveProviderKey('claude'),
      'sk-ant-api03-headlessEnvMasterKey987654321',
    );

    // 4. Explicit opt-in `KYTIN_ALLOW_INSECURE_KEYFILE=1` emits visible warning & enforces 0600 permissions
    const warnings: string[] = [];
    const optInDir = path.join(tmpDir, 'optin');
    const optInKeyPath = path.join(optInDir, 'vault.master.key');
    const optInVault = new KytinSecretVault({
      storagePath: path.join(optInDir, 'vault.enc.json'),
      legacyMasterKeyPath: optInKeyPath,
      platform: 'linux',
      env: { KYTIN_ALLOW_INSECURE_KEYFILE: '1' },
      keychainCommandRunner: unavailableKeychainRunner,
      onWarning: (w) => warnings.push(w),
    });
    optInVault.setProviderKey('grok', 'xai-OptInKeyfileFallbackKey123456789');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /KYTIN SECURITY WARNING/);
    assert.equal(fs.existsSync(optInKeyPath), true);
    if (process.platform !== 'win32') {
      const mode = fs.statSync(optInKeyPath).mode & 0o777;
      assert.equal(mode, 0o600);
    }

    // 5. Automatic One-Time Migration from legacy `vault.master.key` -> secure store + verified decryption + unlink!
    const migDir = path.join(tmpDir, 'migration');
    fs.mkdirSync(migDir, { recursive: true });
    const legacyKeyHex = crypto.randomBytes(32).toString('hex');
    const legacyKeyFile = path.join(migDir, 'vault.master.key');
    const legacyVaultFile = path.join(migDir, 'vault.enc.json');
    fs.writeFileSync(legacyKeyFile, `${legacyKeyHex}\n`, { encoding: 'utf8', mode: 0o600 });

    // Pre-encrypt a legacy vault.enc.json containing both a BYOK secret and an Ed25519 private key
    const legacyGeminiKey = 'AIzaSyLegacyVaultSecretToMigrate123456789';
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pubDer = publicKey.export({ type: 'spki', format: 'der' });
    const fp = crypto.createHash('sha256').update(pubDer).digest('hex');
    const legacySecretBuf = Buffer.from(legacyKeyHex, 'hex');

    fs.writeFileSync(
      legacyVaultFile,
      JSON.stringify(
        {
          schemaVersion: 1,
          entries: {
            gemini: {
              ciphertextBase64: encryptBufferWithMasterSecret(
                legacyGeminiKey,
                legacySecretBuf,
              ).toString('base64'),
              updatedAt: '2026-01-01T00:00:00Z',
            },
          },
          deviceSigningKey: {
            algorithm: 'ed25519',
            ciphertextBase64: encryptBufferWithMasterSecret(privPem, legacySecretBuf).toString(
              'base64',
            ),
            publicKeyPem: pubPem,
            fingerprintSha256: fp,
            createdAt: '2026-01-01T00:00:00Z',
          },
        },
        null,
        2,
      ),
      'utf8',
    );

    // 5a. Broken keychain readback MUST abort migration and leave legacy vault.master.key intact!
    const brokenStore = {
      backendName: 'broken:keychain',
      isAvailable: () => true,
      getMasterKeyHex: () => 'f'.repeat(64), // Mismatched readback!
      setMasterKeyHex: () => {},
    };
    assert.throws(
      () =>
        new KytinSecretVault({
          storagePath: legacyVaultFile,
          legacyMasterKeyPath: legacyKeyFile,
          masterKeyStore: brokenStore,
        }),
      SecretVaultUnavailableError,
    );
    assert.equal(
      fs.existsSync(legacyKeyFile),
      true,
      'Failed round-trip readback must NEVER unlink legacy vault.master.key',
    );

    // 5b. Healthy secure store migrates key, verifies vault decryption, and unlinks legacy vault.master.key!
    const targetSecureStore = new InMemoryMasterKeyStore();
    const migratedVault = new KytinSecretVault({
      storagePath: legacyVaultFile,
      legacyMasterKeyPath: legacyKeyFile,
      masterKeyStore: targetSecureStore,
    });
    assert.equal(migratedVault.migratedLegacyKeyfile, true);
    assert.equal(
      fs.existsSync(legacyKeyFile),
      false,
      'Migrated legacy vault.master.key must be unlinked after verified decryption',
    );
    assert.equal(targetSecureStore.getMasterKeyHex(), legacyKeyHex);
    assert.equal(migratedVault.resolveProviderKey('gemini'), legacyGeminiKey);
    assert.equal(migratedVault.getOrCreateDeviceEd25519Keypair().fingerprintSha256, fp);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
