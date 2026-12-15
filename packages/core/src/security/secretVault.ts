/**
 * Encrypted-at-Rest Local Secret Vault (`security/secretVault.ts`).
 *
 * Security Guarantees:
 *   1. Encrypted at Rest (`node:crypto` AES-256-GCM):
 *      - Uses an injected OS keychain hook (`IKytinSafeStorage`) when provided, OR defaults to
 *        authenticated `node:crypto` AES-256-GCM encryption backed by `crypto.scryptSync` key
 *        derivation over a `0o600` local machine keyfile (or caller-supplied `passphrase`).
 *      - Every encrypted blob carries a fresh 16-byte random salt, 12-byte random GCM IV, and
 *        16-byte authentication tag with AAD binding. Zero plaintext secrets ever touch the vault JSON.
 *   2. Consumer Web-Cookie Rejection:
 *      - Rejects empty keys, control characters, cookie K/V strings, and forbidden consumer schemes
 *        (`session_cookie`, `browser_token`, `web_cookie`, etc.).
 *   3. Stores BYOK keys (`gemini`, `claude`, `grok`, and custom OpenAI-compatible providers)
 *      plus the device Ed25519 receipt-signing private key (`getOrCreateDeviceEd25519Keypair`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import {
  CLOUD_BYOK_PROVIDERS,
  type CloudBYOKProvider,
  type ProviderKeyStatus,
} from '../common/types.js';
import { scrubInlineSecretTokens } from '../common/liveEventBus.js';

export class SecretVaultUnavailableError extends Error {
  public constructor(
    message = 'Secret vault encryption backend is unavailable; refusing plaintext storage.',
  ) {
    super(message);
    this.name = 'SecretVaultUnavailableError';
  }
}

export class InvalidBYOKKeyError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'InvalidBYOKKeyError';
  }
}

const FORBIDDEN_COOKIE_SCHEMES = new Set([
  'session_cookie',
  'browser_token',
  'cookie',
  'web_cookie',
  'web_session',
  'browser_cookie',
]);

const COOKIE_VALUE_PATTERNS: readonly RegExp[] = [
  /(?:session_cookie|browser_token)/i,
  /^\s*(?:cookie|set-cookie)\s*:/i,
  /(?:^|[;\s])(?:__Secure-|__Host-|sessionid=|sid=|cf_clearance=|auth_session=)/i,
];

const CONTROL_OR_WHITESPACE_RE = /[\s\x00-\x1f\x7f]/;
const PROVIDER_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,95}$/;
const PEM_PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----[\s\S]*?-----END(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----/g;

export function redactSecretValue(
  text: string,
  ...secrets: Array<string | null | undefined>
): string {
  if (!text) {
    return text;
  }
  let cleaned = text.replace(PEM_PRIVATE_KEY_BLOCK_RE, '[REDACTED_PRIVATE_KEY]');
  for (const secret of secrets) {
    if (!secret) {
      continue;
    }
    const trimmed = secret.trim();
    const candidates = [secret, trimmed, encodeURIComponent(trimmed)].filter(
      (item) => item.length > 0,
    );
    if (trimmed.includes('\n')) {
      for (const line of trimmed.split(/\r?\n/)) {
        const cleanLine = line.trim();
        if (cleanLine.length >= 12 && !cleanLine.startsWith('-----')) {
          candidates.push(cleanLine);
        }
      }
    }
    for (const token of candidates) {
      if (cleaned.includes(token)) {
        cleaned = cleaned.split(token).join('[REDACTED_API_KEY]');
      }
    }
  }
  return scrubInlineSecretTokens(cleaned);
}

export type VaultProviderId = CloudBYOKProvider | 'openai_compatible' | (string & {});

export function assertValidVaultProviderId(provider: string): string {
  const trimmed = (provider ?? '').trim();
  if (!trimmed || !PROVIDER_ID_RE.test(trimmed)) {
    throw new InvalidBYOKKeyError(`Unsupported or malformed BYOK provider ID "${String(provider)}".`);
  }
  return trimmed;
}

export function validateBYOKApiKeyInput(
  provider: VaultProviderId,
  apiKey: string,
  authScheme = 'api_key',
): string {
  const validProvider = assertValidVaultProviderId(provider);

  const normalizedScheme = (authScheme ?? '').trim().toLowerCase();
  if (FORBIDDEN_COOKIE_SCHEMES.has(normalizedScheme)) {
    throw new InvalidBYOKKeyError(
      `Consumer web-cookie auth scheme "${normalizedScheme}" is strictly forbidden for ${validProvider}; supply an official API key with authScheme="api_key".`,
    );
  }
  if (normalizedScheme !== 'api_key') {
    throw new InvalidBYOKKeyError(
      `Unsupported authScheme "${normalizedScheme}" for ${validProvider}; only "api_key" is allowed.`,
    );
  }

  if (typeof apiKey !== 'string' || apiKey.trim().length === 0) {
    throw new InvalidBYOKKeyError(`${validProvider} BYOK API key cannot be empty or whitespace.`);
  }

  const trimmed = apiKey.trim();
  for (const pattern of COOKIE_VALUE_PATTERNS) {
    if (pattern.test(trimmed)) {
      throw new InvalidBYOKKeyError(
        `Consumer session_cookie / browser_token credentials are strictly rejected for ${validProvider}; provide an official developer API key.`,
      );
    }
  }

  if (trimmed.includes(';') || trimmed.includes('=')) {
    throw new InvalidBYOKKeyError(
      `Malformed ${validProvider} API key: cookie-style key/value pairs are forbidden.`,
    );
  }

  if (CONTROL_OR_WHITESPACE_RE.test(apiKey)) {
    throw new InvalidBYOKKeyError(
      `Malformed ${validProvider} API key: whitespace and control characters are forbidden.`,
    );
  }

  if (trimmed.length < 8) {
    throw new InvalidBYOKKeyError(
      `Malformed ${validProvider} API key: key length is below minimum threshold.`,
    );
  }

  return trimmed;
}

// ---------------------------------------------------------------------------
// `node:crypto` AES-256-GCM + `scryptSync` Default Encrypted Backend
// ---------------------------------------------------------------------------

export interface IKytinSafeStorage {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
  getSelectedStorageBackend?(): string;
}

const AES_GCM_ENVELOPE_VERSION = 1;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + SALT_BYTES + IV_BYTES + TAG_BYTES;
const VAULT_GCM_AAD = Buffer.from('kytin-secret-vault:aes-256-gcm:v1', 'utf8');

export interface NodeAesGcmStorageOptions {
  readonly keyFilePath: string;
  readonly passphrase?: string;
}

export function createNodeAes256GcmSafeStorage(
  options: NodeAesGcmStorageOptions,
): IKytinSafeStorage {
  const resolvedKeyFile = path.resolve(options.keyFilePath);

  const resolveMasterSecret = (): Buffer => {
    if (options.passphrase && options.passphrase.length > 0) {
      return Buffer.from(options.passphrase, 'utf8');
    }
    if (fs.existsSync(resolvedKeyFile)) {
      const hex = fs.readFileSync(resolvedKeyFile, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(hex)) {
        return Buffer.from(hex, 'hex');
      }
    }
    const dir = path.dirname(resolvedKeyFile);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const generated = crypto.randomBytes(32);
    const tmpKeyPath = `${resolvedKeyFile}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpKeyPath, `${generated.toString('hex')}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.renameSync(tmpKeyPath, resolvedKeyFile);
    return generated;
  };

  return {
    isEncryptionAvailable(): boolean {
      return true;
    },

    getSelectedStorageBackend(): string {
      return 'node:crypto:aes-256-gcm+scrypt';
    },

    encryptString(plainText: string): Buffer {
      const masterSecret = resolveMasterSecret();
      const salt = crypto.randomBytes(SALT_BYTES);
      const iv = crypto.randomBytes(IV_BYTES);
      const derivedKey = crypto.scryptSync(masterSecret, salt, 32);

      const cipher = crypto.createCipheriv('aes-256-gcm', derivedKey, iv);
      cipher.setAAD(VAULT_GCM_AAD);
      const ciphertext = Buffer.concat([
        cipher.update(plainText, 'utf8'),
        cipher.final(),
      ]);
      const authTag = cipher.getAuthTag();

      const header = Buffer.from([AES_GCM_ENVELOPE_VERSION]);
      return Buffer.concat([header, salt, iv, authTag, ciphertext]);
    },

    decryptString(encrypted: Buffer): string {
      if (!Buffer.isBuffer(encrypted) || encrypted.length < HEADER_BYTES) {
        throw new SecretVaultUnavailableError('Malformed AES-256-GCM vault ciphertext envelope.');
      }
      const version = encrypted[0];
      if (version !== AES_GCM_ENVELOPE_VERSION) {
        throw new SecretVaultUnavailableError(
          `Unsupported AES-256-GCM vault envelope version "${String(version)}".`,
        );
      }

      const salt = encrypted.subarray(1, 1 + SALT_BYTES);
      const iv = encrypted.subarray(1 + SALT_BYTES, 1 + SALT_BYTES + IV_BYTES);
      const authTag = encrypted.subarray(
        1 + SALT_BYTES + IV_BYTES,
        HEADER_BYTES,
      );
      const ciphertext = encrypted.subarray(HEADER_BYTES);

      const masterSecret = resolveMasterSecret();
      const derivedKey = crypto.scryptSync(masterSecret, salt, 32);

      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', derivedKey, iv);
        decipher.setAAD(VAULT_GCM_AAD);
        decipher.setAuthTag(authTag);
        const plain = Buffer.concat([
          decipher.update(ciphertext),
          decipher.final(),
        ]);
        return plain.toString('utf8');
      } catch {
        throw new SecretVaultUnavailableError(
          'AES-256-GCM authentication tag verification failed while decrypting secret vault.',
        );
      }
    },
  };
}

// ---------------------------------------------------------------------------
// `KytinSecretVault`
// ---------------------------------------------------------------------------

interface EncryptedDeviceSigningKeyRecord {
  algorithm: 'ed25519';
  ciphertextBase64: string;
  publicKeyPem: string;
  fingerprintSha256: string;
  createdAt: string;
}

export interface DeviceEd25519Keypair {
  readonly algorithm: 'ed25519';
  readonly privateKeyPem: string;
  readonly publicKeyPem: string;
  readonly fingerprintSha256: string;
  readonly createdAt: string;
}

export interface DeviceEd25519PublicKeyInfo {
  readonly algorithm: 'ed25519';
  readonly publicKeyPem: string;
  readonly fingerprintSha256: string;
  readonly createdAt: string;
}

interface EncryptedVaultFileSchema {
  schemaVersion: 1;
  entries: Record<string, { ciphertextBase64: string; updatedAt: string }>;
  deviceSigningKey?: EncryptedDeviceSigningKeyRecord;
}

export interface KytinSecretVaultOptions {
  /** Path to encrypted vault JSON file (defaults to `~/.kytin/vault.enc.json`). */
  readonly storagePath?: string;
  /** Optional OS keychain / Electron safeStorage / VS Code SecretStorage adapter hook. */
  readonly safeStorage?: IKytinSafeStorage;
  /** Optional custom path for the `0o600` local AES-256-GCM master keyfile. */
  readonly masterKeyPath?: string;
  /** Optional passphrase for `scryptSync` key derivation. */
  readonly passphrase?: string;
}

export class KytinSecretVault {
  public readonly storagePath: string;
  private readonly _safeStorage: IKytinSafeStorage;

  public constructor(options: KytinSecretVaultOptions = {}) {
    const defaultVaultPath = path.join(os.homedir(), '.kytin', 'vault.enc.json');
    this.storagePath = path.resolve(options.storagePath ?? defaultVaultPath);
    const defaultKeyPath =
      options.masterKeyPath ??
      path.join(path.dirname(this.storagePath), `.${path.basename(this.storagePath)}.key`);

    this._safeStorage =
      options.safeStorage ??
      createNodeAes256GcmSafeStorage({
        keyFilePath: defaultKeyPath,
        passphrase: options.passphrase,
      });
  }

  public isEncryptionAvailable(): boolean {
    return Boolean(this._safeStorage && this._safeStorage.isEncryptionAvailable());
  }

  private _requireAvailableSafeStorage(): IKytinSafeStorage {
    if (!this._safeStorage || !this._safeStorage.isEncryptionAvailable()) {
      throw new SecretVaultUnavailableError();
    }
    return this._safeStorage;
  }

  private _readStoreDisk(): EncryptedVaultFileSchema {
    if (!fs.existsSync(this.storagePath)) {
      return { schemaVersion: 1, entries: {} };
    }
    const raw = fs.readFileSync(this.storagePath, 'utf8');
    const parsed = JSON.parse(raw) as EncryptedVaultFileSchema;
    if (
      !parsed ||
      parsed.schemaVersion !== 1 ||
      typeof parsed.entries !== 'object' ||
      parsed.entries === null
    ) {
      throw new SecretVaultUnavailableError('Corrupted encrypted secret vault envelope on disk.');
    }
    return parsed;
  }

  private _writeStoreDisk(data: EncryptedVaultFileSchema): void {
    const dir = path.dirname(this.storagePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.storagePath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.renameSync(tmpPath, this.storagePath);
  }

  public setProviderKey(
    provider: VaultProviderId,
    apiKey: string,
    authScheme = 'api_key',
  ): ProviderKeyStatus {
    const validProvider = assertValidVaultProviderId(provider);
    const validatedKey = validateBYOKApiKeyInput(validProvider, apiKey, authScheme);
    const backend = this._requireAvailableSafeStorage();

    try {
      const encryptedBuffer = backend.encryptString(validatedKey);
      if (!Buffer.isBuffer(encryptedBuffer) || encryptedBuffer.length === 0) {
        throw new SecretVaultUnavailableError('Encryption backend returned an empty ciphertext buffer.');
      }
      const store = this._readStoreDisk();
      store.entries[validProvider] = {
        ciphertextBase64: encryptedBuffer.toString('base64'),
        updatedAt: new Date().toISOString(),
      };
      this._writeStoreDisk(store);
      return { provider: validProvider, configured: true };
    } catch (err) {
      if (err instanceof SecretVaultUnavailableError || err instanceof InvalidBYOKKeyError) {
        throw err;
      }
      const rawMsg = err instanceof Error ? err.message : String(err);
      throw new SecretVaultUnavailableError(
        `Failed to encrypt BYOK key in vault: ${redactSecretValue(rawMsg, apiKey, validatedKey)}`,
      );
    }
  }

  public deleteProviderKey(provider: VaultProviderId): ProviderKeyStatus {
    const validProvider = assertValidVaultProviderId(provider);
    this._requireAvailableSafeStorage();
    const store = this._readStoreDisk();
    if (store.entries[validProvider]) {
      delete store.entries[validProvider];
      this._writeStoreDisk(store);
    }
    return { provider: validProvider, configured: false };
  }

  public getProviderStatus(provider: VaultProviderId): ProviderKeyStatus {
    const validProvider = assertValidVaultProviderId(provider);
    if (!this._safeStorage || !this._safeStorage.isEncryptionAvailable()) {
      return { provider: validProvider, configured: false };
    }
    if (!fs.existsSync(this.storagePath)) {
      return { provider: validProvider, configured: false };
    }
    const store = this._readStoreDisk();
    const entry = store.entries[validProvider];
    return {
      provider: validProvider,
      configured: Boolean(
        entry &&
          typeof entry.ciphertextBase64 === 'string' &&
          entry.ciphertextBase64.length > 0,
      ),
    };
  }

  public hasProviderKey(provider: VaultProviderId): boolean {
    try {
      return this.getProviderStatus(provider).configured;
    } catch {
      return false;
    }
  }

  public listProviderStatuses(): ProviderKeyStatus[] {
    const baseStatuses = CLOUD_BYOK_PROVIDERS.map((p) => this.getProviderStatus(p));
    if (!fs.existsSync(this.storagePath) || !this.isEncryptionAvailable()) {
      return baseStatuses;
    }
    const store = this._readStoreDisk();
    const known = new Set<string>(CLOUD_BYOK_PROVIDERS);
    for (const key of Object.keys(store.entries).sort()) {
      if (!known.has(key)) {
        baseStatuses.push(this.getProviderStatus(key));
      }
    }
    return baseStatuses;
  }

  /**
   * Decrypts a stored BYOK key strictly for outbound provider HTTP headers.
   * Never expose the returned plaintext string in configs, receipts, or logs.
   */
  public resolveProviderKey(provider: VaultProviderId): string {
    const validProvider = assertValidVaultProviderId(provider);
    const backend = this._requireAvailableSafeStorage();
    const store = this._readStoreDisk();
    const entry = store.entries[validProvider];
    if (!entry || !entry.ciphertextBase64) {
      throw new InvalidBYOKKeyError(
        `No BYOK API key is configured in KytinSecretVault for provider "${validProvider}".`,
      );
    }
    const cipherBuf = Buffer.from(entry.ciphertextBase64, 'base64');
    const decrypted = backend.decryptString(cipherBuf);
    return validateBYOKApiKeyInput(validProvider, decrypted, 'api_key');
  }

  public resolveKeyForMainHeader(provider: VaultProviderId): string {
    return this.resolveProviderKey(provider);
  }

  /**
   * Auto-generates and encrypts the local device Ed25519 receipt-signing keypair inside
   * `KytinSecretVault`. The private key is NEVER written to `.kytin/receipts/` or `config.json`.
   */
  public getOrCreateDeviceEd25519Keypair(): DeviceEd25519Keypair {
    const backend = this._requireAvailableSafeStorage();
    const store = this._readStoreDisk();
    const existing = store.deviceSigningKey;

    if (
      existing &&
      existing.algorithm === 'ed25519' &&
      typeof existing.ciphertextBase64 === 'string' &&
      existing.ciphertextBase64.length > 0 &&
      typeof existing.publicKeyPem === 'string' &&
      existing.publicKeyPem.includes('BEGIN PUBLIC KEY')
    ) {
      const privateKeyPem = backend.decryptString(
        Buffer.from(existing.ciphertextBase64, 'base64'),
      );
      const fingerprintSha256 =
        existing.fingerprintSha256 ||
        crypto.createHash('sha256').update(existing.publicKeyPem.trim(), 'utf8').digest('hex');
      return {
        algorithm: 'ed25519',
        privateKeyPem,
        publicKeyPem: existing.publicKeyPem,
        fingerprintSha256,
        createdAt: existing.createdAt,
      };
    }

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const publicKeyPem = `${String(publicKey).trim()}\n`;
    const privateKeyPem = `${String(privateKey).trim()}\n`;
    const fingerprintSha256 = crypto
      .createHash('sha256')
      .update(publicKeyPem.trim(), 'utf8')
      .digest('hex');
    const encryptedBuffer = backend.encryptString(privateKeyPem);
    if (!Buffer.isBuffer(encryptedBuffer) || encryptedBuffer.length === 0) {
      throw new SecretVaultUnavailableError(
        'Encryption backend returned an empty ciphertext buffer while encrypting Ed25519 signing key.',
      );
    }

    const createdAt = new Date().toISOString();
    store.deviceSigningKey = {
      algorithm: 'ed25519',
      ciphertextBase64: encryptedBuffer.toString('base64'),
      publicKeyPem,
      fingerprintSha256,
      createdAt,
    };
    this._writeStoreDisk(store);

    return {
      algorithm: 'ed25519',
      privateKeyPem,
      publicKeyPem,
      fingerprintSha256,
      createdAt,
    };
  }

  public getDeviceEd25519PublicKey(): DeviceEd25519PublicKeyInfo | null {
    if (!fs.existsSync(this.storagePath)) {
      return null;
    }
    const store = this._readStoreDisk();
    const existing = store.deviceSigningKey;
    if (!existing || !existing.publicKeyPem) {
      return null;
    }
    return {
      algorithm: 'ed25519',
      publicKeyPem: existing.publicKeyPem,
      fingerprintSha256: existing.fingerprintSha256,
      createdAt: existing.createdAt,
    };
  }

  public toJSON(): { providers: ProviderKeyStatus[] } {
    return { providers: this.listProviderStatuses() };
  }

  public toString(): string {
    return '[KytinSecretVault redacted]';
  }

  public [util.inspect.custom](): string {
    const summary = this.listProviderStatuses()
      .map((s) => `${s.provider}:${s.configured ? 'configured' : 'unset'}`)
      .join(', ');
    return `<KytinSecretVault ${summary}>`;
  }
}
