/**
 * Encrypted-at-Rest Local Secret Vault & Master-Key Custody (`security/secretVault.ts`).
 *
 * Security Guarantees:
 *   1. Pluggable Master-Key Custody (`IKytinMasterKeyStore`):
 *      - `SecretStorageMasterKeyStore` (VS Code `ExtensionContext.secrets` / `vscode.SecretStorage`)
 *      - `OsKeychainMasterKeyStore` (zero-native-addon OS keychain via stdin: macOS `/usr/bin/security -i`,
 *        Linux `secret-tool`, Windows PowerShell DPAPI — master key NEVER appears in `ps` / `argv`)
 *      - Ephemeral `process.env.KYTIN_VAULT_MASTER_KEY` for headless / CI environments
 *      - **Fail-Closed Headless Default:** Refuses to silently create a plaintext `~/.kytin/vault.master.key`
 *        when no OS keychain, `SecretStorage`, or `KYTIN_VAULT_MASTER_KEY` is available. A `chmod 0600`
 *        keyfile fallback is permitted ONLY on explicit opt-in (`KYTIN_ALLOW_INSECURE_KEYFILE=1` or
 *        `allowInsecureKeyfile: true`) with a visible stderr warning.
 *   2. Automatic One-Time Legacy Migration:
 *      - When a legacy `~/.kytin/vault.master.key` exists and a secure store (`SecretStorage` or OS Keychain)
 *        is available, imports the key into the secure store, verifies round-trip readback + AES-256-GCM
 *        decryption of all existing vault entries and the Ed25519 signing key, and unlinks the legacy keyfile.
 *   3. Encrypted at Rest (`node:crypto` AES-256-GCM + `scryptSync`):
 *      - Fresh 16-byte random salt, 12-byte random GCM IV, and 16-byte auth tag with AAD binding per entry.
 *   4. Consumer Web-Cookie Rejection:
 *      - Rejects empty keys, control characters, cookie K/V strings, and forbidden consumer schemes.
 */

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import { scrubInlineSecretTokens } from '../common/liveEventBus.js';
import {
  CLOUD_BYOK_PROVIDERS,
  type CloudBYOKProvider,
  type ProviderKeyStatus,
} from '../common/types.js';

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
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const PEM_PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----[\s\S]*?-----END(?:\s+[A-Z0-9]+)?\s+PRIVATE\s+KEY-----/g;

export const DEFAULT_KEYCHAIN_SERVICE = 'com.kytin.harness.vault';
export const DEFAULT_KEYCHAIN_ACCOUNT = 'master-key-v1';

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
// Pluggable Master-Key Custody (`IKytinMasterKeyStore` + OS Keychain + RAM)
// ---------------------------------------------------------------------------

export interface IKytinMasterKeyStore {
  readonly backendName: string;
  isAvailable(): boolean;
  getMasterKeyHex(): string | null;
  setMasterKeyHex(masterKeyHex: string): void;
  deleteMasterKey?(): void;
}

export class InMemoryMasterKeyStore implements IKytinMasterKeyStore {
  public readonly backendName = 'memory:ephemeral';
  private _keyHex: string | null;

  public constructor(initialKeyHex?: string) {
    if (initialKeyHex !== undefined) {
      const clean = initialKeyHex.trim().toLowerCase();
      if (!HEX_64_RE.test(clean)) {
        throw new SecretVaultUnavailableError(
          'InMemoryMasterKeyStore initialKeyHex must be a 64-character hex string.',
        );
      }
      this._keyHex = clean;
    } else {
      this._keyHex = null;
    }
  }

  public isAvailable(): boolean {
    return true;
  }

  public getMasterKeyHex(): string | null {
    return this._keyHex;
  }

  public setMasterKeyHex(masterKeyHex: string): void {
    const clean = masterKeyHex.trim().toLowerCase();
    if (!HEX_64_RE.test(clean)) {
      throw new SecretVaultUnavailableError(
        'Master key stored in InMemoryMasterKeyStore must be a 64-character hex string.',
      );
    }
    this._keyHex = clean;
  }

  public deleteMasterKey(): void {
    this._keyHex = null;
  }
}

export interface KeychainCommandResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly error?: Error;
}

export type KeychainCommandRunner = (
  command: string,
  args: readonly string[],
  options: {
    readonly input?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly timeoutMs?: number;
  },
) => KeychainCommandResult;

function defaultKeychainCommandRunner(
  command: string,
  args: readonly string[],
  options: {
    readonly input?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly timeoutMs?: number;
  },
): KeychainCommandResult {
  const res = spawnSync(command, [...args], {
    shell: false,
    encoding: 'utf8',
    windowsHide: true,
    timeout: options.timeoutMs ?? 8_000,
    ...(options.input !== undefined ? { input: options.input } : {}),
    ...(options.env ? { env: options.env } : {}),
  });
  return {
    status: res.status,
    stdout: typeof res.stdout === 'string' ? res.stdout : '',
    stderr: typeof res.stderr === 'string' ? res.stderr : '',
    ...(res.error ? { error: res.error } : {}),
  };
}

export interface OsKeychainMasterKeyStoreOptions {
  readonly platform?: NodeJS.Platform;
  readonly service?: string;
  readonly account?: string;
  readonly win32DpapiBlobPath?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homedir?: string;
  readonly runner?: KeychainCommandRunner;
}

function sanitizeKeychainToken(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9._:-]/g, '_').trim();
  if (!cleaned) {
    throw new SecretVaultUnavailableError('Invalid empty keychain service/account identifier.');
  }
  return cleaned;
}

function extract64HexToken(text: string): string | null {
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim().replace(/^security>\s*/i, '').trim();
    if (HEX_64_RE.test(trimmed)) {
      return trimmed.toLowerCase();
    }
  }
  const inline = /\b([0-9a-f]{64})\b/i.exec(text);
  return inline ? inline[1]!.toLowerCase() : null;
}

const WIN32_DPAPI_STORE_PS = [
  'Add-Type -AssemblyName System.Security;',
  '$secret = [Console]::In.ReadLine();',
  'if (-not $secret) { exit 2 };',
  '$bytes = [System.Text.Encoding]::UTF8.GetBytes($secret.Trim());',
  '$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);',
  '$dir = [System.IO.Path]::GetDirectoryName($env:KYTIN_DPAPI_FILE);',
  'if ($dir) { [System.IO.Directory]::CreateDirectory($dir) | Out-Null };',
  '[System.IO.File]::WriteAllBytes($env:KYTIN_DPAPI_FILE, $enc);',
].join(' ');

const WIN32_DPAPI_READ_PS = [
  'if (-not (Test-Path -LiteralPath $env:KYTIN_DPAPI_FILE)) { exit 3 };',
  'Add-Type -AssemblyName System.Security;',
  '$enc = [System.IO.File]::ReadAllBytes($env:KYTIN_DPAPI_FILE);',
  '$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);',
  '[Console]::Out.WriteLine([System.Text.Encoding]::UTF8.GetString($dec));',
].join(' ');

const WIN32_DPAPI_DELETE_PS =
  'if (Test-Path -LiteralPath $env:KYTIN_DPAPI_FILE) { Remove-Item -LiteralPath $env:KYTIN_DPAPI_FILE -Force }';

/**
 * Zero-native-addon OS Keychain / DPAPI master-key store passing secrets strictly over `stdin`
 * (never exposing master keys in `ps` / `argv` process listings).
 */
export class OsKeychainMasterKeyStore implements IKytinMasterKeyStore {
  public readonly backendName: string;
  private readonly _platform: NodeJS.Platform;
  private readonly _service: string;
  private readonly _account: string;
  private readonly _win32DpapiFile: string;
  private readonly _env: Readonly<Record<string, string | undefined>>;
  private readonly _runner: KeychainCommandRunner;
  private _availabilityCache: boolean | null = null;
  private _cachedHex: string | null = null;

  public constructor(options: OsKeychainMasterKeyStoreOptions = {}) {
    this._platform = options.platform ?? process.platform;
    this._service = sanitizeKeychainToken(options.service ?? DEFAULT_KEYCHAIN_SERVICE);
    this._account = sanitizeKeychainToken(options.account ?? DEFAULT_KEYCHAIN_ACCOUNT);
    this._env = options.env ?? process.env;
    this._runner = options.runner ?? defaultKeychainCommandRunner;

    const homedir = options.homedir ?? os.homedir();
    const localAppData = (
      this._env['LOCALAPPDATA'] ?? path.win32.join(homedir, 'AppData', 'Local')
    ).trim();
    this._win32DpapiFile =
      options.win32DpapiBlobPath ??
      path.win32.join(localAppData, 'Kytin', `${this._account}.dpapi.bin`);
    this.backendName = `os-keychain:${this._platform}`;
  }

  public isAvailable(): boolean {
    if (this._availabilityCache !== null) {
      return this._availabilityCache;
    }

    if (this._platform === 'darwin') {
      const res = this._runner('/usr/bin/security', ['-i'], {
        input: 'default-keychain\n',
        env: this._env as NodeJS.ProcessEnv,
      });
      const ok =
        !res.error &&
        res.status === 0 &&
        res.stdout.trim().length > 0 &&
        !/SecKeychain|Interaction is not allowed|could not be found/i.test(res.stderr);
      this._availabilityCache = ok;
      return ok;
    }

    if (this._platform === 'linux') {
      const res = this._runner(
        'secret-tool',
        ['lookup', 'service', this._service, 'account', '__kytin_probe__'],
        { env: this._env as NodeJS.ProcessEnv },
      );
      const ok =
        !res.error &&
        (res.status === 0 || (res.status === 1 && res.stderr.trim().length === 0));
      this._availabilityCache = ok;
      return ok;
    }

    if (this._platform === 'win32') {
      const res = this._runner(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          'Add-Type -AssemblyName System.Security; [Console]::Out.WriteLine("OK")',
        ],
        { env: this._env as NodeJS.ProcessEnv },
      );
      const ok = !res.error && res.status === 0 && res.stdout.includes('OK');
      this._availabilityCache = ok;
      return ok;
    }

    this._availabilityCache = false;
    return false;
  }

  public getMasterKeyHex(): string | null {
    if (this._cachedHex) {
      return this._cachedHex;
    }
    if (!this.isAvailable()) {
      throw new SecretVaultUnavailableError(
        `OS keychain backend (${this.backendName}) is unavailable.`,
      );
    }

    if (this._platform === 'darwin') {
      const stdinCmd = `find-generic-password -s "${this._service}" -a "${this._account}" -w\n`;
      const res = this._runner('/usr/bin/security', ['-i'], {
        input: stdinCmd,
        env: this._env as NodeJS.ProcessEnv,
      });
      if (res.error) {
        throw new SecretVaultUnavailableError(
          `macOS Keychain lookup failed: ${res.error.message}`,
        );
      }
      const combined = `${res.stdout}\n${res.stderr}`;
      if (/could not be found|SecKeychainSearchCopyNext/i.test(combined)) {
        return null;
      }
      const found = extract64HexToken(res.stdout);
      if (found) {
        this._cachedHex = found;
        return found;
      }
      if (res.status !== 0) {
        return null;
      }
      return null;
    }

    if (this._platform === 'linux') {
      const res = this._runner(
        'secret-tool',
        ['lookup', 'service', this._service, 'account', this._account],
        { env: this._env as NodeJS.ProcessEnv },
      );
      if (res.error) {
        throw new SecretVaultUnavailableError(
          `Linux secret-tool lookup failed: ${res.error.message}`,
        );
      }
      if (res.status === 1 && res.stderr.trim().length === 0 && !res.stdout.trim()) {
        return null;
      }
      if (res.status !== 0) {
        throw new SecretVaultUnavailableError(
          `Linux secret-tool lookup returned exit ${String(res.status)}: ${res.stderr.trim()}`,
        );
      }
      const found = extract64HexToken(res.stdout);
      if (!found) {
        return null;
      }
      this._cachedHex = found;
      return found;
    }

    if (this._platform === 'win32') {
      const res = this._runner(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          WIN32_DPAPI_READ_PS,
        ],
        {
          env: {
            ...(this._env as NodeJS.ProcessEnv),
            KYTIN_DPAPI_FILE: this._win32DpapiFile,
          },
        },
      );
      if (res.status === 3) {
        return null;
      }
      if (res.error || res.status !== 0) {
        throw new SecretVaultUnavailableError(
          `Windows DPAPI master-key lookup failed (exit ${String(res.status)}).`,
        );
      }
      const found = extract64HexToken(res.stdout);
      if (!found) {
        return null;
      }
      this._cachedHex = found;
      return found;
    }

    throw new SecretVaultUnavailableError(`Unsupported OS keychain platform "${this._platform}".`);
  }

  public setMasterKeyHex(masterKeyHex: string): void {
    const clean = masterKeyHex.trim().toLowerCase();
    if (!HEX_64_RE.test(clean)) {
      throw new SecretVaultUnavailableError(
        'OS keychain master key must be a valid 64-character hex string.',
      );
    }
    if (!this.isAvailable()) {
      throw new SecretVaultUnavailableError(
        `OS keychain backend (${this.backendName}) is unavailable.`,
      );
    }

    if (this._platform === 'darwin') {
      const stdinCmd = `add-generic-password -U -s "${this._service}" -a "${this._account}" -w "${clean}"\n`;
      const res = this._runner('/usr/bin/security', ['-i'], {
        input: stdinCmd,
        env: this._env as NodeJS.ProcessEnv,
      });
      if (res.error || res.status !== 0 || /SecKeychain|error:/i.test(res.stderr)) {
        throw new SecretVaultUnavailableError(
          `Failed storing master key in macOS Keychain (exit ${String(res.status)}).`,
        );
      }
      this._cachedHex = clean;
      return;
    }

    if (this._platform === 'linux') {
      const res = this._runner(
        'secret-tool',
        [
          'store',
          '--label=Kytin Harness Vault Master Key',
          'service',
          this._service,
          'account',
          this._account,
        ],
        {
          input: clean,
          env: this._env as NodeJS.ProcessEnv,
        },
      );
      if (res.error || res.status !== 0) {
        throw new SecretVaultUnavailableError(
          `Failed storing master key via Linux secret-tool (exit ${String(res.status)}).`,
        );
      }
      this._cachedHex = clean;
      return;
    }

    if (this._platform === 'win32') {
      const res = this._runner(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          WIN32_DPAPI_STORE_PS,
        ],
        {
          input: `${clean}\n`,
          env: {
            ...(this._env as NodeJS.ProcessEnv),
            KYTIN_DPAPI_FILE: this._win32DpapiFile,
          },
        },
      );
      if (res.error || res.status !== 0) {
        throw new SecretVaultUnavailableError(
          `Failed storing master key via Windows DPAPI (exit ${String(res.status)}).`,
        );
      }
      this._cachedHex = clean;
      return;
    }

    throw new SecretVaultUnavailableError(`Unsupported OS keychain platform "${this._platform}".`);
  }

  public deleteMasterKey(): void {
    this._cachedHex = null;
    if (!this.isAvailable()) {
      return;
    }
    if (this._platform === 'darwin') {
      this._runner('/usr/bin/security', ['-i'], {
        input: `delete-generic-password -s "${this._service}" -a "${this._account}"\n`,
        env: this._env as NodeJS.ProcessEnv,
      });
      return;
    }
    if (this._platform === 'linux') {
      this._runner(
        'secret-tool',
        ['clear', 'service', this._service, 'account', this._account],
        { env: this._env as NodeJS.ProcessEnv },
      );
      return;
    }
    if (this._platform === 'win32') {
      this._runner(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          WIN32_DPAPI_DELETE_PS,
        ],
        {
          env: {
            ...(this._env as NodeJS.ProcessEnv),
            KYTIN_DPAPI_FILE: this._win32DpapiFile,
          },
        },
      );
    }
  }
}

// ---------------------------------------------------------------------------
// `node:crypto` AES-256-GCM + `scryptSync` Encrypted Backend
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

export function encryptBufferWithMasterSecret(plainText: string, masterSecret: Buffer): Buffer {
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const derivedKey = crypto.scryptSync(masterSecret, salt, 32);

  const cipher = crypto.createCipheriv('aes-256-gcm', derivedKey, iv);
  cipher.setAAD(VAULT_GCM_AAD);
  const ciphertext = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const header = Buffer.from([AES_GCM_ENVELOPE_VERSION]);
  return Buffer.concat([header, salt, iv, authTag, ciphertext]);
}

export function decryptBufferWithMasterSecret(encrypted: Buffer, masterSecret: Buffer): string {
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
  const authTag = encrypted.subarray(1 + SALT_BYTES + IV_BYTES, HEADER_BYTES);
  const ciphertext = encrypted.subarray(HEADER_BYTES);
  const derivedKey = crypto.scryptSync(masterSecret, salt, 32);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', derivedKey, iv);
    decipher.setAAD(VAULT_GCM_AAD);
    decipher.setAuthTag(authTag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plain.toString('utf8');
  } catch {
    throw new SecretVaultUnavailableError(
      'AES-256-GCM authentication tag verification failed while decrypting secret vault.',
    );
  }
}

export interface NodeAesGcmStorageOptions {
  readonly keyFilePath?: string;
  readonly passphrase?: string;
  readonly allowInsecureKeyfile?: boolean;
  readonly masterKeyStore?: IKytinMasterKeyStore;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly onWarning?: (warning: string) => void;
}

function parseEnvMasterSecret(rawEnvVal: string): Buffer {
  const trimmed = rawEnvVal.trim();
  if (HEX_64_RE.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  if (trimmed.length < 16) {
    throw new SecretVaultUnavailableError(
      'KYTIN_VAULT_MASTER_KEY must be a 64-character hex string (32 bytes) or a passphrase of at least 16 characters.',
    );
  }
  return crypto.createHash('sha256').update(trimmed, 'utf8').digest();
}

export function createMasterKeyStoreSafeStorage(store: IKytinMasterKeyStore): IKytinSafeStorage {
  const resolveOrGenerateMasterSecret = (createIfMissing: boolean): Buffer => {
    if (!store.isAvailable()) {
      throw new SecretVaultUnavailableError(
        `Master-key store "${store.backendName}" is unavailable; refusing plaintext storage.`,
      );
    }
    const existingHex = store.getMasterKeyHex();
    if (existingHex && HEX_64_RE.test(existingHex.trim())) {
      return Buffer.from(existingHex.trim(), 'hex');
    }
    if (!createIfMissing) {
      throw new SecretVaultUnavailableError(
        `No master key found in "${store.backendName}" to decrypt existing vault ciphertext.`,
      );
    }
    const generated = crypto.randomBytes(32);
    const generatedHex = generated.toString('hex');
    store.setMasterKeyHex(generatedHex);
    return generated;
  };

  return {
    isEncryptionAvailable(): boolean {
      return store.isAvailable();
    },
    getSelectedStorageBackend(): string {
      return `aes-256-gcm+${store.backendName}`;
    },
    encryptString(plainText: string): Buffer {
      return encryptBufferWithMasterSecret(plainText, resolveOrGenerateMasterSecret(true));
    },
    decryptString(encrypted: Buffer): string {
      return decryptBufferWithMasterSecret(encrypted, resolveOrGenerateMasterSecret(false));
    },
  };
}

/**
 * Explicit opt-in keyfile/passphrase AES-256-GCM storage. Refuses to create or read a local
 * plaintext keyfile unless `passphrase`, `masterKeyStore`, `KYTIN_VAULT_MASTER_KEY`, or explicit
 * opt-in (`allowInsecureKeyfile: true` / `KYTIN_ALLOW_INSECURE_KEYFILE=1`) is supplied.
 */
export function createNodeAes256GcmSafeStorage(
  options: NodeAesGcmStorageOptions,
): IKytinSafeStorage {
  if (options.masterKeyStore) {
    return createMasterKeyStoreSafeStorage(options.masterKeyStore);
  }

  const env = options.env ?? process.env;
  const warn = options.onWarning ?? ((msg: string) => process.stderr.write(msg));
  let warnedOnce = false;

  const isOptedIntoKeyfile = (): boolean =>
    options.allowInsecureKeyfile === true || env['KYTIN_ALLOW_INSECURE_KEYFILE'] === '1';

  const hasPassphraseOrEnvKey = (): boolean =>
    Boolean((options.passphrase && options.passphrase.length > 0) || env['KYTIN_VAULT_MASTER_KEY']?.trim());

  const resolveMasterSecret = (): Buffer => {
    if (options.passphrase && options.passphrase.length > 0) {
      return Buffer.from(options.passphrase, 'utf8');
    }
    const envKey = env['KYTIN_VAULT_MASTER_KEY']?.trim();
    if (envKey) {
      return parseEnvMasterSecret(envKey);
    }
    if (!isOptedIntoKeyfile() || !options.keyFilePath) {
      throw new SecretVaultUnavailableError(
        'Refusing to use or create plaintext vault.master.key without OS keychain or VS Code SecretStorage. Supply KYTIN_VAULT_MASTER_KEY for headless/CI operation, or explicitly opt in via KYTIN_ALLOW_INSECURE_KEYFILE=1.',
      );
    }

    const resolvedKeyFile = path.resolve(options.keyFilePath);
    if (!warnedOnce) {
      warnedOnce = true;
      warn(
        `[KYTIN SECURITY WARNING] Using opt-in 0600 keyfile fallback at "${resolvedKeyFile}". Prefer OS Keychain, VS Code SecretStorage, or KYTIN_VAULT_MASTER_KEY.\n`,
      );
    }

    if (fs.existsSync(resolvedKeyFile)) {
      const hex = fs.readFileSync(resolvedKeyFile, 'utf8').trim();
      if (HEX_64_RE.test(hex)) {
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
      return hasPassphraseOrEnvKey() || Boolean(isOptedIntoKeyfile() && options.keyFilePath);
    },
    getSelectedStorageBackend(): string {
      if (options.passphrase) {
        return 'node:crypto:aes-256-gcm+passphrase';
      }
      if (env['KYTIN_VAULT_MASTER_KEY']?.trim()) {
        return 'node:crypto:aes-256-gcm+env';
      }
      return 'node:crypto:aes-256-gcm+optin-keyfile';
    },
    encryptString(plainText: string): Buffer {
      return encryptBufferWithMasterSecret(plainText, resolveMasterSecret());
    },
    decryptString(encrypted: Buffer): string {
      return decryptBufferWithMasterSecret(encrypted, resolveMasterSecret());
    },
  };
}

// ---------------------------------------------------------------------------
// Automatic One-Time Legacy `vault.master.key` Migration Helper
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

export function verifyVaultDecryptionWithMasterKeyHex(
  vaultStoragePath: string,
  masterKeyHex: string,
): void {
  if (!HEX_64_RE.test(masterKeyHex.trim())) {
    throw new SecretVaultUnavailableError('Invalid 64-hex master key during migration check.');
  }
  if (!fs.existsSync(vaultStoragePath)) {
    return;
  }
  const raw = fs.readFileSync(vaultStoragePath, 'utf8');
  const parsed = JSON.parse(raw) as EncryptedVaultFileSchema;
  if (!parsed || parsed.schemaVersion !== 1 || typeof parsed.entries !== 'object') {
    throw new SecretVaultUnavailableError('Corrupted encrypted secret vault envelope on disk.');
  }
  const secretBuf = Buffer.from(masterKeyHex.trim(), 'hex');
  for (const [provider, record] of Object.entries(parsed.entries)) {
    if (record?.ciphertextBase64) {
      const plain = decryptBufferWithMasterSecret(
        Buffer.from(record.ciphertextBase64, 'base64'),
        secretBuf,
      );
      if (!plain) {
        throw new SecretVaultUnavailableError(
          `Legacy migration verification failed: decrypted empty entry for "${provider}".`,
        );
      }
    }
  }
  if (parsed.deviceSigningKey?.ciphertextBase64) {
    const privPem = decryptBufferWithMasterSecret(
      Buffer.from(parsed.deviceSigningKey.ciphertextBase64, 'base64'),
      secretBuf,
    );
    if (!privPem.includes('PRIVATE KEY')) {
      throw new SecretVaultUnavailableError(
        'Legacy migration verification failed: decrypted deviceSigningKey is not a valid PEM private key.',
      );
    }
  }
}

/**
 * Performs a verified one-time migration from a legacy plaintext `vault.master.key` into
 * `secureStore`: writes the legacy key to `secureStore`, verifies round-trip readback from
 * `secureStore`, verifies decryption of every existing `vault.enc.json` entry, and ONLY then
 * unlinks the legacy keyfile from disk.
 */
export function migrateLegacyMasterKeyFileSync(options: {
  readonly legacyKeyFilePath: string;
  readonly vaultStoragePath: string;
  readonly secureStore: IKytinMasterKeyStore;
}): boolean {
  const resolvedLegacyPath = path.resolve(options.legacyKeyFilePath);
  if (!fs.existsSync(resolvedLegacyPath) || !options.secureStore.isAvailable()) {
    return false;
  }
  const rawLegacy = fs.readFileSync(resolvedLegacyPath, 'utf8').trim().toLowerCase();
  if (!HEX_64_RE.test(rawLegacy)) {
    throw new SecretVaultUnavailableError(
      `Legacy master keyfile "${resolvedLegacyPath}" does not contain a valid 64-character hex key; refusing unsafe migration.`,
    );
  }

  // First verify the legacy key actually decrypts existing vault entries before storing/unlinking
  verifyVaultDecryptionWithMasterKeyHex(options.vaultStoragePath, rawLegacy);

  const alreadyStored = options.secureStore.getMasterKeyHex()?.trim().toLowerCase() ?? null;
  if (alreadyStored && alreadyStored !== rawLegacy) {
    // If existing vault decrypts with `rawLegacy`, overwrite store only if `alreadyStored` fails vault decryption
    try {
      if (fs.existsSync(options.vaultStoragePath)) {
        verifyVaultDecryptionWithMasterKeyHex(options.vaultStoragePath, alreadyStored);
        fs.unlinkSync(resolvedLegacyPath);
        return true;
      }
    } catch {
      // Existing vault requires `rawLegacy`; overwrite stale keychain item with `rawLegacy`
    }
  }

  options.secureStore.setMasterKeyHex(rawLegacy);
  const readback = options.secureStore.getMasterKeyHex()?.trim().toLowerCase() ?? null;
  if (readback !== rawLegacy) {
    throw new SecretVaultUnavailableError(
      `Keychain round-trip verification failed during legacy master-key migration into "${options.secureStore.backendName}"; leaving "${resolvedLegacyPath}" intact.`,
    );
  }

  verifyVaultDecryptionWithMasterKeyHex(options.vaultStoragePath, readback);
  fs.unlinkSync(resolvedLegacyPath);
  return true;
}

// ---------------------------------------------------------------------------
// `KytinSecretVault`
// ---------------------------------------------------------------------------

export interface KytinSecretVaultOptions {
  /** Path to encrypted vault JSON file (defaults to `~/.kytin/vault.enc.json`). */
  readonly storagePath?: string;
  /** Optional raw encryption adapter (`IKytinSafeStorage`). */
  readonly safeStorage?: IKytinSafeStorage;
  /** Pluggable master-key store (`SecretStorageMasterKeyStore`, `OsKeychainMasterKeyStore`, `InMemoryMasterKeyStore`). */
  readonly masterKeyStore?: IKytinMasterKeyStore;
  /** Legacy `~/.kytin/vault.master.key` path inspected for automatic one-time migration & unlink. */
  readonly legacyMasterKeyPath?: string;
  /**
   * Keyfile path used ONLY for legacy migration (by default) OR when `allowInsecureKeyfile: true`
   * / `KYTIN_ALLOW_INSECURE_KEYFILE=1` is explicitly enabled.
   */
  readonly masterKeyPath?: string;
  /** Explicit opt-in required to permit `0o600` local keyfile fallback when no keychain/env key exists. */
  readonly allowInsecureKeyfile?: boolean;
  /** Optional passphrase for `scryptSync` key derivation. */
  readonly passphrase?: string;
  /** Optional environment map override (defaults to `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** Optional warning sink for insecure keyfile opt-in notices (defaults to `process.stderr.write`). */
  readonly onWarning?: (warning: string) => void;
  /** Optional command runner override for `OsKeychainMasterKeyStore` testing. */
  readonly keychainCommandRunner?: KeychainCommandRunner;
  /** Optional platform override for `OsKeychainMasterKeyStore` testing. */
  readonly platform?: NodeJS.Platform;
}

function deriveKeychainAccountForVaultPath(resolvedStoragePath: string, homedir: string): string {
  const defaultPath = path.resolve(path.join(homedir, '.kytin', 'vault.enc.json'));
  if (resolvedStoragePath === defaultPath) {
    return DEFAULT_KEYCHAIN_ACCOUNT;
  }
  const digest = crypto
    .createHash('sha256')
    .update(resolvedStoragePath, 'utf8')
    .digest('hex')
    .slice(0, 16);
  return `${DEFAULT_KEYCHAIN_ACCOUNT}-${digest}`;
}

export class KytinSecretVault {
  public readonly storagePath: string;
  public readonly legacyMasterKeyPath: string;
  private readonly _safeStorage: IKytinSafeStorage;
  private readonly _masterKeyStore: IKytinMasterKeyStore | null;
  private _migratedLegacyKeyfile = false;

  public constructor(options: KytinSecretVaultOptions = {}) {
    const env = options.env ?? process.env;
    const defaultHomeVault = path.join(os.homedir(), '.kytin', 'vault.enc.json');
    this.storagePath = path.resolve(options.storagePath ?? defaultHomeVault);
    this.legacyMasterKeyPath = path.resolve(
      options.legacyMasterKeyPath ??
        options.masterKeyPath ??
        path.join(path.dirname(this.storagePath), 'vault.master.key'),
    );

    if (options.safeStorage) {
      this._safeStorage = options.safeStorage;
      this._masterKeyStore = null;
      return;
    }

    if (options.passphrase && options.passphrase.length > 0) {
      this._masterKeyStore = null;
      this._safeStorage = createNodeAes256GcmSafeStorage({
        passphrase: options.passphrase,
        env,
        onWarning: options.onWarning,
      });
      return;
    }

    if (options.masterKeyStore) {
      this._masterKeyStore = options.masterKeyStore;
      if (this._masterKeyStore.isAvailable() && fs.existsSync(this.legacyMasterKeyPath)) {
        this._migratedLegacyKeyfile = migrateLegacyMasterKeyFileSync({
          legacyKeyFilePath: this.legacyMasterKeyPath,
          vaultStoragePath: this.storagePath,
          secureStore: this._masterKeyStore,
        });
      }
      this._safeStorage = createMasterKeyStoreSafeStorage(this._masterKeyStore);
      return;
    }

    const envMasterKey = env['KYTIN_VAULT_MASTER_KEY']?.trim();
    if (envMasterKey) {
      this._masterKeyStore = null;
      this._safeStorage = createNodeAes256GcmSafeStorage({
        env,
        onWarning: options.onWarning,
      });
      return;
    }

    const osStore = new OsKeychainMasterKeyStore({
      platform: options.platform,
      account: deriveKeychainAccountForVaultPath(this.storagePath, os.homedir()),
      env,
      ...(options.keychainCommandRunner ? { runner: options.keychainCommandRunner } : {}),
    });

    if (
      options.allowInsecureKeyfile !== true &&
      env['KYTIN_ALLOW_INSECURE_KEYFILE'] !== '1' &&
      osStore.isAvailable()
    ) {
      this._masterKeyStore = osStore;
      if (fs.existsSync(this.legacyMasterKeyPath)) {
        this._migratedLegacyKeyfile = migrateLegacyMasterKeyFileSync({
          legacyKeyFilePath: this.legacyMasterKeyPath,
          vaultStoragePath: this.storagePath,
          secureStore: osStore,
        });
      }
      this._safeStorage = createMasterKeyStoreSafeStorage(osStore);
      return;
    }

    this._masterKeyStore = null;
    this._safeStorage = createNodeAes256GcmSafeStorage({
      keyFilePath: this.legacyMasterKeyPath,
      allowInsecureKeyfile: options.allowInsecureKeyfile,
      env,
      onWarning: options.onWarning,
    });
  }

  public get migratedLegacyKeyfile(): boolean {
    return this._migratedLegacyKeyfile;
  }

  public getSelectedStorageBackend(): string {
    return this._safeStorage.getSelectedStorageBackend?.() ?? 'custom';
  }

  public isEncryptionAvailable(): boolean {
    return Boolean(this._safeStorage && this._safeStorage.isEncryptionAvailable());
  }

  private _requireAvailableSafeStorage(): IKytinSafeStorage {
    if (!this._safeStorage || !this._safeStorage.isEncryptionAvailable()) {
      throw new SecretVaultUnavailableError(
        'Secret vault master-key custody is unavailable (no OS keychain or VS Code SecretStorage detected, and KYTIN_VAULT_MASTER_KEY is unset). Refusing to create a plaintext vault.master.key. Provide KYTIN_VAULT_MASTER_KEY for headless/CI operation, or explicitly opt in via KYTIN_ALLOW_INSECURE_KEYFILE=1.',
      );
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
        throw new SecretVaultUnavailableError(
          'Encryption backend returned an empty ciphertext buffer.',
        );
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
