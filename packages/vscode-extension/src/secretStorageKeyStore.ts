/**
 * VS Code `ExtensionContext.secrets` (`vscode.SecretStorage`) Master-Key Custody Adapter
 * (`secretStorageKeyStore.ts`).
 *
 * Bridges async `vscode.SecretStorage` into `IKytinMasterKeyStore` during extension activation,
 * performing automatic one-time migration + round-trip decryption verification + unlink of any
 * legacy `~/.kytin/vault.master.key`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  SecretVaultUnavailableError,
  verifyVaultDecryptionWithMasterKeyHex,
  type IKytinMasterKeyStore,
} from '@kytin/core';

export const VSCODE_MASTER_KEY_SECRET_ID = 'kytin.vault.masterKey.v1';
const HEX_64_RE = /^[0-9a-f]{64}$/i;

export interface ExtensionSecretStorageLike {
  get(key: string): PromiseLike<string | undefined>;
  store(key: string, value: string): PromiseLike<void>;
  delete(key: string): PromiseLike<void>;
}

export class InMemoryExtensionSecretStorage implements ExtensionSecretStorageLike {
  private readonly _secrets = new Map<string, string>();

  public async get(key: string): Promise<string | undefined> {
    return this._secrets.get(key);
  }

  public async store(key: string, value: string): Promise<void> {
    this._secrets.set(key, value);
  }

  public async delete(key: string): Promise<void> {
    this._secrets.delete(key);
  }
}

export interface SecretStorageMasterKeyStoreInitOptions {
  readonly secretKey?: string;
  readonly legacyMasterKeyPath?: string;
  readonly vaultStoragePath?: string;
  readonly generateOnInitIfMissing?: boolean;
}

export class SecretStorageMasterKeyStore implements IKytinMasterKeyStore {
  public readonly backendName = 'vscode:secret-storage';
  public migratedLegacyKeyfile = false;

  private readonly _secretStorage: ExtensionSecretStorageLike;
  private readonly _secretKey: string;
  private _cachedHex: string | null = null;
  private _pendingWrite: Promise<void> = Promise.resolve();

  public constructor(
    secretStorage: ExtensionSecretStorageLike,
    secretKey = VSCODE_MASTER_KEY_SECRET_ID,
  ) {
    this._secretStorage = secretStorage;
    this._secretKey = secretKey;
  }

  public static async initialize(
    secretStorage: ExtensionSecretStorageLike,
    options: SecretStorageMasterKeyStoreInitOptions = {},
  ): Promise<SecretStorageMasterKeyStore> {
    const store = new SecretStorageMasterKeyStore(
      secretStorage,
      options.secretKey ?? VSCODE_MASTER_KEY_SECRET_ID,
    );
    await store.preloadAndMigrate(options);
    return store;
  }

  public async preloadAndMigrate(
    options: SecretStorageMasterKeyStoreInitOptions = {},
  ): Promise<void> {
    const existingRaw = await this._secretStorage.get(this._secretKey);
    const existingHex =
      typeof existingRaw === 'string' && HEX_64_RE.test(existingRaw.trim())
        ? existingRaw.trim().toLowerCase()
        : null;

    const legacyPath = options.legacyMasterKeyPath
      ? path.resolve(options.legacyMasterKeyPath)
      : null;
    const vaultPath = options.vaultStoragePath ? path.resolve(options.vaultStoragePath) : null;

    if (legacyPath && fs.existsSync(legacyPath)) {
      const rawLegacy = fs.readFileSync(legacyPath, 'utf8').trim().toLowerCase();
      if (!HEX_64_RE.test(rawLegacy)) {
        throw new SecretVaultUnavailableError(
          `Legacy master keyfile "${legacyPath}" does not contain a valid 64-character hex key.`,
        );
      }
      if (vaultPath) {
        verifyVaultDecryptionWithMasterKeyHex(vaultPath, rawLegacy);
      }

      if (existingHex && existingHex !== rawLegacy && vaultPath && fs.existsSync(vaultPath)) {
        try {
          verifyVaultDecryptionWithMasterKeyHex(vaultPath, existingHex);
          this._cachedHex = existingHex;
          fs.unlinkSync(legacyPath);
          this.migratedLegacyKeyfile = true;
          return;
        } catch {
          // Existing vault requires rawLegacy; update SecretStorage to rawLegacy
        }
      }

      await this._secretStorage.store(this._secretKey, rawLegacy);
      const readback = (await this._secretStorage.get(this._secretKey))?.trim().toLowerCase();
      if (readback !== rawLegacy) {
        throw new SecretVaultUnavailableError(
          `VS Code SecretStorage round-trip readback failed during legacy master-key migration; leaving "${legacyPath}" intact.`,
        );
      }
      if (vaultPath) {
        verifyVaultDecryptionWithMasterKeyHex(vaultPath, readback);
      }
      this._cachedHex = readback;
      fs.unlinkSync(legacyPath);
      this.migratedLegacyKeyfile = true;
      return;
    }

    if (existingHex) {
      this._cachedHex = existingHex;
      return;
    }

    if (options.generateOnInitIfMissing !== false) {
      const generatedHex = crypto.randomBytes(32).toString('hex');
      await this._secretStorage.store(this._secretKey, generatedHex);
      const readback = (await this._secretStorage.get(this._secretKey))?.trim().toLowerCase();
      if (readback !== generatedHex) {
        throw new SecretVaultUnavailableError(
          'VS Code SecretStorage round-trip readback failed while initializing master key.',
        );
      }
      this._cachedHex = readback;
    }
  }

  public isAvailable(): boolean {
    return true;
  }

  public getMasterKeyHex(): string | null {
    return this._cachedHex;
  }

  public setMasterKeyHex(masterKeyHex: string): void {
    const clean = masterKeyHex.trim().toLowerCase();
    if (!HEX_64_RE.test(clean)) {
      throw new SecretVaultUnavailableError(
        'SecretStorageMasterKeyStore master key must be a 64-character hex string.',
      );
    }
    this._cachedHex = clean;
    this._pendingWrite = Promise.resolve(this._secretStorage.store(this._secretKey, clean));
  }

  public deleteMasterKey(): void {
    this._cachedHex = null;
    this._pendingWrite = Promise.resolve(this._secretStorage.delete(this._secretKey));
  }

  public async flush(): Promise<void> {
    await this._pendingWrite;
  }
}
