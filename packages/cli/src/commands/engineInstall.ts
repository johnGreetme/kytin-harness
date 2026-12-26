/**
 * `kytin engine install [--from-archive <path>]` (`commands/engineInstall.ts`).
 *
 * Downloads the matching OS/arch compiled `kytin-certifier` binary from GitHub Releases,
 * verifies SHA-256 against the release checksum manifest, and installs atomically into
 * `~/.kytin/runtime/bin/kytin-certifier` (or `%LOCALAPPDATA%\Kytin\runtime\bin\kytin-certifier.exe`).
 *
 * Air-Gap Invariant:
 *   Strictly blocked (`AirGapEgressBlockedError`, exit `1`) whenever `strictAirGapMode === true`
 *   UNLESS `--from-archive <local-tarball>` offline import is supplied.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { AirGapEgressBlockedError, assertOutboundUrlAllowed } from '@kytin/core';
import type { ResolvedCliServices } from '../context.js';
import { createAnsiPalette } from '../ui/format.js';
import { getBooleanFlag, getStringFlag, type ParsedCliArgs } from '../ui/io.js';

export const DEFAULT_ENGINE_RELEASE_REPO = 'johnGreetme/kytin-harness';
export const DEFAULT_ENGINE_RELEASE_TAG = 'latest';

export interface EngineTargetPlatformSpec {
  readonly platform: NodeJS.Platform;
  readonly arch: string;
  readonly targetSlug: string;
  readonly binaryName: string;
  readonly archiveFileName: string;
}

export function resolveEngineTargetPlatform(
  platform: NodeJS.Platform,
  arch: string,
): EngineTargetPlatformSpec {
  const normArch = arch === 'arm64' ? 'arm64' : 'x64';
  if (platform === 'darwin') {
    const slug = `darwin-${normArch}`;
    return {
      platform,
      arch: normArch,
      targetSlug: slug,
      binaryName: 'kytin-certifier',
      archiveFileName: `kytin-certifier-${slug}.tar.gz`,
    };
  }
  if (platform === 'win32') {
    const slug = `win32-${normArch}`;
    return {
      platform,
      arch: normArch,
      targetSlug: slug,
      binaryName: 'kytin-certifier.exe',
      archiveFileName: `kytin-certifier-${slug}.tar.gz`,
    };
  }
  const slug = `linux-${normArch}`;
  return {
    platform,
    arch: normArch,
    targetSlug: slug,
    binaryName: 'kytin-certifier',
    archiveFileName: `kytin-certifier-${slug}.tar.gz`,
  };
}

export function resolveManagedRuntimeRootDir(
  platform: NodeJS.Platform,
  homedir: string,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const explicitHome = (env['KYTIN_HOME'] ?? '').trim();
  if (explicitHome) {
    return platform === 'win32'
      ? path.win32.join(explicitHome, 'runtime')
      : path.join(explicitHome, 'runtime');
  }
  if (platform === 'win32') {
    const localAppData = (env['LOCALAPPDATA'] ?? path.win32.join(homedir, 'AppData', 'Local')).trim();
    return path.win32.join(localAppData, 'Kytin', 'runtime');
  }
  return path.join(homedir, '.kytin', 'runtime');
}

export function resolveManagedRuntimeBinDir(
  platform: NodeJS.Platform,
  homedir: string,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const root = resolveManagedRuntimeRootDir(platform, homedir, env);
  return platform === 'win32' ? path.win32.join(root, 'bin') : path.join(root, 'bin');
}

export function resolveManagedRuntimeStandaloneDir(
  platform: NodeJS.Platform,
  homedir: string,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const root = resolveManagedRuntimeRootDir(platform, homedir, env);
  return platform === 'win32'
    ? path.win32.join(root, 'kytin-certifier')
    : path.join(root, 'kytin-certifier');
}

export function computeBufferSha256Hex(buf: Uint8Array): string {
  return crypto.createHash('sha256').update(buf).digest('hex').toLowerCase();
}

/**
 * Parses standard `SHA256SUMS` / `checksums.txt` lines (`<64-hex>  [*]filename`) or a bare 64-hex string.
 */
export function lookupExpectedSha256InManifest(
  manifestText: string,
  targetAssetFileName: string,
): string | null {
  const bareTrimmed = manifestText.trim();
  if (/^[0-9a-f]{64}$/i.test(bareTrimmed)) {
    return bareTrimmed.toLowerCase();
  }

  const baseTarget = path.posix.basename(targetAssetFileName.replace(/\\/g, '/'));
  for (const rawLine of manifestText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/i.exec(line);
    if (!match) {
      continue;
    }
    const hash = match[1]!.toLowerCase();
    const entryFile = path.posix.basename(match[2]!.trim().replace(/\\/g, '/'));
    if (entryFile === baseTarget) {
      return hash;
    }
  }
  return null;
}

/**
 * Pure zero-dependency POSIX ustar `.tar.gz` archive builder (for tests & offline packaging)
 * and extractor (for cross-platform `kytin engine install` without spawning system `tar`).
 */
export function createSingleFileTarGzBuffer(entryName: string, content: Uint8Array, mode = 0o755): Buffer {
  const cleanName = entryName.replace(/\\/g, '/').replace(/^\/+/, '');
  const header = Buffer.alloc(512, 0);

  const writeAscii = (str: string, offset: number, maxLen: number): void => {
    Buffer.from(str, 'utf8').copy(header, offset, 0, Math.min(Buffer.byteLength(str), maxLen));
  };
  const writeOctal = (val: number, offset: number, width: number): void => {
    const oct = val.toString(8).padStart(width - 1, '0');
    writeAscii(`${oct}\0`, offset, width);
  };

  writeAscii(cleanName, 0, 100);
  writeOctal(mode & 0o7777, 100, 8);
  writeOctal(0, 108, 8);
  writeOctal(0, 116, 8);
  writeOctal(content.byteLength, 124, 12);
  writeOctal(Math.floor(Date.now() / 1000), 136, 12);
  // Checksum field filled with spaces during sum computation
  header.fill(0x20, 148, 156);
  header[156] = '0'.charCodeAt(0); // Regular file
  writeAscii('ustar\0', 257, 6);
  writeAscii('00', 263, 2);

  let sum = 0;
  for (let i = 0; i < 512; i += 1) {
    sum += header[i]!;
  }
  const chkOct = sum.toString(8).padStart(6, '0');
  writeAscii(`${chkOct}\0 `, 148, 8);

  const padLen = (512 - (content.byteLength % 512)) % 512;
  const padding = Buffer.alloc(padLen, 0);
  const eofBlocks = Buffer.alloc(1024, 0);
  const tarBuffer = Buffer.concat([header, Buffer.from(content), padding, eofBlocks]);
  return zlib.gzipSync(tarBuffer);
}

export interface ParsedTarArchiveEntry {
  readonly path: string;
  readonly type: 'file' | 'dir' | 'symlink';
  readonly mode: number;
  readonly data: Buffer;
  readonly linkName: string;
}

function parsePaxRecords(buf: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  const text = buf.toString('utf8');
  let pos = 0;
  while (pos < text.length) {
    const sp = text.indexOf(' ', pos);
    if (sp === -1) {
      break;
    }
    const len = Number.parseInt(text.slice(pos, sp), 10);
    if (!Number.isFinite(len) || len <= 0) {
      break;
    }
    const record = text.slice(sp + 1, pos + len - 1);
    const eq = record.indexOf('=');
    if (eq !== -1) {
      out[record.slice(0, eq)] = record.slice(eq + 1);
    }
    pos += len;
  }
  return out;
}

export function parseArchiveEntries(archiveBytes: Buffer): {
  readonly isTar: boolean;
  readonly rawBinary: Buffer | null;
  readonly entries: readonly ParsedTarArchiveEntry[];
} {
  const isGzip =
    archiveBytes.length >= 2 && archiveBytes[0] === 0x1f && archiveBytes[1] === 0x8b;
  const uncompressed = isGzip ? zlib.gunzipSync(archiveBytes) : archiveBytes;
  const hasUstarMagic =
    uncompressed.length >= 512 &&
    uncompressed.subarray(257, 262).toString('ascii') === 'ustar';

  if (!hasUstarMagic) {
    return { isTar: false, rawBinary: uncompressed, entries: [] };
  }

  const entries: ParsedTarArchiveEntry[] = [];
  let offset = 0;
  let pendingPax: Record<string, string> = {};
  let pendingLongName: string | null = null;

  while (offset + 512 <= uncompressed.length) {
    const header = uncompressed.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      break;
    }

    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const rawMode = header.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim();
    const rawLink = header.subarray(157, 257).toString('utf8').replace(/\0.*$/, '');
    const typeFlag = header[156] === 0 ? '0' : String.fromCharCode(header[156]!);
    const sizeOctal = header
      .subarray(124, 136)
      .toString('ascii')
      .replace(/\0.*$/, '')
      .trim();
    const size = sizeOctal ? Number.parseInt(sizeOctal, 8) : 0;

    offset += 512;
    if (!Number.isFinite(size) || size < 0 || offset + size > uncompressed.length) {
      throw new Error(`Malformed tar archive entry "${rawName}".`);
    }

    const payload = Buffer.from(uncompressed.subarray(offset, offset + size));
    offset += Math.ceil(size / 512) * 512;

    if (typeFlag === 'x' || typeFlag === 'g') {
      pendingPax = { ...pendingPax, ...parsePaxRecords(payload) };
      continue;
    }
    if (typeFlag === 'L') {
      pendingLongName = payload.toString('utf8').replace(/\0.*$/, '');
      continue;
    }

    const fullName = (
      pendingPax['path'] ??
      pendingLongName ??
      (rawPrefix ? `${rawPrefix}/${rawName}` : rawName)
    )
      .replace(/\\/g, '/')
      .replace(/^\.\/+/, '')
      .replace(/^\/+/, '');
    const linkName = pendingPax['linkpath'] ?? rawLink;
    pendingPax = {};
    pendingLongName = null;

    if (
      !fullName ||
      path.posix.basename(fullName).startsWith('._') ||
      fullName.startsWith('__MACOSX/')
    ) {
      continue;
    }
    if (
      fullName.split('/').includes('..') ||
      fullName.endsWith('.py') ||
      fullName.endsWith('.pyc') ||
      fullName.endsWith('.wasm')
    ) {
      throw new Error(`Forbidden or unsafe archive entry "${fullName}" in engine archive.`);
    }

    const mode = rawMode ? Number.parseInt(rawMode, 8) : 0o755;
    if (typeFlag === '5') {
      entries.push({ path: fullName, type: 'dir', mode, data: Buffer.alloc(0), linkName: '' });
    } else if (typeFlag === '2') {
      entries.push({ path: fullName, type: 'symlink', mode, data: Buffer.alloc(0), linkName });
    } else if (typeFlag === '0') {
      entries.push({ path: fullName, type: 'file', mode, data: payload, linkName: '' });
    }
  }

  return { isTar: true, rawBinary: null, entries };
}

export function extractBinaryFromArchiveBuffer(
  archiveBytes: Buffer,
  expectedBinaryName: string,
): Buffer {
  const parsed = parseArchiveEntries(archiveBytes);
  if (!parsed.isTar && parsed.rawBinary) {
    return parsed.rawBinary;
  }

  let fallbackFirstFile: Buffer | null = null;
  for (const entry of parsed.entries) {
    if (entry.type !== 'file') {
      continue;
    }
    const baseName = path.posix.basename(entry.path);
    if (
      baseName === expectedBinaryName ||
      baseName === 'kytin-certifier' ||
      baseName === 'kytin-certifier.exe'
    ) {
      return entry.data;
    }
    if (!fallbackFirstFile && entry.data.length > 0) {
      fallbackFirstFile = entry.data;
    }
  }

  if (fallbackFirstFile) {
    return fallbackFirstFile;
  }
  throw new Error(`Archive did not contain expected executable "${expectedBinaryName}".`);
}

export function extractStandaloneArchiveToDir(
  archiveBytes: Buffer,
  destBundleDir: string,
  expectedBinaryName: string,
): string {
  const parsed = parseArchiveEntries(archiveBytes);
  const resolvedDest = path.resolve(destBundleDir);

  if (!parsed.isTar && parsed.rawBinary) {
    fs.mkdirSync(resolvedDest, { recursive: true });
    const singleOut = path.join(resolvedDest, expectedBinaryName);
    fs.writeFileSync(singleOut, parsed.rawBinary, { mode: 0o755 });
    try {
      fs.chmodSync(singleOut, 0o755);
    } catch {
      // Windows ignore chmod
    }
    return singleOut;
  }

  // Strip common top-level `kytin-certifier/` or `kytin-certifier.dist/` folder prefix if present
  const stripTopPrefix = parsed.entries.every(
    (e) =>
      e.path.startsWith('kytin-certifier/') ||
      e.path === 'kytin-certifier' ||
      e.path.startsWith('kytin-certifier.dist/') ||
      e.path === 'kytin-certifier.dist',
  );

  const stageDir = `${resolvedDest}.tmp-${process.pid}-${Date.now()}`;
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true });

  let locatedExe: string | null = null;
  try {
    for (const entry of parsed.entries) {
      let rel = entry.path.replace(/\/+$/, '');
      if (stripTopPrefix) {
        const slashIdx = rel.indexOf('/');
        if (slashIdx === -1) {
          continue;
        }
        rel = rel.slice(slashIdx + 1);
      }
      if (!rel || rel.split('/').includes('..')) {
        continue;
      }
      const targetAbs = path.resolve(stageDir, rel);
      if (targetAbs !== stageDir && !targetAbs.startsWith(`${stageDir}${path.sep}`)) {
        throw new Error(`Archive entry "${entry.path}" escaped target standalone directory.`);
      }

      if (entry.type === 'dir') {
        fs.mkdirSync(targetAbs, { recursive: true });
        continue;
      }

      fs.mkdirSync(path.dirname(targetAbs), { recursive: true });
      if (entry.type === 'symlink') {
        if (!entry.linkName || path.isAbsolute(entry.linkName)) {
          throw new Error(`Disallowed absolute symlink "${entry.linkName}" in engine archive.`);
        }
        const resolvedLink = path.resolve(path.dirname(targetAbs), entry.linkName);
        if (resolvedLink !== stageDir && !resolvedLink.startsWith(`${stageDir}${path.sep}`)) {
          throw new Error(`Archive symlink "${entry.path}" -> "${entry.linkName}" escaped bundle.`);
        }
        fs.symlinkSync(entry.linkName, targetAbs);
        continue;
      }

      const mode = entry.mode & 0o111 ? 0o755 : 0o644;
      fs.writeFileSync(targetAbs, entry.data, { mode });
      try {
        fs.chmodSync(targetAbs, mode);
      } catch {
        // Ignore on Windows
      }

      const base = path.basename(targetAbs);
      if (
        !locatedExe &&
        (base === expectedBinaryName || base === 'kytin-certifier' || base === 'kytin-certifier.exe')
      ) {
        try {
          fs.chmodSync(targetAbs, 0o755);
        } catch {
          // Ignore on Windows
        }
        locatedExe = targetAbs;
      }
    }

    if (!locatedExe) {
      throw new Error(`Standalone archive did not contain executable "${expectedBinaryName}".`);
    }

    const relExeFromStage = path.relative(stageDir, locatedExe);
    fs.rmSync(resolvedDest, { recursive: true, force: true });
    fs.mkdirSync(path.dirname(resolvedDest), { recursive: true });
    fs.renameSync(stageDir, resolvedDest);
    return path.join(resolvedDest, relExeFromStage);
  } catch (err) {
    fs.rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }
}

export async function runEngineInstallCommand(
  args: ParsedCliArgs,
  services: ResolvedCliServices,
): Promise<number> {
  const { io, routingStore } = services;
  const c = createAnsiPalette(io.colorEnabled);
  const asJson = getBooleanFlag(args.flags, 'json');
  const fromArchiveFlag = getStringFlag(args.flags, 'from-archive');
  const explicitSha256 = getStringFlag(args.flags, 'sha256')?.toLowerCase();
  const checksumFileFlag = getStringFlag(args.flags, 'checksum-file');
  const installDirFlag = getStringFlag(args.flags, 'install-dir');
  const releaseRepo = getStringFlag(args.flags, 'repo') ?? DEFAULT_ENGINE_RELEASE_REPO;
  const releaseTag = getStringFlag(args.flags, 'version') ?? DEFAULT_ENGINE_RELEASE_TAG;

  const cfg = routingStore.getConfig();
  const target = resolveEngineTargetPlatform(io.platform, io.arch);
  const installDir = installDirFlag
    ? path.resolve(io.cwd, installDirFlag)
    : resolveManagedRuntimeBinDir(io.platform, io.homedir, io.env);
  const destBinaryPath =
    io.platform === 'win32' && !installDirFlag
      ? path.win32.join(installDir, target.binaryName)
      : path.join(installDir, target.binaryName);

  // Strict Air-Gap Lock check when no local `--from-archive` is supplied
  if (!fromArchiveFlag && cfg.strictAirGapMode) {
    const blockedErr = new AirGapEgressBlockedError(
      `https://github.com/${releaseRepo}/releases`,
      'github.com',
      'engine_install',
      '[AIR_GAP_EGRESS_BLOCKED] Cannot download kytin-certifier from GitHub Releases while Strict Air-Gap Mode is enabled. Supply `--from-archive <local-tarball>` for offline installation.',
    );
    if (asJson) {
      io.stdout(
        `${JSON.stringify({ installed: false, code: 'AIR_GAP_EGRESS_BLOCKED', error: blockedErr.message }, null, 2)}\n`,
      );
    } else {
      io.stderr(`${c.red('✗')} ${blockedErr.message}\n`);
    }
    return 1;
  }

  let archiveBytes: Buffer;
  let expectedSha256: string | null = explicitSha256 ?? null;
  let sourceDescription: string;

  try {
    if (fromArchiveFlag) {
      const archivePath = path.resolve(io.cwd, fromArchiveFlag);
      if (!fs.existsSync(archivePath)) {
        throw new Error(`Offline archive file not found: ${archivePath}`);
      }
      archiveBytes = fs.readFileSync(archivePath);
      sourceDescription = archivePath;

      if (!expectedSha256) {
        const candidateManifestPaths = [
          ...(checksumFileFlag ? [path.resolve(io.cwd, checksumFileFlag)] : []),
          `${archivePath}.sha256`,
          path.join(path.dirname(archivePath), 'SHA256SUMS.txt'),
          path.join(path.dirname(archivePath), 'SHA256SUMS'),
        ];
        for (const manifestPath of candidateManifestPaths) {
          if (fs.existsSync(manifestPath)) {
            const manifestText = fs.readFileSync(manifestPath, 'utf8');
            const found = lookupExpectedSha256InManifest(
              manifestText,
              path.basename(archivePath),
            );
            if (found) {
              expectedSha256 = found;
              break;
            }
          }
        }
      }
    } else {
      const baseReleaseUrl =
        releaseTag === 'latest'
          ? `https://github.com/${releaseRepo}/releases/latest/download`
          : `https://github.com/${releaseRepo}/releases/download/${encodeURIComponent(releaseTag)}`;
      const checksumUrl = `${baseReleaseUrl}/SHA256SUMS`;
      const checksumTxtUrl = `${baseReleaseUrl}/SHA256SUMS.txt`;
      const archiveUrl = `${baseReleaseUrl}/${target.archiveFileName}`;

      assertOutboundUrlAllowed(checksumUrl, cfg, 'engine_install');
      assertOutboundUrlAllowed(checksumTxtUrl, cfg, 'engine_install');
      assertOutboundUrlAllowed(archiveUrl, cfg, 'engine_install');

      let checksumResp = await io.fetchImpl(checksumUrl, { method: 'GET', headers: {} });
      if (!checksumResp.ok) {
        checksumResp = await io.fetchImpl(checksumTxtUrl, { method: 'GET', headers: {} });
      }
      if (!checksumResp.ok) {
        throw new Error(
          `Failed to download release checksum manifest (${checksumUrl}): HTTP ${checksumResp.status}`,
        );
      }
      const checksumText = await checksumResp.text();
      expectedSha256 = lookupExpectedSha256InManifest(checksumText, target.archiveFileName);
      if (!expectedSha256) {
        throw new Error(
          `Release SHA256SUMS did not contain an entry for "${target.archiveFileName}"; refusing unverified install.`,
        );
      }

      const archiveResp = await io.fetchImpl(archiveUrl, { method: 'GET', headers: {} });
      if (!archiveResp.ok) {
        throw new Error(
          `Failed to download engine archive (${archiveUrl}): HTTP ${archiveResp.status}`,
        );
      }
      if (typeof archiveResp.arrayBuffer === 'function') {
        const arrBuf = await archiveResp.arrayBuffer();
        archiveBytes = Buffer.from(arrBuf);
      } else {
        const rawText = await archiveResp.text();
        archiveBytes = Buffer.from(rawText, 'base64');
      }
      sourceDescription = archiveUrl;
    }

    const actualSha256 = computeBufferSha256Hex(archiveBytes);
    if (expectedSha256 && actualSha256 !== expectedSha256.toLowerCase()) {
      throw new Error(
        `SHA-256 checksum mismatch for kytin-certifier archive: expected ${expectedSha256}, computed ${actualSha256}. Refusing installation.`,
      );
    }

    const parsedArchive = parseArchiveEntries(archiveBytes);
    const isMultiFileStandalone =
      parsedArchive.isTar &&
      (parsedArchive.entries.length > 1 ||
        parsedArchive.entries.some((e) => e.path.includes('/')));

    let finalBinaryPath: string;
    if (isMultiFileStandalone) {
      const targetStandaloneDir = installDirFlag
        ? path.resolve(io.cwd, installDirFlag)
        : resolveManagedRuntimeStandaloneDir(io.platform, io.homedir, io.env);
      finalBinaryPath = extractStandaloneArchiveToDir(
        archiveBytes,
        targetStandaloneDir,
        target.binaryName,
      );
      // Remove any legacy `--onefile` binary under `runtime/bin/` so Tier 4 resolves `--standalone`
      if (!installDirFlag && fs.existsSync(destBinaryPath)) {
        fs.rmSync(destBinaryPath, { force: true });
      }
    } else {
      const binaryBytes = extractBinaryFromArchiveBuffer(archiveBytes, target.binaryName);
      fs.mkdirSync(installDir, { recursive: true });
      const tmpDest = path.join(
        os.tmpdir(),
        `kytin-certifier-install-${process.pid}-${Date.now()}`,
      );
      fs.writeFileSync(tmpDest, binaryBytes, { mode: 0o755 });
      try {
        fs.chmodSync(tmpDest, 0o755);
      } catch {
        // Windows ignore chmod
      }
      fs.copyFileSync(tmpDest, destBinaryPath);
      fs.rmSync(tmpDest, { force: true });
      try {
        fs.chmodSync(destBinaryPath, 0o755);
      } catch {
        // Windows ignore chmod
      }
      finalBinaryPath = destBinaryPath;
    }

    const report = {
      installed: true,
      binaryPath: finalBinaryPath,
      layout: isMultiFileStandalone ? 'standalone' : 'single_binary',
      source: sourceDescription,
      target: target.targetSlug,
      sha256: actualSha256,
      verifiedChecksum: Boolean(expectedSha256),
    };

    if (asJson) {
      io.stdout(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      io.stdout(
        `${c.green('✓')} Installed ${c.bold(target.binaryName)} (${target.targetSlug}) -> ${finalBinaryPath}\n` +
          `  SHA-256: ${actualSha256}${expectedSha256 ? ' (verified)' : ''}\n`,
      );
    }
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (asJson) {
      io.stdout(`${JSON.stringify({ installed: false, error: msg }, null, 2)}\n`);
    } else {
      io.stderr(`${c.red('✗')} Engine installation failed: ${msg}\n`);
    }
    return 1;
  }
}
