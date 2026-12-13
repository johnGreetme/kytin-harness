/**
 * Pure Node 20+ Filesystem Abstraction (`IKytinFs` + `NodeKytinFs` + `InMemoryKytinFs`),
 * Strict Workspace Confinement (`resolveWorkspacePath`), and Lightweight Lifecycle Primitives.
 *
 * Zero `vs/*` imports and zero browser-only globals.
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

// ---------------------------------------------------------------------------
// Pure Node/TS Abort & Event/Disposable Primitives (Zero `vs/*`, Zero browser globals)
// ---------------------------------------------------------------------------

export function createAbortError(message = 'The operation was aborted.'): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

export function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

export interface IDisposable {
  dispose(): void;
}

export function toDisposable(fn: () => void): IDisposable {
  let disposed = false;
  return {
    dispose(): void {
      if (!disposed) {
        disposed = true;
        fn();
      }
    },
  };
}

export class DisposableStore implements IDisposable {
  private readonly _items = new Set<IDisposable>();
  private _disposed = false;

  public add<T extends IDisposable>(item: T): T {
    if (this._disposed) {
      item.dispose();
      return item;
    }
    this._items.add(item);
    return item;
  }

  public clear(): void {
    for (const item of this._items) {
      try {
        item.dispose();
      } catch {
        // Ignore individual dispose failure during cleanup
      }
    }
    this._items.clear();
  }

  public dispose(): void {
    if (this._disposed) {
      return;
    }
    this._disposed = true;
    this.clear();
  }
}

export type KytinEvent<T> = (listener: (event: T) => void) => IDisposable;

export class KytinEmitter<T> implements IDisposable {
  private readonly _listeners = new Set<(event: T) => void>();
  private _disposed = false;

  public readonly event: KytinEvent<T> = (listener: (event: T) => void): IDisposable => {
    if (this._disposed) {
      return toDisposable(() => {});
    }
    this._listeners.add(listener);
    return toDisposable(() => {
      this._listeners.delete(listener);
    });
  };

  public fire(payload: T): void {
    if (this._disposed) {
      return;
    }
    for (const listener of [...this._listeners]) {
      listener(payload);
    }
  }

  public dispose(): void {
    this._disposed = true;
    this._listeners.clear();
  }
}

// ---------------------------------------------------------------------------
// `IKytinFs` Interface & Implementations (`NodeKytinFs`, `InMemoryKytinFs`)
// ---------------------------------------------------------------------------

export interface KytinFsStat {
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  readonly isSymbolicLink: boolean;
  readonly size: number;
  readonly mtimeMs: number;
}

export interface KytinDirEntry {
  readonly name: string;
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  readonly isSymbolicLink: boolean;
}

export interface KytinWriteFileOptions {
  readonly mode?: number;
}

export interface KytinDeleteFileOptions {
  readonly recursive?: boolean;
  readonly force?: boolean;
}

export interface KytinStatOptions {
  readonly followSymlinks?: boolean;
}

export interface KytinMkdirOptions {
  readonly recursive?: boolean;
  readonly mode?: number;
}

export interface IKytinFs {
  readFile(filePath: string): Promise<string>;
  readFileBytes?(filePath: string): Promise<Uint8Array>;
  writeFile(
    filePath: string,
    content: string | Uint8Array,
    options?: KytinWriteFileOptions,
  ): Promise<void>;
  deleteFile(filePath: string, options?: KytinDeleteFileOptions): Promise<void>;
  renameFile(oldPath: string, newPath: string): Promise<void>;
  exists(filePath: string): Promise<boolean>;
  readDir(dirPath: string): Promise<readonly KytinDirEntry[]>;
  stat(filePath: string, options?: KytinStatOptions): Promise<KytinFsStat>;
  mkdir(dirPath: string, options?: KytinMkdirOptions): Promise<void>;
  realpath(filePath: string): Promise<string>;
  readonly onDidFilesChange?: KytinEvent<readonly string[]>;
}

export class NodeKytinFs implements IKytinFs {
  public async readFile(filePath: string): Promise<string> {
    return fsp.readFile(filePath, 'utf8');
  }

  public async readFileBytes(filePath: string): Promise<Uint8Array> {
    const buf = await fsp.readFile(filePath);
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  public async writeFile(
    filePath: string,
    content: string | Uint8Array,
    options?: KytinWriteFileOptions,
  ): Promise<void> {
    await fsp.mkdir(path.dirname(filePath), { recursive: true });
    if (typeof content === 'string') {
      await fsp.writeFile(filePath, content, {
        encoding: 'utf8',
        ...(options?.mode !== undefined ? { mode: options.mode } : {}),
      });
    } else {
      await fsp.writeFile(filePath, content, {
        ...(options?.mode !== undefined ? { mode: options.mode } : {}),
      });
    }
  }

  public async deleteFile(filePath: string, options?: KytinDeleteFileOptions): Promise<void> {
    await fsp.rm(filePath, {
      recursive: options?.recursive ?? false,
      force: options?.force ?? true,
    });
  }

  public async renameFile(oldPath: string, newPath: string): Promise<void> {
    await fsp.mkdir(path.dirname(newPath), { recursive: true });
    await fsp.rename(oldPath, newPath);
  }

  public async exists(filePath: string): Promise<boolean> {
    try {
      await fsp.lstat(filePath);
      return true;
    } catch {
      return false;
    }
  }

  public async readDir(dirPath: string): Promise<readonly KytinDirEntry[]> {
    const entries = await fsp.readdir(dirPath, { withFileTypes: true });
    return entries
      .map((d) => ({
        name: d.name,
        isFile: d.isFile(),
        isDirectory: d.isDirectory(),
        isSymbolicLink: d.isSymbolicLink(),
      }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  public async stat(filePath: string, options?: KytinStatOptions): Promise<KytinFsStat> {
    const st =
      options?.followSymlinks === false
        ? await fsp.lstat(filePath)
        : await fsp.stat(filePath);
    return {
      isFile: st.isFile(),
      isDirectory: st.isDirectory(),
      isSymbolicLink: st.isSymbolicLink(),
      size: st.size,
      mtimeMs: st.mtimeMs,
    };
  }

  public async mkdir(dirPath: string, options?: KytinMkdirOptions): Promise<void> {
    await fsp.mkdir(dirPath, {
      recursive: options?.recursive ?? true,
      ...(options?.mode !== undefined ? { mode: options.mode } : {}),
    });
  }

  public async realpath(filePath: string): Promise<string> {
    return fsp.realpath(filePath);
  }
}

/**
 * Deterministic in-memory `IKytinFs` implementation for fast offline unit tests
 * and virtual filesystem adapters (supports simulated symlinks and file-change events).
 */
export class InMemoryKytinFs implements IKytinFs, IDisposable {
  private readonly _files = new Map<string, { bytes: Uint8Array; mtimeMs: number }>();
  private readonly _dirs = new Set<string>(['/']);
  private readonly _symlinks = new Map<string, string>();
  private readonly _changeEmitter = new KytinEmitter<readonly string[]>();
  public readonly onDidFilesChange: KytinEvent<readonly string[]> = this._changeEmitter.event;

  public constructor(initialFiles?: Readonly<Record<string, string | Uint8Array>>) {
    if (initialFiles) {
      for (const [rawPath, content] of Object.entries(initialFiles)) {
        const norm = normalizePosixPath(rawPath.startsWith('/') ? rawPath : `/${rawPath}`);
        this._ensureParentDirsSync(norm);
        const bytes =
          typeof content === 'string' ? new TextEncoder().encode(content) : new Uint8Array(content);
        this._files.set(norm, { bytes, mtimeMs: Date.now() });
      }
    }
  }

  private _norm(p: string): string {
    return normalizePosixPath(p.startsWith('/') ? p : `/${p}`);
  }

  private _ensureParentDirsSync(normFilePath: string): void {
    const parts = normFilePath.split('/').filter(Boolean);
    let curr = '';
    for (let i = 0; i < parts.length - 1; i++) {
      curr += `/${parts[i]!}`;
      this._dirs.add(curr);
    }
  }

  public setSymlink(linkPath: string, targetPath: string): void {
    const normLink = this._norm(linkPath);
    this._ensureParentDirsSync(normLink);
    this._symlinks.set(normLink, normalizePosixPath(targetPath));
  }

  public emitExternalChange(paths: readonly string[]): void {
    this._changeEmitter.fire(paths.map((p) => this._norm(p)));
  }

  private _resolveSymlinksSync(normPath: string, depth = 0): string {
    if (depth > 16) {
      throw new Error(`ELOOP: too many symbolic links encountered at "${normPath}".`);
    }
    const parts = normPath.split('/').filter(Boolean);
    let curr = '';
    for (let i = 0; i < parts.length; i++) {
      curr += `/${parts[i]!}`;
      const symTarget = this._symlinks.get(curr);
      if (symTarget !== undefined) {
        const resolvedBase = symTarget.startsWith('/')
          ? symTarget
          : normalizePosixPath(`${path.posix.dirname(curr)}/${symTarget}`);
        const remainder = parts.slice(i + 1).join('/');
        const combined = remainder ? `${resolvedBase}/${remainder}` : resolvedBase;
        return this._resolveSymlinksSync(normalizePosixPath(combined), depth + 1);
      }
    }
    return normPath;
  }

  public async readFile(filePath: string): Promise<string> {
    const bytes = await this.readFileBytes(filePath);
    return new TextDecoder('utf-8').decode(bytes);
  }

  public async readFileBytes(filePath: string): Promise<Uint8Array> {
    const resolved = this._resolveSymlinksSync(this._norm(filePath));
    const entry = this._files.get(resolved);
    if (!entry) {
      const err = new Error(`ENOENT: no such file or directory, open '${filePath}'`) as Error & {
        code?: string;
      };
      err.code = 'ENOENT';
      throw err;
    }
    return new Uint8Array(entry.bytes);
  }

  public async writeFile(filePath: string, content: string | Uint8Array): Promise<void> {
    const resolved = this._resolveSymlinksSync(this._norm(filePath));
    this._ensureParentDirsSync(resolved);
    const bytes =
      typeof content === 'string' ? new TextEncoder().encode(content) : new Uint8Array(content);
    this._files.set(resolved, { bytes, mtimeMs: Date.now() });
    this._changeEmitter.fire([resolved]);
  }

  public async deleteFile(filePath: string, options?: KytinDeleteFileOptions): Promise<void> {
    const norm = this._norm(filePath);
    if (this._symlinks.has(norm)) {
      this._symlinks.delete(norm);
      this._changeEmitter.fire([norm]);
      return;
    }
    const resolved = this._resolveSymlinksSync(norm);
    if (this._files.has(resolved)) {
      this._files.delete(resolved);
      this._changeEmitter.fire([resolved]);
      return;
    }
    if (options?.recursive) {
      const prefix = `${resolved}/`;
      for (const k of [...this._files.keys()]) {
        if (k.startsWith(prefix)) {
          this._files.delete(k);
        }
      }
      for (const d of [...this._dirs]) {
        if (d === resolved || d.startsWith(prefix)) {
          this._dirs.delete(d);
        }
      }
      return;
    }
    if (!options?.force) {
      throw new Error(`ENOENT: no such file '${filePath}'`);
    }
  }

  public async renameFile(oldPath: string, newPath: string): Promise<void> {
    const src = this._resolveSymlinksSync(this._norm(oldPath));
    const dst = this._resolveSymlinksSync(this._norm(newPath));
    const entry = this._files.get(src);
    if (!entry) {
      throw new Error(`ENOENT: cannot rename missing file '${oldPath}'`);
    }
    this._ensureParentDirsSync(dst);
    this._files.set(dst, { bytes: entry.bytes, mtimeMs: Date.now() });
    this._files.delete(src);
    this._changeEmitter.fire([src, dst]);
  }

  public async exists(filePath: string): Promise<boolean> {
    const norm = this._norm(filePath);
    if (this._symlinks.has(norm) || this._dirs.has(norm) || this._files.has(norm)) {
      return true;
    }
    try {
      const resolved = this._resolveSymlinksSync(norm);
      return this._files.has(resolved) || this._dirs.has(resolved);
    } catch {
      return false;
    }
  }

  public async readDir(dirPath: string): Promise<readonly KytinDirEntry[]> {
    const resolved = this._resolveSymlinksSync(this._norm(dirPath));
    if (!this._dirs.has(resolved)) {
      throw new Error(`ENOENT: no such directory '${dirPath}'`);
    }
    const prefix = resolved === '/' ? '/' : `${resolved}/`;
    const children = new Map<string, KytinDirEntry>();

    for (const f of this._files.keys()) {
      if (f.startsWith(prefix)) {
        const rest = f.slice(prefix.length);
        const slash = rest.indexOf('/');
        if (slash === -1 && rest) {
          children.set(rest, {
            name: rest,
            isFile: true,
            isDirectory: false,
            isSymbolicLink: false,
          });
        } else if (slash > 0) {
          const dirName = rest.slice(0, slash);
          children.set(dirName, {
            name: dirName,
            isFile: false,
            isDirectory: true,
            isSymbolicLink: false,
          });
        }
      }
    }

    for (const d of this._dirs) {
      if (d.startsWith(prefix)) {
        const rest = d.slice(prefix.length);
        if (rest && !rest.includes('/') && !children.has(rest)) {
          children.set(rest, {
            name: rest,
            isFile: false,
            isDirectory: true,
            isSymbolicLink: false,
          });
        }
      }
    }

    for (const s of this._symlinks.keys()) {
      if (s.startsWith(prefix)) {
        const rest = s.slice(prefix.length);
        if (rest && !rest.includes('/')) {
          children.set(rest, {
            name: rest,
            isFile: false,
            isDirectory: false,
            isSymbolicLink: true,
          });
        }
      }
    }

    return [...children.values()].sort((a, b) => a.name.localeCompare(b.name));
  }

  public async stat(filePath: string, options?: KytinStatOptions): Promise<KytinFsStat> {
    const norm = this._norm(filePath);
    if (options?.followSymlinks === false && this._symlinks.has(norm)) {
      return {
        isFile: false,
        isDirectory: false,
        isSymbolicLink: true,
        size: 0,
        mtimeMs: Date.now(),
      };
    }
    const resolved = this._resolveSymlinksSync(norm);
    const fileEntry = this._files.get(resolved);
    if (fileEntry) {
      return {
        isFile: true,
        isDirectory: false,
        isSymbolicLink: false,
        size: fileEntry.bytes.byteLength,
        mtimeMs: fileEntry.mtimeMs,
      };
    }
    if (this._dirs.has(resolved)) {
      return {
        isFile: false,
        isDirectory: true,
        isSymbolicLink: false,
        size: 0,
        mtimeMs: Date.now(),
      };
    }
    throw new Error(`ENOENT: no such file or directory '${filePath}'`);
  }

  public async mkdir(dirPath: string): Promise<void> {
    const norm = this._resolveSymlinksSync(this._norm(dirPath));
    this._ensureParentDirsSync(`${norm}/placeholder`);
    this._dirs.add(norm);
  }

  public async realpath(filePath: string): Promise<string> {
    return this._resolveSymlinksSync(this._norm(filePath));
  }

  public dispose(): void {
    this._changeEmitter.dispose();
  }
}

// ---------------------------------------------------------------------------
// Strict Workspace Path Confinement (`resolveWorkspacePath`)
// ---------------------------------------------------------------------------

export type WorkspaceConfinementErrorCode =
  | 'INVALID_WORKSPACE_ROOT'
  | 'WORKSPACE_ESCAPE'
  | 'GIT_INTERNAL_FORBIDDEN';

export class WorkspaceConfinementError extends Error {
  public readonly code: WorkspaceConfinementErrorCode;
  public readonly candidatePath: string;

  public constructor(
    code: WorkspaceConfinementErrorCode,
    message: string,
    candidatePath: string,
  ) {
    super(message);
    this.name = 'WorkspaceConfinementError';
    this.code = code;
    this.candidatePath = candidatePath;
  }
}

const WINDOWS_DRIVE_RE = /^[a-zA-Z]:[\\/]/;

/**
 * Normalizes a POSIX or Windows path into canonical forward-slash form.
 */
export function normalizePosixPath(rawPath: string): string {
  const unified = rawPath.replace(/\\/g, '/');
  const driveMatch = /^([a-zA-Z]:)(\/.*)?$/.exec(unified);
  const prefix = driveMatch ? driveMatch[1]!.toLowerCase() : unified.startsWith('/') ? '/' : '';
  const body = driveMatch ? (driveMatch[2] ?? '/') : unified;

  const segments = body.split('/');
  const resolved: string[] = [];
  for (const seg of segments) {
    if (!seg || seg === '.') {
      continue;
    }
    if (seg === '..') {
      if (resolved.length > 0 && resolved[resolved.length - 1] !== '..') {
        resolved.pop();
      } else if (!prefix) {
        resolved.push('..');
      }
      continue;
    }
    resolved.push(seg);
  }

  if (prefix === '/') {
    return `/${resolved.join('/')}`;
  }
  if (prefix) {
    return `${prefix}/${resolved.join('/')}`.replace(/\/$/, '') || `${prefix}/`;
  }
  return resolved.length === 0 ? '.' : resolved.join('/');
}

export function hasParentTraversalSegment(value: string): boolean {
  const unified = value.replace(/\\/g, '/');
  return unified.split('/').some((seg) => seg === '..');
}

export function isAbsolutePathLike(value: string): boolean {
  return value.startsWith('/') || WINDOWS_DRIVE_RE.test(value);
}

export function hasGitInternalSegment(relOrAbsPosixPath: string): boolean {
  return relOrAbsPosixPath
    .replace(/\\/g, '/')
    .split('/')
    .some((seg) => seg === '.git');
}

export interface ResolveWorkspacePathOptions {
  /** When true, rejects `.git` or `.git/*` internal targets. */
  readonly forbidGitInternal?: boolean;
  /** When true (default), verifies `realpathSync` confinement if `workspaceRoot` exists on disk. */
  readonly checkDiskSymlinks?: boolean;
  /** Optional context label for error diagnostics. */
  readonly context?: string;
}

function assertDiskSymlinkConfinementSync(
  combinedPosix: string,
  normalizedRootPosix: string,
  originalCandidate: string,
): void {
  const nativeRoot = path.resolve(normalizedRootPosix);
  if (!fs.existsSync(nativeRoot)) {
    return;
  }
  let realRoot: string;
  try {
    realRoot = normalizePosixPath(fs.realpathSync(nativeRoot));
  } catch {
    return;
  }

  let probe = path.resolve(combinedPosix);
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) {
      return;
    }
    probe = parent;
  }

  let realProbe: string;
  try {
    realProbe = normalizePosixPath(fs.realpathSync(probe));
  } catch {
    return;
  }

  const realRootPrefix = realRoot === '/' ? '/' : `${realRoot}/`;
  if (realProbe !== realRoot && !realProbe.startsWith(realRootPrefix)) {
    throw new WorkspaceConfinementError(
      'WORKSPACE_ESCAPE',
      `Symlink path "${originalCandidate}" resolves outside workspace root "${realRoot}".`,
      originalCandidate,
    );
  }
}

/**
 * Resolves a workspace-relative or absolute candidate path and enforces strict confinement
 * inside `workspaceRoot`:
 *   - Rejects empty roots, `\0` bytes, `~` expansion, `..` traversal, and external absolute paths
 *   - Rejects symlink escapes when `workspaceRoot` exists on disk (`checkDiskSymlinks !== false`)
 *   - Rejects `.git/` internal mutations when `forbidGitInternal === true`
 */
export function resolveWorkspacePath(
  candidatePath: string,
  workspaceRoot: string,
  optionsOrContext?: string | ResolveWorkspacePathOptions,
): string {
  const opts: ResolveWorkspacePathOptions =
    typeof optionsOrContext === 'string'
      ? { context: optionsOrContext }
      : (optionsOrContext ?? {});

  if (typeof workspaceRoot !== 'string' || workspaceRoot.trim().length === 0) {
    throw new WorkspaceConfinementError(
      'INVALID_WORKSPACE_ROOT',
      'Workspace root must be a non-empty path.',
      String(candidatePath ?? ''),
    );
  }

  if (typeof candidatePath !== 'string' || candidatePath.includes('\0') || workspaceRoot.includes('\0')) {
    throw new WorkspaceConfinementError(
      'WORKSPACE_ESCAPE',
      'Null byte in candidate path is forbidden.',
      String(candidatePath ?? ''),
    );
  }

  const normalizedRoot = normalizePosixPath(workspaceRoot.trim());
  const trimmedCandidate = candidatePath.trim();

  if (!trimmedCandidate || trimmedCandidate === '.') {
    if (opts.forbidGitInternal && hasGitInternalSegment('.')) {
      throw new WorkspaceConfinementError(
        'GIT_INTERNAL_FORBIDDEN',
        'Direct mutation inside ".git/" is forbidden.',
        candidatePath,
      );
    }
    return normalizedRoot;
  }

  if (
    trimmedCandidate === '~' ||
    trimmedCandidate.startsWith('~/') ||
    trimmedCandidate.startsWith('~\\')
  ) {
    throw new WorkspaceConfinementError(
      'WORKSPACE_ESCAPE',
      `Home-directory expansion ("${trimmedCandidate}") is forbidden outside workspace root.`,
      trimmedCandidate,
    );
  }

  if (hasParentTraversalSegment(trimmedCandidate)) {
    throw new WorkspaceConfinementError(
      'WORKSPACE_ESCAPE',
      `Parent directory traversal ("${trimmedCandidate}") is forbidden outside workspace root.`,
      trimmedCandidate,
    );
  }

  const combined = isAbsolutePathLike(trimmedCandidate)
    ? normalizePosixPath(trimmedCandidate)
    : normalizePosixPath(`${normalizedRoot}/${trimmedCandidate}`);

  const rootWithSlash = normalizedRoot === '/' ? '/' : `${normalizedRoot}/`;
  if (combined !== normalizedRoot && !combined.startsWith(rootWithSlash)) {
    throw new WorkspaceConfinementError(
      'WORKSPACE_ESCAPE',
      `Path "${trimmedCandidate}" resolves outside workspace root "${normalizedRoot}".`,
      trimmedCandidate,
    );
  }

  const relPart = combined === normalizedRoot ? '.' : combined.slice(rootWithSlash.length);
  if (opts.forbidGitInternal && hasGitInternalSegment(relPart)) {
    throw new WorkspaceConfinementError(
      'GIT_INTERNAL_FORBIDDEN',
      `Direct mutation inside protected ".git/" directory ("${relPart}") is forbidden.`,
      trimmedCandidate,
    );
  }

  if (opts.checkDiskSymlinks !== false) {
    assertDiskSymlinkConfinementSync(combined, normalizedRoot, trimmedCandidate);
  }

  return combined;
}

/**
 * Async `IKytinFs`-aware path resolver that additionally verifies symlink confinement through
 * `kytinFs.realpath(...)` across virtual or custom `IKytinFs` backends.
 */
export async function resolveWorkspacePathWithFs(
  kytinFs: IKytinFs,
  candidatePath: string,
  workspaceRoot: string,
  options?: ResolveWorkspacePathOptions,
): Promise<string> {
  const combined = resolveWorkspacePath(candidatePath, workspaceRoot, {
    ...options,
    checkDiskSymlinks: false,
  });
  const normalizedRoot = normalizePosixPath(workspaceRoot.trim());

  if (!(await kytinFs.exists(normalizedRoot))) {
    return combined;
  }

  const realRoot = normalizePosixPath(await kytinFs.realpath(normalizedRoot));
  const realRootPrefix = realRoot === '/' ? '/' : `${realRoot}/`;

  let probe = combined;
  while (!(await kytinFs.exists(probe))) {
    const slashIdx = probe.lastIndexOf('/');
    const parent = slashIdx <= 0 ? '/' : probe.slice(0, slashIdx);
    if (parent === probe) {
      return combined;
    }
    probe = parent;
  }

  const realProbe = normalizePosixPath(await kytinFs.realpath(probe));
  if (realProbe !== realRoot && !realProbe.startsWith(realRootPrefix)) {
    throw new WorkspaceConfinementError(
      'WORKSPACE_ESCAPE',
      `Symlink path "${candidatePath}" resolves outside workspace root "${realRoot}".`,
      candidatePath,
    );
  }

  return combined;
}

export function isPathWithinWorkspace(candidatePath: string, workspaceRoot: string): boolean {
  try {
    resolveWorkspacePath(candidatePath, workspaceRoot);
    return true;
  } catch {
    return false;
  }
}

export function toWorkspaceRelativePath(absPosixPath: string, workspaceRoot: string): string {
  const normRoot = normalizePosixPath(workspaceRoot);
  const normAbs = normalizePosixPath(absPosixPath);
  if (normAbs === normRoot) {
    return '.';
  }
  const prefix = normRoot === '/' ? '/' : `${normRoot}/`;
  return normAbs.startsWith(prefix) ? normAbs.slice(prefix.length) : normAbs;
}
