/**
 * Three-Tier Shell Write-Gate Bypass Classifier (`security/shellGuard.ts`).
 *
 * Classifies every shell request into:
 *   1. `tier1_autonomous`: Read-only inspection and test runners executed autonomously
 *      via `spawn(cmd, args, { shell: false, cwd: workspaceRoot })`.
 *   2. `tier2_approval`: Workspace-confined single-argv dev commands (package installs,
 *      directory/file scaffolding, local Git staging/commit/branch) requiring human sign-off.
 *   3. `hard_forbidden` (`ShellWriteGateBypassError`): Shell metacharacters/chaining/redirection,
 *      `..` / `~` / `--flag=path` escapes, inline code execution, raw source-file mutators
 *      (`sed`, `awk`, `perl`, `patch`, `tee`, `rm`), destructive/remote VCS, and network exfil.
 */

import {
  hasParentTraversalSegment,
  isAbsolutePathLike,
  normalizePosixPath,
  resolveWorkspacePath,
  WorkspaceConfinementError,
} from '../common/fs.js';

export type ShellTier = 'tier1_autonomous' | 'tier2_approval' | 'hard_forbidden';

export type ShellGuardViolationCode =
  | 'EMPTY_COMMAND'
  | 'INVALID_WORKSPACE_ROOT'
  | 'SHELL_METACHARACTER'
  | 'UNCLOSED_QUOTE'
  | 'MUTATING_COMMAND'
  | 'INLINE_SCRIPT_FORBIDDEN'
  | 'VCS_MUTATION_FORBIDDEN'
  | 'PACKAGE_MUTATION_FORBIDDEN'
  | 'NETWORK_EXFIL_FORBIDDEN'
  | 'DANGEROUS_FLAG'
  | 'WORKSPACE_ESCAPE'
  | 'TIER2_APPROVAL_REQUIRED'
  | 'NOT_IN_ALLOWLIST';

export class ShellWriteGateBypassError extends Error {
  public readonly code: ShellGuardViolationCode;
  public readonly command: string;
  public readonly offendingToken?: string;

  public constructor(
    code: ShellGuardViolationCode,
    message: string,
    command: string,
    offendingToken?: string,
  ) {
    super(message);
    this.name = 'ShellWriteGateBypassError';
    this.code = code;
    this.command = command;
    this.offendingToken = offendingToken;
  }
}

export type Tier1ShellCategory = 'read_only' | 'test_runner';
export type Tier2ShellCategory = 'package_mutation' | 'workspace_scaffolding' | 'vcs_local';

export interface Tier1ShellClassification {
  readonly allowed: true;
  readonly requiresApproval: false;
  readonly tier: 'tier1_autonomous';
  readonly category: Tier1ShellCategory;
  readonly executable: string;
  readonly args: readonly string[];
  readonly normalizedCommand: string;
}

export interface Tier2ShellClassification {
  readonly allowed: false;
  readonly requiresApproval: true;
  readonly tier: 'tier2_approval';
  readonly category: Tier2ShellCategory;
  readonly executable: string;
  readonly args: readonly string[];
  readonly normalizedCommand: string;
  readonly riskSummary: string;
}

export type ShellClassification = Tier1ShellClassification | Tier2ShellClassification;

const FORBIDDEN_METACHAR_TOKENS: readonly string[] = [
  '>>',
  '>',
  '<',
  '||',
  '&&',
  '|',
  ';',
  '`',
  '$(',
  '\n',
  '\r',
  '\0',
];

const HARD_FORBIDDEN_FILE_MUTATORS = new Set([
  'rm',
  'rmdir',
  'chmod',
  'chown',
  'chgrp',
  'ln',
  'truncate',
  'dd',
  'install',
  'tee',
  'sed',
  'awk',
  'gawk',
  'perl',
  'ruby',
  'patch',
]);

const HARD_FORBIDDEN_SHELL_RUNNERS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'fish',
  'ksh',
  'csh',
  'tcsh',
  'env',
  'xargs',
  'eval',
  'exec',
  'nohup',
]);

const HARD_FORBIDDEN_NETWORK_EXFIL = new Set([
  'curl',
  'wget',
  'nc',
  'netcat',
  'ncat',
  'ssh',
  'scp',
  'sftp',
  'rsync',
  'ftp',
  'telnet',
  'socat',
]);

const TIER_1_SIMPLE_READ_COMMANDS = new Set([
  'ls',
  'pwd',
  'cat',
  'head',
  'tail',
  'wc',
]);

const TIER_1_SEARCH_COMMANDS = new Set(['rg', 'grep']);

const TIER_1_GIT_SUBCOMMANDS = new Set(['status', 'diff', 'log', 'show', 'rev-parse']);

const HARD_FORBIDDEN_GIT_SUBCOMMANDS = new Set([
  'push',
  'reset',
  'clean',
  'apply',
  'rebase',
  'merge',
  'pull',
  'fetch',
  'remote',
  'cherry-pick',
  'revert',
  'stash',
]);

const FORBIDDEN_FIND_FLAGS = new Set([
  '-delete',
  '-exec',
  '-execdir',
  '-ok',
  '-okdir',
  '-fprint',
  '-fprint0',
  '-fprintf',
  '-fls',
]);

const FORBIDDEN_GIT_FLAGS = new Set([
  '--output',
  '--ext-diff',
  '--exec-path',
  '--git-dir',
  '--work-tree',
  '-c',
  '-C',
]);

const FORBIDDEN_GLOBAL_PACKAGE_FLAGS = new Set([
  '-g',
  '--global',
  '--location=global',
  '--user',
  '--system',
]);

const ALLOWED_VENV_BINARIES = new Set([
  '.venv/bin/pytest',
  '.venv/bin/python',
  '.venv/bin/pip',
]);

function resolveShellWorkspacePath(
  candidatePath: string,
  workspaceRoot: string,
  contextCommand: string,
): string {
  try {
    return resolveWorkspacePath(candidatePath, workspaceRoot, contextCommand);
  } catch (err) {
    if (err instanceof WorkspaceConfinementError) {
      throw new ShellWriteGateBypassError(
        err.code === 'INVALID_WORKSPACE_ROOT' ? 'INVALID_WORKSPACE_ROOT' : 'WORKSPACE_ESCAPE',
        err.message,
        contextCommand,
        candidatePath,
      );
    }
    throw err;
  }
}

export function tokenizeCommandArgv(command: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inToken = false;
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === '\\' && i + 1 < command.length) {
        const next = command[i + 1]!;
        if (next === '"' || next === '\\') {
          current += next;
          i += 1;
        } else {
          current += ch;
        }
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }

    if (ch === ' ' || ch === '\t') {
      if (inToken) {
        tokens.push(current);
        current = '';
        inToken = false;
      }
      continue;
    }

    if (ch === '\\') {
      if (i + 1 >= command.length) {
        throw new ShellWriteGateBypassError(
          'SHELL_METACHARACTER',
          'Trailing backslash escape is forbidden in guarded shell commands.',
          command,
          '\\',
        );
      }
      current += command[i + 1]!;
      i += 1;
      inToken = true;
      continue;
    }

    if (ch === '&') {
      throw new ShellWriteGateBypassError(
        'SHELL_METACHARACTER',
        'Background operator "&" is forbidden in guarded shell commands.',
        command,
        '&',
      );
    }

    current += ch;
    inToken = true;
  }

  if (quote !== null) {
    throw new ShellWriteGateBypassError(
      'UNCLOSED_QUOTE',
      `Unclosed ${quote} quote in command.`,
      command,
      quote,
    );
  }

  if (inToken) {
    tokens.push(current);
  }

  return tokens;
}

function validateArgConfinement(arg: string, workspaceRoot: string, fullCommand: string): void {
  const checkValue = (val: string): void => {
    if (!val) {
      return;
    }
    if (val === '~' || val.startsWith('~/') || val.startsWith('~\\')) {
      throw new ShellWriteGateBypassError(
        'WORKSPACE_ESCAPE',
        `Argument "${arg}" attempts home-directory escape outside workspace root.`,
        fullCommand,
        arg,
      );
    }
    if (hasParentTraversalSegment(val)) {
      throw new ShellWriteGateBypassError(
        'WORKSPACE_ESCAPE',
        `Argument "${arg}" contains forbidden ".." workspace traversal.`,
        fullCommand,
        arg,
      );
    }
    if (isAbsolutePathLike(val)) {
      resolveShellWorkspacePath(val, workspaceRoot, fullCommand);
    } else if (!val.startsWith('-')) {
      // Also check symlink escapes on relative paths if workspaceRoot exists on disk
      resolveShellWorkspacePath(val, workspaceRoot, fullCommand);
    }
  };

  checkValue(arg);
  const eqIdx = arg.indexOf('=');
  if (eqIdx > 0) {
    checkValue(arg.slice(eqIdx + 1));
  }
}

function extractBinaryBasename(executable: string): string {
  const normalized = normalizePosixPath(executable);
  const slashIdx = normalized.lastIndexOf('/');
  return slashIdx >= 0 ? normalized.slice(slashIdx + 1) : normalized;
}

function assertNoGlobalPackageFlags(args: readonly string[], command: string): void {
  for (const arg of args) {
    if (
      FORBIDDEN_GLOBAL_PACKAGE_FLAGS.has(arg) ||
      arg.startsWith('--prefix=') ||
      arg === '--prefix' ||
      arg.startsWith('--root=') ||
      arg === '--root'
    ) {
      throw new ShellWriteGateBypassError(
        'DANGEROUS_FLAG',
        `Write-Gate Shell Guard blocked global/external package flag "${arg}".`,
        command,
        arg,
      );
    }
  }
}

function assertNoForbiddenGitFlags(args: readonly string[], command: string): void {
  for (const arg of args) {
    const flagName = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;
    if (FORBIDDEN_GIT_FLAGS.has(flagName)) {
      throw new ShellWriteGateBypassError(
        'DANGEROUS_FLAG',
        `Write-Gate Shell Guard blocked git flag "${arg}".`,
        command,
        arg,
      );
    }
  }
}

function makeTier1(
  category: Tier1ShellCategory,
  executable: string,
  args: readonly string[],
): Tier1ShellClassification {
  return {
    allowed: true,
    requiresApproval: false,
    tier: 'tier1_autonomous',
    category,
    executable,
    args,
    normalizedCommand: [executable, ...args].join(' '),
  };
}

function makeTier2(
  category: Tier2ShellCategory,
  executable: string,
  args: readonly string[],
  riskSummary: string,
): Tier2ShellClassification {
  return {
    allowed: false,
    requiresApproval: true,
    tier: 'tier2_approval',
    category,
    executable,
    args,
    normalizedCommand: [executable, ...args].join(' '),
    riskSummary,
  };
}

export function classifyShellCommand(
  command: string,
  workspaceRoot: string,
): ShellClassification {
  if (typeof command !== 'string' || command.trim().length === 0) {
    throw new ShellWriteGateBypassError(
      'EMPTY_COMMAND',
      'Guarded shell command cannot be empty.',
      String(command ?? ''),
    );
  }
  if (typeof workspaceRoot !== 'string' || workspaceRoot.trim().length === 0) {
    throw new ShellWriteGateBypassError(
      'INVALID_WORKSPACE_ROOT',
      'Guarded shell command requires a non-empty workspaceRoot.',
      command,
    );
  }

  for (const meta of FORBIDDEN_METACHAR_TOKENS) {
    if (command.includes(meta)) {
      const printable =
        meta === '\n' ? '\\n' : meta === '\r' ? '\\r' : meta === '\0' ? '\\0' : meta;
      throw new ShellWriteGateBypassError(
        'SHELL_METACHARACTER',
        `Write-Gate Shell Guard blocked shell metacharacter/chaining token "${printable}".`,
        command,
        printable,
      );
    }
  }

  const tokens = tokenizeCommandArgv(command);
  if (tokens.length === 0) {
    throw new ShellWriteGateBypassError(
      'EMPTY_COMMAND',
      'Guarded shell command produced zero argv tokens.',
      command,
    );
  }

  const executable = tokens[0]!;
  const args = tokens.slice(1);
  const baseBin = extractBinaryBasename(executable);

  if (executable.includes('/') || executable.includes('\\')) {
    resolveShellWorkspacePath(executable, workspaceRoot, command);
    if (!ALLOWED_VENV_BINARIES.has(executable)) {
      throw new ShellWriteGateBypassError(
        'NOT_IN_ALLOWLIST',
        `Path-qualified executable "${executable}" is not in the guarded shell allowlist.`,
        command,
        executable,
      );
    }
  }

  for (const arg of args) {
    validateArgConfinement(arg, workspaceRoot, command);
  }

  if (HARD_FORBIDDEN_FILE_MUTATORS.has(baseBin)) {
    throw new ShellWriteGateBypassError(
      'MUTATING_COMMAND',
      `Write-Gate Shell Guard hard-blocked mutating/destructive command "${baseBin}"; source file edits must pass KytinWriteGateInterceptor.`,
      command,
      baseBin,
    );
  }

  if (HARD_FORBIDDEN_SHELL_RUNNERS.has(baseBin)) {
    throw new ShellWriteGateBypassError(
      'INLINE_SCRIPT_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked shell/inline runner "${baseBin}".`,
      command,
      baseBin,
    );
  }

  if (baseBin === 'node' || baseBin === 'deno' || baseBin === 'bun') {
    throw new ShellWriteGateBypassError(
      'INLINE_SCRIPT_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked inline runtime "${baseBin}" (e.g. "node -e").`,
      command,
      baseBin,
    );
  }

  if (HARD_FORBIDDEN_NETWORK_EXFIL.has(baseBin)) {
    throw new ShellWriteGateBypassError(
      'NETWORK_EXFIL_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked network utility "${baseBin}".`,
      command,
      baseBin,
    );
  }

  if (baseBin === 'mkdir' || baseBin === 'touch') {
    const positional = args.filter((a) => !a.startsWith('-'));
    if (positional.length === 0) {
      throw new ShellWriteGateBypassError(
        'NOT_IN_ALLOWLIST',
        `"${baseBin}" requires at least one workspace-confined target path.`,
        command,
        baseBin,
      );
    }
    const summary =
      baseBin === 'mkdir'
        ? `Creates workspace directory structure (${positional.join(', ')}) outside formal patch verification.`
        : `Creates or touches workspace file (${positional.join(', ')}) outside formal patch verification.`;
    return makeTier2('workspace_scaffolding', executable, args, summary);
  }

  if (baseBin === 'cp' || baseBin === 'mv') {
    const positional = args.filter((a) => !a.startsWith('-'));
    if (positional.length < 2) {
      throw new ShellWriteGateBypassError(
        'NOT_IN_ALLOWLIST',
        `"${baseBin}" requires source and destination paths confined inside workspaceRoot.`,
        command,
        baseBin,
      );
    }
    const verb = baseBin === 'cp' ? 'Copies' : 'Moves/renames';
    return makeTier2(
      'workspace_scaffolding',
      executable,
      args,
      `${verb} workspace path "${positional[0]}" -> "${positional[positional.length - 1]}" and invalidates cached file digests.`,
    );
  }

  if (TIER_1_SIMPLE_READ_COMMANDS.has(baseBin)) {
    return makeTier1('read_only', executable, args);
  }

  if (TIER_1_SEARCH_COMMANDS.has(baseBin)) {
    for (const arg of args) {
      if (arg === '--pre' || arg.startsWith('--pre=')) {
        throw new ShellWriteGateBypassError(
          'DANGEROUS_FLAG',
          'Write-Gate Shell Guard blocked ripgrep "--pre" preprocessor execution flag.',
          command,
          arg,
        );
      }
    }
    return makeTier1('read_only', executable, args);
  }

  if (baseBin === 'find') {
    for (const arg of args) {
      if (FORBIDDEN_FIND_FLAGS.has(arg)) {
        throw new ShellWriteGateBypassError(
          'DANGEROUS_FLAG',
          `Write-Gate Shell Guard blocked mutating/exec find flag "${arg}".`,
          command,
          arg,
        );
      }
    }
    return makeTier1('read_only', executable, args);
  }

  if (baseBin === 'git') {
    const subcommand = args[0];
    if (!subcommand) {
      throw new ShellWriteGateBypassError(
        'VCS_MUTATION_FORBIDDEN',
        'Write-Gate Shell Guard blocked empty git subcommand.',
        command,
      );
    }
    const flagArgsToCheck =
      subcommand === 'switch' && (args[1] === '-c' || args[1] === '-C')
        ? args.slice(2)
        : args.slice(1);
    assertNoForbiddenGitFlags(flagArgsToCheck, command);

    if (TIER_1_GIT_SUBCOMMANDS.has(subcommand)) {
      return makeTier1('read_only', executable, args);
    }

    if (HARD_FORBIDDEN_GIT_SUBCOMMANDS.has(subcommand)) {
      throw new ShellWriteGateBypassError(
        'VCS_MUTATION_FORBIDDEN',
        `Write-Gate Shell Guard hard-blocked destructive/remote git subcommand "git ${subcommand}".`,
        command,
        subcommand,
      );
    }

    if (subcommand === 'add') {
      if (args.length < 2) {
        throw new ShellWriteGateBypassError(
          'VCS_MUTATION_FORBIDDEN',
          '"git add" requires explicit workspace target arguments.',
          command,
          subcommand,
        );
      }
      return makeTier2(
        'vcs_local',
        executable,
        args,
        `Stages workspace modifications into the local Git index (${[executable, ...args].join(' ')}).`,
      );
    }

    if (subcommand === 'commit') {
      if (args.length < 2) {
        throw new ShellWriteGateBypassError(
          'VCS_MUTATION_FORBIDDEN',
          '"git commit" requires explicit non-interactive flags (e.g. -m "...").',
          command,
          subcommand,
        );
      }
      return makeTier2(
        'vcs_local',
        executable,
        args,
        'Records a local Git commit in the workspace repository (requires human sign-off).',
      );
    }

    if (subcommand === 'checkout' && (args[1] === '-b' || args[1] === '-B')) {
      const branchName = args[2];
      if (args.length === 3 && branchName && !branchName.startsWith('-') && !args.includes('--')) {
        return makeTier2(
          'vcs_local',
          executable,
          args,
          `Creates and switches to new local Git branch "${branchName}".`,
        );
      }
      throw new ShellWriteGateBypassError(
        'VCS_MUTATION_FORBIDDEN',
        'Write-Gate Shell Guard blocked "git checkout": only "git checkout -b <branch>" is eligible for Tier-2 approval.',
        command,
        subcommand,
      );
    }

    if (subcommand === 'switch' && (args[1] === '-c' || args[1] === '-C')) {
      const branchName = args[2];
      if (args.length === 3 && branchName && !branchName.startsWith('-') && !args.includes('--')) {
        return makeTier2(
          'vcs_local',
          executable,
          args,
          `Creates and switches to new local Git branch "${branchName}".`,
        );
      }
      throw new ShellWriteGateBypassError(
        'VCS_MUTATION_FORBIDDEN',
        'Write-Gate Shell Guard blocked "git switch": only "git switch -c <branch>" is eligible for Tier-2 approval.',
        command,
        subcommand,
      );
    }

    throw new ShellWriteGateBypassError(
      'VCS_MUTATION_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked git subcommand "git ${subcommand}".`,
      command,
      subcommand,
    );
  }

  if (executable === 'pytest' || executable === '.venv/bin/pytest') {
    return makeTier1('test_runner', executable, args);
  }

  if (
    executable === 'python' ||
    executable === 'python3' ||
    executable === '.venv/bin/python'
  ) {
    if (args.includes('-c')) {
      throw new ShellWriteGateBypassError(
        'INLINE_SCRIPT_FORBIDDEN',
        `Write-Gate Shell Guard hard-blocked inline "${executable} -c" execution.`,
        command,
        '-c',
      );
    }
    if (args[0] === '-m' && args[1] === 'pytest') {
      return makeTier1('test_runner', executable, args);
    }
    throw new ShellWriteGateBypassError(
      'INLINE_SCRIPT_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked "${executable}": only "${executable} -m pytest" is permitted.`,
      command,
      executable,
    );
  }

  if (executable === 'npm') {
    const sub = args[0];
    if (
      (sub === 'test' && args.length === 1) ||
      (sub === 'run' &&
        (args[1] === 'typecheck' || args[1] === 'build' || args[1] === 'test') &&
        args.length === 2)
    ) {
      return makeTier1('test_runner', executable, args);
    }

    if (
      sub === 'install' ||
      sub === 'i' ||
      sub === 'ci' ||
      sub === 'uninstall' ||
      sub === 'remove' ||
      sub === 'add' ||
      sub === 'update'
    ) {
      assertNoGlobalPackageFlags(args.slice(1), command);
      return makeTier2(
        'package_mutation',
        executable,
        args,
        `Modifies npm packages/node_modules and lockfiles inside workspace (${[executable, ...args].join(' ')}).`,
      );
    }

    if (sub === 'publish' || sub === 'exec') {
      throw new ShellWriteGateBypassError(
        'PACKAGE_MUTATION_FORBIDDEN',
        `Write-Gate Shell Guard hard-blocked "npm ${sub}".`,
        command,
        sub,
      );
    }

    throw new ShellWriteGateBypassError(
      'NOT_IN_ALLOWLIST',
      `Write-Gate Shell Guard blocked "npm ${args.join(' ')}".`,
      command,
      sub,
    );
  }

  if (executable === 'pnpm') {
    const sub = args[0];
    if (
      sub === 'install' ||
      sub === 'i' ||
      sub === 'add' ||
      sub === 'remove' ||
      sub === 'uninstall' ||
      sub === 'update'
    ) {
      assertNoGlobalPackageFlags(args.slice(1), command);
      return makeTier2(
        'package_mutation',
        executable,
        args,
        `Modifies pnpm packages and lockfile inside workspace (${[executable, ...args].join(' ')}).`,
      );
    }
    throw new ShellWriteGateBypassError(
      'PACKAGE_MUTATION_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked "pnpm ${sub ?? ''}".`,
      command,
      sub,
    );
  }

  if (executable === 'yarn') {
    const sub = args[0];
    if (sub === 'global') {
      throw new ShellWriteGateBypassError(
        'DANGEROUS_FLAG',
        'Write-Gate Shell Guard hard-blocked "yarn global".',
        command,
        sub,
      );
    }
    if (sub === 'install' || sub === 'add' || sub === 'remove' || sub === 'upgrade') {
      assertNoGlobalPackageFlags(args.slice(1), command);
      return makeTier2(
        'package_mutation',
        executable,
        args,
        `Modifies Yarn workspace dependencies and yarn.lock (${[executable, ...args].join(' ')}).`,
      );
    }
    throw new ShellWriteGateBypassError(
      'PACKAGE_MUTATION_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked "yarn ${sub ?? ''}".`,
      command,
      sub,
    );
  }

  if (executable === 'pip' || executable === 'pip3' || executable === '.venv/bin/pip') {
    const sub = args[0];
    if (sub === 'install' || sub === 'uninstall') {
      assertNoGlobalPackageFlags(args.slice(1), command);
      return makeTier2(
        'package_mutation',
        executable,
        args,
        `Modifies Python packages via ${executable} ${sub} (${[executable, ...args].join(' ')}).`,
      );
    }
    throw new ShellWriteGateBypassError(
      'PACKAGE_MUTATION_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked "${executable} ${sub ?? ''}".`,
      command,
      sub,
    );
  }

  if (executable === 'uv') {
    if (args[0] === 'pip' && (args[1] === 'install' || args[1] === 'uninstall')) {
      assertNoGlobalPackageFlags(args.slice(2), command);
      return makeTier2(
        'package_mutation',
        executable,
        args,
        `Modifies Python virtual environment packages via uv (${[executable, ...args].join(' ')}).`,
      );
    }
    if (args[0] === 'add' || args[0] === 'remove' || args[0] === 'sync') {
      assertNoGlobalPackageFlags(args.slice(1), command);
      return makeTier2(
        'package_mutation',
        executable,
        args,
        `Updates uv project dependencies and uv.lock (${[executable, ...args].join(' ')}).`,
      );
    }
    throw new ShellWriteGateBypassError(
      'PACKAGE_MUTATION_FORBIDDEN',
      `Write-Gate Shell Guard hard-blocked "uv ${args[0] ?? ''}".`,
      command,
      args[0],
    );
  }

  const isReadOnlyKytinSubcommand = (subArgs: readonly string[]): boolean => {
    const first = subArgs[0];
    const second = subArgs[1];
    if (first === '--version' || first === '-v' || first === '--help' || first === '-h') {
      return true;
    }
    if (first === 'bdi' && second === 'status') {
      return true;
    }
    if (first === 'verify-ledger' || first === 'doctor') {
      return true;
    }
    if (
      first === 'rules' &&
      (second === 'check' ||
        (second === 'infer' && !subArgs.some((a) => a === '--write' || a.startsWith('--write='))))
    ) {
      return true;
    }
    return false;
  };

  if (executable === 'kytin') {
    if (isReadOnlyKytinSubcommand(args)) {
      return makeTier1('read_only', executable, args);
    }
    throw new ShellWriteGateBypassError(
      'MUTATING_COMMAND',
      `Write-Gate Shell Guard blocked mutating "kytin ${args.slice(0, 2).join(' ').trim()}" invocation.`,
      command,
      args[0] ?? executable,
    );
  }

  if (executable === 'npx') {
    if (
      args[0] === 'tsc' &&
      args.includes('--noEmit') &&
      !args.some(
        (a) =>
          a === '--outDir' ||
          a.startsWith('--outDir=') ||
          a === '--outFile' ||
          a.startsWith('--outFile='),
      )
    ) {
      return makeTier1('test_runner', executable, args);
    }
    if ((args[0] === 'kytin' || args[0] === '@kytin/cli') && isReadOnlyKytinSubcommand(args.slice(1))) {
      return makeTier1('read_only', executable, args);
    }
    throw new ShellWriteGateBypassError(
      'NOT_IN_ALLOWLIST',
      'Write-Gate Shell Guard blocked "npx": only "npx tsc --noEmit" and read-only "npx kytin <bdi status|verify-ledger|rules check|doctor>" are allowed in Tier 1.',
      command,
      executable,
    );
  }

  if (executable === 'tsc') {
    if (
      args.includes('--noEmit') &&
      !args.some(
        (a) =>
          a === '--outDir' ||
          a.startsWith('--outDir=') ||
          a === '--outFile' ||
          a.startsWith('--outFile='),
      )
    ) {
      return makeTier1('test_runner', executable, args);
    }
    throw new ShellWriteGateBypassError(
      'MUTATING_COMMAND',
      'Write-Gate Shell Guard blocked "tsc" without "--noEmit" (emitting JS files bypasses Write-Gate).',
      command,
      executable,
    );
  }

  if (executable === 'cargo') {
    if (args[0] === 'install' || args[0] === 'add' || args[0] === 'remove') {
      throw new ShellWriteGateBypassError(
        'PACKAGE_MUTATION_FORBIDDEN',
        `Write-Gate Shell Guard blocked "cargo ${args[0]}".`,
        command,
        args[0],
      );
    }
    if (args[0] === 'test' || args[0] === 'check') {
      return makeTier1('test_runner', executable, args);
    }
    throw new ShellWriteGateBypassError(
      'NOT_IN_ALLOWLIST',
      `Write-Gate Shell Guard blocked "cargo ${args[0] ?? ''}": only "cargo test" and "cargo check" are allowed.`,
      command,
      args[0],
    );
  }

  if (executable === 'go') {
    if (args[0] === 'install' || args[0] === 'get') {
      throw new ShellWriteGateBypassError(
        'PACKAGE_MUTATION_FORBIDDEN',
        `Write-Gate Shell Guard blocked "go ${args[0]}".`,
        command,
        args[0],
      );
    }
    if (args[0] === 'test') {
      return makeTier1('test_runner', executable, args);
    }
    throw new ShellWriteGateBypassError(
      'NOT_IN_ALLOWLIST',
      `Write-Gate Shell Guard blocked "go ${args[0] ?? ''}": only "go test" is allowed.`,
      command,
      args[0],
    );
  }

  throw new ShellWriteGateBypassError(
    'NOT_IN_ALLOWLIST',
    `Write-Gate Shell Guard blocked unrecognized command "${executable}".`,
    command,
    executable,
  );
}
