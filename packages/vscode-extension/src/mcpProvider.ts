/**
 * Native VS Code MCP Server Definition Provider & `.mcp.json` Workspace Fallback (`mcpProvider.ts`).
 *
 * 1. Registers `kytin.mcpProvider` via `vscode.lm.registerMcpServerDefinitionProvider` when
 *    supported by the running VS Code build (strictly non-interactive).
 * 2. Guards cleanly on older VS Code forks / Cursor / Windsurf builds where
 *    `vscode.lm?.registerMcpServerDefinitionProvider` is absent, falling back seamlessly to
 *    writing workspace-root `.mcp.json` standardized on the top-level `"mcpServers"` key.
 * 3. Enforces fail-closed elicitation handling (`resolveMcpElicitationApproval`): cancellation
 *    or declination strictly refuses any unapproved Tier-2 shell or patch apply action.
 */

import fs from 'node:fs';
import path from 'node:path';

export const KYTIN_MCP_PROVIDER_ID = 'kytin.mcpProvider';
export const KYTIN_MCP_SERVER_LABEL = 'Kytin Certified Gate';

export interface McpStdioDefinitionDescriptor {
  readonly label: string;
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  readonly version: string;
}

/**
 * Builds the non-interactive stdio MCP definition pointing to the bundled `dist/kytin-cli.mjs`
 * (or `npx --yes @kytin/cli` fallback if running unbundled).
 */
function resolveBundledCertifierBin(extensionPath: string): string | null {
  const binName = process.platform === 'win32' ? 'kytin-certifier.exe' : 'kytin-certifier';
  const candidates = [
    path.join(extensionPath, 'resources', 'kytin-certifier', binName),
    path.join(extensionPath, 'resources', 'kytin-certifier', 'kytin-certifier.dist', binName),
    path.join(extensionPath, 'resources', 'kytin-certifier', 'bin', binName),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function buildKytinMcpStdioDescriptor(options: {
  readonly extensionPath: string;
  readonly workspaceRoot?: string;
  readonly nodeExecPath?: string;
}): McpStdioDefinitionDescriptor {
  const bundledCliPath = path.join(options.extensionPath, 'dist', 'kytin-cli.mjs');
  const wsArgs = options.workspaceRoot ? ['--workspace', options.workspaceRoot] : [];
  const bundledBinCandidate = resolveBundledCertifierBin(options.extensionPath);
  const env: Record<string, string> =
    !process.env['KYTIN_CERTIFIER_BIN'] && bundledBinCandidate
      ? { KYTIN_CERTIFIER_BIN: bundledBinCandidate }
      : {};

  if (fs.existsSync(bundledCliPath)) {
    return {
      label: KYTIN_MCP_SERVER_LABEL,
      command: options.nodeExecPath ?? process.execPath,
      args: [bundledCliPath, 'mcp', '--transport', 'stdio', ...wsArgs],
      env,
      version: '0.3.1',
    };
  }

  return {
    label: KYTIN_MCP_SERVER_LABEL,
    command: 'npx',
    args: ['--yes', '@kytin/cli', 'mcp', '--transport', 'stdio', ...wsArgs],
    env,
    version: '0.3.1',
  };
}

/**
 * Non-destructively writes or updates `<workspaceRoot>/.mcp.json` using the standardized
 * top-level `"mcpServers"` key.
 */
export function configureWorkspaceMcpJson(
  workspaceRoot: string,
  extensionPath?: string,
): { readonly filePath: string; readonly serverEntry: Record<string, unknown> } {
  const resolvedWorkspace = path.resolve(workspaceRoot);
  const mcpJsonPath = path.join(resolvedWorkspace, '.mcp.json');

  let rootObj: Record<string, unknown> = {};
  if (fs.existsSync(mcpJsonPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(mcpJsonPath, 'utf8')) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        rootObj = { ...(parsed as Record<string, unknown>) };
      }
    } catch {
      rootObj = {};
    }
  }

  const existingServers =
    rootObj['mcpServers'] &&
    typeof rootObj['mcpServers'] === 'object' &&
    !Array.isArray(rootObj['mcpServers'])
      ? { ...(rootObj['mcpServers'] as Record<string, unknown>) }
      : {};

  const bundledCli = extensionPath
    ? path.join(extensionPath, 'dist', 'kytin-cli.mjs')
    : null;
  const bundledBinCandidate = extensionPath
    ? resolveBundledCertifierBin(extensionPath)
    : null;
  const envBlock =
    bundledBinCandidate
      ? { env: { KYTIN_CERTIFIER_BIN: bundledBinCandidate } }
      : {};

  const serverEntry =
    bundledCli && fs.existsSync(bundledCli)
      ? {
          command: process.execPath,
          args: [bundledCli, 'mcp', '--transport', 'stdio'],
          ...envBlock,
        }
      : {
          command: 'npx',
          args: ['--yes', '@kytin/cli', 'mcp', '--transport', 'stdio'],
          ...envBlock,
        };

  existingServers['kytin-harness'] = serverEntry;
  rootObj['mcpServers'] = existingServers;

  const tmpPath = `${mcpJsonPath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(rootObj, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, mcpJsonPath);

  return { filePath: mcpJsonPath, serverEntry };
}

/**
 * Fail-closed MCP form elicitation evaluator: any cancellation, declination, missing payload,
 * or `approve !== true` strictly returns `false`.
 */
export function resolveMcpElicitationApproval(response: unknown): boolean {
  if (!response || typeof response !== 'object') {
    return false;
  }
  const rec = response as {
    readonly action?: unknown;
    readonly content?: { readonly approve?: unknown } | null;
  };
  if (rec.action !== 'accept') {
    return false;
  }
  return rec.content?.approve === true;
}

export interface VsCodeMcpNamespaceLike {
  readonly lm?: {
    registerMcpServerDefinitionProvider?: (
      id: string,
      provider: {
        provideMcpServerDefinitions: () => unknown[];
      },
    ) => { dispose(): void };
  };
  readonly McpStdioServerDefinition?: new (
    label: string,
    command: string,
    args?: string[],
    env?: Record<string, string | number | null>,
    version?: string,
  ) => unknown;
}

/**
 * Registers `kytin.mcpProvider` when `vscode.lm.registerMcpServerDefinitionProvider` exists;
 * returns `{ registeredNative: false }` cleanly on older VS Code forks / Cursor builds.
 */
export function registerNativeMcpProviderIfSupported(
  vscodeApi: VsCodeMcpNamespaceLike,
  options: {
    readonly extensionPath: string;
    readonly workspaceRoot?: string;
  },
): {
  readonly registeredNative: boolean;
  readonly disposable: { dispose(): void };
} {
  const registerFn = vscodeApi.lm?.registerMcpServerDefinitionProvider;
  if (typeof registerFn !== 'function') {
    return {
      registeredNative: false,
      disposable: { dispose: () => {} },
    };
  }

  try {
    const disposable = registerFn.call(vscodeApi.lm, KYTIN_MCP_PROVIDER_ID, {
      // Strictly non-interactive per VS Code MCP provider guidelines
      provideMcpServerDefinitions: () => {
        const desc = buildKytinMcpStdioDescriptor(options);
        if (typeof vscodeApi.McpStdioServerDefinition === 'function') {
          return [
            new vscodeApi.McpStdioServerDefinition(
              desc.label,
              desc.command,
              [...desc.args],
              { ...desc.env },
              desc.version,
            ),
          ];
        }
        return [
          {
            label: desc.label,
            command: desc.command,
            args: [...desc.args],
            env: { ...desc.env },
            version: desc.version,
          },
        ];
      },
    });

    return {
      registeredNative: true,
      disposable,
    };
  } catch {
    return {
      registeredNative: false,
      disposable: { dispose: () => {} },
    };
  }
}
