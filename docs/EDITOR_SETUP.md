# Kytin Harness — Universal Editor Setup Guide

**Proof before disk.** Deterministic verification for AI coding agents—in any editor.

Kytin Harness exposes two open, local-only editor protocols from a single CLI (`kytin`):

- **MCP (`kytin mcp`)** — Model Context Protocol (`2026-07-28` stateless `certificationHandle` + `stdio` or `127.0.0.1` Streamable HTTP) for **VS Code**, **Cursor**, and **Claude Code**.
- **ACP v1 (`kytin acp`)** — Agent Client Protocol v1 (`JSON-RPC 2.0` over `stdio`) for **Zed**, **JetBrains**, **Cursor**, and **Neovim**.

Run the 4-step local setup wizard once before connecting your editor (no cloud account required):

```bash
npx --yes @kytin/cli init
```

---

## 1. Workspace & Global MCP Configuration (VS Code, Cursor, Claude Code)

### Workspace Root `.mcp.json` (Recommended for Teams)

Save `.mcp.json` at the root of your repository (standardized on the top-level `"mcpServers"` key):

```json
{
  "mcpServers": {
    "kytin-harness": {
      "command": "npx",
      "args": ["--yes", "@kytin/cli", "mcp", "--transport", "stdio"]
    }
  }
}
```

### Global GitHub Copilot CLI / VS Code MCP (`~/.copilot/mcp-config.json`)

```json
{
  "mcpServers": {
    "kytin-harness": {
      "command": "kytin",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

### Claude Code CLI

```bash
claude mcp add kytin-harness -- npx --yes @kytin/cli mcp --transport stdio
```

### Cursor (`~/.cursor/mcp.json` or Workspace `.mcp.json`)

Cursor reads `.mcp.json` at the workspace root with `"mcpServers"` out of the box, or you can add the exact same block to `~/.cursor/mcp.json`.

### Google Antigravity (`~/.gemini/config/mcp_config.json`)

Add `kytin-harness` to `~/.gemini/config/mcp_config.json` (using global `kytin` or the bundled `dist/kytin-cli.mjs` inside your installed Antigravity extension, which auto-discovers its sibling bundled `kytin-certifier` binary):

```json
{
  "mcpServers": {
    "kytin-harness": {
      "command": "kytin",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

---

## 2. ACP v1 Configuration (Zed, JetBrains, Cursor, Neovim)

### Zed (`~/.config/zed/settings.json`)

```json
{
  "agent_servers": {
    "Kytin Harness": {
      "command": "kytin",
      "args": ["acp"],
      "env": {}
    }
  }
}
```

### JetBrains IDEs (IntelliJ IDEA, PyCharm, WebStorm, GoLand, RustRover — ACP Agent Settings)

Add `Kytin Harness` to `~/.jetbrains/acp.json` (or **Settings > Tools > AI Assistant / ACP Agents**):

```json
{
  "agent_servers": {
    "kytin-harness": {
      "command": "kytin",
      "args": ["acp"]
    }
  }
}
```

### Cursor (ACP Custom Agent Mode)

```json
{
  "acpAgents": {
    "kytin-harness": {
      "command": "kytin",
      "args": ["acp"]
    }
  }
}
```

### Neovim (CodeCompanion / Avante ACP Adapter)

```lua
require("codecompanion").setup({
  adapters = {
    acp = {
      kytin_harness = function()
        return {
          name = "kytin_harness",
          formatted_name = "Kytin Harness",
          type = "acp",
          commands = {
            default = { "kytin", "acp" },
          },
        }
      end,
    },
  },
  strategies = {
    chat = { adapter = "kytin_harness" },
  },
})
```

---

## 3. Loopback Streamable HTTP Mode (Optional Local-Only Transport)

When an MCP host prefers Streamable HTTP over `stdio`, start `kytin mcp` bound strictly to `127.0.0.1`:

```bash
kytin mcp --transport http --port 8911
# Endpoint: http://127.0.0.1:8911/mcp
```
