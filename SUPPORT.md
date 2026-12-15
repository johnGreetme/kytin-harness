# Support & Resources

Need help installing **Kytin Harness**, writing `.kytin/invariants.resin` rules, or connecting your editor over MCP or ACP?

- **Documentation & Guides:** [https://kytinltd.com](https://kytinltd.com)
- **Editor Setup Configurations (VS Code, Cursor, Antigravity, Claude Code, Windsurf, Zed, JetBrains, Neovim):** [`docs/EDITOR_SETUP.md`](./docs/EDITOR_SETUP.md)
- **Questions, Rule Sharing & Ideas:** [GitHub Discussions](https://github.com/johnGreetme/kytin-harness/discussions)
- **Bug Reports & Feature Requests:** [GitHub Issues](https://github.com/johnGreetme/kytin-harness/issues)
- **Security Disclosures:** See [`SECURITY.md`](./SECURITY.md)

## Quick Diagnostics

Before opening a bug report, run the built-in health check in your repository:

```bash
kytin doctor
```

This reports 6-tier `kytin-certifier` binary discovery, GPU VRAM headroom, Strict Air-Gap status, `.resin` rule validity, and Ed25519 audit ledger integrity without exposing any secrets from your local vault.
