## Summary

<!-- Describe what this pull request changes and why. -->

## Related Issue

<!-- Link any related issue, e.g. Fixes #123 -->

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature causing existing behavior to change)
- [ ] Documentation / Community health update
- [ ] CI / Build / Release tooling

## Verification Checklist

- [ ] `npm run typecheck` passes cleanly across all 5 workspaces
- [ ] `npm test` passes cleanly (including unit, crypto ledger, and worktree tests)
- [ ] `npm run verify:release` passes with `0 violations`
- [ ] Preserves architectural boundaries: zero `.py`/`.wasm` files, zero telemetry/paywalls, zero `vscode`/`DOMException` in headless packages, and zero `innerHTML` in `packages/vscode-extension/src/`
- [ ] Documentation (`README.md`, `docs/EDITOR_SETUP.md`, or `CHANGELOG.md`) updated if user-facing behavior changed
