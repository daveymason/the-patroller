# The Patroller — Roadmap

Planned improvements for **The Patroller** (*AI Agent & MCP Security Linter* by [cyberdog.ie](https://cyberdog.ie)).

## Shipped in `v0.3.0` — Multi-OS Release & Suite Alignment
- [x] **Tag `v0.3.0` Multi-OS Release:** Publish prebuilt static binaries for Linux (`x86_64-musl`), macOS (`arm64` + `x86_64`), and Windows (`x86_64`), plus `ghcr.io/daveymason/the-patroller:0.3.0` and the GitLab CI/CD component (`templates/patroller.yml`).
- [x] **Cyberdog Obsidian & Gold Theme Alignment:** Vendored `Fathead UI v0.7.0` + `cyberdog-theme.min.css`, aligned `web/styles.css` & `web/index.html` to `#0D1012` / `#9A6A0F` / `#D7B578` / `#F4EEE3`, installed official Patroller icons/banner, and updated branding/links to **The Guardian** (`daveymason/the-guardian`).
- [ ] **Update GitHub Action Marketplace Listing:** Publish `v0.3.0` on GitHub Marketplace with updated screenshots and pairing docs for **The Guardian** Control #6 (`POST /api/v1/patroller_reports`).

## Next (`v0.3.x` — Deeper Harness & Policy Coverage)
- **Custom Org Rules (`.patroller.toml`):** Let teams define custom regex/JSONPath deny-rules, approved MCP server allowlists, and per-rule severity overrides without forking the binary.
- **Additional AI Harness Targets:** Parse `.claude/settings.json` hook definitions, `.windsurfrules`, Cursor `.cursor/rules/*.mdc`, Antigravity skill/MCP configs, and GitHub Copilot agent profiles.
- **MCP Runtime Capability Matrix Export:** Emit a structured JSON inventory of every declared MCP server, transport, auth mode, and tool scope for **The Kennel** compliance vault ingestion.

## Later (`v0.4.x` — IDE & Enterprise Workflow)
- **Diff-Only PR Mode (`--changed-since <ref>`):** Scope findings to modified agent/MCP files so legacy repos can adopt strict CI gates incrementally.
- **VS Code & JetBrains Diagnostics Extension:** Wrap the compiled `patroller-wasm` engine (~95 KB gzip) for real-time inline squiggles while editing `AGENTS.md`, `SKILL.md`, and `mcp.json`.
- **Direct Push to The Kennel:** Optional `--upload-kennel` flag to archive signed SARIF findings in **The Kennel** alongside **The Guardian** and **The Scout** telemetry.
