# Changelog

All notable changes to The Patroller are documented in this file.

## [0.3.0] - 2026-12-21

### Added
- Multi-OS release matrix in `.github/workflows/release.yml` building verified static binaries for Linux (`x86_64` musl), macOS (`arm64`, `x86_64`), and Windows (`x86_64`) with unified `SHA256SUMS.txt`.
- GitLab CI/CD component (`templates/patroller.yml`).
- 8-platform CI/CD Integrations Hub and IDE SARIF guide in `web/index.html`.
- **The Guardian** (`daveymason/the-guardian`) dependency self-audit and Patroller self-scan in `.github/workflows/ci.yml`.

### Changed
- Aligned `web/` playground and GitHub Action branding to the official **cyberdog.ie Obsidian & Gold** theme (`Fathead UI v0.7.0` + `cyberdog-theme.min.css`) and updated official Patroller icons and banner.
- Updated ecosystem links and SARIF upload references from Ruby Dog to **The Guardian** (`daveymason/the-guardian`).

## [0.2.2] - 2026-12-20

### Added
- GitHub Marketplace metadata (`branding`, concise description) and root MIT `LICENSE`.
- SHA-256 checksum verification for prebuilt release binaries in `action.yml`.
- Safe `env:` input bindings across GitHub Action shell steps.

## [0.2.1] - 2026-12-20

### Changed
- Upgraded static WASM web playground (`web/`) to Fathead UI with verified WCAG 2.1 AA contrast and live scanning metrics.

## [0.2.0] - 2026-12-20

### Added
- Expanded rule set to 11 deterministic rules (`PT001`-`PT005`, `PT101`-`PT106`), including remote prompt imports, unauthenticated HTTP/SSE MCP servers, and MCP tool-description poisoning.
- JSONC (`.vscode/mcp.json`) and YAML (`agents.yaml`, `*.mcp.yaml`) config parsers with exact line preservation.
- Inline suppression pragmas (`patroller-disable-*`, `patroller-ignore`) and `.patrollerignore` support.
- GitLab Code Quality JSON output (`--format gitlab`) and `.pre-commit-hooks.yaml`.

## [0.1.0] - 2026-12-20

### Added
- Initial Rust workspace (`patroller-core`, `patroller-cli`, `patroller-wasm`) with core Markdown and MCP JSON rules, OASIS SARIF v2.1.0 output, GitHub Action, and browser WASM playground.
