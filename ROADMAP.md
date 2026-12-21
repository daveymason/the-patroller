# Roadmap

Planned improvements for upcoming releases of The Patroller:

## Next (`v0.3.0`)
- **Tag `v0.3.0` Multi-OS Release:** Cut the first release publishing Linux (`x86_64` musl), macOS (`arm64` & `x86_64`), and Windows (`x86_64`) archives plus GitLab component `templates/patroller.yml`.
- **Custom Local Rules (`.patroller.toml`):** Allow teams to define organization-specific secret patterns, allowed MCP hosts, and rule severity overrides without forking.
- **Additional Harness Targets:** Expand discovery to Claude Code `.claude/settings.json` hook definitions and GitHub Copilot agent profiles.

## Later (`v0.4.x`)
- **Diff-Only PR Mode (`--changed-since`):** Report only findings introduced on modified lines in large monorepos.
- **IDE Diagnostics Extension:** Lightweight VS Code extension wrapping the WASM engine for real-time squiggles while editing `AGENTS.md` and `mcp.json`.
