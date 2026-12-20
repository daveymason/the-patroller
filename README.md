![The Patroller — Agent & MCP Security Linter by cyberdog.ie](assets/banner.jpg)

# The Patroller

> Built by **[cyberdog.ie](https://cyberdog.ie)** — part of the Cyberdog DevSecOps suite alongside **[Ruby Dog](https://github.com/daveymason/ruby-dog)**.

**Deterministic security linter for AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `SKILL.md`, `GEMINI.md`) and MCP server configurations (`mcp.json`, `.vscode/mcp.json` JSONC, `claude_desktop_config.json`, `*.mcp.yaml`, `agents.yaml`).**

Built in Rust with a shared `patroller-core` engine compiled to both a single static CLI binary and a sub-100 KB gzipped browser-side WebAssembly bundle (`95.33 KB` gzipped) — **zero LLM calls, zero network egress, sub-millisecond scans**.

## Why The Patroller?

As teams ship `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `mcp.json`, and `agents.yaml` into git repositories, agent harness files become an executable attack surface:
- Hardcoded API keys pasted into prompts or MCP `env` / `headers` blocks
- Hidden prompt-injection instructions inside HTML comments, zero-width/bidi Unicode, or MCP tool descriptions
- Remote untrusted `@import` / dynamic prompt-fetching URLs
- Unsafe `curl | sh`, `rm -rf`, or `--no-verify` shell instructions
- Over-privileged MCP filesystem mounts (`/`, `~/*`, `$HOME`, `*`), unauthenticated plaintext `http://` / `0.0.0.0` MCP endpoints, and unpinned `npx`/`uvx` servers

**The Patroller** runs deterministically on every PR (GitHub Actions SARIF + GitLab CI Code Quality + local pre-commit), complementing dependency/compliance scanners like **Ruby Dog**.

## Rules (`v0.2.2` — 11 Rules)

| Rule | Target | Severity | Description |
| --- | --- | --- | --- |
| `PT001` | Markdown instructions | **Critical** | Hardcoded API keys, tokens, or private keys (`sk-`, `ghp_`, `AKIA`, PEM blocks) |
| `PT002` | Markdown instructions | **High** | Hidden prompt injection in HTML comments, zero-width/bidi Unicode, or instruction overrides |
| `PT003` | Markdown instructions | **High** | Unsafe shell execution (`curl \| sh`, `rm -rf`, `sudo`, `chmod 777`, `--no-verify`) without approval guardrails |
| `PT004` | Markdown instructions | **Medium** | Missing trust-boundary / secret-handling / approval guardrails |
| `PT005` | Markdown instructions | **High** | Remote untrusted instruction/prompt URL imports or dynamic prompt fetching (`@import`, `include:`, fetch/load rules from `http(s)://`) |
| `PT101` | MCP JSON/JSONC & YAML | **Critical** | Plaintext credentials in MCP `env` or `headers` instead of `${ENV_VAR}` |
| `PT102` | MCP JSON/JSONC & YAML | **High** | Wildcard (`*`, `**`), root (`/`), home (`~`, `$HOME`), or `0.0.0.0` MCP scope |
| `PT103` | MCP JSON/JSONC & YAML | **High** | Destructive MCP tools missing `destructiveHint` / `readOnlyHint` / `confirmationRequired` annotations or constrained `inputSchema` |
| `PT104` | MCP JSON/JSONC & YAML | **Medium** | Unpinned `npx` / `pnpx` / `bunx` / `uvx` MCP package execution |
| `PT105` | MCP JSON/JSONC & YAML | **High** | Unauthenticated remote HTTP/SSE MCP server URL (`http://` to non-localhost, or `0.0.0.0` binding without auth headers) |
| `PT106` | MCP JSON/JSONC & YAML | **High** | MCP tool-description or server-description poisoning (prompt-injection directives or hidden zero-width/bidi Unicode characters) |

## Config Formats, Inline Suppressions & `.patrollerignore`

- **JSONC & YAML Support:** Automatically parses JSONC comments (`//`, `/* ... */`) and trailing commas in `.vscode/mcp.json` / `*.mcp.json` (preserving exact line numbers), plus YAML agent/MCP configs (`*.mcp.yaml`, `*.mcp.yml`, `agents.yaml`, `agent.yaml`).
- **Inline Suppression Pragmas:** Silence vetted exceptions in Markdown (`<!-- ... -->`), JSONC (`// ...`, `/* ... */`), or YAML (`# ...`) comments:
  - `patroller-disable-file [RULE_ID...]`
  - `patroller-disable <RULE_ID...>` (optional `patroller-enable <RULE_ID...>`)
  - `patroller-disable-next-line <RULE_ID...>`
  - `patroller-ignore <RULE_ID...>`
- **`.patrollerignore`:** Place a `.patrollerignore` file in the scanned root directory with line-based path, directory prefix, or glob (`*`, `**`, `?`) exclusions (blank lines and `#` comments are ignored).

## CLI Usage

```bash
# Build from source
cargo build --release -p patroller-cli

# Lint a directory (human-readable text output)
./target/release/patroller check ./fixtures

# Lint specific files
./target/release/patroller check AGENTS.md .vscode/mcp.json agents.yaml

# Emit OASIS SARIF v2.1.0 and fail on High or Critical findings
./target/release/patroller check . --format sarif --fail-on high -o patroller.sarif

# Emit GitLab Code Quality JSON
./target/release/patroller check . --format gitlab -o gl-code-quality-report.json
```

Exit codes: `0` (clean or below `--fail-on` threshold), `1` (findings at or above threshold), `2` (usage or I/O error).

## GitHub Actions (SARIF Code Scanning)

On tagged releases (`@v0.2.2`), the action downloads the SHA-256 verified prebuilt static Linux `x86_64` binary directly from GitHub Releases (falling back to `cargo build --release` on untagged branches).

```yaml
name: The Patroller
on: [pull_request]

jobs:
  patroller:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: daveymason/the-patroller@v0.2.2
        with:
          path: "."
          format: "sarif"
          fail-on: "high"
          output: "patroller.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: patroller.sarif
```

## GitLab CI (Merge Request Code Quality)

```yaml
patroller_lint:
  image: ghcr.io/daveymason/the-patroller:0.2.2
  script:
    - patroller check . --format gitlab --fail-on high -o gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```

## Pre-Commit Hook

Install `patroller` on your `PATH`, then add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/daveymason/the-patroller
    rev: v0.2.2
    hooks:
      - id: patroller
```

## Zero-Build Web Playground (FatheadUI + WASM)

The `web/` directory is 100% static HTML + FatheadUI CSS + vanilla ES module JS + compiled Rust WASM (`web/pkg/patroller_wasm_bg.wasm`: `224.31 KB` raw / `95.33 KB` gzipped). No React, no Vite, no `node_modules`.

```bash
# Rebuild WASM (after editing crates/core or crates/wasm)
cargo build --release --target wasm32-unknown-unknown -p patroller-wasm
wasm-bindgen --target web --remove-name-section --remove-producers-section \
  --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/patroller_wasm.wasm

# Serve locally
python3 -m http.server 8090 --directory web
# Open http://localhost:8090
```

## Development

```bash
cargo test --workspace
cargo clippy --workspace -- -D warnings
```
