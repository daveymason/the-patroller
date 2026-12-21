![The Patroller: Agent & MCP Security Linter by cyberdog.ie](web/banner.jpg)

# The Patroller (`v0.3.0`)

> Built by **[cyberdog.ie](https://cyberdog.ie)**, paired with **[The Guardian](https://github.com/daveymason/the-guardian)** for dependency vulnerability auditing and EU compliance.

The Patroller scans AI agent instruction files and MCP tool configs for leaked API keys, hidden prompt injections, unsafe shell commands, and overly broad filesystem permissions before they get merged.

**Standards & stack:** Rust static CLI (`patroller-cli`), 95 KB gzipped WebAssembly browser engine (`patroller-wasm`), OASIS SARIF v2.1.0, GitLab Code Quality JSON, pre-commit hook, GitHub Action, and GitLab CI component. Zero LLM calls, zero network egress, sub-millisecond scans.

**Live browser playground & integrations hub:** https://daveymason.github.io/the-patroller/

---

## What It Scans

- **Agent instruction files:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `copilot-instructions.md`
- **MCP & agent configs:** `mcp.json`, `.vscode/mcp.json` (JSONC comments and trailing commas supported), `claude_desktop_config.json`, `*.mcp.yaml`, `*.mcp.yml`, `agents.yaml`, `agent.yaml`

---

## Rules (`v0.3.0` - 11 Deterministic Rules)

| Rule | Target | Severity | What It Catches |
| --- | --- | --- | --- |
| `PT001` | Markdown instructions | **Critical** | Hardcoded API keys, tokens, or private keys (`sk-`, `ghp_`, `AKIA`, PEM blocks) |
| `PT002` | Markdown instructions | **High** | Hidden prompt injection in HTML comments, zero-width/bidi Unicode, or instruction overrides |
| `PT003` | Markdown instructions | **High** | Unsafe shell commands (`curl \| sh`, `rm -rf`, `sudo`, `chmod 777`, `--no-verify`) without approval guardrails |
| `PT004` | Markdown instructions | **Medium** | Missing trust-boundary, secret-handling, or approval guardrails |
| `PT005` | Markdown instructions | **High** | Remote untrusted instruction/prompt URL imports or dynamic prompt fetching (`@import`, `include:`, fetching rules over HTTP/HTTPS) |
| `PT101` | MCP JSON/JSONC & YAML | **Critical** | Plaintext credentials in MCP `env` or `headers` instead of `${ENV_VAR}` |
| `PT102` | MCP JSON/JSONC & YAML | **High** | Wildcard (`*`, `**`), root (`/`), home (`~`, `$HOME`), or `0.0.0.0` MCP scope |
| `PT103` | MCP JSON/JSONC & YAML | **High** | Destructive MCP tools missing `destructiveHint`, `readOnlyHint`, `confirmationRequired`, or constrained `inputSchema` |
| `PT104` | MCP JSON/JSONC & YAML | **Medium** | Unpinned `npx`, `pnpx`, `bunx`, or `uvx` MCP package execution |
| `PT105` | MCP JSON/JSONC & YAML | **High** | Unauthenticated remote HTTP/SSE MCP server URL (`http://` to non-localhost or `0.0.0.0` binding without auth headers) |
| `PT106` | MCP JSON/JSONC & YAML | **High** | MCP tool-description or server-description poisoning (prompt-injection directives or hidden zero-width/bidi Unicode) |

---

## Quickstart: GitHub Actions (SARIF Code Scanning)

On tagged releases (`@v0.3.0`), the action downloads the SHA-256 verified prebuilt Linux `x86_64` static binary directly from GitHub Releases (falling back to `cargo build --release` on untagged branches).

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
      - uses: daveymason/the-patroller@v0.3.0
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

## Quickstart: GitLab CI/CD Component

Use the reusable GitLab CI/CD component in [`templates/patroller.yml`](templates/patroller.yml) or run the published container image directly:

```yaml
patroller_lint:
  image: ghcr.io/daveymason/the-patroller:0.3.0
  script:
    - patroller check . --format gitlab --fail-on high -o gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```

Copy-paste snippets for GitHub, GitLab, Bitbucket, TeamCity, Jenkins, Azure DevOps, CircleCI, and Docker are available on the [Integrations Hub](https://daveymason.github.io/the-patroller/).

## Prebuilt Native Binaries & CLI

Release tags publish SHA-256 verified native binaries for **Linux (`x86_64` musl)**, **macOS (`arm64` & `x86_64`)**, and **Windows (`x86_64`)** alongside `SHA256SUMS.txt` on GitHub Releases.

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

---

## Inline Suppressions & `.patrollerignore`

- **Inline suppression pragmas:** Silence vetted exceptions in Markdown (`<!-- ... -->`), JSONC (`// ...`, `/* ... */`), or YAML (`# ...`) comments:
  - `patroller-disable-file [RULE_ID...]`
  - `patroller-disable <RULE_ID...>` (optional `patroller-enable <RULE_ID...>`)
  - `patroller-disable-next-line <RULE_ID...>`
  - `patroller-ignore <RULE_ID...>`
- **`.patrollerignore`:** Place a `.patrollerignore` file in the scanned root directory with line-based path, directory prefix, or glob (`*`, `**`, `?`) exclusions.

## Pre-Commit Hook

Install `patroller` on your `PATH`, then add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/daveymason/the-patroller
    rev: v0.3.0
    hooks:
      - id: patroller
```

---

## Browser Playground & Development

The `web/` directory is static HTML, vendored Fathead UI CSS, vanilla ES modules, and compiled Rust WASM (`web/pkg/patroller_wasm_bg.wasm`: `95.33 KB` gzipped). No React, no Vite, no `node_modules`.

```bash
# Run Rust tests & clippy
cargo test --workspace
cargo clippy --workspace -- -D warnings

# Rebuild WASM bundle (after editing crates/core or crates/wasm)
cargo build --release --target wasm32-unknown-unknown -p patroller-wasm
wasm-bindgen --target web --remove-name-section --remove-producers-section \
  --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/patroller_wasm.wasm

# Serve playground locally
python3 -m http.server 8090 --directory web
```

See [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [SECURITY.md](SECURITY.md) for release history, planned work, and vulnerability reporting.
