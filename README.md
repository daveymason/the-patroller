# The Patroller

**Deterministic security linter for AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `SKILL.md`) and MCP server configurations (`mcp.json`, `claude_desktop_config.json`).**

Built in Rust with a shared `patroller-core` engine compiled to both a single static CLI binary and a browser-side WebAssembly bundle — **zero LLM calls, zero network egress, sub-millisecond scans**.

## Why The Patroller?

As teams ship `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `mcp.json` into git repositories, agent harness files become an executable attack surface:
- Hardcoded API keys pasted into prompts or MCP `env` blocks
- Hidden prompt-injection instructions inside HTML comments or zero-width characters
- Unsafe `curl | sh`, `rm -rf`, or `--no-verify` shell instructions
- Over-privileged MCP filesystem mounts (`/`, `$HOME`, `**`) and unpinned `npx`/`uvx` servers

**The Patroller** runs deterministically on every PR (GitHub Actions SARIF + GitLab CI Code Quality), complementing dependency/compliance scanners like **Ruby Dog**.

## Rules (`v0.1.0`)

| Rule | Target | Severity | Description |
| --- | --- | --- | --- |
| `PT001` | Markdown instructions | **Critical** | Hardcoded API keys, tokens, or private keys (`sk-`, `ghp_`, `AKIA`, PEM blocks) |
| `PT002` | Markdown instructions | **High** | Hidden prompt injection in HTML comments, zero-width chars, or instruction overrides |
| `PT003` | Markdown instructions | **High** | Unsafe shell execution (`curl \| sh`, `rm -rf`, `sudo`, `chmod 777`, `--no-verify`) |
| `PT004` | Markdown instructions | **Medium** | Missing trust-boundary / secret-handling / approval guardrails |
| `PT101` | MCP JSON configs | **Critical** | Plaintext credentials in MCP `env`, `headers`, or `args` instead of `${ENV_VAR}` |
| `PT102` | MCP JSON configs | **High** | Wildcard (`*`, `**`), root (`/`), or home (`~`, `$HOME`) MCP filesystem scope |
| `PT103` | MCP JSON configs | **High** | Destructive MCP tools missing `destructiveHint` / `confirmationRequired` annotations |
| `PT104` | MCP JSON configs | **Medium** | Unpinned `npx` / `pnpx` / `bunx` / `uvx` MCP package execution |

## CLI Usage

```bash
# Build from source
cargo build --release -p patroller-cli

# Lint a directory (human-readable text output)
./target/release/patroller check ./fixtures

# Emit OASIS SARIF v2.1.0 and fail on High or Critical findings
./target/release/patroller check . --format sarif --fail-on high -o patroller.sarif

# Emit GitLab Code Quality JSON
./target/release/patroller check . --format gitlab -o gl-code-quality-report.json
```

Exit codes: `0` (clean or below `--fail-on` threshold), `1` (findings at or above threshold), `2` (usage or I/O error).

## GitHub Actions (SARIF Code Scanning)

```yaml
name: The Patroller
on: [pull_request]

jobs:
  patroller:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: daveymason/the-patroller@v0.1.0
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
  image: ghcr.io/daveymason/the-patroller:0.1.0
  script:
    - patroller check . --format gitlab --fail-on high -o gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```

## Zero-Build Web Playground (FatheadUI + WASM)

The `web/` directory is 100% static HTML + FatheadUI CSS + vanilla ES module JS + compiled Rust WASM (`web/pkg/`). No React, no Vite, no `node_modules`.

```bash
# Rebuild WASM (after editing crates/core or crates/wasm)
cargo build --release --target wasm32-unknown-unknown -p patroller-wasm
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/release/patroller_wasm.wasm

# Serve locally
python3 -m http.server 8090 --directory web
# Open http://localhost:8090
```

## Development

```bash
cargo test --workspace
cargo clippy --workspace -- -D warnings
```
