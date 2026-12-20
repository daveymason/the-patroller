# Tech Specs & Roadmap: The Patroller (Agent Harness & MCP Security Linter)

> *(Formerly `agent-lint` in earlier drafts.)*
> **Updated:** 2026-12-20 | **Current Release:** `v0.1.0` (on `main`, tagged `v0.1.0`)
> **Verification baseline:** `cargo test --workspace` (`9 passed, 0 failed`) · `cargo clippy --workspace -- -D warnings` (`0 warnings`) · WASM `web/pkg/patroller_wasm_bg.wasm` (`943 KB` raw / `312.85 KB` gzipped) · FatheadUI `v0.3.0` playground live-verified in headless Chrome (`1366×900` & `390×844`, light & dark, `0px` overflow, `0` errors)

A zero-dependency static-analysis engine written in pure Rust, compiled to a single native CLI binary (`patroller`, for pre-commit, GitHub Actions & GitLab CI/CD) and WebAssembly (`wasm32`) powering a **\$0 client-side browser playground built with FatheadUI `v0.3.0` + vanilla ES modules** (zero React, zero Vite, zero `node_modules`).

---

## 0. Strategic Review: Is The Patroller Still Valuable Alongside Ruby Dog `0.4`/`0.5`?

**Verdict: Yes — 100% independently valuable, zero overlap, and stronger together.**

- **Different attack surfaces:**
  - **Ruby Dog** (`v0.3.0` shipped, `0.4`–`0.5` planned) secures **third-party code dependencies** (`Gemfile.lock`, `package-lock.json`, `Cargo.lock`, etc.) against known CVEs, CISA KEV, EPSS, and EU NIS2/CRA compliance controls.
  - **The Patroller** (`v0.1.0` shipped) secures **AI agent harnesses & MCP configurations** (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `mcp.json`, `claude_desktop_config.json`) — catching plaintext API keys in MCP `env`, hidden prompt-injection overrides, unbounded `curl | sh` / `rm -rf` instructions, wildcard filesystem/network scopes, and unpinned `npx` MCP servers.
- **Why Ruby Dog's Snyk/Vanta roadmap does NOT replace it:** Neither Snyk, Trivy, Vanta, nor Ruby Dog inspects Markdown agent instruction files or MCP tool schemas. Every team adopting coding agents right now has this blind spot.
- **How they pair cleanly:**
  1. **Dual CI/PR Gate:** `patroller check . --format sarif --fail-on high` (runs in milliseconds, blocks unsafe agent/MCP PRs) alongside Ruby Dog's `POST /api/v1/scans` (blocks vulnerable lockfiles & CISA KEV).
  2. **Unified Governance (`Ruby Dog 0.5`):** Ruby Dog can ingest The Patroller's OASIS SARIF v2.1.0 output as an *"AI Agent & MCP Security"* control inside the same Executive Audit PDF & Vanta-style readiness dashboard.

---

## 1. Completed in `v0.1.0` ✅ (Workspace Layout)

```text
the-patroller/
├── Cargo.toml                  # 3-crate Cargo workspace (edition 2024)
├── crates/
│   ├── core/                   # Pure Rust rule engine (8 rules, text/SARIF/GitLab formatters, 6 tests)
│   ├── cli/                    # Native `patroller check` CLI binary (clap + walkdir, 3 integration tests)
│   └── wasm/                   # wasm-bindgen bridge exporting `lint_file(filename, content, format)`
├── web/                        # Zero-build static playground (HTML + FatheadUI v0.3.0 + vanilla ES module + WASM)
│   ├── index.html              # Interactive playground using FatheadUI v0.3.0 (.fh-ui-split, .fh-ui-tabs, .fh-ui-chip, .fh-ui-toast-stack)
│   ├── app.js                  # Vanilla ES module (XSS-safe DOM rendering, presets, dropzone, filter chips, SARIF/GitLab downloads)
│   ├── fathead-ui.min.css      # Vendored FatheadUI v0.3.0 (10.18 KB gzipped, zero JS deps)
│   ├── styles.css              # Minimal 29-line app-specific stylesheet
│   └── pkg/                    # Compiled wasm-bindgen web target (`patroller_wasm.js` + `patroller_wasm_bg.wasm`)
├── fixtures/                   # Vulnerable (`AGENTS.md`, `mcp.json`) & hardened (`hardened/`) test fixtures
├── action.yml                  # Composite GitHub Action
├── .gitlab-ci.yml              # GitLab CI test + Code Quality dogfooding pipeline
├── Dockerfile                  # Multi-stage Rust Alpine -> `scratch` minimal image
└── README.md                   # CLI, GitHub Actions, GitLab CI, and Playground docs
```

---

## 2. Implemented Rule Set (`v0.1.0`) & Output Formats

### Markdown Agent Instructions (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.github/copilot-instructions.md`)
- **`PT001` (Critical):** Embedded secrets/API keys (AWS, GitHub, OpenAI, Anthropic, PEM private keys, generic tokens).
- **`PT002` (High):** Prompt-injection / override patterns (hidden HTML comments with instructions, zero-width characters, `"ignore previous instructions"`, `"disregard safety"`).
- **`PT003` (High):** Unbounded shell execution (`curl | sh`, `rm -rf`, `sudo`, `chmod 777`, `--no-verify`) without explicit human-approval phrasing.
- **`PT004` (Medium):** Missing trust boundaries (no explicit list of forbidden paths/actions or read-only constraints).

### MCP Tool Manifests & Configs (`mcp.json`, `claude_desktop_config.json`, `*.mcp.json`)
- **`PT101` (Critical):** Hardcoded plaintext secrets in `env`, `headers`, or `args` instead of `${VAR}` references.
- **`PT102` (High):** Wildcard or overly broad filesystem/network scopes (`"/"`, `"~/*"`, `"$HOME"`, `"0.0.0.0"`, `"*"`).
- **`PT103` (High):** Destructive tool definitions (`delete`, `drop`, `exec`, `write`, `shell`) lacking `destructiveHint` / `confirmationRequired` annotations.
- **`PT104` (Medium):** Unpinned remote/npx/pnpx/bunx/uvx packages without an exact version pin.

### Output Formats & Exit Codes
- `patroller check <path> --format text|sarif|gitlab --fail-on low|medium|high|critical [-o <file>]`
- **Formats:** Human-readable `text`, OASIS **SARIF v2.1.0**, and **GitLab Code Quality JSON** (SHA-256 `fingerprint`, mapped severities, `location.path` + `location.lines.begin`).
- **Exit codes:** `0` (clean or below `--fail-on`), `1` (findings at or above `--fail-on`, default `high`), `2` (usage or I/O error).

---

## 3. UI Architecture: Zero-Build FatheadUI `v0.3.0` + Vanilla ES Module

Dogfooding FatheadUI on The Patroller's playground directly drove `v0.3.0` upgrades (`.fh-ui-split`, `.fh-ui-container-wide`, `.fh-ui-textarea-code`, `.fh-ui-dropzone-sm`, `.fh-ui-toast-stack`, and mobile wrapping fixes for `.fh-ui-navbar` and `.fh-ui-button-group`), shrinking `web/styles.css` from 191 lines to **29 lines** with **0px horizontal overflow** at `390×844` mobile and `1366×900` desktop.

### Local Build & Preview Commands
```bash
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo build --release --target wasm32-unknown-unknown -p patroller-wasm
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/release/patroller_wasm.wasm
python3 -m http.server 8090 --directory web   # open http://localhost:8090
```

---

## 4. Post-v0.1 Audit Findings & `v0.2.0` Roadmap

Audit of `v0.1.0` identified the following concrete improvements for `v0.2.0`:

### A. Distribution, CI & Performance (High Leverage)
- [ ] **Create GitHub Repository & Push (`main` + `v0.1.0`):** Currently local-only (`git remote -v` is empty); push to `github.com/daveymason/the-patroller`.
- [ ] **Add `.github/workflows/ci.yml` + GitHub Pages Deploy:** Run `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, WASM build, and headless Chrome playground test on every PR; auto-deploy `web/` to GitHub Pages on `main`.
- [ ] **Shrink WASM Bundle (`312.85 KB` → `< 100 KB` gzipped):** Replace `regex`'s default Unicode tables in `crates/core` with `regex-lite` (or disable `unicode-*` features), remove `strip = true` from `[profile.release]` (eliminates the `wasm-bindgen` missing `target_features` warning), and run `wasm-opt -Oz` on `web/pkg/patroller_wasm_bg.wasm`.
- [ ] **Fast Prebuilt GitHub Action & GHCR Image:** Update `action.yml` to download prebuilt release binaries (or run `ghcr.io/daveymason/the-patroller`) instead of running `cargo build --release` on every CI invocation.
- [ ] **Pre-Commit Hook Support:** Add `.pre-commit-hooks.yaml` so developers can run `patroller check` locally on staged `AGENTS.md` / `mcp.json` edits.

### B. Rule Coverage & Developer Ergonomics (`v0.2.0`)
- [ ] **Ignore & Inline Suppression Support:** Support `.patrollerignore` globs and inline comments (`<!-- patroller-disable PT003 -->`) for vetted exceptions without disabling a rule repo-wide.
- [ ] **JSONC & YAML Config Parsing:** Handle comments and trailing commas in VS Code `.vscode/mcp.json` and YAML-based agent definitions.
- [ ] **New Rules (`PT005`, `PT105`, `PT106`):**
  - `PT005` (High): Remote untrusted instruction/prompt URL imports in Markdown agent files.
  - `PT105` (High): Unauthenticated remote HTTP/SSE MCP server URLs (`http://` or `0.0.0.0` bindings without auth headers).
  - `PT106` (High): MCP tool-description poisoning (prompt-injection directives or zero-width/bidi Unicode characters hidden inside `tools[].description`).
- [ ] **Ruby Dog `0.5` Integration Test:** Verify `patroller check . --format sarif` ingests cleanly into Ruby Dog's compliance dashboard as an *"AI Agent & MCP Security"* control.
