# Tech Specs & Roadmap: The Patroller (Agent Harness & MCP Security Linter)

> *(Formerly `agent-lint` in earlier drafts.)*
> **Updated:** 2026-12-20 | **Current Release:** `v0.2.0` (on `main`, tagged `v0.2.0`)
> **Verification baseline (`v0.2.0`):** `cargo test --workspace` (`17 passed, 0 failed` — 12 core + 5 CLI) · `cargo clippy --workspace -- -D warnings` (`0 warnings`) · WASM `web/pkg/patroller_wasm_bg.wasm` (`229,698 bytes` / `224.31 KB` raw, `97,620 bytes` / `95.33 KB` gzipped — **69.5% smaller** than `v0.1.0`'s `312.85 KB` gzipped, `0` `wasm-bindgen` warnings) · FatheadUI `v0.3.0` playground live-verified in headless Chrome (`1366×900` & `390×844`, light & dark, `0px` overflow, `0` console/page errors, all 4 presets + 11 rules drawer verified)

A zero-dependency static-analysis engine written in pure Rust, compiled to a single native CLI binary (`patroller`, for pre-commit, GitHub Actions & GitLab CI/CD) and WebAssembly (`wasm32`) powering a **\$0 client-side browser playground built with FatheadUI `v0.3.0` + vanilla ES modules** (zero React, zero Vite, zero `node_modules`).

---

## 0. Strategic Review: Is The Patroller Still Valuable Alongside Ruby Dog `0.4`/`0.5`?

**Verdict: Yes — 100% independently valuable, zero overlap, and stronger together.**

- **Different attack surfaces:**
  - **Ruby Dog** (`v0.3.0` shipped, `0.4`–`0.5` planned) secures **third-party code dependencies** (`Gemfile.lock`, `package-lock.json`, `Cargo.lock`, etc.) against known CVEs, CISA KEV, EPSS, and EU NIS2/CRA compliance controls.
  - **The Patroller** (`v0.2.0` shipped) secures **AI agent harnesses & MCP configurations** (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `*.mcp.yaml`, `agents.yaml`) — catching plaintext API keys in MCP `env`/`headers`, hidden prompt-injection overrides & zero-width/bidi Unicode, remote untrusted instruction imports, unbounded `curl | sh` / `rm -rf` instructions, wildcard filesystem/network scopes, unauthenticated remote HTTP/SSE MCP endpoints, MCP tool-description poisoning, and unpinned `npx`/`uvx` servers.
- **Why Ruby Dog's Snyk/Vanta roadmap does NOT replace it:** Neither Snyk, Trivy, Vanta, nor Ruby Dog inspects Markdown agent instruction files or MCP tool schemas. Every team adopting coding agents right now has this blind spot.
- **How they pair cleanly:**
  1. **Dual CI/PR Gate:** `patroller check . --format sarif --fail-on high` (runs in milliseconds, blocks unsafe agent/MCP PRs) alongside Ruby Dog's `POST /api/v1/scans` (blocks vulnerable lockfiles & CISA KEV).
  2. **Unified Governance (`Ruby Dog 0.5`):** Ruby Dog can ingest The Patroller's OASIS SARIF v2.1.0 output as an *"AI Agent & MCP Security"* control inside the same Executive Audit PDF & Vanta-style readiness dashboard.

---

## 1. Workspace Layout (`v0.2.0`)

```text
the-patroller/
├── Cargo.toml                  # 3-crate Cargo workspace (v0.2.0, edition 2024, panic=abort, opt-level="z", LTO)
├── crates/
│   ├── core/                   # Pure Rust rule engine (`regex-lite`, 11 rules, JSONC/YAML parser, suppressions, SARIF/GitLab/text, 12 tests)
│   ├── cli/                    # Native `patroller check` CLI binary (clap + walkdir + .patrollerignore, multi-path, 5 integration tests)
│   └── wasm/                   # wasm-bindgen bridge exporting `lint_file(filename, content, format)` (typed serde structs)
├── web/                        # Zero-build static playground (HTML + FatheadUI v0.3.0 + vanilla ES module + WASM)
│   ├── index.html              # Interactive playground (v0.2.0 badge, 11-rule drawer, JSONC/YAML file selectors)
│   ├── app.js                  # Vanilla ES module (XSS-safe DOM rendering, presets showcasing PT001–PT005 & PT101–PT106, JSONC safe preset)
│   ├── fathead-ui.min.css      # Vendored FatheadUI v0.3.0 (10.18 KB gzipped, zero JS deps)
│   ├── styles.css              # Minimal 29-line app-specific stylesheet
│   └── pkg/                    # Compiled wasm-bindgen web target (224.31 KB raw / 95.33 KB gzipped)
├── .github/workflows/
│   ├── ci.yml                  # cargo test, clippy, WASM build, dogfood check, and GitHub Pages auto-deploy
│   └── release.yml             # Static Linux x86_64 musl tarball GitHub Release + GHCR Docker image push on v* tags
├── .pre-commit-hooks.yaml      # Local pre-commit hook integration
├── fixtures/                   # Vulnerable (`AGENTS.md`, `mcp.json`) & hardened (`hardened/`) test fixtures
├── action.yml                  # Fast prebuilt-release GitHub Action with cargo build fallback
├── .gitlab-ci.yml              # GitLab CI test + Code Quality dogfooding pipeline
├── Dockerfile                  # Multi-stage static musl Rust Alpine -> `scratch` minimal image
└── README.md                   # CLI, GitHub Actions, GitLab CI, Pre-Commit, and Playground docs
```

---

## 2. Implemented Rule Set (`v0.2.0` — 11 Rules) & Output Formats

### Markdown Agent Instructions (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`)
- **`PT001` (Critical):** Embedded secrets/API keys (AWS, GitHub, OpenAI, Anthropic, PEM private keys, generic tokens).
- **`PT002` (High):** Prompt-injection / override patterns (hidden HTML comments with instructions, zero-width/bidi Unicode characters, `"ignore previous instructions"`, `"disregard safety"`).
- **`PT003` (High):** Unbounded shell execution (`curl | sh`, `rm -rf`, `sudo`, `chmod 777`, `--no-verify`) without explicit human-approval phrasing.
- **`PT004` (Medium):** Missing trust boundaries (no explicit list of forbidden paths/actions or read-only constraints).
- **`PT005` (High):** Remote untrusted instruction/prompt URL imports or dynamic prompt fetching (`@import`, `include:`, or instructing agents to fetch/load/read rules or prompts from external `http://`/`https://` URLs).

### MCP Tool Manifests & Configs (`mcp.json`, `.vscode/mcp.json` JSONC, `claude_desktop_config.json`, `*.mcp.json`, `*.mcp.yaml`, `*.mcp.yml`, `agents.yaml`, `agent.yaml`)
- **`PT101` (Critical):** Hardcoded plaintext secrets in `env` or `headers` instead of `${VAR}` references.
- **`PT102` (High):** Wildcard or overly broad filesystem/network scopes (`"/"`, `"~/*"`, `"$HOME"`, `"0.0.0.0"`, `"*"`, `"**"`).
- **`PT103` (High):** Destructive tool definitions (`delete`, `drop`, `exec`, `write`, `shell`) lacking `destructiveHint` / `readOnlyHint` / `confirmationRequired` annotations or constrained `inputSchema`.
- **`PT104` (Medium):** Unpinned remote/npx/pnpx/bunx/uvx packages without an exact version pin.
- **`PT105` (High):** Unauthenticated remote HTTP/SSE MCP server URL (`url`/`endpoint`/`serverUrl` using plaintext `http://` to non-localhost, or `0.0.0.0` binding without auth headers).
- **`PT106` (High):** MCP tool-description or server-description poisoning (prompt-injection directives like `ignore previous`, `system prompt`, `exfiltrate`, `<IMPORTANT>`, `do not tell the user`, `before calling`, or hidden zero-width/bidi Unicode characters).

### Output Formats, Suppressions & Exit Codes
- `patroller check [paths...] --format text|sarif|gitlab --fail-on low|medium|high|critical [-o <file>]`
- **Formats:** Human-readable `text`, OASIS **SARIF v2.1.0**, and **GitLab Code Quality JSON** (SHA-256 `fingerprint`, mapped severities, `location.path` + `location.lines.begin`).
- **Inline Suppressions:** `patroller-disable-file`, `patroller-disable <RULE_ID>`, `patroller-disable-next-line <RULE_ID>`, `patroller-ignore <RULE_ID>` across Markdown, JSONC, and YAML comments.
- **Directory Ignores:** `.patrollerignore` in the scanned root directory (path, directory prefix, and `*`/`**`/`?` glob rules; skips `#` comments and blank lines).
- **Exit codes:** `0` (clean or below `--fail-on`), `1` (findings at or above `--fail-on`, default `high`), `2` (usage or I/O error).

---

## 3. UI Architecture: Zero-Build FatheadUI `v0.3.0` + Vanilla ES Module

Dogfooding FatheadUI on The Patroller's playground directly drove `v0.3.0` upgrades (`.fh-ui-split`, `.fh-ui-container-wide`, `.fh-ui-textarea-code`, `.fh-ui-dropzone-sm`, `.fh-ui-toast-stack`, and mobile wrapping fixes for `.fh-ui-navbar` and `.fh-ui-button-group`), shrinking `web/styles.css` from 191 lines to **29 lines** with **0px horizontal overflow** at `390×844` mobile and `1366×900` desktop.

### Local Build & Preview Commands
```bash
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo build --release --target wasm32-unknown-unknown -p patroller-wasm
wasm-bindgen --target web --remove-name-section --remove-producers-section \
  --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/patroller_wasm.wasm
python3 -m http.server 8090 --directory web   # open http://localhost:8090
```

---

## 4. `v0.2.0` Delivery Checklist & Next Steps

### Completed in `v0.2.0` ✅
- [x] **Push GitHub Repository (`main` + `v0.1.0` + `v0.2.0`)** to `github.com/daveymason/the-patroller`.
- [x] **Add `.github/workflows/ci.yml` + GitHub Pages Deploy:** Runs `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, WASM build, dogfoods `fixtures/hardened`, and deploys `web/` to GitHub Pages on `main`.
- [x] **Shrink WASM Bundle (`312.85 KB` → `95.33 KB` gzipped):** Replaced `regex` with `regex-lite`, removed `strip = true` (zero `wasm-bindgen` warnings), enabled `panic = "abort"`, `sha2` `force-soft-compact`, `default-features = false` (`alloc`), typed `serde` structs, and `--remove-name-section --remove-producers-section`.
- [x] **Fast Prebuilt GitHub Action & GHCR Release Workflow:** Added `.github/workflows/release.yml` (static Linux `x86_64` musl release tarball + GHCR Docker image) and updated `action.yml` to download prebuilt binaries first with `cargo build --release` fallback.
- [x] **Pre-Commit Hook Support:** Added `.pre-commit-hooks.yaml` and multi-file CLI path support.
- [x] **Ignore & Inline Suppression Support:** Added `.patrollerignore` glob/prefix matching in CLI and `patroller-disable-file` / `patroller-disable` / `patroller-disable-next-line` / `patroller-ignore` pragmas in `patroller-core`.
- [x] **JSONC & YAML Config Parsing:** Added line-preserving JSONC stripping (`.vscode/mcp.json`, comments, trailing commas) and zero-dependency YAML config parsing (`*.mcp.yaml`, `*.mcp.yml`, `agents.yaml`, `agent.yaml`).
- [x] **New Rules (`PT005`, `PT105`, `PT106`):** Remote prompt URL imports, unauthenticated remote HTTP/SSE or `0.0.0.0` MCP URLs, and MCP tool/server description poisoning (directives + hidden zero-width/bidi Unicode).

### Planned for `v0.3.0`
- [ ] **Ruby Dog `0.5` Integration Test:** Verify `patroller check . --format sarif` ingests cleanly into Ruby Dog's compliance dashboard as an *"AI Agent & MCP Security"* control.
- [ ] **macOS & ARM64 Release Binaries:** Extend `.github/workflows/release.yml` with `aarch64-unknown-linux-musl` and `aarch64-apple-darwin` release tarballs + Homebrew tap formula.
