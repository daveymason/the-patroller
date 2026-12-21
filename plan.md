# Tech Specs & Roadmap: The Patroller (Agent Harness & MCP Security Linter)

> *(Formerly `agent-lint` in earlier drafts.)*
> **Updated:** 2026-12-20 | **Current Release:** `v0.2.1` (on `main`, tagged `v0.2.1`, public at `github.com/daveymason/the-patroller`)
> **Verification baseline (`v0.2.1`):** `cargo test --workspace` (`17 passed, 0 failed` — 12 core + 5 CLI) · `cargo clippy --workspace -- -D warnings` (`0 warnings`) · WASM `web/pkg/patroller_wasm_bg.wasm` (`224.31 KB` raw / `95.33 KB` gzipped — **69.5% smaller** than `v0.1.0`) · FatheadUI `v0.4.1` playground live at `https://daveymason.github.io/the-patroller/` · Static musl binary + GHCR `ghcr.io/daveymason/the-patroller:0.2.1` verified green on GitHub Actions

A zero-dependency static-analysis engine written in pure Rust, compiled to a single native CLI binary (`patroller`, for pre-commit, GitHub Actions & GitLab CI/CD) and WebAssembly (`wasm32`) powering a **\$0 client-side browser playground built with FatheadUI `v0.3.0` + vanilla ES modules** (zero React, zero Vite, zero `node_modules`).

---

## 0. Strategic Review: Is The Patroller Still Valuable Alongside Ruby Dog `0.4`/`0.5`?

**Verdict: Yes — 100% independently valuable, zero overlap, and stronger together.**

- **Different attack surfaces:**
  - **Ruby Dog** (`v0.3.0` shipped, `0.4`–`0.5` planned) secures **third-party code dependencies** (`Gemfile.lock`, `package-lock.json`, `Cargo.lock`, etc.) against known CVEs, CISA KEV, EPSS, and EU NIS2/CRA compliance controls.
  - **The Patroller** (`v0.2.0` shipped) secures **AI agent harnesses & MCP configurations** (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `*.mcp.yaml`, `agents.yaml`) — catching plaintext API keys in MCP `env`/`headers`, hidden prompt-injection overrides & zero-width/bidi Unicode, remote untrusted instruction imports, unbounded `curl | sh` / `rm -rf` instructions, wildcard filesystem/network scopes, unauthenticated remote HTTP/SSE MCP endpoints, MCP tool-description poisoning, and unpinned `npx`/`uvx` servers.
- **Why Ruby Dog's dependency/compliance roadmap does NOT replace it:** Traditional dependency scanners and compliance platforms do not inspect Markdown agent instruction files or MCP tool schemas. Every team adopting coding agents right now has this blind spot.
- **How they pair cleanly:**
  1. **Dual CI/PR Gate:** `patroller check . --format sarif --fail-on high` (runs in milliseconds, blocks unsafe agent/MCP PRs) alongside Ruby Dog's `POST /api/v1/scans` (blocks vulnerable lockfiles & CISA KEV).
  2. **Unified Governance (`Ruby Dog 0.5`):** Ruby Dog can ingest The Patroller's OASIS SARIF v2.1.0 output as an *"AI Agent & MCP Security"* control inside the same Executive Audit PDF and continuous compliance readiness dashboard.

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

## 3. UI Architecture: Zero-Build FatheadUI `v0.4.1` + Vanilla ES Module

Dogfooding FatheadUI on The Patroller's playground directly drove `v0.3`/`v0.4` upgrades (`.fh-ui-split`, `.fh-ui-container-wide`, `.fh-ui-textarea-code`, `.fh-ui-dropzone-sm`, `.fh-ui-toast-stack`, 19/19 WCAG AA contrast, and container-query width fixes), keeping `web/styles.css` at **29 lines** with **0px horizontal overflow** at `390×844` mobile and `1366×900` desktop.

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

### Planned for `v0.3.0` (Updated Next Steps)
- [ ] **Direct Ruby Dog `v0.6` Embedded Integration:** Embed `ghcr.io/daveymason/the-patroller:0.2.1` inside Ruby Dog's `Dockerfile` so Ruby Dog scans `AGENTS.md` / `mcp.json` directly alongside lockfiles.
- [ ] **Multi-Platform Release Binaries + Package Managers:** Extend `.github/workflows/release.yml` with `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, and Windows binaries + Homebrew tap & `cargo binstall` metadata.
- [ ] **CLI File Size Cap & Symlink Guard (`PT-SEC-1`):** Add a configurable max file size (default `2 MB`) in `crates/cli/src/main.rs` before `fs::read_to_string` to prevent OOM on huge generated files.
- [ ] **Custom Org Policy File (`.patroller.toml` / `.patroller.yml`):** Allow teams to disable/re-rank rules, add org-specific secret regexes, or allowlist internal MCP registries.
- [ ] **Automated Playground Headless Chrome Check in CI:** Run the headless Chrome playground verification inside `.github/workflows/ci.yml` on every PR.

---

## 5. Post-v0.2.1 Extensive Code & Security Review (2026-12-20)

### A. Security Strengths Verified
- **Zero `unsafe` Rust** across all 3 crates (`core`, `cli`, `wasm`); zero runtime `.unwrap()` in `src/` (only compile-time constant regex `.expect(...)` inside `OnceLock`).
- **Linear-time regex engine (`regex-lite`):** Uses NFA/DFA finite-automata matching — **immune to catastrophic backtracking (ReDoS)** by construction!
- **Zero XSS in Web Playground (`web/app.js`):** 100% DOM API (`createElement` + `textContent`) with zero `innerHTML` / `eval` sinks; 100% client-side execution with zero network egress.
- **Minimal Attack Surface:** Pure static musl binary in `FROM scratch` Docker image (no shell, no libc, no package manager).

### B. Security Findings Caught & Fixed Today
1. **GitHub Actions Script Injection + Unverified Binary Download (`action.yml`) — Medium [FIXED]:** Replaced direct `${{ inputs.* }}` interpolation inside `run:` with safe `env:` variable bindings, and added mandatory `SHA256SUMS.txt` verification (`sha256sum -c`) before executing the downloaded prebuilt binary.
2. **Musl Static Docker Build (`Dockerfile`) — High [FIXED in `v0.2.1`]:** Passed explicit `--target $(rustc -vV | awk '/^host:/ {print $2}')` so proc-macros (`clap_derive`) compile dynamically while the final `patroller` binary links statically for `FROM scratch`.
3. **FatheadUI `v0.4.1` Synced [FIXED]:** Synced WCAG-AA + container-width-fixed `fathead-ui.min.css` into `web/`.

### C. Remaining Residual Risks & Code Quality Notes
| ID | Severity | Finding | Where | Next Action |
| :---: | :---: | :--- | :--- | :--- |
| **PT-SEC-1** | **Low** | **No Max File Size Guard in CLI `fs::read_to_string`:** A multi-hundred-MB `.json`/`.md` file matching a scanned filename could cause high memory usage in CI. | `crates/cli/src/main.rs` | Skip/warn files > `2 MB` via `fs::metadata(&file)?.len()` before reading (`v0.3`). |
| **PT-SEC-2** | **Low** | **Minimal Custom YAML Parser:** Hand-rolled YAML parser covers standard MCP/agent maps & lists, but complex YAML anchors/multiline folded blocks (`>`, `|`) could be partially skipped. | `crates/core/src/config_parser.rs` | Add fuzz/edge-case tests for multiline YAML strings & nested maps (`v0.3`). |
| **PT-SEC-3** | **Low** | **GitHub Actions Pinned by Major Tag (`@v4`):** Standard practice, though high-assurance consumers prefer full commit SHAs + `SECURITY.md`. | `.github/workflows/*.yml` | Pin third-party actions to commit SHAs + add `SECURITY.md`. |

---

## 6. The Patroller Stop-Gap Analysis (What Stops Broad Enterprise / Developer Adoption Today?)

The Patroller `v0.2.1` is **production-usable today** for GitHub Actions, GitLab CI, Docker, and browser try-outs. Four concrete stop-gaps remain for broad adoption:

1. **Cross-Platform Prebuilt Installers:** Today prebuilt binaries are Linux `x86_64` musl only; macOS Apple Silicon (`brew install daveymason/tap/patroller`) and Linux `arm64` runners still compile via Cargo or run Docker.
2. **Custom Organization Policy Config (`.patroller.toml`):** Enterprises want to set org-wide severity overrides, custom internal token prefixes, and approved MCP registries without littering files with inline suppression comments.
3. **Auto-Fix (`patroller fix`) / Suggested Diffs:** Developers adopt linters 3x faster when `--fix` can automatically pin `npx` versions, strip zero-width chars, or scaffold missing `annotations` blocks.
4. **IDE / Editor Real-Time Feedback:** A tiny VS Code / Cursor extension (calling the `95 KB` WASM bundle directly!) would surface `PT001`–`PT106` squigglies while editing `AGENTS.md` / `mcp.json`, before code even hits CI.
