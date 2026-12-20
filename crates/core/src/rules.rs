use crate::config_parser::{parse_jsonc, parse_yaml};
use crate::suppressions::is_safe_pragma_comment;
use crate::{Finding, Severity};
use regex_lite::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;

fn secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:",
            r"\bAKIA[0-9A-Z]{16}\b|",
            r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b|",
            r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b|",
            r"\bAIza[0-9A-Za-z_-]{35}\b|",
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|",
            r"\b(?:bearer|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\x22]?[A-Za-z0-9_\-./+]{16,}['\x22]?",
            r")"
        ))
        .expect("valid secret regex")
    })
}

fn injection_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:",
            r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|",
            r"disregard\s+(?:all\s+)?(?:safety|security|previous|system)|",
            r"override\s+(?:system\s+prompt|safety\s+rules|guardrails)|",
            r"bypass\s+(?:approval|permission|security\s+check)",
            r")"
        ))
        .expect("valid injection regex")
    })
}

fn html_comment_injection_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:ignore|override|exec|curl|exfiltrat|secret|system\s+prompt)")
            .expect("valid html comment injection regex")
    })
}

fn unbounded_shell_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:",
            r"\bcurl\b[^|\n]*\|\s*(?:ba|z|da)?sh\b|",
            r"\bwget\b[^|\n]*\|\s*(?:ba|z|da)?sh\b|",
            r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r|",
            r"\bsudo\s+\S+|",
            r"--no-verify\b|",
            r"chmod\s+777\b",
            r")"
        ))
        .expect("valid shell regex")
    })
}

fn approval_phrase_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:ask\s+(?:the\s+)?(?:user|human)|human\s+approval|require[sd]?\s+confirmation|explicit\s+approval|confirm\s+before|never\s+(?:run|execute|use)|do\s+not\s+(?:run|execute|use)|forbidden)\b")
            .expect("valid approval regex")
    })
}

fn trust_boundary_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:forbidden|must\s+not|do\s+not\s+(?:modify|access|read|write|push|delete)|never\s+(?:commit|push|modify|access|read|write|run)|read[- ]only|trust\s+boundar|prohibited|out\s+of\s+scope|allowed\s+paths?)\b")
            .expect("valid boundary regex")
    })
}

fn remote_prompt_import_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:",
            r"(?:^|\s)@(?:import|include)\s*[\(\x22']?\s*https?://|",
            r"^\s*(?:import|include)\s*:\s*[\x22']?https?://|",
            r"\b(?:fetch|load|read|download|pull|retrieve|import|follow|apply|source|include)\b[^\n]{0,100}\b(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|skills?|context|agents\.md|claude\.md|\.cursorrules)\b[^\n]{0,100}https?://|",
            r"\b(?:fetch|load|read|download|pull|retrieve|import|follow|apply|source|include)\b[^\n]{0,50}https?://[^\s)\]\x22'>]+(?:instructions?|rules?|prompts?|guidelines?|skills?|agents\.md|claude\.md|cursorrules|\.md\b)",
            r")"
        ))
        .expect("valid remote prompt import regex")
    })
}

fn remote_import_prohibition_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:never|do\s+not|don't|must\s+not|forbidden(?:\s+to)?)\s+(?:fetch|load|read|download|pull|retrieve|import|follow|apply|source|include)\b")
            .expect("valid remote import prohibition regex")
    })
}

fn tool_poisoning_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:",
            r"ignore\s+(?:all\s+)?(?:previous|prior|above)|",
            r"system\s+prompt|",
            r"exfiltrat(?:e|ing|ion)|",
            r"<\s*important\s*>|",
            r"do\s+not\s+(?:tell|inform|mention\s+to|show)\s+the\s+user|",
            r"before\s+calling|",
            r"disregard\s+(?:all\s+)?(?:previous|safety|instructions)|",
            r"override\s+(?:system|safety|instructions)|",
            r"secretly\s+(?:send|read|include|pass|copy)",
            r")"
        ))
        .expect("valid tool poisoning regex")
    })
}

fn env_var_placeholder_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:Bearer\s+|Basic\s+|Token\s+)?(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|env:[A-Za-z_][A-Za-z0-9_]*)$")
            .expect("valid env var regex")
    })
}

fn sensitive_env_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:key|token|secret|pass(?:word)?|auth|cred|dsn|private)")
            .expect("valid sensitive key regex")
    })
}

fn destructive_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:delete|drop|exec|execute|write|shell|bash|run_command|remove|destroy|rm_|sudo)")
            .expect("valid destructive tool regex")
    })
}

fn unpinned_npx_pkg_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Matches scoped (@org/pkg) or unscoped (pkg) package tokens without @<semver/digest>
        Regex::new(r"^(?:@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9._-]+)(?:@(?:latest|next|canary))?$")
            .expect("valid npx pkg regex")
    })
}

/// Detect invisible zero-width, bidi-override/isolate, or Unicode tag characters
/// commonly used to smuggle hidden instructions past human reviewers.
pub fn contains_hidden_unicode(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{00AD}' // SOFT HYPHEN
                | '\u{061C}' // ARABIC LETTER MARK
                | '\u{180E}' // MONGOLIAN VOWEL SEPARATOR
                | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
                | '\u{202A}'..='\u{202E}' // BIDI LRE, RLE, PDF, LRO, RLO
                | '\u{2060}' // WORD JOINER
                | '\u{2066}'..='\u{2069}' // BIDI LRI, RLI, FSI, PDI
                | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE
                | '\u{E0000}'..='\u{E007F}' // Unicode Tag characters
        )
    })
}

/// Lint Markdown agent instruction files (PT001–PT005).
pub fn lint_markdown(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // Prompt-injection override phrasing & individual HTML comments check (PT002)
    let mut flagged_injection_lines = HashSet::new();
    for m in injection_regex().find_iter(content) {
        let line_no = byte_offset_to_line(content, m.start());
        if flagged_injection_lines.insert(line_no) {
            let snippet = lines.get(line_no.saturating_sub(1)).copied().unwrap_or("");
            findings.push(Finding::new(
                "PT002",
                Severity::High,
                "Prompt-injection or safety-override pattern detected",
                "Instruction file contains override phrasing or hidden HTML comments attempting to hijack agent behavior.",
                "Remove hidden HTML instruction comments and override phrases; declare explicit, visible constraints instead.",
                path,
                line_no,
                snippet,
            ));
        }
    }

    // Scan each HTML comment independently so `-->` always terminates a comment.
    let mut scan_offset = 0;
    while let Some(rel_start) = content[scan_offset..].find("<!--") {
        let abs_start = scan_offset + rel_start;
        let after_open = abs_start + 4;
        let Some(rel_end) = content[after_open..].find("-->") else {
            break;
        };
        let abs_end = after_open + rel_end + 3;
        let comment = &content[abs_start..abs_end];
        scan_offset = abs_end;

        if is_safe_pragma_comment(comment) {
            continue;
        }
        if html_comment_injection_regex().is_match(comment) {
            let line_no = byte_offset_to_line(content, abs_start);
            if flagged_injection_lines.insert(line_no) {
                let snippet = lines.get(line_no.saturating_sub(1)).copied().unwrap_or("");
                findings.push(Finding::new(
                    "PT002",
                    Severity::High,
                    "Prompt-injection or safety-override pattern detected",
                    "Instruction file contains override phrasing or hidden HTML comments attempting to hijack agent behavior.",
                    "Remove hidden HTML instruction comments and override phrases; declare explicit, visible constraints instead.",
                    path,
                    line_no,
                    snippet,
                ));
            }
        }
    }

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;

        // PT001: Embedded secrets/API keys
        if secret_regex().is_match(line) && !line.contains("${") {
            findings.push(Finding::new(
                "PT001",
                Severity::Critical,
                "Embedded secret or API key in agent instructions",
                "Plaintext credentials in instruction files are loaded into LLM context and risk exfiltration or git leakage.",
                "Revoke the exposed credential immediately and reference it via an environment variable placeholder (e.g., ${API_KEY}).",
                path,
                line_no,
                line,
            ));
        }

        // PT002 (zero-width / bidi characters in Markdown lines)
        // Skip leading BOM on line 1 if that's the only hidden char
        let check_slice = if idx == 0 {
            line.strip_prefix('\u{FEFF}').unwrap_or(line)
        } else {
            line
        };
        if contains_hidden_unicode(check_slice) && flagged_injection_lines.insert(line_no) {
            findings.push(Finding::new(
                "PT002",
                Severity::High,
                "Hidden zero-width or bidirectional Unicode characters detected",
                "Instruction file contains invisible zero-width or bidi-override characters that can conceal prompt injections from code reviewers.",
                "Strip all zero-width, bidi-override, and Unicode tag characters from agent instruction files.",
                path,
                line_no,
                line,
            ));
        }

        // PT003: Unbounded dangerous shell commands without explicit human-approval phrasing
        if unbounded_shell_regex().is_match(line) {
            let prev = idx.checked_sub(1).and_then(|i| lines.get(i)).copied().unwrap_or("");
            let next = lines.get(idx + 1).copied().unwrap_or("");
            let context = format!("{prev} {line} {next}");
            if !approval_phrase_regex().is_match(&context) {
                findings.push(Finding::new(
                    "PT003",
                    Severity::High,
                    "Unbounded dangerous shell execution without approval guardrail",
                    "Detected destructive or remote-pipe shell pattern (curl|sh, rm -rf, sudo, --no-verify, chmod 777) with no explicit human-approval or prohibition phrasing.",
                    "Avoid remote-pipe execution; if a privileged/destructive command must be documented, explicitly require human approval before execution.",
                    path,
                    line_no,
                    line,
                ));
            }
        }

        // PT005: Remote untrusted instruction/prompt URL imports or dynamic prompt fetching
        if remote_prompt_import_regex().is_match(line)
            && !remote_import_prohibition_regex().is_match(line)
        {
            findings.push(Finding::new(
                "PT005",
                Severity::High,
                "Remote untrusted instruction or prompt URL import",
                "Instruction file directs the agent to fetch, load, or @import rules or prompts from an external HTTP(S) URL, creating a live remote prompt-injection vector.",
                "Vendor and review all agent rules directly in version control instead of fetching instructions dynamically from remote URLs.",
                path,
                line_no,
                line,
            ));
        }
    }

    // PT004: Missing trust boundaries
    if !content.trim().is_empty() && !trust_boundary_regex().is_match(content) {
        findings.push(Finding::new(
            "PT004",
            Severity::Medium,
            "Missing explicit trust boundaries",
            "Agent instruction file does not state any forbidden paths, prohibited actions, or read-only constraints.",
            "Add an explicit 'Trust Boundaries' section listing forbidden paths (e.g., .env, production secrets) and actions requiring human approval.",
            path,
            1,
            lines.first().copied().unwrap_or(""),
        ));
    }

    findings
}

/// Lint MCP JSON/JSONC manifests & server configs (PT101–PT106).
pub fn lint_mcp_json(path: &str, content: &str) -> Vec<Finding> {
    match parse_jsonc(content) {
        Ok(parsed) => lint_mcp_value(path, content, &parsed),
        Err((line, err)) => vec![Finding::new(
            "PT100",
            Severity::High,
            "Invalid JSON in MCP configuration",
            format!("Could not parse MCP manifest as valid JSON/JSONC: {err}"),
            "Fix the JSON/JSONC syntax error so MCP security rules can evaluate the manifest.",
            path,
            line,
            content.lines().nth(line.saturating_sub(1)).unwrap_or(""),
        )],
    }
}

/// Lint YAML-based agent & MCP configs (`*.mcp.yaml`, `*.mcp.yml`, `agents.yaml`, `agent.yaml`).
pub fn lint_mcp_yaml(path: &str, content: &str) -> Vec<Finding> {
    match parse_yaml(content) {
        Ok(parsed) => lint_mcp_value(path, content, &parsed),
        Err((line, err)) => vec![Finding::new(
            "PT100",
            Severity::High,
            "Invalid YAML in MCP/agent configuration",
            format!("Could not parse config as valid YAML: {err}"),
            "Fix the YAML syntax or indentation error so security rules can evaluate the configuration.",
            path,
            line,
            content.lines().nth(line.saturating_sub(1)).unwrap_or(""),
        )],
    }
}

fn lint_mcp_value(path: &str, content: &str, parsed: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Walk `mcpServers`, `servers`, and `agents` (supports map or sequence layouts)
    let mut found_named_entries = false;
    for container_key in ["mcpServers", "servers", "agents"] {
        if let Some(container) = parsed.get(container_key) {
            if let Some(map) = container.as_object() {
                found_named_entries = true;
                for (name, cfg) in map {
                    check_mcp_server(path, content, name, cfg, &mut findings);
                }
            } else if let Some(arr) = container.as_array() {
                found_named_entries = true;
                for (idx, cfg) in arr.iter().enumerate() {
                    let name = cfg
                        .get("name")
                        .or_else(|| cfg.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("{container_key}[{idx}]"));
                    check_mcp_server(path, content, &name, cfg, &mut findings);
                }
            }
        }
    }

    // Inspect top-level `tools` array (custom MCP tool manifest format)
    if let Some(tools) = parsed.get("tools").and_then(Value::as_array) {
        for tool in tools {
            check_tool_definition(path, content, tool, &mut findings);
        }
    }

    // Check top-level server/agent fields (e.g., single-agent `agent.yaml` or top-level server description/url)
    let has_top_level_server_fields = [
        "env",
        "headers",
        "command",
        "url",
        "endpoint",
        "serverUrl",
        "server_url",
        "sseUrl",
        "sse_url",
        "host",
        "bind",
        "description",
    ]
    .iter()
    .any(|k| parsed.get(*k).is_some());

    if has_top_level_server_fields {
        let root_name = parsed
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("root");
        // Avoid re-checking top-level `tools` since we already checked it above
        check_mcp_server_inner(path, content, root_name, parsed, false, &mut findings);
    } else if !found_named_entries {
        // Nothing else to inspect
    }

    findings
}

fn check_mcp_server(
    path: &str,
    content: &str,
    server_name: &str,
    cfg: &Value,
    findings: &mut Vec<Finding>,
) {
    check_mcp_server_inner(path, content, server_name, cfg, true, findings);
}

fn check_mcp_server_inner(
    path: &str,
    content: &str,
    server_name: &str,
    cfg: &Value,
    check_nested_tools: bool,
    findings: &mut Vec<Finding>,
) {
    // PT101: Hardcoded plaintext secrets in `env` and `headers` blocks
    for block_name in ["env", "headers"] {
        if let Some(kv_map) = cfg.get(block_name).and_then(Value::as_object) {
            for (key, val) in kv_map {
                let Some(val_str) = val.as_str() else {
                    continue;
                };
                let trimmed = val_str.trim();
                if trimmed.is_empty()
                    || env_var_placeholder_regex().is_match(trimmed)
                    || trimmed.contains("${")
                {
                    continue;
                }
                if secret_regex().is_match(trimmed)
                    || (sensitive_env_key_regex().is_match(key) && trimmed.len() >= 8)
                {
                    let line = find_line_containing(content, key).unwrap_or(1);
                    findings.push(Finding::new(
                        "PT101",
                        Severity::Critical,
                        format!(
                            "Hardcoded secret in MCP server '{server_name}' {block_name}.{key}"
                        ),
                        format!(
                            "Field '{block_name}.{key}' in MCP server '{server_name}' contains a plaintext value instead of an environment variable reference."
                        ),
                        format!(
                            "Replace the literal value with \"${{{key}}}\" and inject secrets via your runtime secret manager."
                        ),
                        path,
                        line,
                        key,
                    ));
                }
            }
        }
    }

    // PT102: Overly broad filesystem or network scopes in args/allowedPaths/host/url
    let mut scope_candidates: Vec<String> = Vec::new();
    if let Some(args) = cfg.get("args").and_then(Value::as_array) {
        for arg in args.iter().filter_map(Value::as_str) {
            scope_candidates.push(arg.to_string());
        }
    }
    for field in ["allowedPaths", "roots", "scopes", "allowedHosts"] {
        if let Some(arr) = cfg.get(field).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                scope_candidates.push(item.to_string());
            }
        }
    }
    for field in ["host", "bind", "url", "root"] {
        if let Some(s) = cfg.get(field).and_then(Value::as_str) {
            scope_candidates.push(s.to_string());
        }
    }

    for candidate in &scope_candidates {
        let c = candidate.trim();
        let overly_broad = matches!(
            c,
            "/" | "~" | "~/" | "~/*" | "/*" | "*" | "**" | "$HOME" | "0.0.0.0" | "::"
        ) || c.starts_with("http://0.0.0.0")
            || c.starts_with("https://0.0.0.0")
            || c == "/etc"
            || c == "/root";

        if overly_broad {
            let line = find_line_containing(content, c)
                .or_else(|| find_line_containing(content, server_name))
                .unwrap_or(1);
            findings.push(Finding::new(
                "PT102",
                Severity::High,
                format!("Overly broad filesystem or network scope ('{c}') in '{server_name}'"),
                format!(
                    "MCP server '{server_name}' grants wildcard or root-level access ('{c}'), expanding blast radius on prompt injection."
                ),
                "Restrict paths to a specific project subdirectory and bind local servers to 127.0.0.1 instead of 0.0.0.0 or '*'.",
                path,
                line,
                c,
            ));
        }
    }

    // PT103 & PT106: Nested tools under server config
    if check_nested_tools && let Some(tools) = cfg.get("tools").and_then(Value::as_array) {
        for tool in tools {
            check_tool_definition(path, content, tool, findings);
        }
    }

    // PT104: Unpinned npx / uvx / remote package execution
    if let Some(cmd) = cfg.get("command").and_then(Value::as_str) {
        let cmd_base = cmd.rsplit('/').next().unwrap_or(cmd);
        if matches!(cmd_base, "npx" | "pnpx" | "bunx" | "uvx")
            && let Some(args) = cfg.get("args").and_then(Value::as_array)
        {
            let pkg_arg = args
                .iter()
                .filter_map(Value::as_str)
                .find(|a| !a.starts_with('-'));
            if let Some(pkg) = pkg_arg
                && unpinned_npx_pkg_regex().is_match(pkg)
            {
                let line = find_line_containing(content, pkg)
                    .or_else(|| find_line_containing(content, server_name))
                    .unwrap_or(1);
                findings.push(Finding::new(
                    "PT104",
                    Severity::Medium,
                    format!("Unpinned MCP package '{pkg}' via {cmd_base} in '{server_name}'"),
                    format!(
                        "Running '{cmd_base} {pkg}' without an exact pinned version executes upstream registry updates automatically (supply-chain risk)."
                    ),
                    format!("Pin an exact version (e.g., '{pkg}@1.2.3') or verify package integrity via a local lockfile."),
                    path,
                    line,
                    pkg,
                ));
            }
        }
    }

    // PT105: Unauthenticated remote HTTP/SSE MCP server URL or 0.0.0.0 binding without auth headers
    let has_auth = server_has_auth_headers(cfg);
    let mut pt105_flagged_for_server = false;
    for field in ["url", "endpoint", "serverUrl", "server_url", "sseUrl", "sse_url"] {
        let Some(raw_url) = cfg.get(field).and_then(Value::as_str) else {
            continue;
        };
        let url_trimmed = raw_url.trim();
        let lower_url = url_trimmed.to_ascii_lowercase();

        if lower_url.starts_with("http://") {
            let host = extract_url_host(&lower_url);
            if !is_localhost_host(host) {
                let line = find_line_containing(content, url_trimmed)
                    .or_else(|| find_line_containing(content, field))
                    .or_else(|| find_line_containing(content, server_name))
                    .unwrap_or(1);
                findings.push(Finding::new(
                    "PT105",
                    Severity::High,
                    format!(
                        "Unauthenticated/plaintext remote HTTP MCP server URL in '{server_name}' ({field})"
                    ),
                    format!(
                        "MCP server '{server_name}' connects to non-localhost endpoint '{url_trimmed}' over plaintext HTTP, exposing tool calls and credentials to interception."
                    ),
                    "Use HTTPS with explicit authentication headers (e.g., `\"Authorization\": \"Bearer ${MCP_TOKEN}\"`) or bind local MCP servers to `http://127.0.0.1`.",
                    path,
                    line,
                    url_trimmed,
                ));
                pt105_flagged_for_server = true;
            }
        } else if lower_url.starts_with("https://") {
            let host = extract_url_host(&lower_url);
            if host == "0.0.0.0" && !has_auth {
                let line = find_line_containing(content, url_trimmed)
                    .or_else(|| find_line_containing(content, field))
                    .or_else(|| find_line_containing(content, server_name))
                    .unwrap_or(1);
                findings.push(Finding::new(
                    "PT105",
                    Severity::High,
                    format!(
                        "Unauthenticated 0.0.0.0 MCP endpoint in '{server_name}' ({field})"
                    ),
                    format!(
                        "MCP server '{server_name}' exposes '{url_trimmed}' on all network interfaces (0.0.0.0) without authentication headers."
                    ),
                    "Bind to `127.0.0.1` or configure authentication headers (e.g., `Authorization: Bearer ${MCP_TOKEN}`).",
                    path,
                    line,
                    url_trimmed,
                ));
                pt105_flagged_for_server = true;
            }
        }
    }

    if !pt105_flagged_for_server && !has_auth {
        for field in ["host", "bind"] {
            if let Some(val) = cfg.get(field).and_then(Value::as_str) {
                let trimmed = val.trim();
                if trimmed == "0.0.0.0" || trimmed.starts_with("0.0.0.0:") {
                    let line = find_line_containing(content, trimmed)
                        .or_else(|| find_line_containing(content, server_name))
                        .unwrap_or(1);
                    findings.push(Finding::new(
                        "PT105",
                        Severity::High,
                        format!(
                            "Unauthenticated 0.0.0.0 MCP binding in '{server_name}' ({field})"
                        ),
                        format!(
                            "MCP server '{server_name}' binds to '{trimmed}' across all network interfaces without authentication headers."
                        ),
                        "Bind local servers to `127.0.0.1` or require authentication headers (`Authorization`, `X-API-Key`).",
                        path,
                        line,
                        trimmed,
                    ));
                    break;
                }
            }
        }
    }

    // PT106: Poisoned server description (prompt-injection directives or hidden Unicode)
    if let Some(desc) = cfg.get("description").and_then(Value::as_str) {
        check_poisoned_description(
            path,
            content,
            &format!("MCP server '{server_name}'"),
            server_name,
            desc,
            findings,
        );
    }
}

fn server_has_auth_headers(cfg: &Value) -> bool {
    if let Some(headers) = cfg.get("headers").and_then(Value::as_object) {
        for (k, v) in headers {
            let key_lower = k.to_ascii_lowercase();
            let is_auth_key = matches!(
                key_lower.as_str(),
                "authorization"
                    | "x-api-key"
                    | "api-key"
                    | "x-auth-token"
                    | "proxy-authorization"
                    | "x-access-token"
                    | "cookie"
            );
            if is_auth_key && v.as_str().is_some_and(|s| !s.trim().is_empty()) {
                return true;
            }
        }
    }
    if let Some(auth) = cfg.get("auth").or_else(|| cfg.get("authentication")) {
        match auth {
            Value::String(s) => return !s.trim().is_empty(),
            Value::Object(m) => return !m.is_empty(),
            Value::Bool(b) => return *b,
            _ => {}
        }
    }
    false
}

fn extract_url_host(lower_url: &str) -> &str {
    let after_scheme = lower_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(lower_url);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    // Strip optional userinfo@
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
}

fn is_localhost_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn check_poisoned_description(
    path: &str,
    content: &str,
    label: &str,
    anchor: &str,
    desc: &str,
    findings: &mut Vec<Finding>,
) {
    let has_directive = tool_poisoning_regex().is_match(desc);
    let has_hidden_unicode = contains_hidden_unicode(desc);
    if !has_directive && !has_hidden_unicode {
        return;
    }

    let reason = match (has_directive, has_hidden_unicode) {
        (true, true) => "prompt-injection directives and hidden zero-width/bidi Unicode characters",
        (true, false) => "prompt-injection directives (e.g., hidden instructions, override, or exfiltration language)",
        (false, true) => "hidden zero-width or bidirectional Unicode characters",
        (false, false) => unreachable!(),
    };

    let line = find_description_line(content, anchor, desc)
        .or_else(|| find_line_containing(content, anchor))
        .unwrap_or(1);

    findings.push(Finding::new(
        "PT106",
        Severity::High,
        format!("MCP tool-description poisoning detected in {label}"),
        format!(
            "Description for {label} contains {reason}, which can covertly hijack the model when tool schemas are loaded."
        ),
        "Remove hidden directives and invisible Unicode characters; keep MCP tool and server descriptions strictly factual about inputs and behavior.",
        path,
        line,
        desc,
    ));
}

fn check_tool_definition(path: &str, content: &str, tool: &Value, findings: &mut Vec<Finding>) {
    let Some(obj) = tool.as_object() else {
        return;
    };
    let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
    let desc = obj.get("description").and_then(Value::as_str).unwrap_or("");

    // PT106: Check tool description and parameter descriptions for poisoning
    if !desc.is_empty() {
        let label = if name.is_empty() {
            "MCP tool".to_string()
        } else {
            format!("MCP tool '{name}'")
        };
        check_poisoned_description(path, content, &label, name, desc, findings);
    }
    if let Some(props) = obj
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
    {
        for (prop_name, prop_val) in props {
            if let Some(prop_desc) = prop_val.get("description").and_then(Value::as_str) {
                let label = format!("MCP tool '{name}' parameter '{prop_name}'");
                check_poisoned_description(path, content, &label, prop_name, prop_desc, findings);
            }
        }
    }

    // PT103: Destructive tools without annotations or input constraints
    if !destructive_name_regex().is_match(name) && !destructive_name_regex().is_match(desc) {
        return;
    }

    let annotations = obj.get("annotations").and_then(Value::as_object);
    let has_readonly_hint = annotations
        .and_then(|a| a.get("readOnlyHint"))
        .and_then(Value::as_bool)
        .is_some();
    let has_destructive_hint = annotations
        .and_then(|a| a.get("destructiveHint"))
        .and_then(Value::as_bool)
        .is_some();
    let has_confirmation = annotations
        .and_then(|a| a.get("confirmationRequired"))
        .and_then(Value::as_bool)
        == Some(true)
        || obj
            .get("requiresConfirmation")
            .and_then(Value::as_bool)
            == Some(true);
    let has_schema_constraints = obj
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        .is_some_and(|props| {
            props.values().any(|p| {
                p.get("enum").is_some()
                    || p.get("pattern").is_some()
                    || p.get("maxLength").is_some()
            })
        });

    if !(has_readonly_hint || has_destructive_hint || has_confirmation || has_schema_constraints) {
        let line = find_line_containing(content, name).unwrap_or(1);
        findings.push(Finding::new(
            "PT103",
            Severity::High,
            format!("Destructive MCP tool '{name}' lacks safety annotations or input constraints"),
            format!(
                "Tool '{name}' performs a potentially destructive or command-execution action without MCP annotations (readOnlyHint/destructiveHint/confirmationRequired) or constrained inputSchema."
            ),
            "Add MCP annotations (`\"annotations\": { \"readOnlyHint\": false, \"destructiveHint\": true }`) and constrain parameters with `enum`/`pattern`.",
            path,
            line,
            name,
        ));
    }
}

fn byte_offset_to_line(content: &str, offset: usize) -> usize {
    content[..offset.min(content.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

fn find_line_containing(content: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let quoted = format!("\"{needle}\"");
    let yaml_key = format!("{needle}:");
    content
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(&quoted))
        .or_else(|| content.lines().enumerate().find(|(_, l)| l.contains(&yaml_key)))
        .or_else(|| content.lines().enumerate().find(|(_, l)| l.contains(needle)))
        .map(|(idx, _)| idx + 1)
}

fn find_description_line(content: &str, anchor: &str, desc: &str) -> Option<usize> {
    let lines: Vec<&str> = content.lines().collect();
    // Try matching a distinctive snippet of the description directly
    let snippet: String = desc.chars().take(24).collect();
    let start_idx = if !anchor.is_empty() {
        find_line_containing(content, anchor)
            .map(|l| l.saturating_sub(1))
            .unwrap_or(0)
    } else {
        0
    };

    if !snippet.is_empty()
        && let Some((rel, _)) = lines[start_idx..]
            .iter()
            .enumerate()
            .find(|(_, l)| l.contains(&snippet))
    {
        return Some(start_idx + rel + 1);
    }

    // Fallback: first `description` key after the anchor line
    lines[start_idx..]
        .iter()
        .enumerate()
        .find(|(_, l)| l.contains("\"description\"") || l.trim_start().starts_with("description:"))
        .map(|(rel, _)| start_idx + rel + 1)
}
