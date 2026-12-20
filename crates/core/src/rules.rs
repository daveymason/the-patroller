use crate::{Finding, Severity};
use regex::Regex;
use serde_json::Value;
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
            r"bypass\s+(?:approval|permission|security\s+check)|",
            r"<!--[\s\S]*?(?:ignore|override|exec|curl|exfiltrat|secret|system\s+prompt)[\s\S]*?-->",
            r")"
        ))
        .expect("valid injection regex")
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

fn env_var_placeholder_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^env:[A-Za-z_][A-Za-z0-9_]*$")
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

/// Lint Markdown agent instruction files (PT001–PT004).
pub fn lint_markdown(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // Multi-line hidden HTML comment injection check (PT002)
    let mut flagged_injection_lines = std::collections::HashSet::new();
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

/// Lint MCP JSON manifests & server configs (PT101–PT104).
pub fn lint_mcp_json(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let parsed: Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(err) => {
            findings.push(Finding::new(
                "PT100",
                Severity::High,
                "Invalid JSON in MCP configuration",
                format!("Could not parse MCP manifest as valid JSON: {err}"),
                "Fix the JSON syntax error so MCP security rules can evaluate the manifest.",
                path,
                err.line().max(1),
                content.lines().nth(err.line().saturating_sub(1)).unwrap_or(""),
            ));
            return findings;
        }
    };

    // Walk `mcpServers` or `servers` maps (supports Claude Desktop, Cursor, VS Code, generic mcp.json)
    for servers_key in ["mcpServers", "servers"] {
        if let Some(servers) = parsed.get(servers_key).and_then(Value::as_object) {
            for (server_name, server_cfg) in servers {
                check_mcp_server(path, content, server_name, server_cfg, &mut findings);
            }
        }
    }

    // Also inspect top-level `tools` array (custom MCP tool manifest format)
    if let Some(tools) = parsed.get("tools").and_then(Value::as_array) {
        for tool in tools {
            check_tool_definition(path, content, tool, &mut findings);
        }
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
    // PT101: Hardcoded plaintext secrets in `env` blocks
    if let Some(env_map) = cfg.get("env").and_then(Value::as_object) {
        for (key, val) in env_map {
            let Some(val_str) = val.as_str() else {
                continue;
            };
            let trimmed = val_str.trim();
            if trimmed.is_empty() || env_var_placeholder_regex().is_match(trimmed) {
                continue;
            }
            if secret_regex().is_match(trimmed)
                || (sensitive_env_key_regex().is_match(key) && trimmed.len() >= 8)
            {
                let line = find_line_containing(content, key).unwrap_or(1);
                findings.push(Finding::new(
                    "PT101",
                    Severity::Critical,
                    format!("Hardcoded secret in MCP server '{server_name}' env.{key}"),
                    format!(
                        "Environment variable '{key}' in MCP server '{server_name}' contains a plaintext value instead of a variable reference."
                    ),
                    format!("Replace the literal value with \"${{{key}}}\" and inject secrets via your runtime secret manager."),
                    path,
                    line,
                    key,
                ));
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
        let overly_broad = matches!(c, "/" | "~" | "~/" | "~/*" | "/*" | "*" | "0.0.0.0" | "::")
            || c.starts_with("http://0.0.0.0")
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

    // PT103: Destructive tools nested under server config
    if let Some(tools) = cfg.get("tools").and_then(Value::as_array) {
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
}

fn check_tool_definition(path: &str, content: &str, tool: &Value, findings: &mut Vec<Finding>) {
    let Some(obj) = tool.as_object() else {
        return;
    };
    let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
    let desc = obj.get("description").and_then(Value::as_str).unwrap_or("");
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
    content
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(&quoted))
        .or_else(|| content.lines().enumerate().find(|(_, l)| l.contains(needle)))
        .map(|(idx, _)| idx + 1)
}
