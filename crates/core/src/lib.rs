pub mod config_parser;
pub mod formatters;
pub mod rules;
pub mod suppressions;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    pub fn gitlab_severity(self) -> &'static str {
        match self {
            Severity::Critical => "blocker",
            Severity::High => "critical",
            Severity::Medium => "major",
            Severity::Low => "minor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    AgentMarkdown,
    McpJson,
    McpYaml,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub remediation: String,
    pub path: String,
    pub line: usize,
    pub fingerprint: String,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rule_id: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
        description: impl Into<String>,
        remediation: impl Into<String>,
        path: impl Into<String>,
        line: usize,
        snippet: &str,
    ) -> Self {
        let rule_id = rule_id.into();
        let path = path.into();
        let fingerprint = compute_fingerprint(&rule_id, &path, line, snippet);
        Self {
            rule_id,
            severity,
            title: title.into(),
            description: description.into(),
            remediation: remediation.into(),
            path,
            line: line.max(1),
            fingerprint,
        }
    }
}

pub fn compute_fingerprint(rule_id: &str, path: &str, line: usize, snippet: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(path.as_bytes());
    hasher.update(b":");
    hasher.update(line.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(snippet.trim().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Determine whether a path is a supported agent instruction file or MCP JSON/YAML config.
pub fn detect_file_kind(path: &str) -> Option<FileKind> {
    let normalized = path.replace('\\', "/");
    let lower_full = normalized.to_ascii_lowercase();
    let basename = lower_full.rsplit('/').next().unwrap_or(&lower_full);

    match basename {
        "agents.md"
        | "claude.md"
        | "skill.md"
        | ".cursorrules"
        | "copilot-instructions.md"
        | "gemini.md" => Some(FileKind::AgentMarkdown),
        "mcp.json" | "mcp.jsonc" | "claude_desktop_config.json" => Some(FileKind::McpJson),
        "mcp.yaml" | "mcp.yml" | "agents.yaml" | "agent.yaml" | "agents.yml" | "agent.yml" => {
            Some(FileKind::McpYaml)
        }
        _ if basename.ends_with(".mcp.json") || basename.ends_with(".mcp.jsonc") => {
            Some(FileKind::McpJson)
        }
        _ if basename.ends_with(".mcp.yaml") || basename.ends_with(".mcp.yml") => {
            Some(FileKind::McpYaml)
        }
        _ if basename.ends_with(".instructions.md") => Some(FileKind::AgentMarkdown),
        _ if lower_full.ends_with("/.github/copilot-instructions.md") => {
            Some(FileKind::AgentMarkdown)
        }
        _ if lower_full.ends_with("/.vscode/mcp.json") || lower_full == ".vscode/mcp.json" => {
            Some(FileKind::McpJson)
        }
        _ => None,
    }
}

/// Lint a single file's content using deterministic rules for its detected kind,
/// applying any inline suppression pragmas (`patroller-disable*`, `patroller-ignore`).
/// If filename is unknown, falls back to JSON/YAML-vs-Markdown detection.
pub fn lint_content(path: &str, content: &str) -> Vec<Finding> {
    let kind = detect_file_kind(path).unwrap_or_else(|| {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".yaml") || lower.ends_with(".yml") {
            FileKind::McpYaml
        } else if lower.ends_with(".json")
            || lower.ends_with(".jsonc")
            || content.trim_start().starts_with('{')
        {
            FileKind::McpJson
        } else {
            FileKind::AgentMarkdown
        }
    });

    let mut findings = match kind {
        FileKind::AgentMarkdown => rules::lint_markdown(path, content),
        FileKind::McpJson => rules::lint_mcp_json(path, content),
        FileKind::McpYaml => rules::lint_mcp_yaml(path, content),
    };

    // Apply inline suppression pragmas parsed from the original unstripped content.
    let suppressions = suppressions::SuppressionMap::parse(content);
    findings.retain(|f| !suppressions.is_suppressed(&f.rule_id, f.line));

    // Sort deterministic: Critical -> Low, then path, then line, then rule_id.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    findings
}
