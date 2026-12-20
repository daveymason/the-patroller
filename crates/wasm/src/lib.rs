use patroller_core::formatters::{format_gitlab, format_sarif, format_text};
use patroller_core::{lint_content, Severity};
use serde_json::json;
use wasm_bindgen::prelude::*;

/// Lint a single file's content and return the formatted report (`text`, `sarif`, `gitlab`, or `json`).
#[wasm_bindgen]
pub fn lint_file(filename: &str, content: &str, format: &str) -> String {
    let findings = lint_content(filename, content);
    match format.trim().to_ascii_lowercase().as_str() {
        "sarif" => format_sarif(&findings),
        "gitlab" => format_gitlab(&findings),
        "json" => {
            let counts = json!({
                "total": findings.len(),
                "critical": findings.iter().filter(|f| f.severity == Severity::Critical).count(),
                "high": findings.iter().filter(|f| f.severity == Severity::High).count(),
                "medium": findings.iter().filter(|f| f.severity == Severity::Medium).count(),
                "low": findings.iter().filter(|f| f.severity == Severity::Low).count(),
            });
            serde_json::to_string(&json!({
                "counts": counts,
                "findings": findings,
                "sarif": format_sarif(&findings),
                "gitlab": format_gitlab(&findings),
                "text": format_text(&findings),
            }))
            .unwrap_or_else(|_| "{}".to_string())
        }
        _ => format_text(&findings),
    }
}
