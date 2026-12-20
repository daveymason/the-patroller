use crate::Finding;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn format_text(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "✓ The Patroller: no findings detected.\n".to_string();
    }

    let mut out = String::new();
    for f in findings {
        out.push_str(&format!(
            "{}:{} [{} {}] {}\n  {}\n  Fix: {}\n\n",
            f.path,
            f.line,
            f.rule_id,
            f.severity.as_str().to_ascii_uppercase(),
            f.title,
            f.description,
            f.remediation
        ));
    }
    out.push_str(&format!("Total findings: {}\n", findings.len()));
    out
}

/// Serialize findings as OASIS SARIF v2.1.0 JSON for GitHub Code Scanning & Ruby Dog ingestion.
pub fn format_sarif(findings: &[Finding]) -> String {
    let mut rules_map: BTreeMap<&str, Value> = BTreeMap::new();
    for f in findings {
        rules_map.entry(f.rule_id.as_str()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "defaultConfiguration": { "level": f.severity.sarif_level() }
            })
        });
    }

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} — {} Fix: {}", f.title, f.description, f.remediation) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.path },
                        "region": { "startLine": f.line }
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.fingerprint
                }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "The Patroller",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/daveymason/the-patroller",
                    "rules": rules_map.into_values().collect::<Vec<_>>()
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).expect("valid SARIF JSON")
}

/// Serialize findings as a GitLab Code Quality JSON array for native Merge Request widgets.
pub fn format_gitlab(findings: &[Finding]) -> String {
    let items: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "description": format!("[{}] {} — {}", f.rule_id, f.title, f.remediation),
                "check_name": f.rule_id,
                "fingerprint": f.fingerprint,
                "severity": f.severity.gitlab_severity(),
                "location": {
                    "path": f.path,
                    "lines": {
                        "begin": f.line
                    }
                }
            })
        })
        .collect();

    serde_json::to_string_pretty(&items).expect("valid GitLab Code Quality JSON")
}
