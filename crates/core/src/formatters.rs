use crate::Finding;
use serde::Serialize;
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

#[derive(Serialize)]
struct SarifMessage<'a> {
    text: &'a str,
}

#[derive(Serialize)]
struct SarifMessageOwned {
    text: String,
}

#[derive(Serialize)]
struct SarifRuleConfig<'a> {
    level: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule<'a> {
    id: &'a str,
    name: &'a str,
    short_description: SarifMessage<'a>,
    full_description: SarifMessage<'a>,
    help: SarifMessage<'a>,
    default_configuration: SarifRuleConfig<'a>,
}

#[derive(Serialize)]
struct SarifArtifactLocation<'a> {
    uri: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation<'a> {
    artifact_location: SarifArtifactLocation<'a>,
    region: SarifRegion,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation<'a> {
    physical_location: SarifPhysicalLocation<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifFingerprints<'a> {
    primary_location_line_hash: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'a str,
    message: SarifMessageOwned,
    locations: [SarifLocation<'a>; 1],
    partial_fingerprints: SarifFingerprints<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'a str,
    version: &'a str,
    information_uri: &'a str,
    rules: Vec<SarifRule<'a>>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult<'a>>,
}

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'a str,
    version: &'a str,
    runs: [SarifRun<'a>; 1],
}

/// Serialize findings as OASIS SARIF v2.1.0 JSON for GitHub Code Scanning & The Guardian ingestion.
pub fn format_sarif(findings: &[Finding]) -> String {
    let mut rules_map: BTreeMap<&str, SarifRule<'_>> = BTreeMap::new();
    for f in findings {
        rules_map
            .entry(f.rule_id.as_str())
            .or_insert_with(|| SarifRule {
                id: &f.rule_id,
                name: &f.rule_id,
                short_description: SarifMessage { text: &f.title },
                full_description: SarifMessage {
                    text: &f.description,
                },
                help: SarifMessage {
                    text: &f.remediation,
                },
                default_configuration: SarifRuleConfig {
                    level: f.severity.sarif_level(),
                },
            });
    }

    let results: Vec<SarifResult<'_>> = findings
        .iter()
        .map(|f| SarifResult {
            rule_id: &f.rule_id,
            level: f.severity.sarif_level(),
            message: SarifMessageOwned {
                text: format!("{} — {} Fix: {}", f.title, f.description, f.remediation),
            },
            locations: [SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: &f.path },
                    region: SarifRegion { start_line: f.line },
                },
            }],
            partial_fingerprints: SarifFingerprints {
                primary_location_line_hash: &f.fingerprint,
            },
        })
        .collect();

    let sarif = SarifLog {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "The Patroller",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/daveymason/the-patroller",
                    rules: rules_map.into_values().collect(),
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&sarif).expect("valid SARIF JSON")
}

#[derive(Serialize)]
struct GitlabLines {
    begin: usize,
}

#[derive(Serialize)]
struct GitlabLocation<'a> {
    path: &'a str,
    lines: GitlabLines,
}

#[derive(Serialize)]
struct GitlabIssue<'a> {
    description: String,
    check_name: &'a str,
    fingerprint: &'a str,
    severity: &'a str,
    location: GitlabLocation<'a>,
}

/// Serialize findings as a GitLab Code Quality JSON array for native Merge Request widgets.
pub fn format_gitlab(findings: &[Finding]) -> String {
    let items: Vec<GitlabIssue<'_>> = findings
        .iter()
        .map(|f| GitlabIssue {
            description: format!("[{}] {} — {}", f.rule_id, f.title, f.remediation),
            check_name: &f.rule_id,
            fingerprint: &f.fingerprint,
            severity: f.severity.gitlab_severity(),
            location: GitlabLocation {
                path: &f.path,
                lines: GitlabLines { begin: f.line },
            },
        })
        .collect();

    serde_json::to_string_pretty(&items).expect("valid GitLab Code Quality JSON")
}
