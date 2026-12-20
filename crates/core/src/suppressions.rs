use regex_lite::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleScope {
    All,
    Specific(HashSet<String>),
}

impl RuleScope {
    fn matches(&self, rule_id: &str) -> bool {
        match self {
            RuleScope::All => true,
            RuleScope::Specific(ids) => ids.contains(&rule_id.to_ascii_uppercase()),
        }
    }
}

#[derive(Debug, Default)]
pub struct SuppressionMap {
    file_all: bool,
    file_rules: HashSet<String>,
    /// Line-specific suppressions (1-indexed line number -> scopes)
    line_scopes: HashMap<usize, Vec<RuleScope>>,
    /// Active disable ranges: (start_line, optional_end_line_exclusive, scope)
    ranges: Vec<(usize, Option<usize>, RuleScope)>,
}

fn pragma_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bpatroller-(disable-file|disable-next-line|disable|enable|ignore)\b([^\r\n]*)",
        )
        .expect("valid pragma regex")
    })
}

fn rule_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bPT\d{3}\b").expect("valid rule id regex"))
}

fn malicious_smuggle_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)|exfiltrat|system\s+prompt|override|disregard|curl\b|wget\b|exec\b|secret)",
        )
        .expect("valid smuggle regex")
    })
}

/// Returns `true` if an HTML comment (`<!-- ... -->`) is a pure Patroller suppression pragma
/// without any smuggled prompt-injection keywords.
pub fn is_safe_pragma_comment(html_comment: &str) -> bool {
    let trimmed = html_comment.trim();
    let Some(body) = trimmed
        .strip_prefix("<!--")
        .and_then(|s| s.strip_suffix("-->"))
    else {
        return false;
    };
    let inner = body.trim();
    let lower = inner.to_ascii_lowercase();
    if !(lower.starts_with("patroller-disable-file")
        || lower.starts_with("patroller-disable-next-line")
        || lower.starts_with("patroller-disable")
        || lower.starts_with("patroller-enable")
        || lower.starts_with("patroller-ignore"))
    {
        return false;
    }
    !malicious_smuggle_regex().is_match(inner)
}

impl SuppressionMap {
    /// Parse inline suppression pragmas from raw source content (before comment stripping).
    pub fn parse(content: &str) -> Self {
        let mut map = Self::default();
        let mut open_ranges: Vec<(usize, RuleScope)> = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let Some(caps) = pragma_regex().captures(line) else {
                continue;
            };
            let directive = caps[1].to_ascii_lowercase();
            let raw_tail = &caps[2];
            // Stop parsing rule IDs at HTML/block comment closers
            let tail = raw_tail
                .split("-->")
                .next()
                .unwrap_or(raw_tail)
                .split("*/")
                .next()
                .unwrap_or(raw_tail);

            let scope = parse_rule_scope(tail);

            match directive.as_str() {
                "disable-file" => match scope {
                    RuleScope::All => map.file_all = true,
                    RuleScope::Specific(ids) => map.file_rules.extend(ids),
                },
                "disable-next-line" => {
                    map.line_scopes.entry(line_no + 1).or_default().push(scope);
                }
                "ignore" => {
                    map.line_scopes
                        .entry(line_no)
                        .or_default()
                        .push(scope.clone());
                    if is_standalone_comment_line(line) {
                        map.line_scopes.entry(line_no + 1).or_default().push(scope);
                    }
                }
                "disable" => {
                    // PT004 is a file-level rule anchored to line 1; allow disabling it from any line.
                    if let RuleScope::Specific(ref ids) = scope
                        && ids.contains("PT004")
                    {
                        map.file_rules.insert("PT004".to_string());
                    }
                    open_ranges.push((line_no, scope));
                }
                "enable" => {
                    let mut remaining = Vec::new();
                    for (start, open_scope) in open_ranges {
                        let closes = match (&scope, &open_scope) {
                            (RuleScope::All, _) => true,
                            (RuleScope::Specific(en_ids), RuleScope::Specific(dis_ids)) => {
                                dis_ids.is_subset(en_ids)
                            }
                            _ => false,
                        };
                        if closes {
                            map.ranges.push((start, Some(line_no), open_scope));
                        } else {
                            remaining.push((start, open_scope));
                        }
                    }
                    open_ranges = remaining;
                }
                _ => {}
            }
        }

        for (start, scope) in open_ranges {
            map.ranges.push((start, None, scope));
        }

        map
    }

    pub fn is_suppressed(&self, rule_id: &str, line: usize) -> bool {
        let upper = rule_id.to_ascii_uppercase();
        if self.file_all || self.file_rules.contains(&upper) {
            return true;
        }
        if let Some(scopes) = self.line_scopes.get(&line)
            && scopes.iter().any(|s| s.matches(&upper))
        {
            return true;
        }
        for (start, end, scope) in &self.ranges {
            if line >= *start && end.is_none_or(|e| line < e) && scope.matches(&upper) {
                return true;
            }
        }
        false
    }
}

fn parse_rule_scope(tail: &str) -> RuleScope {
    let ids: HashSet<String> = rule_id_regex()
        .find_iter(tail)
        .map(|m| m.as_str().to_ascii_uppercase())
        .collect();
    if ids.is_empty() {
        RuleScope::All
    } else {
        RuleScope::Specific(ids)
    }
}

fn is_standalone_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("<!--") || t.starts_with("//") || t.starts_with("/*") || t.starts_with('#')
}
