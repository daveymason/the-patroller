use clap::{Parser, Subcommand, ValueEnum};
use patroller_core::formatters::{format_gitlab, format_sarif, format_text};
use patroller_core::{detect_file_kind, lint_content, Finding, Severity};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[command(
    name = "patroller",
    version,
    about = "The Patroller — deterministic static-analysis security linter for AI agent instructions & MCP configs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan one or more files or directories for agent instruction & MCP security issues
    Check {
        /// File or directory path(s) to scan (defaults to ".")
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,

        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Minimum severity that triggers exit code 1
        #[arg(long, value_enum, default_value_t = FailSeverity::High)]
        fail_on: FailSeverity,

        /// Optional file path to write formatted output
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum OutputFormat {
    Text,
    Sarif,
    Gitlab,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum FailSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl From<FailSeverity> for Severity {
    fn from(value: FailSeverity) -> Self {
        match value {
            FailSeverity::Low => Severity::Low,
            FailSeverity::Medium => Severity::Medium,
            FailSeverity::High => Severity::High,
            FailSeverity::Critical => Severity::Critical,
        }
    }
}

#[derive(Debug, Clone)]
struct IgnoreRule {
    pattern: String,
    dir_only: bool,
    has_slash: bool,
}

#[derive(Debug, Default)]
struct IgnoreMatcher {
    rules: Vec<IgnoreRule>,
}

impl IgnoreMatcher {
    fn load_from_dir(root: &Path) -> Result<Self, std::io::Error> {
        let ignore_path = root.join(".patrollerignore");
        if !ignore_path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(ignore_path)?;
        Ok(Self::parse(&raw))
    }

    fn parse(raw: &str) -> Self {
        let mut rules = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let normalized = trimmed.replace('\\', "/");
            let dir_only = normalized.ends_with('/');
            let mut pat = normalized.as_str();
            while let Some(stripped) = pat.strip_prefix("./") {
                pat = stripped;
            }
            while let Some(stripped) = pat.strip_prefix('/') {
                pat = stripped;
            }
            let pat = pat.trim_end_matches('/');
            if pat.is_empty() {
                continue;
            }
            rules.push(IgnoreRule {
                pattern: pat.to_string(),
                dir_only,
                has_slash: pat.contains('/'),
            });
        }
        Self { rules }
    }

    fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.rules.is_empty() || rel_path.is_empty() {
            return false;
        }
        for rule in &self.rules {
            if rule_matches(rule, rel_path, is_dir) {
                return true;
            }
        }
        false
    }
}

fn rule_matches(rule: &IgnoreRule, rel_path: &str, is_dir: bool) -> bool {
    let pat = &rule.pattern;
    if rule.dir_only {
        if is_dir {
            if rule.has_slash {
                return glob_match(pat, rel_path);
            }
            let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
            return glob_match(pat, basename) || glob_match(pat, rel_path);
        }
        // Check ancestor directory paths for files inside ignored directories
        let mut prefix = String::new();
        let parts: Vec<&str> = rel_path.split('/').collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if rule.has_slash {
                if glob_match(pat, &prefix) {
                    return true;
                }
            } else if glob_match(pat, part) || glob_match(pat, &prefix) {
                return true;
            }
        }
        return false;
    }

    if rule.has_slash {
        if glob_match(pat, rel_path) {
            return true;
        }
        // Also match directory prefix (e.g. `fixtures/vuln` ignores `fixtures/vuln/AGENTS.md`)
        let mut prefix = String::new();
        for part in rel_path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if glob_match(pat, &prefix) {
                return true;
            }
        }
        false
    } else {
        // Pattern without slash matches full relative path or any path segment (basename or dir)
        if glob_match(pat, rel_path) {
            return true;
        }
        rel_path.split('/').any(|seg| glob_match(pat, seg))
    }
}

/// Deterministic glob matcher supporting `*` (non-slash), `**` (any including slash), and `?` (single non-slash).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    glob_match_rec(&p, &t, 0, 0, &mut memo)
}

fn glob_match_rec(
    p: &[char],
    t: &[char],
    pi: usize,
    ti: usize,
    memo: &mut [Vec<Option<bool>>],
) -> bool {
    if let Some(cached) = memo[pi][ti] {
        return cached;
    }
    let result = if pi == p.len() {
        ti == t.len()
    } else if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
        // `**/` can match zero path segments as well as multiple segments
        let skip_slash = if pi + 2 < p.len() && p[pi + 2] == '/' {
            glob_match_rec(p, t, pi + 3, ti, memo)
        } else {
            false
        };
        skip_slash
            || glob_match_rec(p, t, pi + 2, ti, memo)
            || (ti < t.len() && glob_match_rec(p, t, pi, ti + 1, memo))
    } else if p[pi] == '*' {
        glob_match_rec(p, t, pi + 1, ti, memo)
            || (ti < t.len() && t[ti] != '/' && glob_match_rec(p, t, pi, ti + 1, memo))
    } else if p[pi] == '?' {
        ti < t.len() && t[ti] != '/' && glob_match_rec(p, t, pi + 1, ti + 1, memo)
    } else {
        ti < t.len() && p[pi] == t[ti] && glob_match_rec(p, t, pi + 1, ti + 1, memo)
    };

    memo[pi][ti] = Some(result);
    result
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            paths,
            format,
            fail_on,
            output,
        } => run_check(&paths, format, fail_on.into(), output.as_deref()),
    }
}

fn run_check(
    targets: &[PathBuf],
    format: OutputFormat,
    threshold: Severity,
    output_path: Option<&Path>,
) -> ExitCode {
    let mut all_findings: Vec<Finding> = Vec::new();

    for target in targets {
        if !target.exists() {
            eprintln!("patroller error: path does not exist: {}", target.display());
            return ExitCode::from(2);
        }

        let files = match discover_files(target) {
            Ok(f) => f,
            Err(err) => {
                eprintln!("patroller error: failed to scan {}: {err}", target.display());
                return ExitCode::from(2);
            }
        };

        for file in files {
            let display = normalize_display_path(target, &file);
            match fs::read_to_string(&file) {
                Ok(content) => all_findings.extend(lint_content(&display, &content)),
                Err(err) => {
                    eprintln!("patroller error: could not read {}: {err}", file.display());
                    return ExitCode::from(2);
                }
            }
        }
    }

    all_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let rendered = match format {
        OutputFormat::Text => format_text(&all_findings),
        OutputFormat::Sarif => format_sarif(&all_findings),
        OutputFormat::Gitlab => format_gitlab(&all_findings),
    };

    if let Some(out_file) = output_path {
        if let Err(err) = fs::write(out_file, &rendered) {
            eprintln!(
                "patroller error: could not write output to {}: {err}",
                out_file.display()
            );
            return ExitCode::from(2);
        }
    } else {
        print!("{rendered}");
    }

    let breached = all_findings.iter().any(|f| f.severity >= threshold);
    if breached {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn discover_files(target: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    if target.is_file() {
        return Ok(vec![target.to_path_buf()]);
    }

    let ignore = IgnoreMatcher::load_from_dir(target)?;
    let mut found = Vec::new();
    let walker = WalkDir::new(target).into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        if matches!(
            name.as_ref(),
            ".git" | "target" | "node_modules" | "vendor" | "dist" | "pkg"
        ) {
            return false;
        }
        let rel = entry
            .path()
            .strip_prefix(target)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        !ignore.is_ignored(&rel, entry.file_type().is_dir())
    });

    for entry in walker {
        let entry = entry.map_err(std::io::Error::other)?;
        if entry.file_type().is_file() {
            let p = entry.path().to_string_lossy();
            if detect_file_kind(&p).is_some() {
                found.push(entry.into_path());
            }
        }
    }
    found.sort();
    Ok(found)
}

fn normalize_display_path(root: &Path, file: &Path) -> String {
    if root.is_dir() {
        file.strip_prefix(root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        file.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.to_string_lossy().replace('\\', "/"))
    }
}
