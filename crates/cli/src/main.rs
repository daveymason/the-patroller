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
    /// Scan a file or directory for agent instruction & MCP security issues
    Check {
        /// File or directory path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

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

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            path,
            format,
            fail_on,
            output,
        } => run_check(&path, format, fail_on.into(), output.as_deref()),
    }
}

fn run_check(
    target: &Path,
    format: OutputFormat,
    threshold: Severity,
    output_path: Option<&Path>,
) -> ExitCode {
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

    let mut all_findings: Vec<Finding> = Vec::new();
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

    let mut found = Vec::new();
    let walker = WalkDir::new(target).into_iter().filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        !matches!(
            name.as_ref(),
            ".git" | "target" | "node_modules" | "vendor" | "dist" | "pkg"
        )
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
