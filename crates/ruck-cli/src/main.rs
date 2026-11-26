use clap::{Parser, Subcommand, ValueEnum};
use ruck_core::ScanSummary;
use ruck_report::{CliReporter, JsonReporter, Reporter};
use ruck_rules::FastRuleEngine;
use ruck_sources::collect_staged_hunks;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "ruck", version, about = "High-performance secret and vulnerability scanner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Cli,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Fast <10ms staged diff guard for Git pre-commit hooks
    PreCommit {
        /// Path to the Git repository
        #[arg(short, long, default_value = ".")]
        repo: PathBuf,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Cli)]
        format: OutputFormat,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::PreCommit { repo, format } => run_pre_commit(&repo, format),
    }
}

fn run_pre_commit(repo: &PathBuf, format: OutputFormat) -> ExitCode {
    let start = Instant::now();
    let staged = match collect_staged_hunks(repo) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ruck error: {err}");
            return ExitCode::from(2);
        }
    };

    let engine = FastRuleEngine::default();
    let mut findings = Vec::new();
    let mut scanned_lines = 0usize;

    for file in &staged {
        for line in &file.added_lines {
            scanned_lines += 1;
            let matches = engine.scan_line(&file.path, line.line_num, &line.content);
            for m in matches {
                findings.push(m.finding);
            }
        }
    }

    let summary = ScanSummary {
        scanned_units: staged.len(),
        scanned_lines,
        findings_count: findings.len(),
        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
    };

    let stdout = io::stdout();
    let use_color = stdout.is_terminal();
    let mut reporter: Box<dyn Reporter> = match format {
        OutputFormat::Cli => Box::new(CliReporter::new(stdout.lock(), use_color)),
        OutputFormat::Json => Box::new(JsonReporter::new(stdout.lock())),
    };

    for f in &findings {
        if let Err(err) = reporter.emit_finding(f) {
            eprintln!("ruck report error: {err}");
            return ExitCode::from(2);
        }
    }
    if let Err(err) = reporter.finish(&summary) {
        eprintln!("ruck report error: {err}");
        return ExitCode::from(2);
    }

    if findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
