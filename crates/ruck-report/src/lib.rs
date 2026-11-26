use anstyle::{AnsiColor, Style};
use ruck_core::{Finding, ScanSummary, Severity};
use std::io::Write;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("I/O error while writing report: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub trait Reporter {
    fn emit_finding(&mut self, finding: &Finding) -> Result<(), ReportError>;
    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError>;
}

pub struct CliReporter<W: Write> {
    writer: W,
    use_color: bool,
}

impl<W: Write> CliReporter<W> {
    pub fn new(writer: W, use_color: bool) -> Self {
        Self { writer, use_color }
    }
}

impl<W: Write> Reporter for CliReporter<W> {
    fn emit_finding(&mut self, f: &Finding) -> Result<(), ReportError> {
        let sev_style = if !self.use_color {
            Style::new()
        } else {
            match f.severity {
                Severity::Critical | Severity::High => Style::new().fg_color(Some(AnsiColor::Red.into())).bold(),
                Severity::Medium => Style::new().fg_color(Some(AnsiColor::Yellow.into())).bold(),
                Severity::Low => Style::new().fg_color(Some(AnsiColor::Cyan.into())),
            }
        };
        let reset = if self.use_color { "\x1b[0m" } else { "" };

        writeln!(
            self.writer,
            "{sev_style}[{}]{reset} {} ({}:{}) - {} | preview: `{}`",
            f.severity, f.rule_id, f.uri, f.line, f.description, f.masked_preview
        )?;
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        if summary.findings_count > 0 {
            writeln!(
                self.writer,
                "Ruck: {} finding(s) across {} unit(s) ({} lines) in {:.2} ms",
                summary.findings_count, summary.scanned_units, summary.scanned_lines, summary.duration_ms
            )?;
        }
        Ok(())
    }
}

pub struct JsonReporter<W: Write> {
    writer: W,
    findings: Vec<Finding>,
}

impl<W: Write> JsonReporter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            findings: Vec::new(),
        }
    }
}

impl<W: Write> Reporter for JsonReporter<W> {
    fn emit_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.findings.push(finding.clone());
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        #[derive(serde::Serialize)]
        struct JsonOutput<'a> {
            summary: &'a ScanSummary,
            findings: &'a [Finding],
        }
        let payload = JsonOutput {
            summary,
            findings: &self.findings,
        };
        serde_json::to_writer_pretty(&mut self.writer, &payload)?;
        writeln!(self.writer)?;
        Ok(())
    }
}
