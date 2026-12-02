use crate::{AuditOptions, Report};
use clap::{Parser, Subcommand, ValueEnum};
use std::fmt::Write;

#[derive(Debug, Default, Clone, Copy, ValueEnum)]
pub enum Format {
    #[default]
    Console,
    Json,
}

#[derive(Parser)]
#[command(
    name = "warden-rust",
    version,
    about = "Audit locked Rust and npm dependencies"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    Audit {
        #[command(flatten)]
        options: AuditOptions,
        #[arg(long, value_enum, default_value = "console")]
        format: Format,
    },
}

pub fn render(report: &Report, format: Format) -> String {
    if matches!(format, Format::Json) {
        return serde_json::to_string_pretty(report)
            .expect("report contains only JSON-compatible fields");
    }
    let mut text = String::from("Warden Rust\n");
    for finding in &report.findings {
        let disposition = if finding.advisory {
            "advisory"
        } else if report.fail_on.blocks(finding) {
            "blocking"
        } else {
            "below threshold"
        };
        let _ = writeln!(
            text,
            "\n[{:?}; {disposition}] {}: {}\n  {}\n  {}",
            finding.severity, finding.id, finding.title, finding.path, finding.remediation
        );
        if let Some(url) = &finding.url {
            let _ = writeln!(text, "  {url}");
        }
    }
    for error in &report.errors {
        let _ = writeln!(text, "\nERROR [{}]: {}", error.source, error.message);
    }
    for skipped in &report.skipped {
        let _ = writeln!(text, "Skipped {skipped}");
    }
    let status = match report.exit_code {
        0 => "PASS",
        1 => "BLOCKED",
        _ => "INCOMPLETE",
    };
    let _ = write!(
        text,
        "\n{status}: {} finding(s), {} error(s); completed: {}",
        report.findings.len(),
        report.errors.len(),
        report.completed.join(", ")
    );
    // Scanner-provided titles must not inject terminal escape sequences.
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}
