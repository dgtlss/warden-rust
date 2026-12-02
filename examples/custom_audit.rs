//! A standalone binary with an extra, compiled-in audit.
//!
//! Run it with: `cargo run --example custom_audit -- --only=robots`
use clap::Parser;
use std::process::ExitCode;
use warden_rust::{
    AuditContext, AuditFuture, AuditResult, CustomAudit, Finding, Runner, Severity,
    cli::{self, AuditCommand, Native},
};

/// Checks that the application ships a robots.txt file.
struct RobotsTxt;

impl CustomAudit for RobotsTxt {
    fn id(&self) -> &str {
        "robots"
    }

    fn run<'a>(&'a self, context: &'a AuditContext) -> AuditFuture<'a> {
        Box::pin(async move {
            let mut findings = Vec::new();
            if !context.root.join("public/robots.txt").is_file() {
                let mut finding = Finding::new(
                    "robots.missing",
                    "robots", // Must match the audit ID.
                    Severity::Low,
                    "public/robots.txt is missing",
                    "public/robots.txt",
                    "Add a robots.txt that matches your crawling policy.",
                );
                finding.advisory = true;
                findings.push(finding);
            }
            AuditResult::complete("robots", findings)
        })
    }
}

#[derive(Parser)]
struct Args {
    #[command(flatten)]
    audit: AuditCommand,
}

#[tokio::main]
async fn main() -> ExitCode {
    let runner = match Runner::new().register(RobotsTxt) {
        Ok(runner) => runner,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let outcome = cli::audit(&runner, &Args::parse().audit, Native::default()).await;
    println!("{}", outcome.stdout);
    ExitCode::from(outcome.exit_code)
}
