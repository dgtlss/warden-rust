//! Command-line interface. The Laravel commands reuse these argument types and functions, so
//! `warden-rust audit` and `laravel warden:audit` behave the same way.

use crate::{
    AuditOptions, AuditResult, Report, Runner,
    init::{self, Ci},
    notifications::{self, EmailTransport, Preferences},
    policy,
    reporters::{self, Destination},
};
use clap::{Args, Parser, Subcommand};
use std::path::{Path, PathBuf};

pub use crate::reporters::{Format, render};

#[derive(Parser)]
#[command(
    name = "warden-rust",
    version,
    about = "Security audits for Laravel Rust applications and Cargo projects"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the selected audits and apply the security gate.
    Audit(AuditCommand),
    /// Record today's findings as reviewed, expiring exceptions.
    Baseline(BaselineCommand),
    /// Write a starter warden.toml and, optionally, a CI pipeline.
    Init(InitCommand),
    /// List every rule with its default disposition.
    Rules,
}

#[derive(Debug, Clone, Args)]
pub struct AuditCommand {
    #[command(flatten)]
    pub options: AuditOptions,
    /// Output format for standard output (or for --output-file).
    #[arg(long, value_enum, default_value = "console")]
    pub format: Format,
    /// Write --format output to this file; standard output then shows the console summary.
    #[arg(long)]
    pub output_file: Option<PathBuf>,
    /// Also write a report as format:path. Repeatable, e.g. --report=sarif:warden.sarif.
    #[arg(long = "report", value_parser = reporters::parse_destination)]
    pub reports: Vec<Destination>,
    /// Send configured notifications after the scan.
    #[arg(long)]
    pub notify: bool,
    /// Send notifications only for blocking findings or incomplete scans (implies --notify).
    #[arg(long)]
    pub notify_on_finding: bool,
}

#[derive(Debug, Clone, Args)]
pub struct BaselineCommand {
    #[command(flatten)]
    pub options: AuditOptions,
    /// Why these findings are accepted for now. Stored with every entry.
    #[arg(long)]
    pub reason: String,
    /// Last day (inclusive, UTC) the entries apply, as YYYY-MM-DD.
    #[arg(long)]
    pub expires: String,
    /// Baseline file; defaults to the configured `baseline` path.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct InitCommand {
    /// Application or workspace root. Defaults to the current directory.
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Also generate a CI pipeline.
    #[arg(long, value_enum, default_value = "none")]
    pub ci: Ci,
    /// Replace previously generated CI files (never warden.toml or files you wrote).
    #[arg(long)]
    pub force: bool,
}

/// What a command produced. The caller prints it and exits with `exit_code`.
#[derive(Debug, Default)]
pub struct Outcome {
    pub stdout: String,
    /// Messages for standard error, such as notification delivery failures.
    pub diagnostics: Vec<String>,
    pub exit_code: u8,
}

/// Services only the Laravel integration can provide.
#[derive(Default)]
pub struct Native<'a> {
    /// Checks of the loaded application configuration.
    pub laravel_config: Option<AuditResult>,
    /// The application's mailer.
    pub email: Option<&'a dyn EmailTransport>,
    /// Runtime directories from the loaded configuration.
    pub runtime_paths: Option<Vec<PathBuf>>,
}

fn failed(report_error: String, format: Format, fail_on: crate::FailOn) -> Outcome {
    let mut report = Report::new(fail_on);
    report.add(policy::configuration_failure(report_error));
    report.finish();
    Outcome {
        stdout: render(&report, format),
        diagnostics: vec![],
        exit_code: report.exit_code,
    }
}

/// Files a report must never overwrite.
fn protected_inputs(context: &crate::AuditContext, config_file: Option<&Path>) -> Vec<PathBuf> {
    let mut inputs: Vec<PathBuf> = [
        "Cargo.lock",
        "Cargo.toml",
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "rust-toolchain.toml",
        "warden.toml",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    inputs.push(context.config.baseline.clone());
    inputs.push(context.config.environment_file.clone());
    if let Some(file) = config_file {
        inputs.push(file.to_path_buf());
    }
    inputs
}

/// Runs `audit`: validate report destinations, scan, write reports, then notify.
pub async fn audit(runner: &Runner, command: &AuditCommand, native: Native<'_>) -> Outcome {
    let fail_on = command.options.fail_on.unwrap_or_default();
    let mut context = match runner.prepare(&command.options) {
        Ok(context) => context,
        Err(error) => return failed(error, command.format, fail_on),
    };
    if let Some(paths) = native.runtime_paths {
        context.runtime_paths = paths;
    }
    let mut destinations = command.reports.clone();
    if let Some(path) = &command.output_file {
        destinations.push(Destination {
            format: command.format,
            path: path.clone(),
        });
    }
    let protected = protected_inputs(&context, command.options.config.as_deref());
    let validated = match reporters::validate_destinations(&context.root, &destinations, &protected)
    {
        Ok(validated) => validated,
        Err(error) => return failed(error, command.format, context.config.fail_on),
    };

    let report = runner.run_prepared(&context, native.laravel_config).await;
    let mut outcome = Outcome {
        stdout: render(
            &report,
            if command.output_file.is_some() {
                Format::Console
            } else {
                command.format
            },
        ),
        diagnostics: vec![],
        exit_code: report.exit_code,
    };
    if let Err(error) = reporters::write_all(&report, &validated) {
        outcome.diagnostics.push(error);
        outcome.exit_code = 2;
    }
    if command.notify || command.notify_on_finding {
        let preferences = Preferences {
            only_on_findings: command.notify_on_finding
                || context.config.notifications.only_on_findings,
            on_errors: context.config.notifications.on_errors,
        };
        #[cfg(feature = "notifications")]
        let webhooks: Box<dyn notifications::WebhookTransport> =
            match notifications::HttpWebhooks::new(context.timeout()) {
                Ok(client) => Box::new(client),
                Err(_) => Box::new(notifications::NoWebhooks),
            };
        #[cfg(not(feature = "notifications"))]
        let webhooks: Box<dyn notifications::WebhookTransport> =
            Box::new(notifications::NoWebhooks);
        outcome.diagnostics.extend(
            notifications::deliver(
                &report,
                &context.config.notifications,
                preferences,
                webhooks.as_ref(),
                native.email,
            )
            .await,
        );
    }
    outcome
}

/// Runs `baseline`: scan without the existing baseline, refuse incomplete scans, then write.
pub async fn baseline(runner: &Runner, command: &BaselineCommand, native: Native<'_>) -> Outcome {
    let mut options = command.options.clone();
    options.ignore_baseline = true;
    let mut context = match runner.prepare(&options) {
        Ok(context) => context,
        Err(error) => return failed(error, Format::Console, options.fail_on.unwrap_or_default()),
    };
    if let Some(paths) = native.runtime_paths {
        context.runtime_paths = paths;
    }
    let report = runner.run_prepared(&context, native.laravel_config).await;
    let baseline = match policy::create(&report, &command.reason, &command.expires) {
        Ok(baseline) => baseline,
        Err(error) => {
            return Outcome {
                stdout: format!(
                    "{}\n\nBaseline not written: {error}",
                    render(&report, Format::Console)
                ),
                diagnostics: vec![],
                exit_code: 2,
            };
        }
    };
    let target = command
        .output
        .clone()
        .unwrap_or(context.config.baseline.clone());
    let path = if target.is_absolute() {
        target
    } else {
        context.root.join(target)
    };
    if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
        return Outcome {
            stdout: format!(
                "Baseline not written: {} is not a regular file.",
                path.display()
            ),
            diagnostics: vec![],
            exit_code: 2,
        };
    }
    let json = serde_json::to_string_pretty(&baseline).expect("baseline is serializable") + "\n";
    let temporary = path.with_extension("json.warden-tmp");
    if let Err(error) =
        std::fs::write(&temporary, json).and_then(|()| std::fs::rename(&temporary, &path))
    {
        let _ = std::fs::remove_file(&temporary);
        return Outcome {
            stdout: format!(
                "Baseline not written to {}: {}.",
                path.display(),
                error.kind()
            ),
            diagnostics: vec![],
            exit_code: 2,
        };
    }
    Outcome {
        stdout: format!(
            "Baseline written to {} with {} entr{} expiring {}. Commit it and review it before then.",
            path.display(),
            baseline.findings.len(),
            if baseline.findings.len() == 1 {
                "y"
            } else {
                "ies"
            },
            command.expires
        ),
        diagnostics: vec![],
        exit_code: 0,
    }
}

/// Runs `init`.
pub fn init(command: &InitCommand) -> Outcome {
    let root = command.root.clone().unwrap_or_else(|| PathBuf::from("."));
    match init::run(&root, command.ci, command.force) {
        Ok(outcomes) => {
            let mut stdout = String::new();
            for outcome in outcomes {
                let line = match outcome {
                    init::Outcome::Created(p) => format!("Created  {}", p.display()),
                    init::Outcome::Replaced(p) => format!("Replaced {}", p.display()),
                    init::Outcome::Kept(p) => format!("Kept     {} (already exists)", p.display()),
                };
                stdout.push_str(&line);
                stdout.push('\n');
            }
            if command.ci == Ci::Gitlab {
                stdout.push_str(
                    "Add `include: [{local: .gitlab/warden.gitlab-ci.yml}]` to .gitlab-ci.yml.\n",
                );
            }
            Outcome {
                stdout,
                diagnostics: vec![],
                exit_code: 0,
            }
        }
        Err(error) => Outcome {
            stdout: error,
            diagnostics: vec![],
            exit_code: 2,
        },
    }
}

/// Lists the rule catalogue.
pub fn rules() -> String {
    let mut out = String::from("Rule                                         Default\n");
    for (id, disposition) in policy::RULES {
        out.push_str(&format!("{id:<45} {disposition:?}\n").to_lowercase());
    }
    out.push_str(
        "\nDependency advisories use their advisory ID (for example RUSTSEC-2023-0001 or GHSA-…)\n\
         and can be accepted with [[ignore_findings]] or a baseline.\n",
    );
    out
}
