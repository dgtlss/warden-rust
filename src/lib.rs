//! Warden Rust audits locked dependencies without changing them.
//! Enable the `laravel` feature to register `warden_rust::laravel::WardenServiceProvider`.
#![forbid(unsafe_code)]
pub mod cli;
#[cfg(feature = "laravel")]
pub mod laravel;
mod model;
mod process;
mod scanners;

use clap::{Args, ValueEnum};
pub use model::{AuditError, FailOn, Finding, Report, Severity};
use std::{path::PathBuf, time::Duration};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Profile {
    #[default]
    Ci,
    Production,
}

#[derive(Debug, Clone, Args)]
pub struct AuditOptions {
    /// Application or Cargo workspace root containing Cargo.lock.
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Minimum blocking severity; unknown severities always block unless never.
    #[arg(long, value_enum, default_value = "low")]
    pub fail_on: FailOn,
    /// Production adds loaded configuration checks in the Laravel integration.
    #[arg(long, value_enum, default_value = "ci")]
    pub profile: Profile,
    /// Explicitly skip JavaScript dependency auditing.
    #[arg(long)]
    pub no_npm: bool,
    /// Maximum seconds for each external scanner.
    #[arg(long, default_value = "120", value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: u64,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            root: None,
            fail_on: FailOn::Low,
            profile: Profile::Ci,
            no_npm: false,
            timeout: 120,
        }
    }
}

/// Audit all Cargo lockfile entries, including development, build and target dependencies.
/// The production profile returns an error here: it requires the Laravel command's
/// loaded application configuration.
pub async fn audit(options: &AuditOptions) -> Report {
    let mut report = audit_dependencies(options).await;
    if options.profile == Profile::Production {
        report.error("configuration", "The production profile requires the Laravel warden:audit command so it can inspect loaded application configuration.");
        report.finish();
    }
    report
}

async fn audit_dependencies(options: &AuditOptions) -> Report {
    let mut report = Report::new(options.fail_on);
    if !(1..=3600).contains(&options.timeout) {
        report.error(
            "configuration",
            "Timeout must be between 1 and 3600 seconds.",
        );
        report.finish();
        return report;
    }
    let root = options.root.clone().unwrap_or_else(|| PathBuf::from("."));
    let root = match root.canonicalize() {
        Ok(root) if root.is_dir() => root,
        _ => {
            report.error(
                "configuration",
                "Application root must be an accessible directory.",
            );
            report.finish();
            return report;
        }
    };
    // Directory entries include broken symlinks, which must not hide an existing lockfile.
    let entries = match root.read_dir().and_then(|entries| {
        entries
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()
    }) {
        Ok(entries) => entries,
        Err(_) => {
            report.error(
                "configuration",
                "Could not read the application root directory.",
            );
            report.finish();
            return report;
        }
    };
    let present = |name: &str| {
        entries
            .iter()
            .any(|entry| entry.as_os_str() == std::ffi::OsStr::new(name))
    };
    let timeout = Duration::from_secs(options.timeout);
    if !root.join("Cargo.lock").is_file() {
        report.error("cargo", "Cargo.lock is missing. Generate and commit it, and select the Cargo workspace root with --root.");
    } else {
        let result = match process::run(
            "cargo-audit",
            &[
                "audit",
                "--json",
                "--file",
                "Cargo.lock",
                "--deny",
                "warnings",
            ],
            &root,
            timeout,
        )
        .await
        {
            Ok(output) => scanners::cargo::parse(&output.stdout, output.code),
            Err(error) => Err(error),
        };
        match result {
            Ok(findings) => {
                report.findings.extend(findings);
                report.completed.push("cargo".into());
            }
            Err(error) => report.error("cargo", error),
        }
    }
    if options.no_npm {
        report
            .skipped
            .push("npm: explicitly disabled with --no-npm".into());
    } else {
        let lockfile = if present("npm-shrinkwrap.json") {
            Some("npm-shrinkwrap.json")
        } else if present("package-lock.json") {
            Some("package-lock.json")
        } else {
            None
        };
        let unsupported: Vec<_> = ["pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"]
            .into_iter()
            .filter(|name| present(name))
            .collect();
        if !unsupported.is_empty() {
            report.error("npm", format!("Unsupported JavaScript lockfile(s): {}. Run their native audit separately; --no-npm explicitly skips Warden's JavaScript coverage.", unsupported.join(", ")));
        } else if let Some(lockfile) = lockfile {
            // npm can inherit NODE_ENV=production and omit dev dependencies unless include=dev is explicit.
            let result = match process::run(
                "npm",
                &[
                    "audit",
                    "--json",
                    "--package-lock-only",
                    "--ignore-scripts",
                    "--include=dev",
                    "--include=optional",
                    "--include=peer",
                    "--audit-level=low",
                ],
                &root,
                timeout,
            )
            .await
            {
                Ok(output) => scanners::npm::parse(&output.stdout, output.code, lockfile),
                Err(error) => Err(error),
            };
            match result {
                Ok(findings) => {
                    report.findings.extend(findings);
                    report.completed.push("npm".into());
                }
                Err(error) => report.error("npm", error),
            }
        } else if present("package.json") {
            report.error("npm", "package.json exists without a supported npm lockfile. Commit package-lock.json or explicitly use --no-npm with a separate audit.");
        } else {
            report
                .skipped
                .push("npm: no JavaScript manifest or lockfile".into());
        }
    }
    report.finish();
    report
}
