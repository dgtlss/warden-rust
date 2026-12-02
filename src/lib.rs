//! Security auditing for Cargo projects and Laravel Rust applications.
#![forbid(unsafe_code)]
pub mod audits;
pub mod cli;
pub mod config;
pub mod init;
#[cfg(feature = "laravel")]
pub mod laravel;
mod model;
pub mod notifications;
pub mod policy;
mod process;
pub mod reporters;
mod scanners;
use clap::{Args, ValueEnum};
pub use config::Config;
use futures_util::FutureExt;
pub use model::*;
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Ci,
    Production,
    Local,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Production,
    #[default]
    All,
}
#[derive(Debug, Clone, Default, Args)]
pub struct AuditOptions {
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long, value_enum)]
    pub fail_on: Option<FailOn>,
    #[arg(long, value_enum)]
    pub profile: Option<Profile>,
    #[arg(long, value_enum)]
    pub scope: Option<Scope>,
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    pub skip: Vec<String>,
    #[arg(long)]
    pub no_npm: bool,
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=3600))]
    pub timeout: Option<u64>,
    #[arg(long, value_delimiter = ',')]
    pub features: Vec<String>,
    #[arg(long)]
    pub all_features: bool,
    #[arg(long)]
    pub no_default_features: bool,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long = "package")]
    pub packages: Vec<String>,
    #[arg(skip)]
    pub ignore_baseline: bool,
}
#[derive(Debug, Clone)]
pub struct AuditContext {
    pub root: PathBuf,
    pub config: Config,
    pub selected: Vec<String>,
    pub suppressions: Vec<config::Suppression>,
    /// Directories the application writes at runtime; the Laravel command supplies configured paths.
    pub runtime_paths: Vec<PathBuf>,
    pub(crate) graph: Arc<tokio::sync::OnceCell<Result<audits::graph::Graph, String>>>,
}
impl AuditContext {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.config.timeout)
    }
}
pub type AuditFuture<'a> = Pin<Box<dyn Future<Output = AuditResult> + Send + 'a>>;
/// Custom audits are compiled into the host; IDs must be unique and results must match their ID.
pub trait CustomAudit: Send + Sync {
    fn id(&self) -> &str;
    fn should_run(&self, _: &AuditContext) -> bool {
        true
    }
    fn run<'a>(&'a self, context: &'a AuditContext) -> AuditFuture<'a>;
}
#[derive(Default, Clone)]
pub struct Runner {
    custom: Vec<Arc<dyn CustomAudit>>,
}
pub const BUILT_INS: &[&str] = &[
    "supply-chain",
    "cargo",
    "npm",
    "laravel-config",
    "platform",
    "source",
    "storage",
];
impl Runner {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(mut self, audit: impl CustomAudit + 'static) -> Result<Self, String> {
        self.register_shared(Arc::new(audit))?;
        Ok(self)
    }
    pub fn register_shared(&mut self, audit: Arc<dyn CustomAudit>) -> Result<(), String> {
        let id = audit.id();
        if id.is_empty()
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || BUILT_INS.contains(&id)
            || self.custom.iter().any(|a| a.id() == id)
        {
            return Err("Custom audit ID is empty, invalid or already registered.".into());
        }
        self.custom.push(audit);
        Ok(())
    }
    pub fn prepare(&self, options: &AuditOptions) -> Result<AuditContext, String> {
        let root = find_root(options.root.as_deref())?;
        let mut config = Config::load(&root, options.config.as_deref())?;
        if let Some(v) = options.fail_on {
            config.fail_on = v;
        }
        if let Some(v) = options.profile {
            config.profile = v;
        }
        if let Some(v) = options.scope {
            config.scope = v;
        }
        if let Some(v) = options.timeout {
            config.timeout = v;
        }
        if !options.only.is_empty() {
            config.only = options.only.clone();
        }
        if !options.skip.is_empty() {
            config.skip = options.skip.clone();
        }
        if options.no_npm && !config.skip.iter().any(|id| id == "npm") {
            config.skip.push("npm".into());
        }
        if !options.features.is_empty() {
            config.cargo.features = options.features.clone();
        }
        if options.all_features {
            config.cargo.all_features = true;
        }
        if options.no_default_features {
            config.cargo.no_default_features = true;
        }
        if options.target.is_some() {
            config.cargo.target = options.target.clone();
        }
        if !options.packages.is_empty() {
            config.cargo.packages = options.packages.clone();
        }
        if !(1..=3600).contains(&config.timeout) {
            return Err("Timeout must be between 1 and 3600 seconds.".into());
        }
        if !(1..=10240).contains(&config.source.max_file_size_kb) {
            return Err("Source file limit must be between 1 and 10240 KiB.".into());
        }
        for path in config.source.paths.iter().chain(&config.source.exclude) {
            if path.is_absolute()
                || path.as_os_str().is_empty()
                || path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err("Source paths/exclusions must be nonempty relative paths without parent traversal.".into());
            }
        }
        let available: Vec<_> = BUILT_INS
            .iter()
            .copied()
            .chain(self.custom.iter().map(|a| a.id()))
            .collect();
        for id in config.only.iter().chain(&config.skip) {
            if !available.contains(&id.as_str()) {
                return Err(format!("Unknown audit: {id}"));
            }
        }
        if config.only.iter().any(|id| config.skip.contains(id)) {
            return Err("The same audit cannot be selected and skipped.".into());
        }
        let selected = available
            .into_iter()
            .filter(|id| {
                (config.only.is_empty() || config.only.iter().any(|v| v == id))
                    && !config.skip.iter().any(|v| v == id)
            })
            .map(str::to_owned)
            .collect();
        let suppressions = policy::load(&config, &root, !options.ignore_baseline)?;
        let runtime_paths = vec![root.join("storage"), root.join("storage/logs")];
        Ok(AuditContext {
            root,
            config,
            selected,
            suppressions,
            runtime_paths,
            graph: Arc::new(tokio::sync::OnceCell::new()),
        })
    }
    pub async fn run(&self, options: &AuditOptions) -> Report {
        match self.prepare(options) {
            Ok(context) => self.run_prepared(&context, None).await,
            Err(error) => {
                let mut r = Report::new(options.fail_on.unwrap_or_default());
                r.add(policy::configuration_failure(error));
                r.finish();
                r
            }
        }
    }
    pub async fn run_prepared(
        &self,
        context: &AuditContext,
        native: Option<AuditResult>,
    ) -> Report {
        let mut report = Report::new(context.config.fail_on);
        report.profile = format!("{:?}", context.config.profile).to_lowercase();
        report.scope = format!("{:?}", context.config.scope).to_lowercase();
        let mut native = native;
        for id in BUILT_INS {
            if !context.selected.iter().any(|v| v == id) {
                report.skipped.push(format!("{id}: not selected"));
            }
        }
        for id in &context.selected {
            let started = Instant::now();
            let mut result = match id.as_str() {
                "cargo" => audits::cargo(context).await,
                "npm" => audits::npm(context).await,
                "supply-chain" => audits::supply_chain::run(context).await,
                "platform" => audits::platform(context).await,
                "source" => audits::source::run(context),
                "laravel-config" => {
                    let mut r = audits::environment(context).await;
                    let n = native.take();
                    if context.config.profile != Profile::Production {
                    } else if let Some(n) = n {
                        r.findings.extend(n.findings);
                        r.errors.extend(n.errors);
                    } else {
                        r.error(
                            "runtime_required",
                            "Production configuration requires the Laravel warden:audit command.",
                        );
                    }
                    r
                }
                "storage" => audits::storage(context),
                _ => {
                    let audit = self
                        .custom
                        .iter()
                        .find(|a| a.id() == id)
                        .expect("validated audit");
                    let run = AssertUnwindSafe(async {
                        if audit.should_run(context) {
                            audit.run(context).await
                        } else {
                            let mut r = AuditResult::complete(id, vec![]);
                            r.status = "skipped".into();
                            r
                        }
                    })
                    .catch_unwind();
                    match tokio::time::timeout(context.timeout(), run).await {
                        Ok(Ok(r)) => r,
                        Ok(Err(_)) => AuditResult::failed(
                            id,
                            "panic",
                            "Custom audit panicked; details omitted.",
                        ),
                        Err(_) => {
                            AuditResult::failed(id, "timeout", "Custom audit exceeded its timeout.")
                        }
                    }
                }
            };
            if result.id != *id
                || result.errors.iter().any(|e| e.source != *id)
                || result.findings.iter().any(|f| {
                    f.source != *id || f.id.is_empty() || f.title.is_empty() || f.line == Some(0)
                })
            {
                result = AuditResult::failed(
                    id,
                    "invalid_result",
                    "Audit returned mismatched or invalid data.",
                );
            }
            result.duration_ms = started.elapsed().as_millis();
            report.add(result);
        }
        policy::apply(&mut report, &context.config, &context.suppressions);
        report
    }
}
pub async fn audit(options: &AuditOptions) -> Report {
    Runner::new().run(options).await
}
pub fn find_root(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let start = explicit
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let start = start
        .canonicalize()
        .map_err(|_| "Application root is inaccessible.")?;
    if !start.is_dir() {
        return Err("Application root must be a directory.".into());
    }
    if explicit.is_some() {
        return Ok(start);
    }
    let mut candidate = None;
    for p in start.ancestors() {
        let manifest = p.join("Cargo.toml");
        if manifest.is_file() {
            if candidate.is_none() {
                candidate = Some(p.to_path_buf());
            }
            if let Ok(text) = std::fs::read_to_string(manifest)
                && let Ok(v) = text.parse::<toml::Value>()
                && v.get("workspace").is_some()
            {
                return Ok(p.to_path_buf());
            }
        }
    }
    Ok(candidate.unwrap_or(start))
}
