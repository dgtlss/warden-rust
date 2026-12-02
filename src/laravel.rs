//! Native Laravel Rust integration. Register `WardenServiceProvider` in `src/app.rs`.
//!
//! The commands share the standalone runner and policy. In addition they can read the loaded
//! application configuration (production checks and runtime paths) and send email with the
//! application's mailer.

use crate::{
    AuditResult, Finding, Profile, Runner, Severity,
    cli::{self, AuditCommand, BaselineCommand, InitCommand, Native},
    notifications::{BoxFuture, EmailTransport},
};
use ::laravel::{
    Application,
    config::{Config, cors::Allowed, filesystems::DiskConfig},
    console::{Console, clap},
    container::Registrar,
    crypt::{Encrypter, KeyError},
    foundation::ServiceProvider,
};
use std::path::PathBuf;

/// Registers `warden:audit`, `warden:baseline` and `warden:init`.
///
/// To add compiled-in custom audits, register them on a [`Runner`] and use
/// [`WardenServiceProvider::with_runner`].
#[derive(Default)]
pub struct WardenServiceProvider;

impl ServiceProvider for WardenServiceProvider {
    fn register(&self, services: &mut Registrar) {
        services.commands().add::<WardenAudit>();
        services.commands().add::<WardenBaseline>();
        services.commands().add::<WardenInit>();
    }
}

static RUNNER: std::sync::OnceLock<Runner> = std::sync::OnceLock::new();

impl WardenServiceProvider {
    /// Uses a runner with custom audits registered. Call once, before the application runs.
    ///
    /// # Errors
    ///
    /// Fails if a runner was already installed.
    pub fn with_runner(runner: Runner) -> Result<Self, String> {
        RUNNER
            .set(runner)
            .map_err(|_| "A Warden runner is already installed.".to_owned())?;
        Ok(Self)
    }
}

fn runner() -> &'static Runner {
    RUNNER.get_or_init(Runner::new)
}

#[derive(clap::Parser)]
#[command(
    name = "warden:audit",
    about = "Audit dependencies, source and loaded production configuration"
)]
pub struct WardenAudit {
    #[command(flatten)]
    command: AuditCommand,
}

#[::laravel::console::command]
impl WardenAudit {
    async fn handle(mut self, app: &Application, console: &mut Console) -> u8 {
        let config = app.config();
        if self.command.options.root.is_none() {
            self.command.options.root = Some(config.app.base_path.clone());
        }
        let mailer = AppMailer;
        let native = native(config, self.command.options.profile, Some(&mailer));
        let outcome = cli::audit(runner(), &self.command, native).await;
        print(console, outcome)
    }
}

#[derive(clap::Parser)]
#[command(
    name = "warden:baseline",
    about = "Record current findings as reviewed, expiring exceptions"
)]
pub struct WardenBaseline {
    #[command(flatten)]
    command: BaselineCommand,
}

#[::laravel::console::command]
impl WardenBaseline {
    async fn handle(mut self, app: &Application, console: &mut Console) -> u8 {
        let config = app.config();
        if self.command.options.root.is_none() {
            self.command.options.root = Some(config.app.base_path.clone());
        }
        let native = native(config, self.command.options.profile, None);
        let outcome = cli::baseline(runner(), &self.command, native).await;
        print(console, outcome)
    }
}

#[derive(clap::Parser)]
#[command(
    name = "warden:init",
    about = "Write warden.toml and an optional CI pipeline"
)]
pub struct WardenInit {
    #[command(flatten)]
    command: InitCommand,
}

#[::laravel::console::command]
impl WardenInit {
    async fn handle(mut self, app: &Application, console: &mut Console) -> u8 {
        if self.command.root.is_none() {
            self.command.root = Some(app.config().app.base_path.clone());
        }
        print(console, cli::init(&self.command))
    }
}

fn print(console: &mut Console, outcome: cli::Outcome) -> u8 {
    for diagnostic in &outcome.diagnostics {
        console.error(diagnostic);
    }
    console.line(outcome.stdout);
    outcome.exit_code
}

/// Production checks run only for `--profile=production`. Without the flag, warden.toml's
/// profile decides inside the runner, so the checks are supplied whenever they might be needed;
/// the runner ignores them for other profiles.
fn native<'a>(
    config: &Config,
    profile_flag: Option<Profile>,
    mailer: Option<&'a dyn EmailTransport>,
) -> Native<'a> {
    let checks = (profile_flag != Some(Profile::Ci) && profile_flag != Some(Profile::Local))
        .then(|| check_production(config));
    Native {
        laravel_config: checks,
        email: mailer,
        runtime_paths: Some(runtime_paths(config)),
    }
}

/// The directories this application writes to, from its loaded configuration.
fn runtime_paths(config: &Config) -> Vec<PathBuf> {
    let base = &config.app.base_path;
    let resolve = |p: &PathBuf| {
        if p.is_absolute() {
            p.clone()
        } else {
            base.join(p)
        }
    };
    let mut paths = vec![config.app.storage_path(""), resolve(&config.logging.path)];
    for disk in config.filesystems.disks.values() {
        if let DiskConfig::Local(local) = disk {
            paths.push(resolve(&local.root));
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Checks the effective, loaded configuration. Secret values are never copied into findings.
pub fn check_production(config: &Config) -> AuditResult {
    let https = config.app.url.starts_with("https://");
    let key_problem = match Encrypter::from_config(&config.app) {
        Ok(_) => None,
        Err(KeyError::Missing) => Some("Application encryption key is missing"),
        Err(_) => Some("Application encryption key is not valid for the configured cipher"),
    };
    let wildcard = config.cors.origins == Allowed::Any
        || config
            .cors
            .origin_patterns
            .iter()
            .any(|p| p.as_str() == "*");
    let rules: [(bool, &str, &str, &str, Severity); 8] = [
        (
            config.app.debug,
            "laravel.app.debug",
            "Debug mode is enabled",
            "Set APP_DEBUG=false.",
            Severity::Critical,
        ),
        (
            !config.app.env.is_production(),
            "laravel.app.environment",
            "Application environment is not production",
            "Set APP_ENV=production.",
            Severity::Medium,
        ),
        (
            !https,
            "laravel.app.https",
            "Application URL does not use HTTPS",
            "Set APP_URL to the public HTTPS URL.",
            Severity::High,
        ),
        (
            key_problem.is_some(),
            "laravel.app.key",
            key_problem.unwrap_or(""),
            "Run `cargo run -- key:generate` and store APP_KEY in your secret manager.",
            Severity::Critical,
        ),
        (
            !config.session.http_only,
            "laravel.session.http-only",
            "Session cookie is accessible to JavaScript",
            "Set SESSION_HTTP_ONLY=true.",
            Severity::High,
        ),
        (
            !config.session.secure.unwrap_or(https),
            "laravel.session.secure",
            "Session cookie is not restricted to HTTPS",
            "Set SESSION_SECURE_COOKIE=true and serve the app over HTTPS.",
            Severity::High,
        ),
        (
            wildcard && config.cors.credentials,
            "laravel.cors.wildcard-credentials",
            "CORS allows any origin to make credentialed requests",
            "List trusted origins in config/cors.rs, or disable credentials.",
            Severity::High,
        ),
        (
            wildcard && !config.cors.credentials,
            "laravel.cors.wildcard-origin",
            "CORS allows any origin",
            "Confirm the API is public, or list trusted origins in config/cors.rs.",
            Severity::Low,
        ),
    ];
    let mut result = AuditResult::complete("laravel-config", vec![]);
    for (failed, id, title, remediation, severity) in rules {
        if failed {
            result.findings.push(Finding::new(
                id,
                "laravel-config",
                severity,
                title,
                "loaded application configuration",
                remediation,
            ));
        }
    }
    result
}

/// Sends notification email through the application's default mailer.
struct AppMailer;

impl EmailTransport for AppMailer {
    fn send<'a>(
        &'a self,
        recipients: &'a [String],
        subject: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            for recipient in recipients {
                ::laravel::mail::to(recipient.as_str())
                    .send(
                        ::laravel::mail::Message::new()
                            .subject(subject)
                            .text(body.to_owned()),
                    )
                    .await
                    .map_err(|_| "the application's mailer rejected the message".to_owned())?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_checks_use_effective_config_without_printing_secrets() {
        let mut config = Config::default();
        config.app.debug = true;
        config.app.key = Some("secret-value-must-not-appear".into());
        config.app.url = "https://example.com".into();
        config.session.secure = None;
        let result = check_production(&config);
        let ids: Vec<_> = result.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"laravel.app.debug"));
        // A nonempty but malformed key is rejected, not just a missing one.
        assert!(ids.contains(&"laravel.app.key"));
        assert!(!ids.contains(&"laravel.session.secure"));
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("secret-value")
        );
        let debug = result
            .findings
            .iter()
            .find(|f| f.id == "laravel.app.debug")
            .unwrap();
        assert_eq!(debug.severity, Severity::Critical);
    }

    #[test]
    fn a_valid_key_passes_and_credentialed_wildcard_cors_is_flagged() {
        let mut config = Config::default();
        config.app.key = Some(Encrypter::generate_key(config.app.cipher));
        config.app.url = "https://example.com".into();
        config.cors.origins = Allowed::Any;
        config.cors.credentials = true;
        let ids: Vec<_> = check_production(&config)
            .findings
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert!(!ids.contains(&"laravel.app.key".to_owned()));
        assert!(ids.contains(&"laravel.cors.wildcard-credentials".to_owned()));
        assert!(!ids.contains(&"laravel.cors.wildcard-origin".to_owned()));
    }

    #[tokio::test]
    async fn provider_registers_commands_and_preserves_incomplete_exit_code() {
        use ::laravel::testing::MakesConsoleRequests;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().to_path_buf();
        let app = Application::configure()
            .replace_env(::laravel::config::Env::default())
            .with_config(move |config, _| {
                config.app.base_path = root.clone();
            })
            .with_providers(|providers| {
                providers.add(WardenServiceProvider);
            })
            .create();
        app.command("warden:audit --format=json --only=cargo")
            .await
            .assert_exit_code(2)
            .assert_output_contains("Cargo.lock is missing");
        app.command("warden:init")
            .await
            .assert_exit_code(0)
            .assert_output_contains("warden.toml");
    }
}
