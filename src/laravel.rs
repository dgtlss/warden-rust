//! Native Laravel Rust integration. Register `WardenServiceProvider` in `src/app.rs`.
use crate::{
    AuditOptions, Finding, Profile, Report, Severity,
    cli::{Format, render},
};
use ::laravel::{
    Application,
    config::Config,
    console::{Console, clap},
    container::Registrar,
    foundation::ServiceProvider,
};

pub struct WardenServiceProvider;

impl ServiceProvider for WardenServiceProvider {
    fn register(&self, services: &mut Registrar) {
        services.commands().add::<WardenAudit>();
    }
}

#[derive(clap::Parser)]
#[command(
    name = "warden:audit",
    about = "Audit dependencies and production configuration"
)]
pub struct WardenAudit {
    #[command(flatten)]
    options: AuditOptions,
    #[arg(long, value_enum, default_value = "console")]
    format: Format,
}

#[::laravel::console::command]
impl WardenAudit {
    async fn handle(mut self, app: &Application, console: &mut Console) -> u8 {
        if self.options.root.is_none() {
            self.options.root = Some(app.config().app.base_path.clone());
        }
        let mut report = crate::audit_dependencies(&self.options).await;
        if self.options.profile == Profile::Production {
            check_production(app.config(), &mut report);
        }
        report.finish();
        console.line(render(&report, self.format));
        report.exit_code
    }
}

fn check_production(config: &Config, report: &mut Report) {
    let rules = [
        (
            config.app.debug,
            "laravel.app.debug",
            "Debug mode is enabled",
            "Set APP_DEBUG=false.",
            Severity::High,
        ),
        (
            !config.app.env.is_production(),
            "laravel.app.environment",
            "Application environment is not production",
            "Set APP_ENV=production.",
            Severity::Medium,
        ),
        (
            !config.app.url.starts_with("https://"),
            "laravel.app.https",
            "Application URL does not use HTTPS",
            "Set APP_URL to the public HTTPS URL.",
            Severity::High,
        ),
        (
            config
                .app
                .key
                .as_ref()
                .is_none_or(|key| key.trim().is_empty()),
            "laravel.app.key",
            "Application encryption key is missing",
            "Run laravel key:generate and store the key securely.",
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
            !config
                .session
                .secure
                .unwrap_or_else(|| config.app.url.starts_with("https://")),
            "laravel.session.secure",
            "Session cookie is not restricted to HTTPS",
            "Set SESSION_SECURE_COOKIE=true and serve the app over HTTPS.",
            Severity::High,
        ),
    ];
    for (failed, id, title, remediation, severity) in rules {
        if failed {
            report.findings.push(Finding {
                id: id.into(),
                source: "laravel-config".into(),
                package: None,
                version: None,
                severity,
                advisory: false,
                title: title.into(),
                remediation: remediation.into(),
                path: "loaded application configuration".into(),
                url: None,
            });
        }
    }
    report.completed.push("laravel-config".into());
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
        let mut report = Report::new(crate::FailOn::Low);
        check_production(&config, &mut report);
        report.finish();
        assert!(report.findings.iter().any(|f| f.id == "laravel.app.debug"));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.id == "laravel.session.secure")
        );
        assert!(!render(&report, Format::Json).contains("secret-value"));
    }

    #[tokio::test]
    async fn provider_registers_a_command_and_preserves_incomplete_exit_code() {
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
        app.command("warden:audit --format=json --no-npm")
            .await
            .assert_exit_code(2)
            .assert_output_contains("Cargo.lock is missing");
    }
}
