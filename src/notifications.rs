//! Opt-in delivery of a finished report to Slack, Discord, Microsoft Teams and email.
//!
//! Notifications run after the report is final. Delivery problems are returned as diagnostics;
//! they never change the security exit code and never print webhook URLs.
//!
//! When a message is sent (`--notify` must be passed first):
//!
//! | Blocking findings | Scan incomplete | `only_on_findings` | `on_errors` | Sent |
//! | --- | --- | --- | --- | --- |
//! | yes | any | any | any | yes |
//! | no | yes | any | unset or `true` | yes |
//! | no | yes | any | `false` | no |
//! | no | no | `false` | any | yes (all clear) |
//! | no | no | `true` | any | no |
//!
//! Suppressed, advisory and below-threshold findings are not "blocking findings".

use crate::{Report, config::NotificationConfig};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin};

/// A boxed future, so transports can be trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sends a JSON body to a webhook URL.
pub trait WebhookTransport: Send + Sync {
    fn post<'a>(&'a self, url: &'a str, body: Value) -> BoxFuture<'a, Result<(), String>>;
}

/// Sends a plain-text email. The Laravel integration supplies the application's mailer.
pub trait EmailTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        recipients: &'a [String],
        subject: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// The preferences that decide whether to notify.
#[derive(Debug, Clone, Copy, Default)]
pub struct Preferences {
    pub only_on_findings: bool,
    pub on_errors: Option<bool>,
}

/// Applies the truth table in the module documentation.
pub fn should_notify(report: &Report, preferences: Preferences) -> bool {
    let blocking = report.findings.iter().any(|f| report.fail_on.blocks(f));
    if blocking {
        return true;
    }
    if !report.errors.is_empty() {
        return preferences.on_errors.unwrap_or(true);
    }
    !preferences.only_on_findings
}

const MAX_LISTED: usize = 20;
const MAX_CHARS: usize = 1900; // Discord's limit is 2000 characters.

/// A short plain-text summary. It never says "all clear" for an incomplete scan.
pub fn summary(report: &Report) -> (String, String) {
    let blocking: Vec<_> = report
        .findings
        .iter()
        .filter(|f| report.fail_on.blocks(f))
        .collect();
    let subject = if !report.errors.is_empty() {
        format!(
            "Warden: scan incomplete ({} error(s), {} blocking finding(s))",
            report.errors.len(),
            blocking.len()
        )
    } else if !blocking.is_empty() {
        format!("Warden: {} blocking finding(s)", blocking.len())
    } else {
        "Warden: all clear".to_owned()
    };
    let mut body = format!(
        "{subject}\nProfile {}, scope {}, scanned {}.\n",
        report.profile, report.scope, report.scanned_at
    );
    for finding in blocking.iter().take(MAX_LISTED) {
        let package = finding
            .package
            .as_ref()
            .map(|p| format!(" in {p} {}", finding.version.as_deref().unwrap_or("")))
            .unwrap_or_default();
        body.push_str(&format!(
            "- [{:?}] {}: {}{package}\n",
            finding.severity, finding.id, finding.title
        ));
    }
    if blocking.len() > MAX_LISTED {
        body.push_str(&format!("…and {} more.\n", blocking.len() - MAX_LISTED));
    }
    for error in &report.errors {
        body.push_str(&format!("- ERROR [{}]: {}\n", error.source, error.message));
    }
    if body.chars().count() > MAX_CHARS {
        body = body.chars().take(MAX_CHARS).collect::<String>() + "…";
    }
    (subject, body)
}

/// Reads a webhook URL from the named environment variable. Only HTTPS URLs are accepted.
fn webhook(
    variable: &Option<String>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<Result<String, String>> {
    let variable = variable.as_ref()?;
    Some(match lookup(variable) {
        Some(url) if url.starts_with("https://") => Ok(url),
        Some(_) => Err(format!("{variable} must contain an https:// webhook URL.")),
        None => Err(format!("{variable} is not set.")),
    })
}

/// Delivers to every configured channel once. Returns diagnostics for failed channels.
/// Webhook URLs are read from the environment variables named in the configuration.
pub async fn deliver(
    report: &Report,
    config: &NotificationConfig,
    preferences: Preferences,
    webhooks: &dyn WebhookTransport,
    email: Option<&dyn EmailTransport>,
) -> Vec<String> {
    let lookup = |name: &str| std::env::var(name).ok();
    deliver_with(report, config, preferences, webhooks, email, &lookup).await
}

async fn deliver_with(
    report: &Report,
    config: &NotificationConfig,
    preferences: Preferences,
    webhooks: &dyn WebhookTransport,
    email: Option<&dyn EmailTransport>,
    lookup: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Vec<String> {
    let mut problems = Vec::new();
    if !should_notify(report, preferences) {
        return problems;
    }
    let (subject, body) = summary(report);
    let channels = [
        ("Slack", &config.slack_webhook_env, json!({"text": body})),
        (
            "Discord",
            &config.discord_webhook_env,
            json!({"content": body}),
        ),
        (
            "Teams",
            &config.teams_webhook_env,
            json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [{"type": "TextBlock", "text": body, "wrap": true}],
                    },
                }],
            }),
        ),
    ];
    for (name, variable, payload) in channels {
        match webhook(variable, lookup) {
            None => {}
            Some(Err(problem)) => problems.push(format!("{name} notification skipped: {problem}")),
            Some(Ok(url)) => {
                if let Err(problem) = webhooks.post(&url, payload).await {
                    problems.push(format!("{name} notification failed: {problem}"));
                }
            }
        }
    }
    if !config.email_recipients.is_empty() {
        match email {
            Some(transport) => {
                if let Err(problem) = transport
                    .send(&config.email_recipients, &subject, &body)
                    .await
                {
                    problems.push(format!("Email notification failed: {problem}"));
                }
            }
            None => problems.push(
                "Email notifications need the Laravel warden:audit command, which uses the application's mailer."
                    .into(),
            ),
        }
    }
    problems
}

/// Webhook delivery over HTTPS with a timeout and no redirects.
#[cfg(feature = "notifications")]
pub struct HttpWebhooks {
    client: reqwest::Client,
}

#[cfg(feature = "notifications")]
impl HttpWebhooks {
    pub fn new(timeout: std::time::Duration) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("warden-rust/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| "Could not initialize the HTTP client.")?;
        Ok(Self { client })
    }
}

#[cfg(feature = "notifications")]
impl WebhookTransport for HttpWebhooks {
    fn post<'a>(&'a self, url: &'a str, body: Value) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // Errors are summarized without the URL, which contains the webhook secret.
            let response = self
                .client
                .post(url)
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    if e.is_timeout() {
                        "request timed out".to_owned()
                    } else {
                        "request could not be sent".to_owned()
                    }
                })?;
            if response.status().is_success() {
                Ok(())
            } else {
                Err(format!(
                    "webhook returned HTTP {}",
                    response.status().as_u16()
                ))
            }
        })
    }
}

/// Used when the crate is built without the `notifications` feature.
pub struct NoWebhooks;

impl WebhookTransport for NoWebhooks {
    fn post<'a>(&'a self, _: &'a str, _: Value) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async {
            Err("this build has no HTTP client (enable the notifications feature)".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditResult, FailOn, Finding, Severity};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        sent: Mutex<Vec<(String, Value)>>,
        fail: bool,
    }

    impl WebhookTransport for Fake {
        fn post<'a>(&'a self, url: &'a str, body: Value) -> BoxFuture<'a, Result<(), String>> {
            self.sent.lock().unwrap().push((url.to_owned(), body));
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    Err("webhook returned HTTP 500".into())
                } else {
                    Ok(())
                }
            })
        }
    }

    fn report(blocking: bool, ignored: bool, error: bool) -> Report {
        let mut report = Report::new(FailOn::High);
        let mut findings = vec![];
        if blocking {
            findings.push(Finding::new(
                "a",
                "cargo",
                Severity::Critical,
                "A",
                "Cargo.lock",
                "fix",
            ));
        }
        // Below threshold: never counts as a blocking finding.
        findings.push(Finding::new(
            "b",
            "cargo",
            Severity::Low,
            "B",
            "Cargo.lock",
            "fix",
        ));
        report.add(AuditResult::complete("cargo", findings));
        if ignored {
            report.ignored_findings.push(Finding::new(
                "c",
                "cargo",
                Severity::Critical,
                "C",
                "Cargo.lock",
                "fix",
            ));
        }
        if error {
            report.add(AuditResult::failed("npm", "scanner_failed", "failed"));
        }
        report.finish();
        report
    }

    #[test]
    fn notification_preference_truth_table() {
        let p = |only_on_findings, on_errors| Preferences {
            only_on_findings,
            on_errors,
        };
        let cases = [
            // blocking, ignored-only, error, only_on_findings, on_errors, expected
            (true, false, false, true, Some(false), true),
            (true, false, true, true, Some(false), true),
            (false, false, true, true, None, true),
            (false, false, true, false, Some(true), true),
            (false, false, true, false, Some(false), false),
            (false, false, false, false, None, true),
            (false, false, false, true, None, false),
            (false, true, false, true, Some(true), false),
        ];
        for (blocking, ignored, error, only, on_errors, expected) in cases {
            let r = report(blocking, ignored, error);
            assert_eq!(
                should_notify(&r, p(only, on_errors)),
                expected,
                "blocking={blocking} ignored={ignored} error={error} only={only} on_errors={on_errors:?}"
            );
        }
    }

    #[test]
    fn incomplete_messages_never_claim_all_clear() {
        let (subject, body) = summary(&report(false, false, true));
        assert!(subject.contains("incomplete"));
        assert!(!body.contains("all clear"));
    }

    #[tokio::test]
    async fn each_channel_is_sent_once_and_failures_hide_urls() {
        let fake = Fake {
            fail: true,
            ..Fake::default()
        };
        let config = NotificationConfig {
            slack_webhook_env: Some("SLACK".into()),
            discord_webhook_env: Some("DISCORD".into()),
            teams_webhook_env: Some("TEAMS".into()),
            email_recipients: vec!["security@example.test".into()],
            ..NotificationConfig::default()
        };
        let lookup = |name: &str| match name {
            "SLACK" => Some("https://hooks.example.test/secret-token".to_owned()),
            "TEAMS" => Some("http://insecure.example.test/secret-token".to_owned()),
            _ => None,
        };
        let problems = deliver_with(
            &report(true, false, false),
            &config,
            Preferences::default(),
            &fake,
            None,
            &lookup,
        )
        .await;
        assert_eq!(fake.sent.lock().unwrap().len(), 1);
        // Slack failed (HTTP 500), Discord unset, Teams not HTTPS, email has no transport.
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems.iter().all(|p| !p.contains("secret-token")));
    }
}
