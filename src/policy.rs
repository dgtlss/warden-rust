use crate::{AuditResult, Config, Disposition, Report, config::Suppression};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

pub const RULES: &[(&str, Disposition)] = &[
    ("source.secrets.provider-credential", Disposition::Enforced),
    ("source.secrets.suspicious-literal", Disposition::Advisory),
    ("source.rust.command-tainted-input", Disposition::Enforced),
    ("source.rust.sql-tainted-input", Disposition::Enforced),
    ("source.rust.ssrf-tainted-url", Disposition::Enforced),
    ("source.rust.path-traversal", Disposition::Enforced),
    ("source.rust.open-redirect", Disposition::Enforced),
    (
        "source.rust.tls-verification-disabled",
        Disposition::Enforced,
    ),
    ("source.rust.sensitive-log", Disposition::Advisory),
    ("source.rust.debug-call", Disposition::Advisory),
    ("source.rust.weak-hash-context", Disposition::Advisory),
    ("source.rust.insecure-rng-context", Disposition::Advisory),
    ("source.rust.weak-cipher", Disposition::Enforced),
    ("source.laravel.csrf-disabled", Disposition::Enforced),
    ("source.template.unescaped-output", Disposition::Advisory),
    ("source.template.form-missing-csrf", Disposition::Advisory),
    (
        "source.template.unsafe-json-attribute",
        Disposition::Advisory,
    ),
    ("laravel.app.debug", Disposition::Enforced),
    ("laravel.app.environment", Disposition::Enforced),
    ("laravel.app.https", Disposition::Enforced),
    ("laravel.app.key", Disposition::Enforced),
    ("laravel.session.http-only", Disposition::Enforced),
    ("laravel.session.secure", Disposition::Enforced),
    ("laravel.env.tracked", Disposition::Enforced),
    ("laravel.cors.wildcard-credentials", Disposition::Enforced),
    ("laravel.cors.wildcard-origin", Disposition::Advisory),
    ("deployment.env.permissions", Disposition::Advisory),
    ("deployment.path.world-writable", Disposition::Advisory),
    ("deployment.storage.not-writable", Disposition::Advisory),
    ("supply-chain.cargo-lock.stale", Disposition::Enforced),
    ("supply-chain.javascript-lock.stale", Disposition::Enforced),
    (
        "supply-chain.javascript-lock.missing",
        Disposition::Enforced,
    ),
    ("supply-chain.cargo.source.insecure", Disposition::Enforced),
    ("supply-chain.cargo.git.unpinned", Disposition::Advisory),
    ("supply-chain.cargo.git.disallowed", Disposition::Enforced),
    ("supply-chain.cargo.path.disallowed", Disposition::Enforced),
    ("supply-chain.cargo.executable", Disposition::Advisory),
    ("supply-chain.cargo.recent-package", Disposition::Advisory),
    (
        "supply-chain.cargo.recent-executable-package",
        Disposition::Enforced,
    ),
    (
        "supply-chain.cargo.release-time-missing",
        Disposition::Advisory,
    ),
    ("platform.rust.below-minimum", Disposition::Enforced),
    ("platform.rust.unpinned", Disposition::Advisory),
    ("platform.laravel.below-minimum", Disposition::Enforced),
];
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub schema_version: String,
    pub generated_at: String,
    pub profile: String,
    pub scope: String,
    pub findings: Vec<Suppression>,
}
pub fn validate(rules: &[Suppression], required: bool, now: time::Date) -> Result<(), String> {
    for r in rules {
        if r.id.trim().is_empty() || r.id.contains('*') || r.reason.trim().is_empty() {
            return Err("Suppressions require an exact ID and a nonempty review reason.".into());
        }
        if required && r.fingerprint.is_none() {
            return Err("Baseline entries require a fingerprint.".into());
        }
        if let Some(f) = &r.fingerprint
            && (f.len() != 64
                || !f
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            return Err(
                "Suppression fingerprint must be 64 lowercase hexadecimal characters.".into(),
            );
        }
        let format = time::macros::format_description!("[year]-[month]-[day]");
        let date = time::Date::parse(&r.expires_at, format)
            .map_err(|_| "Suppression expiry must be a real YYYY-MM-DD date.")?;
        if date.format(format).map_err(|_| "Invalid expiry.")? != r.expires_at || date < now {
            return Err(
                "Suppression is expired or has an invalid date; expiry is inclusive in UTC.".into(),
            );
        }
    }
    Ok(())
}
pub fn load(
    config: &Config,
    root: &Path,
    include_baseline: bool,
) -> Result<Vec<Suppression>, String> {
    let now = time::OffsetDateTime::now_utc().date();
    validate(&config.ignore_findings, false, now)?;
    for id in config.rule_overrides.keys() {
        if !RULES.iter().any(|(known, _)| known == id) {
            return Err(format!("Unknown rule override: {id}"));
        }
    }
    let mut rules = config.ignore_findings.clone();
    if include_baseline {
        let path = root.join(&config.baseline);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let b: Baseline = serde_json::from_slice(&bytes)
                    .map_err(|_| "Invalid baseline JSON or fields.")?;
                if b.schema_version != "1.0.0" {
                    return Err("Unsupported baseline schema.".into());
                }
                validate(&b.findings, true, now)?;
                rules.extend(b.findings);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => {}
            Err(_) => return Err("Could not read baseline.".into()),
        }
    }
    Ok(rules)
}
pub fn apply(report: &mut Report, config: &Config, rules: &[Suppression]) {
    let defaults: BTreeMap<_, _> = RULES.iter().copied().collect();
    report.findings.retain_mut(|f| {
        if let Some(d) = config
            .rule_overrides
            .get(&f.id)
            .or_else(|| defaults.get(f.id.as_str()))
        {
            if *d == Disposition::Off {
                return false;
            }
            f.advisory = *d == Disposition::Advisory;
        }
        f.refresh_fingerprint();
        if let Some(rule) = rules
            .iter()
            .find(|r| r.id == f.id && r.fingerprint.as_ref().is_none_or(|fp| fp == &f.fingerprint))
        {
            let mut ignored = f.clone();
            ignored
                .metadata
                .insert("suppression_reason".into(), rule.reason.clone().into());
            ignored.metadata.insert(
                "suppression_expires_at".into(),
                rule.expires_at.clone().into(),
            );
            report.ignored_findings.push(ignored);
            false
        } else {
            true
        }
    });
    for a in &mut report.audits {
        a.findings = report
            .findings
            .iter()
            .filter(|f| f.source == a.id)
            .cloned()
            .collect();
    }
    report.finish();
}
pub fn create(report: &Report, reason: &str, expires: &str) -> Result<Baseline, String> {
    if !report.errors.is_empty() {
        return Err("Refusing to generate a baseline from an incomplete scan.".into());
    }
    let entries: Vec<_> = report
        .findings
        .iter()
        .map(|f| Suppression {
            id: f.id.clone(),
            reason: reason.into(),
            expires_at: expires.into(),
            fingerprint: Some(f.fingerprint.clone()),
        })
        .collect();
    // Validate even an empty report, so an invalid reason/date cannot create a misleading baseline.
    validate(
        &[Suppression {
            id: "baseline.validation".into(),
            reason: reason.into(),
            expires_at: expires.into(),
            fingerprint: None,
        }],
        false,
        time::OffsetDateTime::now_utc().date(),
    )?;
    validate(&entries, true, time::OffsetDateTime::now_utc().date())?;
    Ok(Baseline {
        schema_version: "1.0.0".into(),
        generated_at: report.scanned_at.clone(),
        profile: report.profile.clone(),
        scope: report.scope.clone(),
        findings: entries,
    })
}
pub fn configuration_failure(message: impl Into<String>) -> AuditResult {
    AuditResult::failed("configuration", "invalid_configuration", message)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates_and_fingerprints_fail_closed() {
        let now = time::Date::from_calendar_date(2026, time::Month::December, 2).unwrap();
        for date in ["2026-02-30", "2026-12-01", "2026-1-01"] {
            assert!(
                validate(
                    &[Suppression {
                        id: "x".into(),
                        reason: "review".into(),
                        expires_at: date.into(),
                        fingerprint: None
                    }],
                    false,
                    now
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_str::<Suppression>(
                r#"{"id":"x","reason":"r","expires_at":"2099-01-01","fingerprint":null}"#
            )
            .is_err()
        );
    }
}
