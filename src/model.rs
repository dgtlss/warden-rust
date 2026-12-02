use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
    #[default]
    Unknown,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    #[default]
    Low,
    Medium,
    High,
    Critical,
    Never,
}
impl FailOn {
    pub fn blocks(self, f: &Finding) -> bool {
        !f.advisory
            && self != Self::Never
            && f.severity
                >= match self {
                    Self::Low => Severity::Low,
                    Self::Medium => Severity::Medium,
                    Self::High => Severity::High,
                    Self::Critical => Severity::Critical,
                    Self::Never => Severity::Unknown,
                }
    }
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Disposition {
    #[default]
    Enforced,
    Advisory,
    Off,
}
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub source: String,
    pub package: Option<String>,
    pub version: Option<String>,
    pub severity: Severity,
    pub advisory: bool,
    pub title: String,
    pub remediation: String,
    pub path: String,
    pub url: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub line: Option<usize>,
    #[serde(default)]
    pub column: Option<usize>,
    #[serde(default)]
    pub package_source: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub fingerprint: String,
}
impl Finding {
    pub fn new(
        id: &str,
        source: &str,
        severity: Severity,
        title: &str,
        path: &str,
        remediation: &str,
    ) -> Self {
        Self {
            id: id.into(),
            source: source.into(),
            severity,
            title: title.into(),
            description: title.into(),
            path: path.replace('\\', "/"),
            remediation: remediation.into(),
            ..Self::default()
        }
    }
    pub fn refresh_fingerprint(&mut self) {
        // JSON arrays encode boundaries unambiguously; wording and severity are not identity.
        let bytes = serde_json::to_vec(&(
            &self.id,
            &self.package,
            &self.version,
            &self.package_source,
            &self.path,
            &self.identity,
            self.line,
        ))
        .expect("serializable identity");
        self.fingerprint = hash(&bytes);
        if self.description.is_empty() {
            self.description = self.title.clone();
        }
    }
}
/// Lowercase hexadecimal SHA-256, used for one-way identities and fingerprints.
pub fn hash(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditError {
    pub source: String,
    #[serde(default)]
    pub code: String,
    pub message: String,
}
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub scanned: usize,
    pub skipped: usize,
    pub errors: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResult {
    pub id: String,
    pub status: String,
    pub duration_ms: u128,
    pub findings: Vec<Finding>,
    pub errors: Vec<AuditError>,
    pub coverage: Option<Coverage>,
}
impl AuditResult {
    pub fn complete(id: &str, findings: Vec<Finding>) -> Self {
        Self {
            id: id.into(),
            status: "completed".into(),
            duration_ms: 0,
            findings,
            errors: vec![],
            coverage: None,
        }
    }
    pub fn failed(id: &str, code: &str, message: impl Into<String>) -> Self {
        let mut r = Self::complete(id, vec![]);
        r.error(code, message);
        r
    }
    pub fn error(&mut self, code: &str, message: impl Into<String>) {
        self.status = "failed".into();
        self.errors.push(AuditError {
            source: self.id.clone(),
            code: code.into(),
            message: message.into(),
        });
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub warden_version: String,
    pub scanned_at: String,
    pub profile: String,
    pub scope: String,
    pub fail_on: FailOn,
    pub findings: Vec<Finding>,
    pub ignored_findings: Vec<Finding>,
    pub errors: Vec<AuditError>,
    pub audits: Vec<AuditResult>,
    pub completed: Vec<String>,
    pub skipped: Vec<String>,
    pub exit_code: u8,
}
impl Report {
    pub fn new(fail_on: FailOn) -> Self {
        Self {
            schema_version: "2.0.0".into(),
            warden_version: env!("CARGO_PKG_VERSION").into(),
            scanned_at: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .expect("UTC time"),
            profile: "ci".into(),
            scope: "all".into(),
            fail_on,
            findings: vec![],
            ignored_findings: vec![],
            errors: vec![],
            audits: vec![],
            completed: vec![],
            skipped: vec![],
            exit_code: 0,
        }
    }
    pub fn error(&mut self, source: &str, message: impl Into<String>) {
        self.errors.push(AuditError {
            source: source.into(),
            code: "execution_failed".into(),
            message: message.into(),
        });
    }
    pub fn add(&mut self, mut result: AuditResult) {
        for f in &mut result.findings {
            f.refresh_fingerprint();
        }
        if !result.errors.is_empty() {
            result.status = "failed".into();
        } else if result.status == "skipped" {
            self.skipped.push(format!(
                "{}: nothing to audit for this profile or project",
                result.id
            ));
        } else {
            self.completed.push(result.id.clone());
        }
        if result.status == "failed" {
            result.status = "failed".into();
        }
        self.findings.extend(result.findings.iter().cloned());
        self.errors.extend(result.errors.iter().cloned());
        self.audits.push(result);
    }
    pub fn finish(&mut self) {
        for f in &mut self.findings {
            f.refresh_fingerprint();
        }
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then((&a.source, &a.id, &a.fingerprint).cmp(&(&b.source, &b.id, &b.fingerprint)))
        });
        self.findings
            .dedup_by(|a, b| a.fingerprint == b.fingerprint);
        self.exit_code = if !self.errors.is_empty() {
            2
        } else if self.findings.iter().any(|f| self.fail_on.blocks(f)) {
            1
        } else {
            0
        };
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprints_ignore_wording_but_distinguish_sources() {
        let mut a = Finding::new(
            "test",
            "cargo",
            Severity::High,
            "title",
            "Cargo.lock",
            "update",
        );
        a.package = Some("foo".into());
        a.refresh_fingerprint();
        let old = a.fingerprint.clone();
        a.title = "new wording".into();
        a.severity = Severity::Low;
        a.refresh_fingerprint();
        assert_eq!(old, a.fingerprint);
        a.package_source = Some("private".into());
        a.refresh_fingerprint();
        assert_ne!(old, a.fingerprint);
    }
    #[test]
    fn never_does_not_suppress_errors() {
        let mut r = Report::new(FailOn::Never);
        r.error("cargo", "failed");
        r.finish();
        assert_eq!(r.exit_code, 2);
    }
}
