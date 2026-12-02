use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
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
    pub fn blocks(self, finding: &Finding) -> bool {
        if finding.advisory || self == Self::Never {
            return false;
        }
        let minimum = match self {
            Self::Low => Severity::Low,
            Self::Medium => Severity::Medium,
            Self::High => Severity::High,
            Self::Critical => Severity::Critical,
            Self::Never => return false,
        };
        finding.severity >= minimum
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditError {
    pub source: String,
    pub message: String,
}

/// Warden Rust's report contract is separate from PHP Warden's JSON schema.
#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub fail_on: FailOn,
    pub findings: Vec<Finding>,
    pub errors: Vec<AuditError>,
    pub completed: Vec<String>,
    pub skipped: Vec<String>,
    pub exit_code: u8,
}

impl Report {
    pub fn new(fail_on: FailOn) -> Self {
        Self {
            schema_version: "1.0.0".into(),
            fail_on,
            findings: vec![],
            errors: vec![],
            completed: vec![],
            skipped: vec![],
            exit_code: 0,
        }
    }

    pub fn error(&mut self, source: &str, message: impl Into<String>) {
        self.errors.push(AuditError {
            source: source.into(),
            message: message.into(),
        });
    }

    pub fn finish(&mut self) {
        self.findings.sort_by(|a, b| {
            (&a.source, &a.id, &a.package, &a.version)
                .cmp(&(&b.source, &b.id, &b.package, &b.version))
        });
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
    fn errors_override_findings_and_never_does_not_hide_errors() {
        let mut report = Report::new(FailOn::Never);
        report.error("cargo", "scan failed");
        report.finish();
        assert_eq!(report.exit_code, 2);
    }
}
