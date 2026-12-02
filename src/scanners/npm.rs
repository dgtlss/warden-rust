use crate::{Finding, Severity};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct NpmReport {
    #[serde(rename = "auditReportVersion")]
    version: u32,
    vulnerabilities: BTreeMap<String, Vulnerability>,
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    vulnerabilities: Counts,
}

#[derive(Deserialize)]
struct Counts {
    total: usize,
}

#[derive(Deserialize)]
struct Vulnerability {
    name: String,
    severity: String,
    range: String,
    via: Vec<serde_json::Value>,
}

pub(crate) fn parse(bytes: &[u8], code: i32, lockfile: &str) -> Result<Vec<Finding>, String> {
    if ![0, 1].contains(&code) {
        return Err(format!(
            "npm audit failed with exit code {code}. Run npm audit directly for diagnostics."
        ));
    }
    let raw: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "npm audit returned invalid JSON.")?;
    if raw.get("error").is_some() {
        return Err("npm audit reported an execution or registry error. Run npm audit directly for diagnostics.".into());
    }
    let report: NpmReport = serde_json::from_value(raw)
        .map_err(|_| "npm audit returned malformed or unsupported JSON.")?;
    if report.version != 2 || report.metadata.vulnerabilities.total != report.vulnerabilities.len()
    {
        return Err("npm audit returned an unsupported version or inconsistent counts.".into());
    }
    let mut findings = Vec::new();
    for (key, item) in report.vulnerabilities {
        if key != item.name {
            return Err("npm audit returned inconsistent package names.".into());
        }
        let severity = match item.severity.as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "moderate" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return Err("npm audit returned an unknown severity.".into()),
        };
        findings.push(Finding {
            id: format!("npm.{}", item.name), source: "npm".into(), package: Some(item.name.clone()),
            version: None, severity, advisory: false,
            title: format!("{} is affected in range {}", item.name, item.range),
            remediation: "Run npm explain <package>, review npm audit, and update the dependency and lockfile.".into(),
            path: lockfile.into(),
            url: item.via.iter().find_map(|v| v.get("url").and_then(|v| v.as_str()).map(str::to_owned)),
        });
    }
    if code == 1 && findings.is_empty() {
        return Err("npm audit failed without reporting findings.".into());
    }
    Ok(findings)
}
