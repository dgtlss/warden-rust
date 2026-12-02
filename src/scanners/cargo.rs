use crate::{Finding, Severity};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct CargoReport {
    settings: Settings,
    vulnerabilities: Vulnerabilities,
    warnings: BTreeMap<String, Vec<Warning>>,
}

#[derive(Deserialize)]
struct Settings {
    ignore: Vec<String>,
    severity: Option<String>,
    target_arch: Vec<String>,
    target_os: Vec<String>,
}

#[derive(Deserialize)]
struct Vulnerabilities {
    found: bool,
    count: usize,
    list: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct Vulnerability {
    advisory: Advisory,
    package: Package,
    versions: Versions,
}

#[derive(Deserialize)]
struct Advisory {
    id: String,
    title: String,
    cvss: Option<String>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
}

#[derive(Deserialize)]
struct Versions {
    patched: Vec<String>,
}

#[derive(Deserialize)]
struct Warning {
    package: Package,
    advisory: Option<Advisory>,
}

fn severity(vector: Option<&str>) -> Result<Severity, String> {
    let Some(vector) = vector else {
        return Ok(Severity::Unknown);
    };
    let score = vector
        .parse::<cvss::Cvss>()
        .map_err(|_| "cargo-audit returned an invalid CVSS vector.")?
        .score();
    Ok(if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    })
}

pub(crate) fn parse(bytes: &[u8], code: i32) -> Result<Vec<Finding>, String> {
    if ![0, 1].contains(&code) {
        return Err(format!(
            "cargo-audit failed with exit code {code}. Run cargo audit directly for diagnostics."
        ));
    }
    let report: CargoReport = serde_json::from_slice(bytes)
        .map_err(|_| "cargo-audit returned malformed or unsupported JSON.")?;
    if !report.settings.ignore.is_empty()
        || report.settings.severity.is_some()
        || !report.settings.target_arch.is_empty()
        || !report.settings.target_os.is_empty()
    {
        return Err("cargo-audit is filtering advisories through .cargo/audit.toml. Remove ignore, severity-threshold and target filters for a complete Warden scan.".into());
    }
    if report.vulnerabilities.count != report.vulnerabilities.list.len()
        || report.vulnerabilities.found != !report.vulnerabilities.list.is_empty()
    {
        return Err("cargo-audit returned inconsistent vulnerability counts.".into());
    }
    let mut findings = Vec::new();
    for item in report.vulnerabilities.list {
        let remediation = if item.versions.patched.is_empty() {
            "No patched release is listed; review the advisory and replace or mitigate this dependency.".into()
        } else {
            format!(
                "Upgrade to a patched version: {}.",
                item.versions.patched.join(", ")
            )
        };
        findings.push(Finding {
            severity: severity(item.advisory.cvss.as_deref())?,
            url: Some(format!(
                "https://rustsec.org/advisories/{}.html",
                item.advisory.id
            )),
            id: item.advisory.id,
            source: "cargo".into(),
            package: Some(item.package.name),
            version: Some(item.package.version),
            package_source: item.package.source,
            advisory: false,
            title: item.advisory.title,
            remediation,
            path: "Cargo.lock".into(),
            ..Finding::default()
        });
    }
    for (kind, warnings) in report.warnings {
        if !matches!(
            kind.as_str(),
            "unsound" | "unmaintained" | "notice" | "yanked"
        ) {
            return Err("cargo-audit returned an unsupported warning category.".into());
        }
        for warning in warnings {
            let (id, title, url) = match warning.advisory {
                Some(a) => (
                    a.id.clone(),
                    a.title,
                    Some(format!("https://rustsec.org/advisories/{}.html", a.id)),
                ),
                None => (
                    format!("cargo.{kind}"),
                    format!("{}: {kind}", warning.package.name),
                    None,
                ),
            };
            // Unsoundness is a security finding even when cargo-audit classifies it as informational.
            let unsound = kind == "unsound";
            findings.push(Finding {
                id,
                title,
                url,
                source: "cargo".into(),
                package: Some(warning.package.name),
                version: Some(warning.package.version),
                package_source: warning.package.source,
                severity: if unsound {
                    Severity::Unknown
                } else {
                    Severity::Info
                },
                advisory: !unsound,
                remediation: "Review the advisory and update or replace this dependency.".into(),
                path: "Cargo.lock".into(),
                ..Finding::default()
            });
        }
    }
    if code == 1 && findings.is_empty() {
        return Err("cargo-audit failed without reporting findings.".into());
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CLEAN: &str = include_str!("../../tests/fixtures/cargo-clean.json");
    const VULNERABLE: &str = include_str!("../../tests/fixtures/cargo-vulnerable.json");

    #[test]
    fn filtered_and_inconsistent_reports_cannot_pass() {
        let mut report: serde_json::Value = serde_json::from_str(CLEAN).unwrap();
        report["settings"]["ignore"] = serde_json::json!(["RUSTSEC-2020-0071"]);
        assert!(parse(&serde_json::to_vec(&report).unwrap(), 0).is_err());
        report["settings"]["ignore"] = serde_json::json!([]);
        report["vulnerabilities"]["count"] = 1.into();
        assert!(parse(&serde_json::to_vec(&report).unwrap(), 0).is_err());
        assert!(parse(CLEAN.as_bytes(), 1).is_err());
        assert!(parse(VULNERABLE.as_bytes(), 2).is_err());
    }

    #[test]
    fn cvss_is_scored_and_missing_severity_is_conservative() {
        assert_eq!(severity(None).unwrap(), Severity::Unknown);
        assert_eq!(
            severity(Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).unwrap(),
            Severity::Critical
        );
        assert!(severity(Some("invalid")).is_err());
    }

    #[test]
    fn unsoundness_blocks_but_maintenance_notices_do_not() {
        let mut report: serde_json::Value = serde_json::from_str(CLEAN).unwrap();
        for (kind, expected) in [("unsound", 1), ("unmaintained", 0)] {
            report["warnings"] = serde_json::json!({kind: [{"package": {"name": "example", "version": "1.0.0"}, "advisory": null}]});
            let findings = parse(&serde_json::to_vec(&report).unwrap(), 1).unwrap();
            let mut gate = crate::Report::new(crate::FailOn::Critical);
            gate.findings = findings;
            gate.finish();
            assert_eq!(gate.exit_code, expected);
        }
    }
}
