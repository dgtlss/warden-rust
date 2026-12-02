use crate::{Finding, Severity, hash};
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
    #[serde(default)]
    nodes: Vec<String>,
}
fn severity(s: &str) -> Result<Severity, String> {
    match s {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "moderate" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        _ => Err("npm audit returned an unknown severity.".into()),
    }
}
pub(crate) fn parse(bytes: &[u8], code: i32, lockfile: &str) -> Result<Vec<Finding>, String> {
    if ![0, 1].contains(&code) {
        return Err(format!(
            "npm audit failed with exit code {code}; run npm audit directly for diagnostics."
        ));
    }
    let raw: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "npm audit returned invalid JSON.")?;
    if raw.get("error").is_some() {
        return Err("npm audit reported an execution or registry error; details omitted to protect credentials.".into());
    }
    let r: NpmReport = serde_json::from_value(raw)
        .map_err(|_| "npm audit returned malformed or unsupported JSON.")?;
    if r.version != 2 || r.metadata.vulnerabilities.total != r.vulnerabilities.len() {
        return Err("Unsupported npm report or inconsistent counts.".into());
    }
    let mut findings = vec![];
    for (key, v) in r.vulnerabilities {
        if key != v.name {
            return Err("npm audit returned inconsistent package names.".into());
        }
        let fallback = severity(&v.severity)?;
        let advisories: Vec<_> = v.via.iter().filter(|a| a.is_object()).collect();
        if advisories.is_empty() {
            let mut f = Finding::new(
                &format!("npm.package.{}", v.name),
                "npm",
                fallback,
                &format!("{} is affected through a dependency", v.name),
                lockfile,
                "Review npm audit and upgrade the parent dependency.",
            );
            f.package = Some(v.name);
            f.identity = v.range;
            findings.push(f);
            continue;
        }
        for a in advisories {
            let url = a.get("url").and_then(|v| v.as_str());
            let identity = a
                .get("source")
                .filter(|v| v.is_u64())
                .map(|v| v.to_string())
                .or_else(|| url.map(str::to_owned))
                .or_else(|| a.get("title").and_then(|v| v.as_str()).map(str::to_owned))
                .ok_or("npm advisory has no identity.")?;
            // Prefer the public GitHub advisory ID, like RUSTSEC IDs for Cargo findings.
            let id = url
                .and_then(|u| u.rsplit('/').next())
                .filter(|last| last.starts_with("GHSA-"))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("npm.advisory.{}", &hash(identity.as_bytes())[..16]));
            let mut f = Finding::new(
                &id,
                "npm",
                a.get("severity")
                    .and_then(|v| v.as_str())
                    .map(severity)
                    .transpose()?
                    .unwrap_or(fallback),
                a.get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Dependency security advisory"),
                lockfile,
                "Review npm audit, update the affected dependency, and commit the lockfile.",
            );
            f.package = Some(v.name.clone());
            f.url = url.map(str::to_owned);
            f.metadata.insert(
                "affected_versions".into(),
                a.get("range")
                    .cloned()
                    .unwrap_or_else(|| v.range.clone().into()),
            );
            f.metadata
                .insert("nodes".into(), serde_json::json!(v.nodes));
            findings.push(f);
        }
    }
    if code == 1 && findings.is_empty() {
        return Err("npm audit failed without reporting findings.".into());
    }
    Ok(findings)
}
