//! Report formats and validated report destinations.
//!
//! Every format renders the same finished [`Report`]: policy has already been applied, so a
//! finding that is advisory or below the `fail_on` threshold never becomes a failing JUnit case,
//! a SARIF `error`, or a GitHub `::error` annotation. Incomplete scans are explicit in every
//! format.

use crate::{Finding, Report, Severity};
use clap::ValueEnum;
use serde_json::{Value, json};
use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

/// Output formats. `json` is the versioned Warden Rust schema (see `schema_version`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[default]
    Console,
    Json,
    /// GitHub Actions workflow annotations.
    Github,
    /// GitLab Code Quality report (all findings).
    Gitlab,
    /// GitLab dependency scanning report (dependency findings only).
    GitlabDependency,
    /// SARIF 2.1.0, for GitHub code scanning and other SARIF consumers.
    Sarif,
    /// JUnit XML, for CI test summaries.
    Junit,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Json => "json",
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::GitlabDependency => "gitlab-dependency",
            Self::Sarif => "sarif",
            Self::Junit => "junit",
        }
    }
}

/// Renders a finished report in one format.
pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Console => console(report),
        Format::Json => {
            serde_json::to_string_pretty(report).expect("report contains only JSON values")
        }
        Format::Github => github(report),
        Format::Gitlab => pretty(&gitlab_code_quality(report)),
        Format::GitlabDependency => pretty(&gitlab_dependency(report)),
        Format::Sarif => pretty(&sarif(report)),
        Format::Junit => junit(report),
    }
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("generated JSON is serializable")
}

/// How a finding affects the gate, as shown to people.
pub fn disposition(report: &Report, finding: &Finding) -> &'static str {
    if finding.advisory {
        "advisory"
    } else if report.fail_on.blocks(finding) {
        "blocking"
    } else {
        "below threshold"
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
        Severity::Unknown => "unknown",
    }
}

/// Removes terminal control sequences that scanner-provided text could contain.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn location(finding: &Finding) -> String {
    match (finding.line, finding.column) {
        (Some(line), Some(column)) => format!("{}:{line}:{column}", finding.path),
        (Some(line), None) => format!("{}:{line}", finding.path),
        _ => finding.path.clone(),
    }
}

const GROUP_ADVISORIES_OVER: usize = 5;

fn console(report: &Report) -> String {
    let mut text = String::from("Warden Rust\n");
    let _ = writeln!(
        text,
        "Profile: {}  Scope: {}  Fail on: {:?}",
        report.profile, report.scope, report.fail_on
    );
    // Rules with many advisory occurrences are summarized; --format=json lists each one.
    let mut advisory_counts: std::collections::BTreeMap<&str, usize> = Default::default();
    for finding in report.findings.iter().filter(|f| f.advisory) {
        *advisory_counts.entry(&finding.id).or_default() += 1;
    }
    for finding in &report.findings {
        if finding.advisory && advisory_counts[finding.id.as_str()] > GROUP_ADVISORIES_OVER {
            continue;
        }
        let _ = writeln!(
            text,
            "\n[{}; {}] {}: {}",
            severity_name(finding.severity),
            disposition(report, finding),
            finding.id,
            finding.title
        );
        if let Some(package) = &finding.package {
            let version = finding.version.as_deref().unwrap_or("");
            let _ = writeln!(text, "  Package: {package} {version}");
        }
        let _ = writeln!(text, "  Location: {}", location(finding));
        let _ = writeln!(text, "  Fix: {}", finding.remediation);
        if let Some(url) = &finding.url {
            let _ = writeln!(text, "  More: {url}");
        }
        let _ = writeln!(text, "  Fingerprint: {}", finding.fingerprint);
    }
    for (id, count) in advisory_counts
        .iter()
        .filter(|(_, count)| **count > GROUP_ADVISORIES_OVER)
    {
        let title = report
            .findings
            .iter()
            .find(|f| f.id == *id)
            .map(|f| f.title.as_str())
            .unwrap_or_default();
        let _ = writeln!(
            text,
            "\n[advisory] {id}: {title} ({count} occurrences; use --format=json for each one)"
        );
    }
    for error in &report.errors {
        let _ = writeln!(text, "\nERROR [{}]: {}", error.source, error.message);
    }
    if !report.audits.is_empty() {
        let _ = writeln!(text, "\nAudits:");
        for audit in &report.audits {
            let coverage = audit
                .coverage
                .as_ref()
                .map(|c| {
                    format!(
                        " (scanned {}, skipped {}, errors {})",
                        c.scanned, c.skipped, c.errors
                    )
                })
                .unwrap_or_default();
            let _ = writeln!(
                text,
                "  {:<15} {:<9} {:>6} ms  {} finding(s){coverage}",
                audit.id,
                audit.status,
                audit.duration_ms,
                audit.findings.len()
            );
        }
    }
    for skipped in &report.skipped {
        let _ = writeln!(text, "Skipped {skipped}");
    }
    let blocking = report
        .findings
        .iter()
        .filter(|f| report.fail_on.blocks(f))
        .count();
    let status = match report.exit_code {
        0 => "PASS",
        1 => "BLOCKED",
        _ => "INCOMPLETE",
    };
    let _ = write!(
        text,
        "\n{status}: {} finding(s) ({blocking} blocking), {} ignored, {} error(s)",
        report.findings.len(),
        report.ignored_findings.len(),
        report.errors.len(),
    );
    clean(&text)
}

/// GitHub workflow commands: https://docs.github.com/actions/reference/workflow-commands
fn github(report: &Report) -> String {
    fn data(value: &str) -> String {
        value
            .replace('%', "%25")
            .replace('\r', "%0D")
            .replace('\n', "%0A")
    }
    fn property(value: &str) -> String {
        data(value).replace(':', "%3A").replace(',', "%2C")
    }
    let mut out = String::new();
    for finding in &report.findings {
        let level = match disposition(report, finding) {
            "blocking" => "error",
            _ => "warning",
        };
        let mut properties = format!("file={}", property(&finding.path));
        if let Some(line) = finding.line {
            let _ = write!(properties, ",line={line}");
        }
        if let Some(column) = finding.column {
            let _ = write!(properties, ",col={column}");
        }
        let _ = write!(
            properties,
            ",title={}",
            property(&format!("Warden {}: {}", finding.id, finding.title))
        );
        let _ = writeln!(
            out,
            "::{level} {properties}::{}",
            data(&format!(
                "[{}; {}] {}",
                severity_name(finding.severity),
                disposition(report, finding),
                finding.remediation
            ))
        );
    }
    for error in &report.errors {
        let _ = writeln!(
            out,
            "::error title={}::{}",
            property("Warden scan incomplete"),
            data(&format!("[{}] {}", error.source, error.message))
        );
    }
    let _ = write!(
        out,
        "::notice title=Warden::{}",
        data(&format!(
            "{} finding(s), {} ignored, {} error(s); exit {}",
            report.findings.len(),
            report.ignored_findings.len(),
            report.errors.len(),
            report.exit_code
        ))
    );
    clean(&out)
}

fn gitlab_code_quality(report: &Report) -> Value {
    let mut issues: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            let severity = if disposition(report, finding) != "blocking" {
                "info"
            } else {
                match finding.severity {
                    Severity::Critical | Severity::Unknown => "blocker",
                    Severity::High => "critical",
                    Severity::Medium => "major",
                    Severity::Low | Severity::Info => "minor",
                }
            };
            json!({
                "description": format!("{}: {}", finding.id, finding.title),
                "check_name": finding.id,
                "fingerprint": finding.fingerprint,
                "severity": severity,
                "location": {"path": finding.path, "lines": {"begin": finding.line.unwrap_or(1)}},
            })
        })
        .collect();
    // Code Quality has no error concept; an incomplete scan is reported as a blocker.
    for error in &report.errors {
        issues.push(json!({
            "description": format!("Warden scan incomplete [{}]: {}", error.source, error.message),
            "check_name": "warden.incomplete",
            "fingerprint": crate::hash(format!("{}\0{}", error.source, error.code).as_bytes()),
            "severity": "blocker",
            "location": {"path": "warden.toml", "lines": {"begin": 1}},
        }));
    }
    Value::Array(issues)
}

fn gitlab_time(rfc3339: &str) -> String {
    // GitLab requires YYYY-MM-DDTHH:MM:SS without a zone; Warden times are UTC.
    rfc3339.chars().take(19).collect()
}

fn uuid_from(fingerprint: &str) -> String {
    let h = format!("{fingerprint:0<32}");
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn gitlab_dependency(report: &Report) -> Value {
    let vulnerabilities: Vec<Value> = report
        .findings
        .iter()
        .filter(|f| f.package.is_some())
        .map(|finding| {
            let severity = match finding.severity {
                Severity::Info => "Info",
                Severity::Low => "Low",
                Severity::Medium => "Medium",
                Severity::High => "High",
                Severity::Critical => "Critical",
                Severity::Unknown => "Unknown",
            };
            let mut identifier = json!({"type": "warden", "name": finding.id, "value": finding.id});
            if let Some(url) = &finding.url {
                identifier["url"] = json!(url);
            }
            json!({
                "id": uuid_from(&finding.fingerprint),
                "name": finding.title,
                "description": finding.description,
                "severity": severity,
                "solution": finding.remediation,
                "identifiers": [identifier],
                "location": {
                    "file": finding.path,
                    "dependency": {
                        "package": {"name": finding.package},
                        "version": finding.version.clone().unwrap_or_default(),
                    },
                },
            })
        })
        .collect();
    let analyzer = json!({
        "id": "warden-rust",
        "name": "Warden Rust",
        "version": env!("CARGO_PKG_VERSION"),
        "vendor": {"name": "Warden"},
    });
    json!({
        "version": "15.0.7",
        "scan": {
            "analyzer": analyzer,
            "scanner": analyzer,
            "type": "dependency_scanning",
            "start_time": gitlab_time(&report.scanned_at),
            "end_time": gitlab_time(&report.scanned_at),
            "status": if report.errors.is_empty() { "success" } else { "failure" },
            "messages": report.errors.iter().map(|e| json!({
                "level": "fatal",
                "value": format!("[{}] {}", e.source, e.message),
            })).collect::<Vec<_>>(),
        },
        "vulnerabilities": vulnerabilities,
        "dependency_files": [],
    })
}

fn sarif(report: &Report) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut rule_ids: Vec<&str> = Vec::new();
    for finding in report.findings.iter().chain(&report.ignored_findings) {
        if !rule_ids.contains(&finding.id.as_str()) {
            rule_ids.push(&finding.id);
            let mut rule = json!({
                "id": finding.id,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
            });
            if let Some(url) = &finding.url {
                rule["helpUri"] = json!(url);
            }
            rules.push(rule);
        }
    }
    let result = |finding: &Finding, suppressed: bool| {
        let level = match disposition(report, finding) {
            "blocking" => "error",
            "advisory" => "note",
            _ => "warning",
        };
        let mut physical = json!({"artifactLocation": {"uri": finding.path}});
        if let Some(line) = finding.line {
            physical["region"] = json!({"startLine": line});
            if let Some(column) = finding.column {
                physical["region"]["startColumn"] = json!(column);
            }
        }
        let mut value = json!({
            "ruleId": finding.id,
            "level": level,
            "message": {"text": format!("{} {}", finding.title, finding.remediation)},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {"wardenFingerprint/v1": finding.fingerprint},
            "properties": {
                "severity": severity_name(finding.severity),
                "audit": finding.source,
                "package": finding.package,
                "version": finding.version,
            },
        });
        if suppressed {
            let reason = finding
                .metadata
                .get("suppression_reason")
                .and_then(Value::as_str)
                .unwrap_or("Accepted by Warden policy");
            value["suppressions"] = json!([{"kind": "external", "justification": reason}]);
        }
        value
    };
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| result(f, false))
        .chain(report.ignored_findings.iter().map(|f| result(f, true)))
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Warden Rust",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/dgtlss/warden-rust",
                "rules": rules,
            }},
            "invocations": [{
                "executionSuccessful": report.errors.is_empty(),
                "endTimeUtc": report.scanned_at,
                "toolExecutionNotifications": report.errors.iter().map(|e| json!({
                    "level": "error",
                    "message": {"text": format!("[{}] {}", e.source, e.message)},
                })).collect::<Vec<_>>(),
            }],
            "results": results,
        }],
    })
}

fn xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Characters XML 1.0 cannot represent are dropped.
            c if c.is_control() && !matches!(c, '\n' | '\t' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn junit(report: &Report) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let failures = report
        .findings
        .iter()
        .filter(|f| report.fail_on.blocks(f))
        .count();
    let _ = writeln!(
        out,
        "<testsuites name=\"warden-rust\" failures=\"{failures}\" errors=\"{}\">",
        report.errors.len()
    );
    for audit in &report.audits {
        let findings: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.source == audit.id)
            .collect();
        let audit_failures = findings.iter().filter(|f| report.fail_on.blocks(f)).count();
        let tests = findings.len() + audit.errors.len() + usize::from(findings.is_empty());
        let skipped = usize::from(audit.status == "skipped");
        let _ = writeln!(
            out,
            "  <testsuite name=\"{}\" tests=\"{tests}\" failures=\"{audit_failures}\" errors=\"{}\" skipped=\"{skipped}\" time=\"{:.3}\">",
            xml(&audit.id),
            audit.errors.len(),
            audit.duration_ms as f64 / 1000.0
        );
        for finding in &findings {
            let name = match &finding.package {
                Some(package) => format!("{} {package}", finding.id),
                None => format!("{} {}", finding.id, location(finding)),
            };
            let _ = write!(
                out,
                "    <testcase classname=\"{}\" name=\"{}\"",
                xml(&audit.id),
                xml(&name)
            );
            if report.fail_on.blocks(finding) {
                let _ = writeln!(
                    out,
                    ">\n      <failure type=\"{}\" message=\"{}\">{}</failure>\n    </testcase>",
                    severity_name(finding.severity),
                    xml(&finding.title),
                    xml(&format!(
                        "{}\n{}\nFingerprint: {}",
                        location(finding),
                        finding.remediation,
                        finding.fingerprint
                    ))
                );
            } else {
                let _ = writeln!(
                    out,
                    ">\n      <system-out>{}</system-out>\n    </testcase>",
                    xml(&format!(
                        "[{}; {}] {}",
                        severity_name(finding.severity),
                        disposition(report, finding),
                        finding.title
                    ))
                );
            }
        }
        for error in &audit.errors {
            let _ = writeln!(
                out,
                "    <testcase classname=\"{0}\" name=\"{0} execution\">\n      <error type=\"{1}\" message=\"{2}\"/>\n    </testcase>",
                xml(&audit.id),
                xml(&error.code),
                xml(&error.message)
            );
        }
        if findings.is_empty() && audit.errors.is_empty() {
            let skipped = if skipped == 1 { "<skipped/>" } else { "" };
            let _ = writeln!(
                out,
                "    <testcase classname=\"{0}\" name=\"{0} audit\">{skipped}</testcase>",
                xml(&audit.id)
            );
        }
        out.push_str("  </testsuite>\n");
    }
    out.push_str("</testsuites>\n");
    out
}

/// A report format and the file it is written to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub format: Format,
    pub path: PathBuf,
}

/// Parses `format:path`, as accepted by `--report`.
pub fn parse_destination(value: &str) -> Result<Destination, String> {
    let (format, path) = value
        .split_once(':')
        .ok_or("Reports use format:path, for example sarif:warden.sarif.")?;
    let format = Format::from_str(format, true).map_err(|_| {
        format!(
            "Unknown report format {format}. Use one of: {}.",
            Format::value_variants()
                .iter()
                .map(|f| f.name())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    if path.trim().is_empty() {
        return Err("Report path is empty.".into());
    }
    Ok(Destination {
        format,
        path: path.into(),
    })
}

/// A destination that passed validation, with its absolute path.
#[derive(Debug, Clone)]
pub struct Validated {
    pub format: Format,
    pub path: PathBuf,
}

/// Identity of an existing file, so hard links and symlinks cannot alias another destination.
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Validates every destination before scanning. Paths resolve against the application root.
///
/// Rejected: missing parent directories, directories, symlinked destinations, two destinations
/// that name the same file (through `..`, symlinked parents or hard links), and scanned inputs
/// such as `Cargo.lock`, `warden.toml` or the baseline.
pub fn validate_destinations(
    root: &Path,
    destinations: &[Destination],
    protected: &[PathBuf],
) -> Result<Vec<Validated>, String> {
    let mut validated: Vec<Validated> = Vec::new();
    let mut identities = Vec::new();
    let protected_paths: Vec<PathBuf> = protected
        .iter()
        .map(|p| {
            if p.is_absolute() {
                p.clone()
            } else {
                root.join(p)
            }
        })
        .collect();
    let protected_identities: Vec<_> = protected_paths
        .iter()
        .filter_map(|p| file_identity(p))
        .collect();
    for destination in destinations {
        let joined = if destination.path.is_absolute() {
            destination.path.clone()
        } else {
            root.join(&destination.path)
        };
        let name = joined
            .file_name()
            .ok_or("Report path must name a file.")?
            .to_owned();
        let parent = joined.parent().ok_or("Report path must name a file.")?;
        let parent = parent.canonicalize().map_err(|_| {
            format!(
                "Report directory for {} does not exist.",
                destination.path.display()
            )
        })?;
        let path = parent.join(&name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "Report path {} is a symlink; write reports to a regular file.",
                    destination.path.display()
                ));
            }
            Ok(meta) if meta.is_dir() => {
                return Err(format!(
                    "Report path {} is a directory.",
                    destination.path.display()
                ));
            }
            _ => {}
        }
        let identity = file_identity(&path);
        let canonical_protected = protected_paths.iter().any(|p| {
            p.parent()
                .and_then(|d| d.canonicalize().ok())
                .is_some_and(|d| d.join(p.file_name().unwrap_or_default()) == path)
        });
        if canonical_protected || identity.is_some_and(|id| protected_identities.contains(&id)) {
            return Err(format!(
                "Report path {} would overwrite a scanned input.",
                destination.path.display()
            ));
        }
        if validated.iter().any(|v| v.path == path)
            || identity.is_some_and(|id| identities.contains(&id))
        {
            return Err(format!(
                "Two reports would be written to {}.",
                destination.path.display()
            ));
        }
        if let Some(id) = identity {
            identities.push(id);
        }
        validated.push(Validated {
            format: destination.format,
            path,
        });
    }
    Ok(validated)
}

/// Writes all reports. Each file is written to a temporary sibling and renamed into place, so a
/// failure never leaves a partially written report.
pub fn write_all(report: &Report, destinations: &[Validated]) -> Result<(), String> {
    for destination in destinations {
        let body = render(report, destination.format);
        let temporary = destination.path.with_file_name(format!(
            ".{}.warden-tmp",
            destination
                .path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        ));
        std::fs::write(&temporary, body.as_bytes())
            .and_then(|()| std::fs::rename(&temporary, &destination.path))
            .map_err(|error| {
                let _ = std::fs::remove_file(&temporary);
                format!(
                    "Could not write report {}: {}.",
                    destination.path.display(),
                    error.kind()
                )
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditResult, FailOn};

    fn sample() -> Report {
        let mut report = Report::new(FailOn::High);
        let mut blocking = Finding::new(
            "RUSTSEC-2099-0001",
            "cargo",
            Severity::Critical,
            "Bad <crate> & \"quotes\"",
            "Cargo.lock",
            "Upgrade.",
        );
        blocking.package = Some("example".into());
        blocking.version = Some("1.0.0".into());
        let below = Finding::new(
            "source.rust.debug-call",
            "cargo",
            Severity::Low,
            "Debug output",
            "src/main.rs",
            "Remove it.",
        );
        report.add(AuditResult::complete("cargo", vec![blocking, below]));
        report.finish();
        report
    }

    #[test]
    fn below_threshold_findings_do_not_fail_junit_or_sarif() {
        let report = sample();
        let junit = render(&report, Format::Junit);
        assert_eq!(junit.matches("<failure").count(), 1);
        assert!(junit.contains("&lt;crate&gt; &amp; &quot;quotes&quot;"));
        let sarif: Value = serde_json::from_str(&render(&report, Format::Sarif)).unwrap();
        let levels: Vec<_> = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["level"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(levels, ["error", "warning"]);
        let github = render(&report, Format::Github);
        assert_eq!(github.matches("::error").count(), 1);
    }

    #[test]
    fn incomplete_scans_are_explicit_in_every_format() {
        let mut report = sample();
        report.add(AuditResult::failed("npm", "scanner_failed", "npm failed"));
        report.finish();
        assert!(render(&report, Format::Console).contains("INCOMPLETE"));
        assert!(render(&report, Format::Junit).contains("<error"));
        assert!(render(&report, Format::Github).contains("Warden scan incomplete"));
        assert!(render(&report, Format::Gitlab).contains("warden.incomplete"));
        assert!(render(&report, Format::GitlabDependency).contains("\"failure\""));
        let sarif: Value = serde_json::from_str(&render(&report, Format::Sarif)).unwrap();
        assert_eq!(
            sarif["runs"][0]["invocations"][0]["executionSuccessful"],
            false
        );
    }

    #[test]
    fn github_annotations_escape_workflow_command_syntax() {
        let mut report = Report::new(FailOn::Low);
        let finding = Finding::new(
            "x",
            "source",
            Severity::High,
            "a,b:c\n::error::injected",
            "src/a,b.rs",
            "fix",
        );
        report.add(AuditResult::complete("source", vec![finding]));
        report.finish();
        let output = render(&report, Format::Github);
        assert!(!output.contains("\n::error::injected"));
        assert!(output.contains("file=src/a%2Cb.rs"));
    }

    #[cfg(unix)]
    #[test]
    fn destination_aliases_and_inputs_are_rejected_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("reports")).unwrap();
        std::fs::write(root.join("Cargo.lock"), "lock").unwrap();
        let d = |s: &str| parse_destination(s).unwrap();
        let protected = [PathBuf::from("Cargo.lock")];
        assert!(
            validate_destinations(
                &root,
                &[d("json:a.json"), d("sarif:reports/../a.json")],
                &protected
            )
            .is_err()
        );
        assert!(validate_destinations(&root, &[d("json:Cargo.lock")], &protected).is_err());
        assert!(validate_destinations(&root, &[d("json:missing/a.json")], &protected).is_err());
        std::fs::write(root.join("one.json"), "").unwrap();
        std::fs::hard_link(root.join("one.json"), root.join("two.json")).unwrap();
        assert!(
            validate_destinations(
                &root,
                &[d("json:one.json"), d("junit:two.json")],
                &protected
            )
            .is_err()
        );
        std::os::unix::fs::symlink("Cargo.lock", root.join("link.json")).unwrap();
        assert!(validate_destinations(&root, &[d("json:link.json")], &protected).is_err());
        assert!(parse_destination("pdf:out.pdf").is_err());
        let ok = validate_destinations(
            &root,
            &[d("json:reports/a.json"), d("sarif:b.sarif")],
            &protected,
        )
        .unwrap();
        write_all(&sample(), &ok).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("Cargo.lock")).unwrap(),
            "lock"
        );
        assert!(root.join("reports/a.json").is_file());
    }
}
