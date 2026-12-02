//! End-to-end checks of the v1 policy, reporting and source features.
#![cfg(unix)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};
use warden_rust::Report;

const VULNERABLE: &str = include_str!("fixtures/cargo-vulnerable.json");
const SCANNERS_ONLY: &str = "--skip=supply-chain,platform,source,storage,laravel-config";

/// One npm package affected by two independent advisories.
const TWO_ADVISORIES: &str = r#"{
  "auditReportVersion": 2,
  "vulnerabilities": {
    "lodash": {
      "name": "lodash", "severity": "high", "range": "<4.17.21", "nodes": ["node_modules/lodash"],
      "via": [
        {"source": 1, "title": "Prototype pollution", "severity": "high", "range": "<4.17.21",
         "url": "https://github.com/advisories/GHSA-aaaa-aaaa-aaaa"},
        {"source": 2, "title": "Command injection", "severity": "high", "range": "<4.17.21",
         "url": "https://github.com/advisories/GHSA-bbbb-bbbb-bbbb"}
      ]
    }
  },
  "metadata": {"vulnerabilities": {"total": 1}}
}"#;

fn script(root: &Path, name: &str, json: &str, code: u8) {
    let path = root.join(name);
    // `: >> ran-<name>` records that the scanner ran, using only shell built-ins.
    let body = format!(
        "#!/bin/sh\n: >> ran-{name}\nprintf '%s' '{}'\nexit {code}\n",
        json.replace('\'', "'\\''")
    );
    fs::write(&path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn warden(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_warden-rust"))
        .args(args)
        .current_dir(root)
        .env("PATH", root)
        .output()
        .unwrap()
}

fn audit(root: &Path, args: &[&str]) -> (Output, Report) {
    let mut all = vec!["audit", "--format=json", SCANNERS_ONLY];
    all.extend(args);
    let output = warden(root, &all);
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    (output, report)
}

fn project() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("Cargo.lock"), "fixture").unwrap();
    directory
}

#[test]
fn accepting_one_advisory_does_not_hide_another_in_the_same_package() {
    let directory = project();
    let root = directory.path();
    fs::write(root.join("package-lock.json"), "{}").unwrap();
    script(
        root,
        "cargo-audit",
        include_str!("fixtures/cargo-clean.json"),
        0,
    );
    script(root, "npm", TWO_ADVISORIES, 1);
    let (_, report) = audit(root, &[]);
    assert_eq!(report.findings.len(), 2);
    assert_ne!(
        report.findings[0].fingerprint,
        report.findings[1].fingerprint
    );

    fs::write(
        root.join("warden.toml"),
        "[[ignore_findings]]\nid = \"GHSA-aaaa-aaaa-aaaa\"\nreason = \"Not reachable\"\nexpires_at = \"2099-12-31\"\n",
    )
    .unwrap();
    let (output, report) = audit(root, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "GHSA-bbbb-bbbb-bbbb");
    assert_eq!(report.ignored_findings.len(), 1);
    assert_eq!(
        report.ignored_findings[0].metadata["suppression_reason"],
        "Not reachable"
    );
}

#[test]
fn invalid_or_expired_policy_fails_before_any_scanner_runs() {
    for policy in [
        // Expired.
        "[[ignore_findings]]\nid = \"RUSTSEC-2020-0071\"\nreason = \"r\"\nexpires_at = \"2020-01-01\"\n",
        // Not a real date.
        "[[ignore_findings]]\nid = \"RUSTSEC-2020-0071\"\nreason = \"r\"\nexpires_at = \"2099-02-30\"\n",
        // No review reason.
        "[[ignore_findings]]\nid = \"RUSTSEC-2020-0071\"\nreason = \"\"\nexpires_at = \"2099-01-01\"\n",
        // Malformed fingerprint is not a rule-wide suppression.
        "[[ignore_findings]]\nid = \"RUSTSEC-2020-0071\"\nreason = \"r\"\nexpires_at = \"2099-01-01\"\nfingerprint = \"\"\n",
        // Unknown key, unknown rule, unknown audit.
        "fail_onn = \"low\"\n",
        "[rule_overrides]\n\"no.such.rule\" = \"off\"\n",
        "only = [\"nope\"]\n",
    ] {
        let directory = project();
        let root = directory.path();
        script(root, "cargo-audit", VULNERABLE, 1);
        fs::write(root.join("warden.toml"), policy).unwrap();
        let (output, report) = audit(root, &["--fail-on=never"]);
        assert_eq!(output.status.code(), Some(2), "{policy}");
        assert!(report.findings.is_empty());
        assert!(!root.join("ran-cargo-audit").exists(), "{policy}");
    }
}

#[test]
fn baselines_accept_reviewed_findings_and_refuse_incomplete_scans() {
    let directory = project();
    let root = directory.path();
    script(root, "cargo-audit", VULNERABLE, 1);
    let output = warden(
        root,
        &[
            "baseline",
            SCANNERS_ONLY,
            "--reason",
            "Reviewed in SEC-1",
            "--expires",
            "2099-01-01",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let baseline = fs::read_to_string(root.join("warden-baseline.json")).unwrap();
    assert!(baseline.contains("Reviewed in SEC-1"));

    let (output, report) = audit(root, &[]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(report.ignored_findings.len(), 1);

    // An incomplete scan must not replace the reviewed baseline.
    fs::write(root.join("package-lock.json"), "{}").unwrap();
    script(root, "npm", r#"{"error":{}}"#, 1);
    let output = warden(
        root,
        &[
            "baseline",
            SCANNERS_ONLY,
            "--reason",
            "x",
            "--expires",
            "2099-01-01",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(root.join("warden-baseline.json")).unwrap(),
        baseline
    );

    // Errors cannot be suppressed into a pass.
    let (output, _) = audit(root, &["--fail-on=never"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn several_reports_come_from_one_scan_and_bad_destinations_stop_early() {
    let directory = project();
    let root = directory.path();
    script(root, "cargo-audit", VULNERABLE, 1);
    let (output, _) = audit(
        root,
        &[
            "--report=junit:warden.xml",
            "--report=sarif:warden.sarif",
            "--report=github:annotations.txt",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        fs::read_to_string(root.join("warden.xml"))
            .unwrap()
            .contains("<failure")
    );
    assert!(
        fs::read_to_string(root.join("warden.sarif"))
            .unwrap()
            .contains("\"2.1.0\"")
    );
    assert!(
        fs::read_to_string(root.join("annotations.txt"))
            .unwrap()
            .contains("::error")
    );

    fs::remove_file(root.join("ran-cargo-audit")).unwrap();
    let (output, _) = audit(root, &["--report=json:Cargo.lock"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(root.join("Cargo.lock")).unwrap(),
        "fixture"
    );
    assert!(!root.join("ran-cargo-audit").exists());
}

#[test]
fn source_analysis_finds_flows_and_secrets_without_leaking_them() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("config")).unwrap();
    // Built at runtime so this repository never contains a credential-shaped string.
    let token = format!("ghp_{}", "Z9".repeat(18));
    fs::write(
        root.join("config/services.toml"),
        format!("github = \"{token}\"\n"),
    )
    .unwrap();
    // Secret environment files are never read.
    fs::write(root.join(".env"), format!("GITHUB_TOKEN={token}\n")).unwrap();
    fs::write(
        root.join("src/main.rs"),
        r#"
use std::process::Command;
use laravel::http::Request;

async fn vulnerable(request: Request) {
    let input = request.input("cmd");
    Command::new("sh").arg("-c").arg(input).output();
}

async fn safe_program(request: Request) {
    // Arguments are not interpreted by a shell.
    let name = request.input("name");
    Command::new("git").arg("log").arg(name).output();
}

async fn safe_query(request: Request) {
    // Laravel Rust's db::raw! binds interpolated values.
    let id = request.input("id");
    db::raw!("select * from users where id = {id}");
}
"#,
    )
    .unwrap();
    let output = warden(root, &["audit", "--format=json", "--only=source"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: Report = serde_json::from_slice(&output.stdout).unwrap();
    let ids: Vec<_> = report.findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(
        ids.iter()
            .filter(|id| **id == "source.rust.command-tainted-input")
            .count(),
        1,
        "{ids:?}"
    );
    assert!(!ids.contains(&"source.rust.sql-tainted-input"));
    let secrets: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.id == "source.secrets.provider-credential")
        .collect();
    assert_eq!(secrets.len(), 1, "{ids:?}");
    assert_eq!(secrets[0].path, "config/services.toml");
    assert!(!stdout.contains(&token));
    assert_eq!(output.status.code(), Some(1));
    let coverage = report.audits[0].coverage.as_ref().unwrap();
    assert!(coverage.scanned >= 2);
}

#[test]
fn init_writes_config_and_preserves_user_files() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let output = warden(root, &["init", "--ci", "gitlab"]);
    assert!(output.status.success(), "{output:?}");
    assert!(root.join("warden.toml").is_file());
    assert!(root.join(".gitlab/warden.gitlab-ci.yml").is_file());
    fs::write(root.join(".gitlab/warden.gitlab-ci.yml"), "mine").unwrap();
    assert_eq!(
        warden(root, &["init", "--ci", "gitlab", "--force"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        fs::read_to_string(root.join(".gitlab/warden.gitlab-ci.yml")).unwrap(),
        "mine"
    );
}
