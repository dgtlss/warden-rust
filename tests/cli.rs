#![cfg(unix)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Command, Output},
};
use warden_rust::Report;

const CLEAN: &str = include_str!("fixtures/cargo-clean.json");
const VULNERABLE: &str = include_str!("fixtures/cargo-vulnerable.json");
const NPM: &str = include_str!("fixtures/npm-vulnerable.json");

fn executable(root: &std::path::Path, name: &str, body: &str) {
    let path = root.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn scanner(root: &std::path::Path, name: &str, json: &str, code: u8) {
    executable(
        root,
        name,
        &format!("printf '%s' '{}'\nexit {code}", json.replace('\'', "'\\''")),
    );
}

/// The scanner tests exercise cargo-audit and npm only; the other audits need real toolchains.
const SCANNERS_ONLY: &str = "--skip=supply-chain,platform,source,storage,laravel-config";

fn run(root: &std::path::Path, args: &[&str]) -> (Output, Report) {
    let output = Command::new(env!("CARGO_BIN_EXE_warden-rust"))
        .args(["audit", "--format=json", SCANNERS_ONLY])
        .args(args)
        .current_dir(root)
        .env("PATH", root)
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    (output, report)
}

#[test]
fn clean_scans_pass_and_unknown_severity_blocks_even_at_critical() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("Cargo.lock"), "fixture").unwrap();
    scanner(root, "cargo-audit", CLEAN, 0);
    let (output, report) = run(root, &[]);
    assert!(output.status.success());
    assert_eq!(report.completed, ["cargo"]);
    scanner(root, "cargo-audit", VULNERABLE, 1);
    let (output, report) = run(root, &["--fail-on=critical"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report.findings.len(), 1);
    let (output, report) = run(root, &["--fail-on=never"]);
    assert!(output.status.success());
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn incomplete_npm_audit_retains_cargo_findings_and_overrides_never() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("Cargo.lock"), "fixture").unwrap();
    fs::write(root.join("package-lock.json"), "{}").unwrap();
    scanner(root, "cargo-audit", VULNERABLE, 1);
    scanner(root, "npm", r#"{"error":{"summary":"SECRET_TOKEN"}}"#, 1);
    let (output, report) = run(root, &["--fail-on=never"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.errors.len(), 1);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SECRET_TOKEN"));
}

#[test]
fn npm_findings_use_shrinkwrap_and_severity_threshold() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("Cargo.lock"), "fixture").unwrap();
    fs::write(root.join("package-lock.json"), "{}").unwrap();
    fs::write(root.join("npm-shrinkwrap.json"), "{}").unwrap();
    scanner(root, "cargo-audit", CLEAN, 0);
    scanner(root, "npm", NPM, 1);
    let (output, report) = run(root, &["--fail-on=critical"]);
    assert!(output.status.success());
    assert_eq!(report.findings[0].path, "npm-shrinkwrap.json");
    assert_eq!(run(root, &["--fail-on=high"]).0.status.code(), Some(1));
}

#[test]
fn missing_tool_malformed_output_and_unsupported_locks_are_incomplete() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    assert_eq!(run(root, &[]).0.status.code(), Some(2));
    fs::write(root.join("Cargo.lock"), "fixture").unwrap();
    assert_eq!(run(root, &[]).0.status.code(), Some(2));
    scanner(root, "cargo-audit", "{}", 0);
    assert_eq!(run(root, &[]).0.status.code(), Some(2));
    scanner(root, "cargo-audit", CLEAN, 0);
    fs::write(root.join("pnpm-lock.yaml"), "fixture").unwrap();
    assert_eq!(run(root, &[]).0.status.code(), Some(2));
    assert!(run(root, &["--no-npm"]).0.status.success());
}

#[test]
fn scanner_timeout_is_an_incomplete_report() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("Cargo.lock"), "fixture").unwrap();
    executable(root, "cargo-audit", "exec /bin/sleep 10");
    let before = std::time::Instant::now();
    let (output, report) = run(root, &["--timeout=1"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(report.errors[0].message.contains("timeout"));
    assert!(before.elapsed().as_secs() < 5);
}

#[test]
fn a_broken_npm_lockfile_symlink_is_not_silently_skipped() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("Cargo.lock"), "fixture").unwrap();
    scanner(root, "cargo-audit", CLEAN, 0);
    std::os::unix::fs::symlink("missing.json", root.join("package-lock.json")).unwrap();
    scanner(root, "npm", r#"{"error": {"code":"ENOLOCK"}}"#, 1);
    let (output, report) = run(root, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(report.errors[0].source, "npm");
}
