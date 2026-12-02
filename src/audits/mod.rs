pub mod graph;
pub mod source;
pub mod supply_chain;
use crate::{AuditContext, AuditResult, Finding, Profile, Scope, Severity};
use std::path::Path;
fn scan_result(id: &str, result: Result<Vec<Finding>, String>) -> AuditResult {
    match result {
        Ok(f) => AuditResult::complete(id, f),
        Err(e) => AuditResult::failed(id, "scanner_failed", e),
    }
}
pub async fn cargo(c: &AuditContext) -> AuditResult {
    if !c.root.join("Cargo.lock").is_file() {
        return AuditResult::failed(
            "cargo",
            "lockfile_missing",
            "Cargo.lock is missing. Generate and commit it at the workspace root.",
        );
    }
    let result = async {
        let o = crate::process::run(
            "cargo-audit",
            &[
                "audit",
                "--json",
                "--file",
                "Cargo.lock",
                "--deny",
                "warnings",
            ],
            &c.root,
            c.timeout(),
        )
        .await?;
        let mut f = crate::scanners::cargo::parse(&o.stdout, o.code)?;
        if c.config.scope == Scope::Production || !c.config.cargo.packages.is_empty() {
            let g = graph::load(c).await?;
            let selected = g.selected(c)?;
            f.retain(|f| {
                g.packages.iter().any(|p| {
                    selected.contains(&p.id)
                        && f.package.as_ref() == Some(&p.name)
                        && f.version.as_ref() == Some(&p.version)
                        && f.package_source
                            .as_ref()
                            .is_none_or(|s| p.source.as_ref() == Some(s))
                })
            });
        }
        Ok(f)
    }
    .await;
    scan_result("cargo", result)
}
pub async fn npm(c: &AuditContext) -> AuditResult {
    let has = |name: &str| std::fs::symlink_metadata(c.root.join(name)).is_ok();
    let unsupported: Vec<_> = ["pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"]
        .into_iter()
        .filter(|n| has(n))
        .collect();
    if !unsupported.is_empty() {
        return AuditResult::failed(
            "npm",
            "unsupported_lockfile",
            "Unsupported JavaScript lockfile; run its native audit separately and explicitly skip npm.",
        );
    }
    let lock = if has("npm-shrinkwrap.json") {
        Some("npm-shrinkwrap.json")
    } else if has("package-lock.json") {
        Some("package-lock.json")
    } else {
        None
    };
    let Some(lock) = lock else {
        let mut r = AuditResult::complete("npm", vec![]);
        r.status = "skipped".into();
        return r;
    };
    let mut args = vec![
        "audit",
        "--json",
        "--package-lock-only",
        "--ignore-scripts",
        "--audit-level=low",
        "--include=optional",
        "--include=peer",
    ];
    if c.config.scope == Scope::Production {
        args.push("--omit=dev");
    } else {
        args.push("--include=dev");
    }
    let r = match crate::process::run("npm", &args, &c.root, c.timeout()).await {
        Ok(o) => crate::scanners::npm::parse(&o.stdout, o.code, lock),
        Err(e) => Err(e),
    };
    scan_result("npm", r)
}
pub async fn environment(c: &AuditContext) -> AuditResult {
    let mut result = AuditResult::complete("laravel-config", vec![]);
    let env = c.root.join(&c.config.environment_file);
    let repo = match crate::process::run(
        "git",
        &["rev-parse", "--show-toplevel"],
        &c.root,
        c.timeout(),
    )
    .await
    {
        Ok(o) if o.code == 0 => String::from_utf8(o.stdout)
            .ok()
            .map(|s| std::path::PathBuf::from(s.trim())),
        _ => None,
    };
    if let Some(repo) = repo {
        let path = if env.is_absolute() {
            env
        } else {
            c.root.join(env)
        };
        if let Ok(relative) = path.strip_prefix(&repo)
            && let Some(relative) = relative.to_str()
        {
            match crate::process::run(
                "git",
                &[
                    "--literal-pathspecs",
                    "ls-files",
                    "--error-unmatch",
                    "--",
                    relative,
                ],
                &repo,
                c.timeout(),
            )
            .await
            {
                Ok(o) if o.code == 0 => result.findings.push(Finding::new(
                    "laravel.env.tracked",
                    "laravel-config",
                    Severity::Critical,
                    "Environment file is tracked by Git",
                    relative,
                    "Remove the file from Git history and rotate exposed secrets.",
                )),
                Ok(o) if o.code == 1 => {}
                _ => result.error(
                    "git_failed",
                    "Could not establish whether the environment file is tracked.",
                ),
            }
        }
    }
    result
}
pub fn storage(c: &AuditContext) -> AuditResult {
    let mut r = AuditResult::complete("storage", vec![]);
    if c.config.profile != Profile::Production {
        r.status = "skipped".into();
        return r;
    }
    let paths = std::iter::once((c.root.join(&c.config.environment_file), true)).chain(
        c.runtime_paths.iter().map(|p| {
            (
                if p.is_absolute() {
                    p.clone()
                } else {
                    c.root.join(p)
                },
                false,
            )
        }),
    );
    for (path, env) in paths {
        match std::fs::metadata(&path) {
            Ok(m) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = m.permissions().mode();
                    let bad = if env {
                        mode & 0o006 != 0
                    } else {
                        mode & 0o002 != 0
                    };
                    if bad {
                        let id = if env {
                            "deployment.env.permissions"
                        } else {
                            "deployment.path.world-writable"
                        };
                        let mut f = Finding::new(
                            id,
                            "storage",
                            Severity::Medium,
                            "Deployment permissions are too broad",
                            &relative(c, &path),
                            "Restrict access to the deployment user and service group.",
                        );
                        f.advisory = true;
                        r.findings.push(f);
                    }
                }
                if !env && m.permissions().readonly() {
                    let mut f = Finding::new(
                        "deployment.storage.not-writable",
                        "storage",
                        Severity::Low,
                        "Runtime directory has no write permission",
                        &relative(c, &path),
                        "Grant the service user write access without making the path world-writable.",
                    );
                    f.advisory = true;
                    r.findings.push(f);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !env {
                    let mut f = Finding::new(
                        "deployment.storage.not-writable",
                        "storage",
                        Severity::Low,
                        "Runtime directory is missing",
                        &relative(c, &path),
                        "Create the configured runtime directory before deployment.",
                    );
                    f.advisory = true;
                    r.findings.push(f);
                }
            }
            Err(_) => r.error(
                "metadata_failed",
                "Could not inspect deployment path metadata.",
            ),
        }
    }
    r
}
fn relative(c: &AuditContext, p: &Path) -> String {
    p.strip_prefix(&c.root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}
pub async fn platform(c: &AuditContext) -> AuditResult {
    let mut r = AuditResult::complete("platform", vec![]);
    let output = match crate::process::run("rustc", &["--version"], &c.root, c.timeout()).await {
        Ok(o) if o.code == 0 => o,
        _ => {
            return AuditResult::failed(
                "platform",
                "toolchain_unavailable",
                "Could not read the active Rust compiler version.",
            );
        }
    };
    let version = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .nth(1)
        .and_then(|s| semver::Version::parse(s).ok());
    let Some(active) = version else {
        return AuditResult::failed(
            "platform",
            "invalid_version",
            "Unsupported rustc version output.",
        );
    };
    let g = match graph::load(c).await {
        Ok(g) => g,
        Err(e) => return AuditResult::failed("platform", "metadata_failed", e),
    };
    let selected = match g.selected(c) {
        Ok(v) => v,
        Err(e) => return AuditResult::failed("platform", "graph_failed", e),
    };
    let parse_min = |value: &str| {
        semver::Version::parse(&if value.matches('.').count() == 1 {
            format!("{value}.0")
        } else {
            value.to_string()
        })
    };
    for p in &g.packages {
        if !selected.contains(&p.id) {
            continue;
        }
        if let Some(min) = &p.rust_version {
            match parse_min(min) {
                Ok(min) if active < min => {
                    let mut f = Finding::new(
                        "platform.rust.below-minimum",
                        "platform",
                        Severity::High,
                        "Compiler is below a dependency's minimum Rust version",
                        "Cargo.toml",
                        "Use a compiler satisfying the selected dependency graph's MSRV.",
                    );
                    f.package = Some(p.name.clone());
                    f.version = Some(p.version.clone());
                    r.findings.push(f);
                }
                Ok(_) => {}
                Err(_) => r.error(
                    "invalid_msrv",
                    "A dependency has an invalid minimum Rust version.",
                ),
            }
        }
        if p.name == "laravel-rust"
            && let Some(min) = &c.config.platform.minimum_laravel
        {
            match (parse_min(min), semver::Version::parse(&p.version)) {
                (Ok(min), Ok(v)) if v < min => r.findings.push(Finding::new(
                    "platform.laravel.below-minimum",
                    "platform",
                    Severity::High,
                    "Laravel Rust is below the configured minimum",
                    "Cargo.lock",
                    "Upgrade Laravel Rust to the configured supported version.",
                )),
                (Ok(_), Ok(_)) => {}
                _ => r.error(
                    "invalid_version",
                    "Invalid configured Laravel version policy.",
                ),
            }
        }
    }
    if let Some(min) = &c.config.platform.minimum_rust {
        match parse_min(min) {
            Ok(min) if active < min => r.findings.push(Finding::new(
                "platform.rust.below-minimum",
                "platform",
                Severity::High,
                "Compiler is below the configured minimum",
                "rust-toolchain.toml",
                "Upgrade to the configured minimum Rust version.",
            )),
            Ok(_) => {}
            Err(_) => r.error("invalid_policy", "Invalid minimum Rust version policy."),
        }
    }
    let pin = c.root.join("rust-toolchain.toml");
    if !pin.is_file() {
        let mut f = Finding::new(
            "platform.rust.unpinned",
            "platform",
            Severity::Low,
            "No rust-toolchain.toml pin is present",
            "rust-toolchain.toml",
            "Pin the build toolchain and validate the deployed compiler policy.",
        );
        f.advisory = true;
        r.findings.push(f);
    } else {
        match std::fs::read_to_string(pin)
            .ok()
            .and_then(|s| s.parse::<toml::Value>().ok())
        {
            Some(v) => {
                let channel = v
                    .get("toolchain")
                    .and_then(|t| t.get("channel"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if semver::Version::parse(channel).is_err() {
                    let mut f = Finding::new(
                        "platform.rust.unpinned",
                        "platform",
                        Severity::Low,
                        "Toolchain channel is not an exact stable version",
                        "rust-toolchain.toml",
                        "Pin an exact reviewed compiler release for reproducible builds.",
                    );
                    f.advisory = true;
                    r.findings.push(f);
                }
            }
            None => r.error("invalid_toolchain", "Could not parse rust-toolchain.toml."),
        }
    }
    r
}
