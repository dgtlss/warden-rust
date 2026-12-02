use super::graph;
use crate::{AuditContext, AuditResult, Finding, Severity};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
fn finding(id: &str, title: &str, path: &str) -> Finding {
    Finding::new(
        id,
        "supply-chain",
        Severity::High,
        title,
        path,
        "Review dependency provenance and configuration, then regenerate and commit synchronized lockfiles.",
    )
}
pub async fn run(c: &AuditContext) -> AuditResult {
    let mut r = AuditResult::complete("supply-chain", vec![]);
    match effective_config(&c.root) {
        Ok(config) => check_config(&config, &mut r),
        Err(e) => r.error("cargo_configuration", e),
    }
    for (name, value) in std::env::vars() {
        if (name.starts_with("CARGO_REGISTRIES_")
            && name.ends_with("_INDEX")
            && value.starts_with("http://"))
            || (name == "CARGO_HTTP_SSL_VERIFY" && value.eq_ignore_ascii_case("false"))
        {
            r.findings.push(finding(
                "supply-chain.cargo.source.insecure",
                "Cargo environment disables secure registry transport",
                "Cargo environment",
            ));
        }
    }
    if c.root.join("package.json").is_file() {
        let lock = if c.root.join("npm-shrinkwrap.json").exists() {
            "npm-shrinkwrap.json"
        } else {
            "package-lock.json"
        };
        if !c.root.join(lock).is_file() {
            r.findings.push(finding(
                "supply-chain.javascript-lock.missing",
                "JavaScript dependency lockfile is missing",
                "package.json",
            ));
        } else {
            match (
                std::fs::read(c.root.join("package.json"))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()),
                std::fs::read(c.root.join(lock))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()),
            ) {
                (Some(manifest), Some(lockdata)) => {
                    let root = lockdata.pointer("/packages/");
                    if let Some(root) = root {
                        for field in ["dependencies", "devDependencies", "optionalDependencies"] {
                            let empty = serde_json::json!({});
                            if manifest.get(field).unwrap_or(&empty)
                                != root.get(field).unwrap_or(&empty)
                            {
                                r.findings.push(finding(
                                    "supply-chain.javascript-lock.stale",
                                    "JavaScript manifest and lockfile are not synchronized",
                                    lock,
                                ));
                                break;
                            }
                        }
                    } else {
                        r.error(
                            "unsupported_lock_schema",
                            "Lockfile must expose the root package (npm lockfile v2/v3).",
                        );
                    }
                }
                _ => r.error(
                    "invalid_manifest",
                    "Could not parse the JavaScript manifest or lockfile.",
                ),
            }
        }
    }
    let g = match graph::load(c).await {
        Ok(g) => g,
        Err(e) if e == graph::STALE_LOCK => {
            r.findings.push(finding(
                "supply-chain.cargo-lock.stale",
                "Cargo.lock is out of date with Cargo.toml",
                "Cargo.lock",
            ));
            // Without a matching lockfile the remaining checks cannot be trusted.
            r.error("metadata_failed", e);
            return r;
        }
        Err(e) => {
            r.error("metadata_failed", e);
            return r;
        }
    };
    let selected = match g.selected(c) {
        Ok(s) => s,
        Err(e) => {
            r.error("graph_failed", e);
            return r;
        }
    };
    let mut releases = BTreeMap::new();
    for p in &g.packages {
        if !selected.contains(&p.id) {
            continue;
        }
        let path = Path::new(&p.manifest_path)
            .strip_prefix(&c.root)
            .unwrap_or(Path::new(&p.manifest_path))
            .to_string_lossy()
            .to_string();
        if let Some(source) = &p.source {
            if source.starts_with("git+") && !c.config.supply_chain.allow_git {
                let mut f = finding(
                    "supply-chain.cargo.git.disallowed",
                    "Git dependency is disallowed by policy",
                    "Cargo.lock",
                );
                f.package = Some(p.name.clone());
                f.version = Some(p.version.clone());
                r.findings.push(f);
            }
            if source.contains("http://") {
                let mut f = finding(
                    "supply-chain.cargo.source.insecure",
                    "Dependency uses insecure HTTP transport",
                    "Cargo.lock",
                );
                f.package = Some(p.name.clone());
                r.findings.push(f);
            }
        } else if !g.workspace_members.contains(&p.id) && !c.config.supply_chain.allow_path {
            let mut f = finding(
                "supply-chain.cargo.path.disallowed",
                "External path dependency is disallowed by policy",
                "Cargo.toml",
            );
            f.package = Some(p.name.clone());
            f.version = Some(p.version.clone());
            r.findings.push(f);
        }
        for dependency in &p.dependencies {
            if dependency
                .get("source")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.starts_with("git+") && !s.contains("rev="))
            {
                let mut f = finding(
                    "supply-chain.cargo.git.unpinned",
                    "Git dependency declaration is not pinned to a revision",
                    &path,
                );
                f.severity = Severity::Low;
                f.advisory = true;
                f.package = dependency
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                r.findings.push(f);
            }
        }
        if g.workspace_members.contains(&p.id) {
            continue;
        }
        let executable = graph::Graph::executable(p);
        if executable {
            let mut f = finding(
                "supply-chain.cargo.executable",
                "Dependency executes code during compilation",
                "Cargo.lock",
            );
            f.severity = Severity::Info;
            f.advisory = true;
            f.package = Some(p.name.clone());
            f.version = Some(p.version.clone());
            f.package_source = p.source.clone();
            f.description = "This crate has a build script or procedural macro. This is exposure to review, not evidence of malicious code.".into();
            f.remediation = "Review new or changed build-time crates before upgrading; prefer established, maintained crates.".into();
            r.findings.push(f);
        }
        if c.config.supply_chain.check_release_age {
            let crates_io = p.source.as_deref().is_some_and(|s| {
                s == "registry+https://github.com/rust-lang/crates.io-index"
                    || s == "sparse+https://index.crates.io/"
            });
            if !crates_io {
                let mut f = finding(
                    "supply-chain.cargo.release-time-missing",
                    "Release age cannot be assessed for this source",
                    "Cargo.lock",
                );
                f.severity = Severity::Info;
                f.advisory = true;
                f.package = Some(p.name.clone());
                f.version = Some(p.version.clone());
                r.findings.push(f);
                continue;
            }
            let key = (p.name.clone(), p.version.clone());
            let date = if let Some(date) = releases.get(&key) {
                *date
            } else {
                match release_date(&p.name, &p.version, c.timeout()).await {
                    Ok(date) => {
                        releases.insert(key, date);
                        date
                    }
                    Err(e) => {
                        r.error("release_metadata_failed", e);
                        continue;
                    }
                }
            };
            if time::OffsetDateTime::now_utc() - date
                < time::Duration::days(
                    c.config.supply_chain.minimum_release_age_days.min(36500) as i64
                )
            {
                let mut f = finding(
                    if executable {
                        "supply-chain.cargo.recent-executable-package"
                    } else {
                        "supply-chain.cargo.recent-package"
                    },
                    "Dependency is inside the release review window",
                    "Cargo.lock",
                );
                f.advisory = !executable;
                f.severity = if executable {
                    Severity::Critical
                } else {
                    Severity::Low
                };
                f.package = Some(p.name.clone());
                f.version = Some(p.version.clone());
                f.package_source = p.source.clone();
                f.metadata.insert(
                    "released_at".into(),
                    date.format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default()
                        .into(),
                );
                r.findings.push(f);
            }
        }
    }
    r
}
fn merge(base: &mut toml::Value, value: toml::Value) {
    match (base, value) {
        (toml::Value::Table(a), toml::Value::Table(b)) => {
            for (k, v) in b {
                if let Some(old) = a.get_mut(&k) {
                    merge(old, v);
                } else {
                    a.insert(k, v);
                }
            }
        }
        (base, value) => *base = value,
    }
}
fn effective_config(root: &Path) -> Result<toml::Value, String> {
    let mut paths = vec![];
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    if let Some(home) = cargo_home {
        paths.push(home);
    }
    let mut ancestors: Vec<_> = root.ancestors().map(|p| p.join(".cargo")).collect();
    ancestors.reverse();
    paths.extend(ancestors);
    let mut config = toml::Value::Table(Default::default());
    for directory in paths {
        let old = directory.join("config");
        let path = if old.exists() {
            old
        } else {
            directory.join("config.toml")
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let v: toml::Value = text
                    .parse()
                    .map_err(|_| "Could not parse Cargo configuration; values omitted.")?;
                if v.get("include").is_some() {
                    return Err(
                        "Cargo configuration includes are not supported; review them explicitly."
                            .into(),
                    );
                }
                merge(&mut config, v);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => {}
            Err(_) => return Err("Could not read Cargo configuration.".into()),
        }
    }
    if let Ok(value) = std::env::var("CARGO_HTTP_SSL_VERIFY")
        && let Ok(v) = value.parse::<bool>()
    {
        if config.get("http").is_none() {
            config["http"] = toml::Value::Table(Default::default());
        }
        config["http"]["ssl-verify"] = toml::Value::Boolean(v);
    }
    Ok(config)
}
fn check_config(config: &toml::Value, r: &mut AuditResult) {
    if config
        .get("http")
        .and_then(|v| v.get("ssl-verify"))
        .and_then(|v| v.as_bool())
        == Some(false)
    {
        r.findings.push(finding(
            "supply-chain.cargo.source.insecure",
            "Cargo TLS verification is disabled",
            "Cargo configuration",
        ));
    }
    for group in ["source", "registries"] {
        if let Some(entries) = config.get(group).and_then(|v| v.as_table()) {
            for value in entries.values() {
                for field in ["registry", "index", "git"] {
                    if value
                        .get(field)
                        .and_then(|v| v.as_str())
                        .is_some_and(|v| v.starts_with("http://"))
                    {
                        r.findings.push(finding(
                            "supply-chain.cargo.source.insecure",
                            "Cargo source configuration uses insecure HTTP",
                            "Cargo configuration",
                        ));
                    }
                }
            }
        }
    }
}
#[cfg(feature = "notifications")]
async fn release_date(
    name: &str,
    version: &str,
    timeout: std::time::Duration,
) -> Result<time::OffsetDateTime, String> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("warden-rust/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "Could not initialize registry client.")?;
    let response = client
        .get(format!("https://crates.io/api/v1/crates/{name}/{version}"))
        .send()
        .await
        .map_err(|_| "Could not retrieve release timestamp from crates.io.")?;
    if !response.status().is_success() {
        return Err("crates.io release timestamp request failed.".into());
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|_| "Invalid crates.io release metadata.")?;
    let date = value
        .pointer("/version/created_at")
        .and_then(|v| v.as_str())
        .ok_or("Missing release timestamp.")?;
    time::OffsetDateTime::parse(date, &time::format_description::well_known::Rfc3339)
        .map_err(|_| "Invalid release timestamp.".into())
}
#[cfg(not(feature = "notifications"))]
async fn release_date(
    _: &str,
    _: &str,
    _: std::time::Duration,
) -> Result<time::OffsetDateTime, String> {
    Err("Online release-age checks require the notifications (HTTP client) Cargo feature.".into())
}
