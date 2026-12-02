use crate::{AuditContext, Scope};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, Clone, Deserialize)]
pub struct Graph {
    pub packages: Vec<Package>,
    pub workspace_members: Vec<String>,
    pub resolve: Option<Resolve>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub manifest_path: String,
    pub rust_version: Option<String>,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub dependencies: Vec<serde_json::Value>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Target {
    pub kind: Vec<String>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Resolve {
    pub nodes: Vec<Node>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Node {
    pub id: String,
    pub deps: Vec<Dep>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Dep {
    pub pkg: String,
    pub dep_kinds: Vec<Kind>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Kind {
    pub kind: Option<String>,
}
/// The error returned when `Cargo.lock` does not match the manifests.
pub const STALE_LOCK: &str = "Cargo.lock is out of date with Cargo.toml; run cargo update -w (or cargo generate-lockfile) and commit it.";

/// Resolves the dependency graph once per run with `cargo metadata --locked`.
///
/// `--locked` makes Cargo refuse to change `Cargo.lock`. Metadata may download registry indexes
/// but never builds packages or runs build scripts.
pub async fn load(c: &AuditContext) -> Result<&Graph, String> {
    c.graph
        .get_or_init(|| async { resolve(c).await })
        .await
        .as_ref()
        .map_err(Clone::clone)
}

async fn resolve(c: &AuditContext) -> Result<Graph, String> {
    let selection = &c.config.cargo;
    let mut args = vec![
        "metadata".to_owned(),
        "--format-version=1".to_owned(),
        "--locked".to_owned(),
    ];
    if selection.all_features {
        args.push("--all-features".into());
    }
    if selection.no_default_features {
        args.push("--no-default-features".into());
    }
    if !selection.features.is_empty() {
        args.push("--features".into());
        args.push(selection.features.join(","));
    }
    if let Some(target) = &selection.target {
        args.push("--filter-platform".into());
        args.push(target.clone());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = crate::process::run("cargo", &args, &c.root, c.timeout()).await?;
    if output.code != 0 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Cargo has used both wordings for a lockfile that no longer matches the manifests.
        let stale = stderr.contains("needs to be updated")
            || stderr.contains("cannot update the lock file");
        if stderr.contains("--locked") && stale {
            return Err(STALE_LOCK.into());
        }
        return Err("cargo metadata --locked failed; check Cargo.toml, registry access and the selected features or target.".into());
    }
    let graph: Graph = serde_json::from_slice(&output.stdout)
        .map_err(|_| "cargo metadata returned invalid graph JSON.")?;
    if graph.resolve.is_none() {
        return Err("cargo metadata did not include the dependency graph.".into());
    }
    graph.selected(c)?;
    Ok(graph)
}

impl Graph {
    /// Package IDs reachable from the selected workspace members.
    ///
    /// `production` scope follows normal and build edges only. Build dependencies and procedural
    /// macros stay included because they execute while a release is built. A package used by
    /// both dev and normal edges stays included.
    pub fn selected(&self, c: &AuditContext) -> Result<BTreeSet<String>, String> {
        let wanted = &c.config.cargo.packages;
        let is_member = |p: &Package| self.workspace_members.contains(&p.id);
        for name in wanted {
            if !self
                .packages
                .iter()
                .any(|p| &p.name == name && is_member(p))
            {
                return Err(format!("Selected workspace package {name} was not found."));
            }
        }
        let mut pending: Vec<String> = self
            .packages
            .iter()
            .filter(|p| is_member(p) && (wanted.is_empty() || wanted.contains(&p.name)))
            .map(|p| p.id.clone())
            .collect();
        if pending.is_empty() {
            return Err("The workspace has no packages to audit.".into());
        }
        let nodes: BTreeMap<&String, &Node> = self
            .resolve
            .as_ref()
            .ok_or("Missing resolved dependency graph.")?
            .nodes
            .iter()
            .map(|n| (&n.id, n))
            .collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let node = nodes.get(&id).ok_or("Incomplete dependency graph.")?;
            for dep in &node.deps {
                let follow = c.config.scope == Scope::All
                    || dep
                        .dep_kinds
                        .iter()
                        .any(|k| k.kind.as_deref() != Some("dev"));
                if follow {
                    pending.push(dep.pkg.clone());
                }
            }
        }
        Ok(seen)
    }

    /// Whether the package runs code at compile time (build script or procedural macro).
    pub fn executable(p: &Package) -> bool {
        p.targets.iter().any(|t| {
            t.kind
                .iter()
                .any(|k| k == "custom-build" || k == "proc-macro")
        })
    }
}
