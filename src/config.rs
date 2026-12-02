use crate::{Disposition, FailOn, Profile, Scope};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub profile: Profile,
    pub scope: Scope,
    pub fail_on: FailOn,
    pub timeout: u64,
    pub only: Vec<String>,
    pub skip: Vec<String>,
    pub baseline: PathBuf,
    pub ignore_findings: Vec<Suppression>,
    pub rule_overrides: BTreeMap<String, Disposition>,
    pub cargo: CargoConfig,
    pub source: SourceConfig,
    pub supply_chain: SupplyConfig,
    pub platform: PlatformConfig,
    pub notifications: NotificationConfig,
    pub environment_file: PathBuf,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            profile: Profile::Ci,
            scope: Scope::All,
            fail_on: FailOn::Low,
            timeout: 120,
            only: vec![],
            skip: vec![],
            baseline: "warden-baseline.json".into(),
            ignore_findings: vec![],
            rule_overrides: BTreeMap::new(),
            cargo: CargoConfig::default(),
            source: SourceConfig::default(),
            supply_chain: SupplyConfig::default(),
            platform: PlatformConfig::default(),
            notifications: NotificationConfig::default(),
            environment_file: ".env".into(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    pub id: String,
    pub reason: String,
    pub expires_at: String,
    #[serde(default, deserialize_with = "fingerprint")]
    pub fingerprint: Option<String>,
}
fn fingerprint<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourceConfig {
    pub paths: Vec<PathBuf>,
    pub exclude: Vec<PathBuf>,
    pub max_file_size_kb: usize,
}
impl Default for SourceConfig {
    fn default() -> Self {
        Self {
            paths: vec!["src".into(), "resources/views".into(), ".github".into()],
            exclude: vec![
                "target".into(),
                "node_modules".into(),
                ".git".into(),
                "vendor".into(),
            ],
            max_file_size_kb: 1024,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SupplyConfig {
    pub minimum_release_age_days: u64,
    pub check_release_age: bool,
    pub allow_git: bool,
    pub allow_path: bool,
    pub registry_cache: PathBuf,
}
impl Default for SupplyConfig {
    fn default() -> Self {
        Self {
            minimum_release_age_days: 3,
            check_release_age: false,
            allow_git: true,
            allow_path: true,
            registry_cache: ".warden/registry".into(),
        }
    }
}
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PlatformConfig {
    pub minimum_rust: Option<String>,
    pub minimum_laravel: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationConfig {
    pub only_on_findings: bool,
    pub on_errors: Option<bool>,
    pub slack_webhook_env: Option<String>,
    pub discord_webhook_env: Option<String>,
    pub teams_webhook_env: Option<String>,
    pub email_recipients: Vec<String>,
    pub email_from: Option<String>,
}
impl Config {
    pub fn load(root: &Path, file: Option<&Path>) -> Result<Self, String> {
        let path = file
            .map(|p| {
                if p.is_absolute() {
                    p.into()
                } else {
                    root.join(p)
                }
            })
            .unwrap_or_else(|| root.join("warden.toml"));
        match std::fs::read_to_string(&path){
            Ok(text)=>toml::from_str(&text).map_err(|_|"Invalid warden.toml: check keys, types and syntax; values are omitted to protect secrets.".into()),
            Err(e) if file.is_none()&&e.kind()==std::io::ErrorKind::NotFound&&!path.is_symlink()=>Ok(Self::default()),
            Err(_)=>Err("Could not read Warden configuration.".into()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CargoConfig {
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub target: Option<String>,
    pub packages: Vec<String>,
}
