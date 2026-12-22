//! Configuration: optional `config.toml` (next to the binary or via `--config`),
//! overridden by CLI flags. Without either, everything is auto-detected.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cli::Cli;
use crate::error::{AdqError, Result};

pub const CONFIG_FILE_NAME: &str = "config.toml";
const DEFAULT_PAGE_SIZE: u32 = 500;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Thresholds used by the checks. Stored in the report so results stay reproducible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    /// Days without logon after which an enabled account counts as inactive.
    pub inactive_days: u32,
    /// lastLogonTimestamp replicates lazily (up to ~14 days, msDS-LogonTimeSyncInterval).
    /// Added on top of `inactive_days` to avoid false positives.
    pub replication_slack_days: u32,
    /// Max. password age for privileged accounts.
    pub privileged_password_max_age_days: u32,
    /// Max. krbtgt password age.
    pub krbtgt_password_max_age_days: u32,
    /// Max. age of the last AD backup (dSASignature).
    pub backup_max_age_days: u32,
    /// PRIV-011: active privileged accounts above which the check reports Medium.
    pub privileged_accounts_warn: u32,
    /// PRIV-011: active privileged accounts above which the check reports High.
    pub privileged_accounts_high: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            inactive_days: 90,
            replication_slack_days: 14,
            privileged_password_max_age_days: 365,
            krbtgt_password_max_age_days: 365,
            backup_max_age_days: 7,
            privileged_accounts_warn: 50,
            privileged_accounts_high: 100,
        }
    }
}

/// Raw content of `config.toml`. Every field is optional.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub domain: Option<String>,
    pub server: Option<String>,
    pub ldaps: Option<bool>,
    pub simple_bind: Option<bool>,
    pub user: Option<String>,
    pub insecure_tls: Option<bool>,
    pub output_dir: Option<PathBuf>,
    pub save_snapshot: Option<bool>,
    pub page_size: Option<u32>,
    pub timeout_secs: Option<u64>,
    pub thresholds: Thresholds,
}

impl FileConfig {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| AdqError::Config(e.to_string()))
    }
}

/// Loads the config file. An explicit path must exist; the default path
/// (next to the executable) is optional.
pub fn load(explicit: Option<&Path>) -> Result<(FileConfig, Option<PathBuf>)> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => match default_path() {
            Some(p) if p.is_file() => p,
            _ => return Ok((FileConfig::default(), None)),
        },
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| AdqError::Config(format!("{}: {e}", path.display())))?;
    let cfg = FileConfig::parse(&text)
        .map_err(|e| AdqError::Config(format!("{}: {e}", path.display())))?;
    Ok((cfg, Some(path)))
}

fn default_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.parent().map(|d| d.join(CONFIG_FILE_NAME))
}

/// Effective settings after merging file config and CLI.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub domain: Option<String>,
    pub server: Option<String>,
    pub ldaps: bool,
    pub simple_bind: bool,
    pub user: Option<String>,
    pub insecure_tls: bool,
    pub output_dir: PathBuf,
    pub save_snapshot: bool,
    pub page_size: i32,
    pub timeout_secs: u64,
    pub thresholds: Thresholds,
}

impl Settings {
    /// CLI wins over file. Boolean CLI flags can only switch features on.
    pub fn merge(cli: &Cli, file: FileConfig) -> Result<Self> {
        let simple_bind = cli.simple_bind || file.simple_bind.unwrap_or(false);
        // Simple bind sends the password; never allow it without TLS.
        let ldaps = cli.ldaps || file.ldaps.unwrap_or(false) || simple_bind;

        let page_size = file.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
        if !(1..=5000).contains(&page_size) {
            return Err(AdqError::Config(format!(
                "page_size {page_size} außerhalb 1..=5000"
            )));
        }
        let page_size = i32::try_from(page_size)
            .map_err(|_| AdqError::Config("page_size zu groß".into()))?;

        let mut thresholds = file.thresholds;
        if let Some(d) = cli.inactive_days {
            thresholds.inactive_days = d;
        }
        if thresholds.inactive_days == 0 {
            return Err(AdqError::Config("inactive_days muss > 0 sein".into()));
        }

        Ok(Self {
            domain: normalize_host(cli.domain.clone().or(file.domain)),
            server: normalize_host(cli.server.clone().or(file.server)),
            ldaps,
            simple_bind,
            user: cli.user.clone().or(file.user).filter(|u| !u.trim().is_empty()),
            insecure_tls: cli.insecure_tls || file.insecure_tls.unwrap_or(false),
            output_dir: cli
                .out_dir
                .clone()
                .or(file.output_dir)
                .unwrap_or_else(|| PathBuf::from(".")),
            save_snapshot: cli.save_snapshot || file.save_snapshot.unwrap_or(false),
            page_size,
            timeout_secs: file.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS),
            thresholds,
        })
    }
}

fn normalize_host(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_file() {
        let cfg = FileConfig::parse(
            r#"
            domain = "Corp.Example."
            server = "dc01.corp.example"
            page_size = 1000
            [thresholds]
            inactive_days = 120
            "#,
        )
        .unwrap();
        assert_eq!(cfg.domain.as_deref(), Some("Corp.Example."));
        assert_eq!(cfg.page_size, Some(1000));
        assert_eq!(cfg.thresholds.inactive_days, 120);
        assert_eq!(cfg.thresholds.replication_slack_days, 14);
    }

    #[test]
    fn unknown_key_is_rejected() {
        assert!(FileConfig::parse("passwort = \"x\"").is_err());
    }

    #[test]
    fn cli_overrides_file() {
        let file = FileConfig {
            domain: Some("file.example".into()),
            thresholds: Thresholds {
                inactive_days: 60,
                ..Thresholds::default()
            },
            ..FileConfig::default()
        };
        let cli = Cli {
            domain: Some("CLI.Example".into()),
            inactive_days: Some(30),
            ..Cli::default()
        };
        let s = Settings::merge(&cli, file).unwrap();
        assert_eq!(s.domain.as_deref(), Some("cli.example"));
        assert_eq!(s.thresholds.inactive_days, 30);
        assert!(!s.ldaps);
    }

    #[test]
    fn simple_bind_forces_ldaps() {
        let cli = Cli {
            simple_bind: true,
            ..Cli::default()
        };
        let s = Settings::merge(&cli, FileConfig::default()).unwrap();
        assert!(s.ldaps);
    }

    #[test]
    fn invalid_page_size() {
        let file = FileConfig {
            page_size: Some(0),
            ..FileConfig::default()
        };
        assert!(Settings::merge(&Cli::default(), file).is_err());
    }
}
