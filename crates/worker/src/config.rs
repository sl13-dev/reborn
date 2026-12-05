//! Worker configuration (non-secret). Stored as JSON in the platform config
//! directory, written atomically with owner-only permissions. Secrets are
//! referenced by name and live in the [`crate::secrets`] store.

use crate::schedule::SchedulePolicy;
use reborn_core::{ByteRate, ByteSize};
use reborn_transfer::{ObfuscationConfig, Par2Config};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UsenetProfile {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub username: Option<String>,
    /// Connections the account allows (what the provider sells).
    pub max_connections: usize,
    /// Share of `max_connections` this app may use, in percent (default 75):
    /// leaves room for the user's own downloader and for sessions the
    /// provider has not expired yet. Older configs without it use 100 %.
    #[serde(default = "full_usage")]
    pub usage_percent: u8,
    pub newsgroups: Vec<String>,
    pub segment_size: ByteSize,
    /// Private CA (PEM) for self-hosted servers; validation stays on.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// What the account is used for. `None` (configs from before roles):
    /// inferred from `active_usenet_profile` / `source_usenet_profile`, see
    /// [`WorkerConfig::role_of`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<UsenetRole>,
    // No `poster` / `message_id_domain` here any more: every job posts under
    // a random identity (D32). Older config files that still contain those
    // keys load fine (unknown keys are ignored) and lose them on next save.
}

fn full_usage() -> u8 {
    100
}

/// What a Usenet account is used for.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UsenetRole {
    /// Reading only: NZB sources.
    Download,
    /// Posting only.
    Upload,
    Both,
    /// Reading only: distributed replica checks.
    Checker,
}

impl UsenetRole {
    pub fn downloads(self) -> bool {
        matches!(self, UsenetRole::Download | UsenetRole::Both)
    }

    pub fn uploads(self) -> bool {
        matches!(self, UsenetRole::Upload | UsenetRole::Both)
    }
}

/// Transfer accounts a worker may configure, in addition to one checker.
pub const MAX_USENET_PROFILES: usize = 5;

/// Default share of an account's connections the app uses.
pub const DEFAULT_USAGE_PERCENT: u8 = 75;

impl UsenetProfile {
    /// Connections the app actually opens: `max_connections × usage_percent`,
    /// rounded down, at least 1.
    pub fn connections(&self) -> usize {
        (self.max_connections * usize::from(self.usage_percent.min(100)) / 100).max(1)
    }

    /// Same Usenet account (server and user), whatever the profile names.
    pub fn same_account(&self, other: &UsenetProfile) -> bool {
        self.host.eq_ignore_ascii_case(&other.host)
            && self.port == other.port
            && self.username == other.username
    }
}

/// Where the content to republish comes from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// Hoster links through AllDebrid.
    Alldebrid,
    /// Existing NZBs, downloaded from a Usenet account.
    Usenet,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceLimits {
    pub download: ByteRate,
    pub upload: ByteRate,
    pub buffer_budget: ByteSize,
    pub max_concurrent_jobs: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            download: ByteRate::UNLIMITED,
            upload: ByteRate::UNLIMITED,
            buffer_budget: ByteSize(64 * 1024 * 1024),
            max_concurrent_jobs: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct CoordinatorSettings {
    pub enabled: bool,
    pub url: Option<String>,
    pub worker_id: Option<String>,
    /// Explicit consent recorded when joining (timestamp).
    pub consent_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerConfig {
    pub version: u32,
    pub language: String,
    pub usenet_profiles: Vec<UsenetProfile>,
    pub active_usenet_profile: Option<String>,
    // There is no `naming` field: files are always published under random
    // names (D29). Old config files that still contain `"naming"` load fine
    // and the value is ignored.
    pub limits: ResourceLimits,
    pub schedule: SchedulePolicy,
    pub coordinator: CoordinatorSettings,
    /// Where NZBs and manifests are exported.
    pub output_dir: Option<PathBuf>,
    /// Nick shown to the other collaborators of a coordinator (D31): any
    /// name the user likes, e.g. their Telegram handle without `@`. `None`
    /// = anonymous. Stored normalized ([`reborn_protocol::normalize_nick`]).
    #[serde(default)]
    pub nick: Option<String>,
    /// Where content comes from. `None` (configs from before this choice):
    /// both AllDebrid links and NZBs, as before.
    #[serde(default)]
    pub source: Option<SourceKind>,
    /// Usenet profile NZB articles are downloaded from. `None`: the
    /// publishing profile (`active_usenet_profile`).
    #[serde(default)]
    pub source_usenet_profile: Option<String>,
    /// Obfuscation policy for uploads (D36): per-article NNTP headers and
    /// streaming in-place MKV metadata sanitization.
    #[serde(default)]
    pub obfuscation: ObfuscationConfig,
    /// Streaming PAR 2.0 recovery volume policy (D37): 5% redundancy and
    /// 128 MiB max RAM by default, 0 disk.
    #[serde(default)]
    pub par2: Par2Config,
    /// Automatically download and apply signed updates when idle (default: true).
    #[serde(default = "default_auto_update")]
    pub auto_update: bool,
    /// Optional random group identifier for a posting account shared by
    /// coordinated workers. The other members use the same identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_upload_group: Option<String>,
}

fn default_auto_update() -> bool {
    true
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            version: 1,
            language: "es".into(),
            usenet_profiles: vec![],
            active_usenet_profile: None,
            limits: ResourceLimits::default(),
            schedule: SchedulePolicy::default(),
            coordinator: CoordinatorSettings::default(),
            output_dir: None,
            nick: None,
            source: None,
            source_usenet_profile: None,
            obfuscation: ObfuscationConfig::default(),
            par2: Par2Config::default(),
            auto_update: true,
            shared_upload_group: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid configuration file: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("invalid setting: {0}")]
    Invalid(String),
}

/// Data/config locations. `REBORN_HOME` overrides everything (portable
/// installs, Docker volumes, tests).
#[derive(Debug, Clone)]
pub struct Paths {
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self, ConfigError> {
        if let Ok(home) = std::env::var("REBORN_HOME") {
            return Ok(Self::under(Path::new(&home)));
        }
        let dirs = directories::ProjectDirs::from("org", "reborn", "reborn")
            .ok_or_else(|| ConfigError::Invalid("cannot determine home directory".into()))?;
        Ok(Self {
            config_file: dirs.config_dir().join("worker.json"),
            data_dir: dirs.data_dir().to_path_buf(),
        })
    }

    pub fn under(root: &Path) -> Self {
        Self {
            config_file: root.join("worker.json"),
            data_dir: root.join("data"),
        }
    }

    pub fn checkpoint_db(&self) -> PathBuf {
        self.data_dir.join("checkpoints.db")
    }

    pub fn counters_file(&self) -> PathBuf {
        self.data_dir.join("usage.json")
    }

    pub fn default_output_dir(&self) -> PathBuf {
        self.data_dir.join("nzb")
    }
}

/// Writes `bytes` atomically (temp file + rename), owner-only on Unix.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

impl WorkerConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read(path) {
            Ok(b) => {
                let c: WorkerConfig = serde_json::from_slice(&b)?;
                c.validate()?;
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        write_private(path, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let inv = |m: String| Err(ConfigError::Invalid(m));
        if !["es", "en"].contains(&self.language.as_str()) {
            return inv(format!("unsupported language '{}'", self.language));
        }
        if self.limits.max_concurrent_jobs == 0 || self.limits.max_concurrent_jobs > 8 {
            return inv("simultaneous transfers must be between 1 and 8".into());
        }
        let checker_count = self.checker_profiles().count();
        if checker_count > 1 {
            return inv("at most one Usenet checker account can be configured".into());
        }
        if self.usenet_profiles.len() - checker_count > MAX_USENET_PROFILES {
            return inv(format!(
                "at most {MAX_USENET_PROFILES} Usenet transfer accounts can be configured"
            ));
        }
        let mut names = std::collections::HashSet::new();
        for p in &self.usenet_profiles {
            if !names.insert(p.name.as_str()) {
                return inv(format!("duplicate profile name '{}'", p.name));
            }
            if p.name.is_empty()
                || !p
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return inv(format!("invalid profile name '{}'", p.name));
            }
            if p.host.is_empty() || p.host.contains(char::is_whitespace) || p.port == 0 {
                return inv(format!("profile '{}': invalid host/port", p.name));
            }
            if p.max_connections == 0 || p.max_connections > 100 {
                return inv(format!("profile '{}': connections must be 1-100", p.name));
            }
            if p.usage_percent == 0 || p.usage_percent > 100 {
                return inv(format!(
                    "profile '{}': the share of connections must be 1-100 %",
                    p.name
                ));
            }
            // Read-only accounts never post: no newsgroup needed.
            let uploads = self.role_of(p).is_some_and(UsenetRole::uploads);
            if (uploads && p.newsgroups.is_empty())
                || !p.newsgroups.iter().all(|g| reborn_nzb::validate_group(g))
            {
                return inv(format!("profile '{}': invalid newsgroup", p.name));
            }
        }
        if let Some(a) = &self.active_usenet_profile
            && !self.usenet_profiles.iter().any(|p| &p.name == a)
        {
            return inv(format!("active profile '{a}' does not exist"));
        }
        if let Some(a) = &self.source_usenet_profile
            && !self.usenet_profiles.iter().any(|p| &p.name == a)
        {
            return inv(format!("source profile '{a}' does not exist"));
        }
        if let Some(group) = &self.shared_upload_group {
            let uploads = self.upload_profiles();
            if !reborn_protocol::valid_upload_group(group) {
                return inv(
                    "shared upload group must be 32 lowercase hexadecimal characters".into(),
                );
            }
            if self.source != Some(SourceKind::Alldebrid)
                || uploads.len() != 1
                || self.checker_profiles().any(|checker| {
                    checker
                        .host
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(uploads[0].host.trim_end_matches('.'))
                        && checker.username == uploads[0].username
                })
            {
                return inv("shared upload requires an AllDebrid source, one upload account and separate checker credentials".into());
            }
        }
        self.schedule.validate().map_err(ConfigError::Invalid)?;
        if let Some(n) = &self.nick
            && reborn_protocol::normalize_nick(n).as_ref() != Ok(&Some(n.clone()))
        {
            return inv(match reborn_protocol::normalize_nick(n) {
                Err(e) => format!("invalid nick: {e}"),
                Ok(_) => "the nick must be stored without spaces or a leading @".into(),
            });
        }
        Ok(())
    }

    /// Role of `p`: its explicit one, or, for configs from before roles,
    /// the publishing profile only uploads and
    /// a separate source profile downloads. Any other profile without a role
    /// is unused.
    pub fn role_of(&self, p: &UsenetProfile) -> Option<UsenetRole> {
        if p.role.is_some() {
            return p.role;
        }
        let active = self.active_usenet_profile.as_deref() == Some(p.name.as_str());
        let source = self.source_usenet_profile.as_deref() == Some(p.name.as_str());
        match (active, source) {
            (true, _) => Some(UsenetRole::Upload),
            (false, true) => Some(UsenetRole::Download),
            _ => None,
        }
    }

    /// Profiles that post, the preferred one (`active_usenet_profile`) first.
    pub fn upload_profiles(&self) -> Vec<&UsenetProfile> {
        self.with_role(UsenetRole::uploads, self.active_usenet_profile.as_deref())
    }

    /// Profiles that read for NZB sources, the preferred one
    /// (`source_usenet_profile`) first.
    pub fn download_profiles(&self) -> Vec<&UsenetProfile> {
        self.with_role(UsenetRole::downloads, self.source_usenet_profile.as_deref())
    }

    pub(crate) fn checker_profiles(&self) -> impl Iterator<Item = &UsenetProfile> {
        self.usenet_profiles
            .iter()
            .filter(|p| p.role == Some(UsenetRole::Checker))
    }

    fn with_role(&self, f: fn(UsenetRole) -> bool, first: Option<&str>) -> Vec<&UsenetProfile> {
        let mut v: Vec<&UsenetProfile> = self
            .usenet_profiles
            .iter()
            .filter(|p| self.role_of(p).is_some_and(f))
            .collect();
        v.sort_by_key(|p| Some(p.name.as_str()) != first);
        v
    }

    /// Main publishing profile (first upload profile).
    pub fn active_profile(&self) -> Option<&UsenetProfile> {
        self.upload_profiles().into_iter().next()
    }

    /// Main profile NZB articles are read from: the first download profile
    /// or, without one, the main upload profile (as before roles existed).
    pub fn source_profile(&self) -> Option<&UsenetProfile> {
        self.download_profiles()
            .into_iter()
            .next()
            .or_else(|| self.active_profile())
    }

    /// Takes jobs that are hoster links (AllDebrid).
    pub fn accepts_hoster_links(&self) -> bool {
        self.source != Some(SourceKind::Usenet)
    }

    /// Takes jobs that are existing NZBs (downloaded over Usenet).
    pub fn accepts_nzb_links(&self) -> bool {
        self.source != Some(SourceKind::Alldebrid)
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    fn profile() -> UsenetProfile {
        UsenetProfile {
            name: "main".into(),
            host: "news.example.com".into(),
            port: 563,
            tls: true,
            username: Some("u".into()),
            max_connections: 8,
            usage_percent: 100,
            newsgroups: vec!["alt.binaries.test".into()],
            segment_size: ByteSize(716_800),
            ca_pem: None,
            role: None,
        }
    }

    #[test]
    fn connections_use_the_configured_share_of_the_account() {
        let mut p = profile();
        p.max_connections = 40;
        p.usage_percent = 75;
        assert_eq!(p.connections(), 30);
        p.max_connections = 1;
        assert_eq!(p.connections(), 1, "never zero");
        p.max_connections = 10;
        p.usage_percent = 100;
        assert_eq!(p.connections(), 10);
    }

    #[test]
    fn shared_upload_requires_an_alldebrid_source_and_a_separate_checker_account() {
        let mut c = WorkerConfig::default();
        c.usenet_profiles.push(profile());
        c.active_usenet_profile = Some("main".into());
        c.shared_upload_group = Some("a".repeat(32));
        assert!(c.validate().is_err());

        c.source = Some(SourceKind::Alldebrid);
        assert!(c.validate().is_ok());
        let mut checker = profile();
        checker.name = "checker".into();
        checker.host = "NEWS.EXAMPLE.COM.".into();
        checker.port = 119;
        checker.tls = false;
        checker.role = Some(UsenetRole::Checker);
        c.usenet_profiles.push(checker);
        assert!(c.validate().is_err());

        c.usenet_profiles[1].username = Some("other".into());
        assert!(c.validate().is_ok());
        c.shared_upload_group = Some("invalid".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn old_configs_keep_every_connection_and_both_sources() {
        let mut c = WorkerConfig::default();
        c.usenet_profiles.push(profile());
        c.active_usenet_profile = Some("main".into());
        let mut json = serde_json::to_value(&c).unwrap();
        json["usenet_profiles"][0]
            .as_object_mut()
            .unwrap()
            .remove("usage_percent");
        json.as_object_mut().unwrap().remove("source");
        json.as_object_mut()
            .unwrap()
            .remove("source_usenet_profile");
        let old: WorkerConfig = serde_json::from_value(json).unwrap();
        assert_eq!(old.usenet_profiles[0].usage_percent, 100);
        assert_eq!(old.usenet_profiles[0].connections(), 8);
        assert!(old.accepts_hoster_links() && old.accepts_nzb_links());
        assert_eq!(old.source_profile().unwrap().name, "main");
    }

    #[test]
    fn a_separate_source_profile_must_exist() {
        let mut c = WorkerConfig::default();
        c.usenet_profiles.push(profile());
        c.active_usenet_profile = Some("main".into());
        c.source = Some(SourceKind::Usenet);
        c.source_usenet_profile = Some("other".into());
        assert!(c.validate().is_err());
        let mut other = profile();
        other.name = "other".into();
        other.host = "news.source.example".into();
        c.usenet_profiles.push(other);
        c.validate().unwrap();
        assert_eq!(c.source_profile().unwrap().name, "other");
        assert!(!c.accepts_hoster_links());
        assert!(
            !c.source_profile()
                .unwrap()
                .same_account(c.active_profile().unwrap())
        );
    }

    #[test]
    fn old_config_with_fixed_poster_still_loads_and_drops_it_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::under(dir.path());
        let mut c = WorkerConfig::default();
        c.usenet_profiles.push(profile());
        c.active_usenet_profile = Some("main".into());
        // A file written by a release before D32.
        let mut json = serde_json::to_value(&c).unwrap();
        let prof = &mut json["usenet_profiles"][0];
        prof["poster"] = "reborn <poster@reborn.invalid>".into();
        prof["message_id_domain"] = "reborn.invalid".into();
        std::fs::write(&p.config_file, serde_json::to_vec(&json).unwrap()).unwrap();

        let loaded = WorkerConfig::load(&p.config_file).unwrap();
        assert_eq!(loaded, c);
        loaded.save(&p.config_file).unwrap();
        let text = std::fs::read_to_string(&p.config_file).unwrap();
        assert!(!text.contains("reborn.invalid"), "{text}");
    }

    #[test]
    fn roundtrip_and_no_secrets_in_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::under(dir.path());
        let mut c = WorkerConfig::default();
        c.usenet_profiles.push(profile());
        c.active_usenet_profile = Some("main".into());
        c.save(&p.config_file).unwrap();
        let text = std::fs::read_to_string(&p.config_file).unwrap();
        assert!(!text.to_lowercase().contains("password"));
        assert_eq!(WorkerConfig::load(&p.config_file).unwrap(), c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p.config_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn nick_is_optional_and_validated() {
        let mut c = WorkerConfig::default();
        assert!(c.validate().is_ok());
        c.nick = Some("zeta_88".into());
        assert!(c.validate().is_ok());
        for bad in ["@zeta", " zeta", "", "a b", "x<y"] {
            c.nick = Some(bad.into());
            assert!(c.validate().is_err(), "{bad:?}");
        }
        // config files written before the nick existed still load
        let mut v = serde_json::to_value(WorkerConfig::default()).unwrap();
        v.as_object_mut().unwrap().remove("nick");
        let c: WorkerConfig = serde_json::from_value(v).unwrap();
        assert_eq!(c.nick, None);
    }

    #[test]
    fn validation() {
        let mut c = WorkerConfig::default();
        c.active_usenet_profile = Some("ghost".into());
        assert!(c.validate().is_err());
        let mut c = WorkerConfig::default();
        let mut p = profile();
        p.newsgroups = vec!["Bad Group".into()];
        c.usenet_profiles.push(p);
        assert!(c.validate().is_err());
        let mut c = WorkerConfig::default();
        c.language = "fr".into();
        assert!(c.validate().is_err());
        assert!(
            WorkerConfig::load(Path::new("/nonexistent/x.json")).unwrap()
                == WorkerConfig::default()
        );
    }

    /// Config files written before D29 may still say `"naming": "original"`.
    /// They must keep loading, and the old value must not survive a save.
    #[test]
    fn old_naming_field_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::under(dir.path());
        let mut v = serde_json::to_value(WorkerConfig::default()).unwrap();
        v["naming"] = serde_json::json!("original");
        std::fs::create_dir_all(p.config_file.parent().unwrap()).unwrap();
        std::fs::write(&p.config_file, serde_json::to_vec(&v).unwrap()).unwrap();
        let c = WorkerConfig::load(&p.config_file).unwrap();
        assert_eq!(c, WorkerConfig::default());
        c.save(&p.config_file).unwrap();
        let text = std::fs::read_to_string(&p.config_file).unwrap();
        assert!(!text.contains("naming"));
    }

    #[test]
    fn roles_of_configs_from_before_roles_are_inferred() {
        let mut c = WorkerConfig::default();
        c.usenet_profiles.push(profile());
        c.active_usenet_profile = Some("main".into());
        // A single account only uploads (no check) but still reads NZBs.
        assert_eq!(c.role_of(&c.usenet_profiles[0]), Some(UsenetRole::Upload));
        assert!(c.download_profiles().is_empty());
        assert_eq!(c.source_profile().unwrap().name, "main");
        c.source_usenet_profile = Some("main".into());
        assert_eq!(c.role_of(&c.usenet_profiles[0]), Some(UsenetRole::Upload));
        assert!(c.download_profiles().is_empty());
        let mut src = profile();
        src.name = "src".into();
        src.host = "news.src.example".into();
        c.usenet_profiles.push(src);
        c.source_usenet_profile = Some("src".into());
        assert_eq!(c.role_of(&c.usenet_profiles[0]), Some(UsenetRole::Upload));
        assert_eq!(c.role_of(&c.usenet_profiles[1]), Some(UsenetRole::Download));
        assert_eq!(c.active_profile().unwrap().name, "main");
        assert_eq!(c.source_profile().unwrap().name, "src");
        let json = serde_json::to_string(&c).unwrap();
        assert!(
            !json.contains("\"role\""),
            "no role written for inferred roles"
        );
    }

    #[test]
    fn explicit_roles_order_and_limit_accounts() {
        let mut c = WorkerConfig::default();
        for (i, role) in [UsenetRole::Download, UsenetRole::Upload, UsenetRole::Both]
            .into_iter()
            .enumerate()
        {
            let mut p = profile();
            p.name = format!("a{i}");
            p.role = Some(role);
            if role == UsenetRole::Download {
                p.newsgroups.clear(); // never posts: no group needed
            }
            c.usenet_profiles.push(p);
        }
        c.active_usenet_profile = Some("a2".into());
        c.validate().unwrap();
        let names = |v: Vec<&UsenetProfile>| v.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(c.upload_profiles()), ["a2", "a1"], "preferred first");
        assert_eq!(names(c.download_profiles()), ["a0", "a2"]);
        // An upload account needs a newsgroup.
        c.usenet_profiles[1].newsgroups.clear();
        assert!(c.validate().is_err());
        c.usenet_profiles[1].newsgroups = vec!["alt.binaries.test".into()];
        for i in 3..=5 {
            let mut p = profile();
            p.name = format!("a{i}");
            c.usenet_profiles.push(p);
        }
        assert!(c.validate().is_err(), "at most five accounts");
        c.usenet_profiles.pop();
        c.validate().unwrap();
        c.usenet_profiles[4].name = "a0".into();
        assert!(c.validate().is_err(), "names are unique");
    }

    #[test]
    fn checker_does_not_count_or_qualify_as_a_transfer_account() {
        let mut c = WorkerConfig::default();
        for i in 0..MAX_USENET_PROFILES {
            let mut p = profile();
            p.name = format!("upload-{i}");
            p.role = Some(UsenetRole::Upload);
            c.usenet_profiles.push(p);
        }
        let mut checker = profile();
        checker.name = "checker".into();
        checker.role = Some(UsenetRole::Checker);
        checker.newsgroups.clear();
        c.usenet_profiles.push(checker.clone());
        c.source_usenet_profile = Some(checker.name.clone());
        c.validate().unwrap();

        assert_eq!(c.upload_profiles().len(), MAX_USENET_PROFILES);
        assert!(c.download_profiles().is_empty());
        assert_eq!(c.source_profile().unwrap().name, "upload-0");
        assert_eq!(c.checker_profiles().next(), Some(&checker));

        checker.name = "second-checker".into();
        c.usenet_profiles.push(checker);
        assert!(c.validate().is_err());
    }
}
