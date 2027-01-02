use crate::blocklist;
use crate::names;
use crate::net::Net;
use serde::Deserialize;
use std::path::PathBuf;

fn default_threshold() -> usize {
    5
}
fn default_window_secs() -> u64 {
    600
}
fn default_ban_secs() -> u64 {
    3600
}
fn default_ban_growth() -> Vec<u32> {
    vec![1, 4, 24, 168]
}
fn default_month() -> u64 {
    30
}
fn default_ipv6_prefix() -> u8 {
    64
}
fn default_max_tracked() -> usize {
    10_000
}
fn default_max_bans_per_minute() -> usize {
    120
}

/// Longest ban allowed. Longer is a typo far more often than a wish.
const MAX_BAN_SECS: u64 = 365 * 86_400;

/// One log to watch: a systemd unit's journal, a container's, or a file.
#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    pub service: Option<String>,
    pub file: Option<PathBuf>,
    /// A container whose output goes to the journal.
    pub container: Option<String>,
    /// Which lines are failed logins: "sshd", another built-in filter, or
    /// the name of a file in `filters.d` next to the config.
    #[serde(default = "default_filter")]
    pub filter: String,
    /// Limits for this log only. With any of them set, failures here are
    /// counted apart from the other logs; what isn't set is the general one.
    pub threshold: Option<usize>,
    pub window_secs: Option<u64>,
    pub ban_secs: Option<u64>,
    /// Set by a filter that may only read syslog entries.
    #[serde(skip)]
    pub syslog_only: bool,
    /// Send a message, never ban. Failures here are counted apart, so they
    /// can't add to a ban for another log either.
    #[serde(default)]
    pub alert_only: bool,
}

/// What it takes to be banned, and for how long the first time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub threshold: usize,
    pub window_secs: u64,
    pub ban_secs: u64,
}

impl WatchConfig {
    pub fn has_own_limits(&self) -> bool {
        self.is_port_scan()
            || self.threshold.is_some()
            || self.window_secs.is_some()
            || self.ban_secs.is_some()
            || self.alert_only
    }

    pub fn is_port_scan(&self) -> bool {
        self.filter == PORT_SCAN
    }

    /// For messages: the unit, container or file being watched.
    pub fn source(&self) -> String {
        match (&self.service, &self.container, &self.file) {
            (Some(name), _, _) | (None, Some(name), _) => name.clone(),
            (None, None, Some(file)) => file.display().to_string(),
            (None, None, None) if self.is_port_scan() => "kernel log".to_string(),
            (None, None, None) => String::new(),
        }
    }

    /// How journalctl finds the entries, unless it is a file.
    pub fn journal(&self) -> Vec<String> {
        match &self.container {
            // Any user can write a CONTAINER_NAME to the journal. Docker and
            // Podman do it as root, and nobody can fake the _UID.
            Some(name) => vec!["_UID=0".to_string(), format!("CONTAINER_NAME={name}")],
            // Set by the journal itself: no program can write as the kernel.
            None if self.is_port_scan() => vec!["_TRANSPORT=kernel".to_string()],
            // Debian and Ubuntu call it ssh, the others sshd. With the wrong
            // name nothing would be found, and nothing would say so.
            None if self.filter == SSHD && ["ssh", "sshd"].contains(&self.source().as_str()) => {
                ["-u", "sshd", "-u", "ssh"].map(String::from).to_vec()
            }
            None => {
                let mut entries = vec!["-u".to_string(), self.source()];
                if self.syslog_only {
                    // journald sets this itself, so nobody can fake it.
                    entries.push("_TRANSPORT=syslog".to_string());
                }
                entries
            }
        }
    }
}

fn default_filter() -> String {
    SSHD.to_string()
}

/// The filter built into `detector`, for sshd's journal.
pub const SSHD: &str = "sshd";

/// The filter built into `scan`, for the kernel's log.
pub const PORT_SCAN: &str = "port-scan";
/// Different ports within `SCAN_WINDOW_SECS`. ufw logs about ten blocked
/// packets in one go and then three a minute, so this has to stay below ten.
const SCAN_THRESHOLD: usize = 5;
const SCAN_WINDOW_SECS: u64 = 60;

/// fail2ban has names and addresses in one list, so say where names go here.
fn addresses<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<Net>, D::Error> {
    let entries = Vec::<String>::deserialize(input)?;
    let parsed = entries.iter().map(|entry| {
        entry.parse().map_err(|why| match names::check(entry) {
            Ok(()) => format!("\"{entry}\" is a name: put it in allowlist_names"),
            Err(_) => why,
        })
    });
    parsed
        .collect::<Result<_, _>>()
        .map_err(serde::de::Error::custom)
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Failures within `window_secs` before an IP gets banned.
    #[serde(default = "default_threshold")]
    pub threshold: usize,
    /// The sliding window, in seconds, failures are counted over.
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    /// How long a first ban lasts, in seconds, before nftables auto-expires it.
    #[serde(default = "default_ban_secs")]
    pub ban_secs: u64,
    /// `ban_secs` is multiplied by the first number for a first ban, the
    /// second for the next, and so on; the last one repeats.
    #[serde(default = "default_ban_growth")]
    pub ban_growth: Vec<u32>,
    /// Quiet days after a ban ends before an address counts as new again.
    #[serde(default = "default_month")]
    pub ban_reset_days: u64,
    /// Never automatically ban an address that logged in successfully within
    /// this many days. 0 turns the lockout guard off.
    #[serde(default = "default_month")]
    pub trust_login_days: u64,
    /// How much of an IPv6 address identifies one attacker.
    #[serde(default = "default_ipv6_prefix")]
    pub ipv6_prefix: u8,
    /// Most addresses to keep track of at once.
    #[serde(default = "default_max_tracked")]
    pub max_tracked: usize,
    /// Most new bans in any one minute.
    #[serde(default = "default_max_bans_per_minute")]
    pub max_bans_per_minute: usize,
    /// Extra IPs/CIDRs to never ban, on top of the hardcoded loopback and
    /// private-range exclusion (see `detector::is_never_bannable`, which
    /// cannot be overridden by this config either way).
    #[serde(default, deserialize_with = "addresses")]
    pub allowlist: Vec<Net>,
    /// The same for names, whose addresses can change. See `names`.
    #[serde(default)]
    pub allowlist_names: Vec<String>,
    /// Blocklists to use: shared ones (see `blocklist::SOURCES`), files and
    /// web addresses. None by default.
    #[serde(default)]
    pub blocklists: Vec<String>,
    #[serde(default = "default_watch")]
    pub watch: Vec<WatchConfig>,
}

fn default_watch() -> Vec<WatchConfig> {
    vec![WatchConfig {
        service: Some("sshd".to_string()),
        filter: default_filter(),
        ..WatchConfig::default()
    }]
}

impl AppConfig {
    /// The limits every log shares unless it has its own.
    pub fn general_limits(&self) -> Limits {
        Limits {
            threshold: self.threshold,
            window_secs: self.window_secs,
            ban_secs: self.ban_secs,
        }
    }

    /// What to call one `[[watch]]`: its log, and its filter too if another
    /// one reads the same log.
    pub fn label(&self, watch: usize) -> String {
        let Some(own) = self.watch.get(watch) else {
            return String::new();
        };
        let source = own.source();
        if self.watch.iter().filter(|w| w.source() == source).count() > 1 {
            return format!("{source} ({})", own.filter);
        }
        source
    }

    /// The limits for one `[[watch]]`.
    pub fn limits(&self, watch: usize) -> Limits {
        let mut limits = self.general_limits();
        let Some(own) = self.watch.get(watch) else {
            return limits;
        };
        if own.is_port_scan() {
            (limits.threshold, limits.window_secs) = (SCAN_THRESHOLD, SCAN_WINDOW_SECS);
        }
        Limits {
            threshold: own.threshold.unwrap_or(limits.threshold),
            window_secs: own.window_secs.unwrap_or(limits.window_secs),
            ban_secs: own.ban_secs.unwrap_or(limits.ban_secs),
        }
    }
}

/// Where a config may live, most trusted first. The system-wide file wins so
/// the service can be configured from a place only root can write. The current
/// directory is deliberately not searched: running this as root inside
/// someone else's folder must not pick up their settings.
fn config_candidates(xdg: Option<PathBuf>, home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut found = vec![PathBuf::from("/etc/vortexwall/config.toml")];
    let config_home = xdg.or_else(|| home.map(|h| h.join(".config")));
    found.extend(config_home.map(|c| c.join("vortexwall").join("config.toml")));
    found
}

pub fn default_config_path() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).map(PathBuf::from);
    config_candidates(var("XDG_CONFIG_HOME"), var("HOME"))
        .into_iter()
        .find(|p| p.exists())
}

pub fn load(path: &std::path::Path) -> Result<AppConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    toml::from_str(&raw).map_err(|e| format!("failed to parse {}: {}", path.display(), e))
}

/// Fail fast on config problems that would otherwise silently do nothing
/// at runtime, with no error or warning anywhere. `threshold: 0` is the
/// real trap: `FailureTracker::record` always pushes a failure before
/// checking `entry.len() == self.threshold`, so `entry.len()` is never
/// `0` after a call -- `threshold = 0` doesn't ban on every failure, it
/// silently never bans anything at all. `window_secs`/`ban_secs` of `0`
/// are the equivalent silent no-ops (a window that closes instantly
/// never accumulates failures; a ban that expires instantly is never
/// really a ban).
pub fn validate(cfg: &AppConfig) -> Result<(), String> {
    if cfg.ban_growth.is_empty() || cfg.ban_growth.contains(&0) {
        return Err("ban_growth needs at least one number, all 1 or more".to_string());
    }
    validate_limits(&cfg.general_limits(), &cfg.ban_growth)?;
    if cfg.ban_reset_days > 3650 || cfg.trust_login_days > 3650 {
        return Err("ban_reset_days and trust_login_days can be at most 3650".to_string());
    }
    if !(32..=128).contains(&cfg.ipv6_prefix) {
        return Err("ipv6_prefix must be between 32 and 128".to_string());
    }
    if cfg.max_tracked == 0 || cfg.max_bans_per_minute == 0 {
        return Err("max_tracked and max_bans_per_minute must be at least 1".to_string());
    }
    if cfg.watch.is_empty() {
        return Err("watch is empty, so nothing would be protected".to_string());
    }
    for (index, watch) in cfg.watch.iter().enumerate() {
        validate_watch(watch)?;
        validate_limits(&cfg.limits(index), &cfg.ban_growth)
            .map_err(|e| format!("{}: {e}", watch.source()))?;
    }
    for name in &cfg.blocklists {
        blocklist::list(name)?;
    }
    for name in &cfg.allowlist_names {
        names::check(name)?;
    }
    Ok(())
}

fn validate_limits(limits: &Limits, growth: &[u32]) -> Result<(), String> {
    if limits.threshold == 0 {
        return Err("threshold must be at least 1 (0 silently never bans anything)".to_string());
    }
    if limits.window_secs == 0 {
        return Err(
            "window_secs must be at least 1 (0 silently never accumulates failures)".to_string(),
        );
    }
    if limits.ban_secs == 0 {
        return Err("ban_secs must be at least 1 (0 silently expires a ban instantly)".to_string());
    }
    let longest = growth.iter().copied().max().unwrap_or(1);
    if limits.ban_secs.saturating_mul(u64::from(longest)) > MAX_BAN_SECS {
        return Err("ban_secs times the largest ban_growth is more than a year".to_string());
    }
    Ok(())
}

fn validate_watch(watch: &WatchConfig) -> Result<(), String> {
    if watch.is_port_scan() {
        let source = (&watch.service, &watch.file, &watch.container);
        return match source {
            (None, None, None) => Ok(()),
            _ => Err(
                "the port-scan filter always reads the kernel's log: leave out service, \
                 container and file"
                    .to_string(),
            ),
        };
    }
    if let Some(name) = &watch.container {
        if watch.service.is_some() || watch.file.is_some() {
            return Err("each [[watch]] takes one of service, container and file".to_string());
        }
        if watch.filter == SSHD {
            return Err(format!("container \"{name}\" needs a filter"));
        }
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
        if name.is_empty() || !name.bytes().all(plain) {
            return Err(format!("\"{name}\" can't be the name of a container"));
        }
        return Ok(());
    }
    match (&watch.service, &watch.file) {
        (Some(_), None) => Ok(()),
        (None, Some(file)) if !file.is_absolute() => Err(format!(
            "watch file \"{}\" must be a full path",
            file.display()
        )),
        (None, Some(_)) if watch.filter == SSHD => Err(
            "the sshd filter reads the journal: use service = \"sshd\" instead of a file"
                .to_string(),
        ),
        (None, Some(_)) => Ok(()),
        _ => Err("each [[watch]] needs a service, a container or a file".to_string()),
    }
}

/// Real bans must not be steered by a file other users can edit.
pub fn check_trusted(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if only_root_can_change(meta.uid(), meta.mode()) {
        return Ok(());
    }
    Err(format!(
        "{} can be changed by users other than root, so it can't be used for real bans. \
         Make it root-owned (chown root, chmod 644), or use --dry-run.",
        path.display()
    ))
}

fn only_root_can_change(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> AppConfig {
        toml::from_str("").unwrap()
    }

    #[test]
    fn validate_accepts_a_normal_config() {
        assert!(validate(&valid_config()).is_ok());
    }

    #[test]
    fn validate_rejects_zero_threshold() {
        let mut cfg = valid_config();
        cfg.threshold = 0;
        assert!(validate(&cfg).is_err());
    }

    #[test]
    fn validate_rejects_zero_window_secs() {
        let mut cfg = valid_config();
        cfg.window_secs = 0;
        assert!(validate(&cfg).is_err());
    }

    #[test]
    fn validate_rejects_zero_ban_secs() {
        let mut cfg = valid_config();
        cfg.ban_secs = 0;
        assert!(validate(&cfg).is_err());
    }

    #[test]
    fn system_config_wins_and_the_current_directory_is_never_read() {
        let found = config_candidates(None, Some(PathBuf::from("/home/alice")));
        assert_eq!(
            found,
            vec![
                PathBuf::from("/etc/vortexwall/config.toml"),
                PathBuf::from("/home/alice/.config/vortexwall/config.toml"),
            ]
        );
    }

    #[test]
    fn system_config_is_found_without_a_home() {
        assert_eq!(
            config_candidates(None, None),
            vec![PathBuf::from("/etc/vortexwall/config.toml")]
        );
    }

    #[test]
    fn allowlist_takes_ranges_and_rejects_typos() {
        assert!(
            toml::from_str::<AppConfig>(r#"allowlist = ["198.51.100.0/24", "2001:db8::1"]"#)
                .is_ok()
        );
        let err = toml::from_str::<AppConfig>(r#"allowlist = ["198.51.100.0/240"]"#).unwrap_err();
        assert!(err.to_string().contains("198.51.100.0/240"), "{err}");
    }

    #[test]
    fn names_go_in_a_list_of_their_own() {
        let cfg: AppConfig = toml::from_str("allowlist_names = ['home.example.com']").unwrap();
        assert_eq!(validate(&cfg), Ok(()));
        let typo: AppConfig = toml::from_str("allowlist_names = ['198.51.100.7']").unwrap();
        assert!(validate(&typo).unwrap_err().contains("allowlist"));
        let err = toml::from_str::<AppConfig>("allowlist = ['home.example.com']").unwrap_err();
        assert!(err.to_string().contains("allowlist_names"), "{err}");
    }

    #[test]
    fn misspelled_settings_are_rejected() {
        assert!(toml::from_str::<AppConfig>("treshold = 3").is_err());
        assert!(toml::from_str::<AppConfig>("[[watch]]\nservice = \"sshd\"\nport = 22").is_err());
    }

    #[test]
    fn validate_rejects_settings_that_cannot_work() {
        for bad in [
            "ban_growth = []",
            "ban_growth = [0]",
            "ipv6_prefix = 16",
            "ipv6_prefix = 129",
            "max_tracked = 0",
            "max_bans_per_minute = 0",
            "ban_secs = 86400\nban_growth = [1, 400]",
            "watch = []",
        ] {
            let cfg: AppConfig = toml::from_str(bad).unwrap();
            assert!(validate(&cfg).is_err(), "{bad} should be rejected");
        }
        assert!(validate(&toml::from_str("").unwrap()).is_ok());
    }

    #[test]
    fn a_log_keeps_the_general_limits_it_does_not_set() {
        let cfg: AppConfig = toml::from_str(
            "threshold = 4\nban_secs = 60\n[[watch]]\nservice = 'a'\n\
             [[watch]]\nservice = 'b'\nthreshold = 20",
        )
        .unwrap();
        let limits = |watch| {
            let l = cfg.limits(watch);
            (l.threshold, l.window_secs, l.ban_secs)
        };
        assert_eq!(limits(0), (4, 600, 60));
        assert_eq!(limits(1), (20, 600, 60));
        assert!(!cfg.watch[0].has_own_limits() && cfg.watch[1].has_own_limits());
    }

    #[test]
    fn ssh_logins_are_found_under_both_names_of_the_service() {
        // Debian and Ubuntu call it ssh, the others sshd.
        for name in ["ssh", "sshd"] {
            let text = format!("[[watch]]\nservice = '{name}'");
            let cfg: AppConfig = toml::from_str(&text).unwrap();
            assert_eq!(cfg.watch[0].journal(), ["-u", "sshd", "-u", "ssh"]);
        }
        let other: AppConfig = toml::from_str(
            "[[watch]]\nservice = 'sshd-lan'\n[[watch]]\nservice = 'ssh'\nfilter = 'x'",
        )
        .unwrap();
        assert_eq!(other.watch[0].journal(), ["-u", "sshd-lan"]);
        assert_eq!(other.watch[1].journal(), ["-u", "ssh"]);
    }

    #[test]
    fn port_scans_have_limits_of_their_own() {
        let cfg: AppConfig = toml::from_str(
            "threshold = 50\nwindow_secs = 9000\n[[watch]]\nfilter = 'port-scan'\n\
             [[watch]]\nfilter = 'port-scan'\nthreshold = 8",
        )
        .unwrap();
        assert_eq!(validate(&cfg), Ok(()));
        assert!(cfg.watch[0].has_own_limits());
        let first = cfg.limits(0);
        assert_eq!((first.threshold, first.window_secs), (5, 60));
        assert_eq!(cfg.limits(1).threshold, 8);
        // Only the kernel can write these, unlike a unit or a name.
        assert_eq!(cfg.watch[0].journal(), ["_TRANSPORT=kernel"]);
    }

    #[test]
    fn port_scan_settings_that_make_no_sense_are_refused() {
        for bad in [
            "[[watch]]\nfilter = 'port-scan'\nservice = 'ufw'",
            "[[watch]]\nfilter = 'port-scan'\nfile = '/var/log/ufw.log'",
        ] {
            let err = validate(&toml::from_str(bad).unwrap()).unwrap_err();
            assert!(err.contains("port-scan"), "{bad}: {err}");
        }
    }

    #[test]
    fn enforcing_needs_a_config_only_root_can_change() {
        assert!(only_root_can_change(0, 0o100644));
        assert!(!only_root_can_change(1000, 0o100644));
        assert!(!only_root_can_change(0, 0o100664));
        assert!(!only_root_can_change(0, 0o100646));
    }

    #[test]
    fn a_watch_needs_one_source_and_a_filter_that_fits() {
        let check = |toml: &str| validate(&toml::from_str(toml).unwrap());
        for good in [
            "[[watch]]\nservice = 'postfix'\nfilter = 'postfix'",
            "[[watch]]\nfile = '/var/log/nginx/access.log'\nfilter = 'nginx'",
            "[[watch]]\ncontainer = 'immich_server'\nfilter = 'immich'",
            "[[watch]]\nservice = 'sshd'\nalert_only = true",
            "[[watch]]\nfile = '/srv/app.log'\nfilter = 'nginx'\nalert_only = true",
            "blocklists = ['blocklist-de-ssh', 'spamhaus-drop']",
            "blocklists = ['/etc/vortexwall/mine.txt', 'https://example.com/bans.txt']",
        ] {
            assert_eq!(check(good), Ok(()), "{good}");
        }
        for (bad, why) in [
            ("[[watch]]\nfilter = 'nginx'", "service"),
            (
                "[[watch]]\ncontainer = 'a'\nservice = 'b'\nfilter = 'immich'",
                "one of",
            ),
            ("[[watch]]\ncontainer = 'a b'\nfilter = 'immich'", "a b"),
            ("[[watch]]\ncontainer = 'a'", "container"),
            (
                "[[watch]]\nservice = 'a'\nfile = '/b'\nfilter = 'nginx'",
                "service",
            ),
            (
                "[[watch]]\nfile = 'relative.log'\nfilter = 'nginx'",
                "relative.log",
            ),
            // auth.log lines start with a date and host, which sshd's filter
            // doesn't expect: it would silently never match.
            ("[[watch]]\nfile = '/var/log/auth.log'", "service"),
            ("blocklists = ['firehol']", "firehol"),
            // Limits of its own are held to the same rules, and named.
            (
                "[[watch]]\nservice = 'web'\nthreshold = 0",
                "web: threshold",
            ),
            (
                "[[watch]]\nservice = 'web'\nwindow_secs = 0",
                "web: window_secs",
            ),
            (
                "[[watch]]\nservice = 'web'\nban_secs = 31536000",
                "web: ban_secs",
            ),
        ] {
            let err = check(bad).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }
}
