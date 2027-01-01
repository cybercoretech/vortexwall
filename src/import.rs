//! Turns fail2ban's settings into a VortexWall config (`--import-fail2ban`).
//! It only reads, and prints the result. Whatever it can't carry over it
//! says, because a service someone thinks is protected is worse than one they
//! know isn't.

mod ini;

use crate::config::{self, AppConfig};
use crate::names;
use crate::net::Net;
use crate::state::{duration, printable};
use ini::Ini;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// fail2ban's own defaults.
const MAXRETRY: u64 = 5;
const TEN_MINUTES: u64 = 600;
const YEAR: u64 = 365 * 86_400;

pub struct Import {
    pub config: String,
    /// Jails VortexWall takes over.
    pub carried: Vec<String>,
    /// Jails it doesn't, and why.
    pub skipped: Vec<(String, String)>,
    /// What to look at before using the config.
    pub check: Vec<String>,
}

/// One log to watch.
#[derive(Debug, PartialEq)]
struct Watch {
    /// "service" or "file".
    kind: &'static str,
    source: String,
    filter: &'static str,
    /// Limits that differ from the general ones, as config lines.
    own: Vec<(&'static str, u64)>,
}

impl Watch {
    fn is_same_log(&self, other: &Watch) -> bool {
        (self.kind, &self.source, self.filter) == (other.kind, &other.source, other.filter)
    }
}

struct Limits {
    maxretry: u64,
    findtime: u64,
    /// `None`: for good.
    bantime: Option<u64>,
}

/// Reads jails one by one, noting what needs a look.
struct Importer<'a> {
    ini: Ini,
    /// Whether systemd has a unit of this name.
    has_unit: &'a dyn Fn(&str) -> bool,
    check: Vec<String>,
}

pub fn import(dir: &Path, has_unit: &dyn Fn(&str) -> bool) -> Result<Import, String> {
    let ini = Ini::read(dir, "jail")?;
    if ini.files == 0 {
        return Err(format!("no jail.conf or jail.local in {}", dir.display()));
    }
    let jails: Vec<String> = ini.sections().cloned().collect();
    let mut from = Importer {
        ini,
        has_unit,
        check: Vec::new(),
    };

    let mut found: Vec<(String, Vec<Watch>)> = Vec::new();
    let (mut carried, mut skipped) = (Vec::new(), Vec::new());
    for jail in jails.iter().filter(|jail| *jail != "INCLUDES") {
        let enabled = from.get(jail, "enabled").unwrap_or_default();
        if !["1", "on", "true", "yes"].contains(&enabled.to_lowercase().as_str()) {
            continue;
        }
        match from.watches(jail) {
            Ok(watches) => {
                found.push((jail.clone(), watches));
                carried.push(jail.clone());
            }
            Err(why) => skipped.push((jail.clone(), why)),
        }
    }
    if carried.is_empty() && skipped.is_empty() {
        return Err(format!("no jail in {} is enabled", dir.display()));
    }
    let mut watches: Vec<Watch> = Vec::new();
    if carried.is_empty() {
        let service = from.ssh_service();
        from.check.push(format!(
            "none of your jails has a match, so this watches SSH ({service}) instead"
        ));
        watches.push(Watch {
            kind: "service",
            source: service,
            filter: config::SSHD,
            own: Vec::new(),
        });
    }

    // The general limits. SSH is what most people tuned.
    let main = match carried.iter().find(|jail| *jail == "sshd") {
        Some(sshd) => sshd.clone(),
        None => carried.first().map_or("DEFAULT".to_string(), String::clone),
    };
    let limits = from.limits(&main);
    let (ban_secs, growth) = from.ban_times(&main, limits.bantime);
    for (jail, mut logs) in found {
        if jail != main {
            let own = from.own_limits(&jail, &limits, ban_secs, &growth);
            logs.iter_mut().for_each(|watch| watch.own = own.clone());
        }
        for watch in logs {
            match watches.iter().find(|w| w.is_same_log(&watch)) {
                None => watches.push(watch),
                Some(first) if first.own == watch.own => {}
                Some(_) => from.note(format!(
                    "{jail}: {} is already watched with other limits, so its own aren't used",
                    watch.source
                )),
            }
        }
    }
    let (allowlist, names) = from.allowlist(&carried, &main);
    from.mail(&carried);

    let config = write(&limits, ban_secs, &growth, &allowlist, &names, &watches);
    let cfg: AppConfig =
        toml::from_str(&config).map_err(|e| format!("the result isn't valid: {e}"))?;
    config::validate(&cfg).map_err(|e| format!("the result isn't valid: {e}"))?;
    Ok(Import {
        config,
        carried,
        skipped,
        check: from.check,
    })
}

/// Filters for programs of which VortexWall reads another log than fail2ban.
const OTHER_LOG: [&str; 16] = [
    "asterisk",
    "authentik",
    "forgejo",
    "gitea",
    "gitlab",
    "immich",
    "jellyfin",
    "keycloak",
    "mariadb",
    "mysql",
    "mysqld",
    "mysqld-auth",
    "postgres",
    "postgresql",
    "roundcube",
    "roundcube-auth",
];

pub const APPS: &str = "https://github.com/cybercoretech/vortexwall/blob/main/docs/apps.md";

/// Red Hat and Arch call it httpd.
fn apache_log() -> &'static str {
    let httpd = "/var/log/httpd/access_log";
    if Path::new(httpd).exists() {
        httpd
    } else {
        "/var/log/apache2/access.log"
    }
}

fn file_watch(source: String, filter: &'static str) -> Watch {
    Watch {
        kind: "file",
        source,
        filter,
        own: Vec::new(),
    }
}

impl Importer<'_> {
    /// A setting, or `None` with a note if it can't be worked out.
    fn get(&mut self, jail: &str, key: &str) -> Option<String> {
        match self.ini.get(jail, key) {
            Ok(value) => value,
            Err(e) => {
                self.note(format!("{jail}: couldn't work out {key}, because {e}"));
                None
            }
        }
    }

    fn note(&mut self, note: String) {
        if !self.check.contains(&note) {
            self.check.push(note);
        }
    }

    fn ssh_service(&self) -> String {
        // Debian and Ubuntu call it ssh.
        let name = if (self.has_unit)("ssh") {
            "ssh"
        } else {
            config::SSHD
        };
        name.to_string()
    }

    /// The logs VortexWall should watch for a jail, or why it can't.
    fn watches(&mut self, jail: &str) -> Result<Vec<Watch>, String> {
        let full = self.get(jail, "filter").unwrap_or(jail.to_string());
        let filter = full.split('[').next().unwrap_or_default().trim();
        let service = |source: String, filter| {
            Ok(vec![Watch {
                kind: "service",
                source,
                filter,
                own: Vec::new(),
            }])
        };
        match filter {
            "sshd" => service(self.ssh_service(), config::SSHD),
            "dovecot" => service("dovecot".to_string(), "dovecot"),
            "postfix" | "postfix-sasl" => {
                if filter == "postfix" && !full.contains("mode=auth") {
                    self.note(format!("{jail}: only failed mail logins are counted"));
                }
                let debian = (self.has_unit)("postfix@");
                let unit = if debian { "postfix@-" } else { "postfix" };
                service(unit.to_string(), "postfix")
            }
            "nginx-http-auth" => Ok(self.web(jail, "nginx", "/var/log/nginx/access.log")),
            "nginx-botsearch" => {
                Ok(self.web(jail, "web-scanner", "/var/log/nginx/access.log"))
            }
            "apache-botsearch" | "apache-noscript" => {
                Ok(self.web(jail, "web-scanner", apache_log()))
            }
            "apache-auth" => Ok(self.web(jail, "apache", apache_log())),
            "traefik-auth" => Err(
                "VortexWall reads Traefik's access log as JSON. Set accessLog.format to json, then add it, see \"Watching more than SSH\" in the README"
                    .to_string(),
            ),
            "recidive" => Err(
                "not needed: repeat offenders are banned for longer on their own".to_string(),
            ),
            "dropbear" => service("dropbear".to_string(), "dropbear"),
            "proxmox" | "proxmox-ve" | "pve" => service("pvedaemon".to_string(), "proxmox"),
            "npm" | "nginx-proxy-manager" => Ok(self.web(
                jail,
                "nginx-proxy-manager",
                "/data/logs/proxy-host-1_access.log",
            )),
            name if OTHER_LOG.contains(&name) => Err(format!(
                "VortexWall can watch it, but reads another log. See {APPS}"
            )),
            "exim-spam" => Err("VortexWall only counts failed mail logins, not spam".to_string()),
            name => self.app(jail, name),
        }
    }

    /// Programs of which both read the same log file.
    fn app(&mut self, jail: &str, name: &str) -> Result<Vec<Watch>, String> {
        let apps = [
            ("authelia", "authelia"),
            ("bitwarden", "vaultwarden"),
            ("exim", "exim"),
            ("grafana", "grafana"),
            ("haproxy", "haproxy"),
            ("hass", "home-assistant"),
            ("home-assistant", "home-assistant"),
            ("homeassistant", "home-assistant"),
            ("nextcloud", "nextcloud"),
            ("proftpd", "proftpd"),
            ("squid", "squid"),
            ("vaultwarden", "vaultwarden"),
            ("vsftpd", "vsftpd"),
        ];
        let known = apps.iter().find(|(start, _)| name.starts_with(start));
        let Some((_, filter)) = known else {
            return Err(format!(
                "no filter for \"{name}\" yet. You can write one, see \"Your own filters\" in the README"
            ));
        };
        let files = self.log_files(jail);
        if files.is_empty() {
            return Err("its log file wasn't found".to_string());
        }
        self.note(format!(
            "{jail}: read {APPS} about which addresses {filter} believes"
        ));
        Ok(files
            .into_iter()
            .map(|file| file_watch(file, filter))
            .collect())
    }

    /// fail2ban reads a web server's error log, VortexWall its access log.
    fn web(&mut self, jail: &str, filter: &'static str, usual: &str) -> Vec<Watch> {
        let logs = self.get(jail, "logpath").unwrap_or_default();
        let mut files = expand(&logs.replace("error", "access"));
        if files.is_empty() {
            files.push(usual.to_string());
        }
        for file in &files {
            self.note(format!(
                "{jail}: VortexWall reads the access log, so check that {file} is the right one"
            ));
        }
        files
            .into_iter()
            .map(|file| file_watch(file, filter))
            .collect()
    }

    fn log_files(&mut self, jail: &str) -> Vec<String> {
        expand(&self.get(jail, "logpath").unwrap_or_default())
    }

    /// A time setting, or `default` with a note if it makes no sense.
    fn time(&mut self, jail: &str, key: &str, default: u64) -> i64 {
        let default = i64::try_from(default).unwrap_or(i64::MAX);
        let Some(text) = self.get(jail, key) else {
            return default;
        };
        seconds(&text).unwrap_or_else(|| {
            self.note(format!("{jail}: couldn't read {key} = {text}"));
            default
        })
    }

    fn limits(&mut self, jail: &str) -> Limits {
        let maxretry = match self.get(jail, "maxretry") {
            None => MAXRETRY,
            Some(text) => text.parse().ok().filter(|n| *n > 0).unwrap_or_else(|| {
                self.note(format!("{jail}: couldn't read maxretry = {text}"));
                MAXRETRY
            }),
        };
        let findtime = self.time(jail, "findtime", TEN_MINUTES);
        Limits {
            maxretry,
            findtime: u64::try_from(findtime)
                .ok()
                .filter(|secs| *secs > 0)
                .unwrap_or(TEN_MINUTES),
            bantime: u64::try_from(self.time(jail, "bantime", TEN_MINUTES)).ok(),
        }
    }

    /// What to set on a jail's logs because it differs from the general limits.
    fn own_limits(
        &mut self,
        jail: &str,
        general: &Limits,
        general_ban: u64,
        growth: &[u32],
    ) -> Vec<(&'static str, u64)> {
        let own = self.limits(jail);
        let mut differs = Vec::new();
        if own.maxretry != general.maxretry {
            differs.push(("threshold", own.maxretry));
        }
        if own.findtime != general.findtime {
            differs.push(("window_secs", own.findtime));
        }
        if own.bantime != general.bantime {
            // Repeat offenders' bans must stay within a year too.
            let longest = growth.iter().copied().max().unwrap_or(1).max(1);
            let most = YEAR / u64::from(longest);
            let secs = own.bantime.unwrap_or(YEAR).clamp(1, most);
            if own.bantime != Some(secs) {
                let had = own.bantime.map_or("forever".to_string(), duration);
                self.note(format!(
                    "{jail}: bans start at {} instead of {had}, because they grow up to a year",
                    duration(secs)
                ));
            }
            if secs != general_ban {
                differs.push(("ban_secs", secs));
            }
        }
        differs
    }

    fn ban_times(&mut self, jail: &str, bantime: Option<u64>) -> (u64, Vec<u32>) {
        let Some(secs) = bantime.filter(|secs| (1..YEAR).contains(secs)) else {
            self.note("bantime: VortexWall bans for a year at most, so this uses a year".into());
            return (YEAR, vec![1]);
        };
        let increment = self.get(jail, "bantime.increment").unwrap_or_default();
        let grows = ["1", "on", "true", "yes"].contains(&increment.to_lowercase().as_str());
        if !grows {
            self.note(
                "ban_growth: new, repeat offenders are banned for longer each time. Set it to [1] to keep every ban the same"
                    .to_string(),
            );
            let steps = [1u32, 4, 24, 168].into_iter();
            return (
                secs,
                steps.filter(|n| secs * u64::from(*n) <= YEAR).collect(),
            );
        }
        if self.get(jail, "bantime.formula").is_some() {
            self.note(
                "ban_growth: your own bantime.formula isn't carried over, bans double each time"
                    .to_string(),
            );
        }
        let factor: f64 = self
            .get(jail, "bantime.factor")
            .and_then(|f| f.parse().ok())
            .filter(|f: &f64| f.is_finite() && *f > 0.0)
            .unwrap_or(1.0);
        let longest = match self.get(jail, "bantime.maxtime").map(|t| seconds(&t)) {
            Some(Some(max)) => u64::try_from(max).unwrap_or(YEAR).clamp(secs, YEAR),
            _ => YEAR,
        };
        let multipliers: Vec<u32> = self
            .get(jail, "bantime.multipliers")
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect();
        let steps = if multipliers.is_empty() {
            (0..=20).map(|n| 1 << n).collect()
        } else {
            multipliers
        };
        let most = (longest / secs) as f64;
        let mut growth: Vec<u32> = steps
            .into_iter()
            .map(|n: u32| (f64::from(n) * factor).round().clamp(1.0, most) as u32)
            .collect();
        growth.dedup();
        (secs, growth)
    }

    fn allowlist(&mut self, jails: &[String], main: &str) -> (BTreeSet<Net>, BTreeSet<String>) {
        let (mut allowed, mut names) = (BTreeSet::new(), BTreeSet::new());
        for jail in jails.iter().map(String::as_str).chain([main]) {
            let listed = self.get(jail, "ignoreip").unwrap_or_default();
            for entry in listed.split(|c: char| c.is_whitespace() || c == ',') {
                match entry.parse::<Net>() {
                    _ if entry.is_empty() => {}
                    // Never banned anyway.
                    Ok(net) if net.to_string() == "127.0.0.0/8" || net.to_string() == "::1" => {}
                    Ok(net) => {
                        allowed.insert(net);
                    }
                    Err(_) if names::check(entry).is_ok() => {
                        names.insert(entry.to_string());
                    }
                    Err(why) => self.note(format!("allowlist: {why}")),
                }
            }
            if self
                .get(jail, "ignorecommand")
                .is_some_and(|c| !c.is_empty())
            {
                self.note(format!("{jail}: ignorecommand isn't carried over"));
            }
        }
        if !names.is_empty() {
            self.note(
                "allowlist_names: needs its timer, systemctl enable --now vortexwall-names.timer"
                    .to_string(),
            );
        }
        (allowed, names)
    }

    fn mail(&mut self, jails: &[String]) {
        for jail in jails {
            let action = self.ini.get(jail, "action").ok().flatten();
            if action.is_some_and(|action| action.contains("mail")) {
                self.note(
                    "emails about bans: set them up again, see \"Ban notifications\" in the README"
                        .to_string(),
                );
            }
        }
    }
}

/// The files in a `logpath`, one pattern per line. Only the file name may
/// have a `*`. A plain path counts whether or not it is there.
pub fn expand(logpath: &str) -> Vec<String> {
    let mut files = Vec::new();
    for line in logpath.lines() {
        // "tail" or "head" can follow the path.
        let Some(path) = line.split_whitespace().next().map(PathBuf::from) else {
            continue;
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let Some((start, end)) = name.split_once('*') else {
            files.push(path.display().to_string());
            continue;
        };
        let entries = path.parent().and_then(|dir| fs::read_dir(dir).ok());
        for entry in entries.into_iter().flatten().flatten() {
            let found = entry.file_name().to_string_lossy().into_owned();
            let fits = found.len() >= start.len() + end.len();
            if fits && found.starts_with(start) && found.ends_with(end) {
                files.push(entry.path().display().to_string());
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

/// fail2ban's times: "600", "10m", "1h 30min", "-1".
fn seconds(text: &str) -> Option<i64> {
    let mut rest = text.trim();
    if let Ok(plain) = rest.parse() {
        return Some(plain);
    }
    let mut total: i64 = 0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: i64 = rest[..digits].parse().ok()?;
        rest = rest[digits..].trim_start();
        let end = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let unit = match rest[..end].to_lowercase().as_str() {
            "s" | "ss" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "mm" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hh" | "hour" | "hours" => 3600,
            "d" | "dd" | "day" | "days" => 86_400,
            "w" | "ww" | "week" | "weeks" => 604_800,
            "mo" | "mon" | "month" | "months" => 2_629_800,
            "y" | "yy" | "year" | "years" => 31_557_600,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(unit)?)?;
        rest = rest[end..].trim_start();
    }
    (!text.trim().is_empty()).then_some(total)
}

fn write(
    limits: &Limits,
    ban_secs: u64,
    growth: &[u32],
    allowlist: &BTreeSet<Net>,
    names: &BTreeSet<String>,
    watches: &[Watch],
) -> String {
    let allowed: Vec<String> = allowlist.iter().map(|net| format!("\"{net}\"")).collect();
    let mut text = format!(
        "# Made by vortexwall --import-fail2ban. config.example.toml explains every setting.\n\n\
         threshold = {}\nwindow_secs = {}\nban_secs = {ban_secs}\nban_growth = {growth:?}\n\
         allowlist = [{}]\n",
        limits.maxretry,
        limits.findtime,
        allowed.join(", ")
    );
    if !names.is_empty() {
        let names: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
        text.push_str(&format!("allowlist_names = [{}]\n", names.join(", ")));
    }
    for watch in watches {
        let source = toml::Value::String(watch.source.clone());
        text.push_str(&format!("\n[[watch]]\n{} = {source}\n", watch.kind));
        if watch.filter != config::SSHD {
            text.push_str(&format!("filter = \"{}\"\n", watch.filter));
        }
        for (setting, value) in &watch.own {
            text.push_str(&format!("{setting} = {value}\n"));
        }
    }
    text
}

pub fn systemd_has(unit: &str) -> bool {
    [
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ]
    .iter()
    .any(|dir| Path::new(dir).join(format!("{unit}.service")).exists())
}

/// The config goes to standard output, everything else to standard error, so
/// `vortexwall --import-fail2ban > config.toml` just works.
pub fn run(dir: &Path) -> Result<(), String> {
    let result = import(dir, &systemd_has)?;
    print!("{}", result.config);
    explain(&result);
    Ok(())
}

/// What was carried over, and what wasn't.
pub fn explain(result: &Import) {
    let say = |line: String| eprintln!("{}", printable(&line));
    if !result.carried.is_empty() {
        say(format!("Carried over: {}", result.carried.join(", ")));
    }
    if !result.skipped.is_empty() {
        eprintln!("\nNOT carried over:");
        for (jail, why) in &result.skipped {
            say(format!("  {jail}: {why}"));
        }
    }
    eprintln!("\nDifferent from fail2ban:");
    say("  A banned address is blocked completely, not only on one port.".to_string());
    say("  Failures add up per address over all logs without limits of their own.".to_string());
    if !result.check.is_empty() {
        eprintln!("\nPlease check:");
        for note in &result.check {
            say(format!("  {note}"));
        }
    }
}

#[cfg(test)]
mod tests;
