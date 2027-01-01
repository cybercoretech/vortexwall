//! Turns fail2ban's settings into a VortexWall config (`--import-fail2ban`).
//! It only reads, and prints the result. Whatever it can't carry over it
//! says, because a service someone thinks is protected is worse than one they
//! know isn't.

mod ini;

use crate::config::{self, AppConfig};
use crate::net::Net;
use crate::state::{duration, printable};
use ini::Ini;
use std::collections::{BTreeMap, BTreeSet};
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
}

struct Limits {
    maxretry: u64,
    findtime: u64,
    /// `None`: for good.
    bantime: Option<u64>,
}

impl Limits {
    fn describe(&self) -> [(&'static str, String); 3] {
        let forever = || "forever".to_string();
        [
            ("maxretry", self.maxretry.to_string()),
            ("findtime", duration(self.findtime)),
            ("bantime", self.bantime.map_or_else(forever, duration)),
        ]
    }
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

    let mut watches: Vec<Watch> = Vec::new();
    let (mut carried, mut skipped) = (Vec::new(), Vec::new());
    for jail in jails.iter().filter(|jail| *jail != "INCLUDES") {
        let enabled = from.get(jail, "enabled").unwrap_or_default();
        if !["1", "on", "true", "yes"].contains(&enabled.to_lowercase().as_str()) {
            continue;
        }
        match from.watches(jail) {
            Ok(found) => {
                for watch in found {
                    if !watches.contains(&watch) {
                        watches.push(watch);
                    }
                }
                carried.push(jail.clone());
            }
            Err(why) => skipped.push((jail.clone(), why)),
        }
    }
    if carried.is_empty() && skipped.is_empty() {
        return Err(format!("no jail in {} is enabled", dir.display()));
    }
    if carried.is_empty() {
        let service = from.ssh_service();
        from.check.push(format!(
            "none of your jails has a match, so this watches SSH ({service}) instead"
        ));
        watches.push(Watch {
            kind: "service",
            source: service,
            filter: config::SSHD,
        });
    }

    // VortexWall has one set of limits. SSH is what most people tuned.
    let main = match carried.iter().find(|jail| *jail == "sshd") {
        Some(sshd) => sshd.clone(),
        None => carried.first().map_or("DEFAULT".to_string(), String::clone),
    };
    let limits = from.limits(&main);
    from.compare(&carried, &limits, &main);
    let (ban_secs, growth) = from.ban_times(&main, limits.bantime);
    let allowlist = from.allowlist(&carried, &main);
    from.mail(&carried);

    let config = write(&limits, ban_secs, &growth, &allowlist, &watches);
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
            "nginx-http-auth" => Ok(self.nginx(jail)),
            "traefik-auth" => Err(
                "VortexWall reads Traefik's access log as JSON. Set accessLog.format to json, then add it, see \"Watching more than SSH\" in the README"
                    .to_string(),
            ),
            "recidive" => Err(
                "not needed: repeat offenders are banned for longer on their own".to_string(),
            ),
            name if name.starts_with("vaultwarden") || name.starts_with("bitwarden") => {
                let files = self.log_files(jail);
                if files.is_empty() {
                    return Err("its log file wasn't found".to_string());
                }
                self.note(format!(
                    "{jail}: read \"Before you add one\" in the README, about X-Real-IP"
                ));
                Ok(files
                    .into_iter()
                    .map(|source| Watch {
                        kind: "file",
                        source,
                        filter: "vaultwarden",
                    })
                    .collect())
            }
            _ => Err(format!(
                "no filter for \"{filter}\" yet. You can write one, see \"Your own filters\" in the README"
            )),
        }
    }

    /// fail2ban reads nginx's error log, VortexWall its access log.
    fn nginx(&mut self, jail: &str) -> Vec<Watch> {
        let logs = self.get(jail, "logpath").unwrap_or_default();
        let mut files = expand(&logs.replace("error", "access"));
        if files.is_empty() {
            files.push("/var/log/nginx/access.log".to_string());
        }
        for file in &files {
            self.note(format!(
                "{jail}: VortexWall reads the access log, so check that {file} is the right one"
            ));
        }
        files
            .into_iter()
            .map(|source| Watch {
                kind: "file",
                source,
                filter: "nginx",
            })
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

    /// Point out the limits that get lost.
    fn compare(&mut self, jails: &[String], main: &Limits, main_jail: &str) {
        let used = main.describe();
        // (setting, its value) and the jails that had it.
        let mut lost: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
        for jail in jails {
            let own = self.limits(jail).describe();
            for (setting, used) in own.into_iter().zip(&used) {
                if setting != *used {
                    lost.entry(setting).or_default().push(jail);
                }
            }
        }
        for ((key, had), jails) in lost {
            let used = used.iter().find(|(name, _)| *name == key);
            let used = used.map_or("", |(_, value)| value);
            self.note(format!(
                "{key}: VortexWall has one limit for all logs, {used} (from {main_jail}). You had {had} for {}",
                jails.join(", ")
            ));
        }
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

    fn allowlist(&mut self, jails: &[String], main: &str) -> BTreeSet<Net> {
        let mut allowed = BTreeSet::new();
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
                    Err(_) => self.note(format!(
                        "allowlist: takes addresses only, so add the address of {entry} yourself"
                    )),
                }
            }
            if self
                .get(jail, "ignorecommand")
                .is_some_and(|c| !c.is_empty())
            {
                self.note(format!("{jail}: ignorecommand isn't carried over"));
            }
        }
        allowed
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
fn expand(logpath: &str) -> Vec<String> {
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
    for watch in watches {
        let source = toml::Value::String(watch.source.clone());
        text.push_str(&format!("\n[[watch]]\n{} = {source}\n", watch.kind));
        if watch.filter != config::SSHD {
            text.push_str(&format!("filter = \"{}\"\n", watch.filter));
        }
    }
    text
}

fn systemd_has(unit: &str) -> bool {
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
    say("  Failures in all watched logs add up per address.".to_string());
    if !result.check.is_empty() {
        eprintln!("\nPlease check:");
        for note in &result.check {
            say(format!("  {note}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
