//! What systemd, nftables and the disk say right now.

use crate::config::{self, AppConfig};
use crate::net::Net;
use crate::state::{duration, printable, State};
use crate::{blocked, blocklist, names, nft, state, unix_now};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Mode {
    Enforcing,
    DryRun,
    #[default]
    Stopped,
}

#[derive(Debug, Clone)]
pub struct List {
    pub name: String,
    /// How many entries, or why it isn't used.
    pub entries: Result<usize, String>,
    /// Seconds since the download. `None` for a file of your own.
    pub age: Option<u64>,
}

/// What only root may see.
#[derive(Debug, Clone)]
pub struct Private {
    pub table: Result<bool, String>,
    /// Each ban, and when it ends.
    pub bans: Result<Vec<(Net, u64)>, String>,
    pub paused_until: Option<u64>,
    pub state: Result<State, String>,
    pub lists: Vec<List>,
    /// What the names on the allowlist stand for.
    pub names: Vec<(String, Result<names::Found, String>)>,
    /// Blocked for good, by hand.
    pub blocked: Result<Vec<blocked::Entry>, String>,
}

#[derive(Debug, Clone, Default)]
pub struct System {
    pub mode: Mode,
    /// "2026-12-29 14:02", from systemd.
    pub since: String,
    pub at_boot: bool,
    pub config: Option<PathBuf>,
    /// Whether the config may decide on real bans.
    pub config_trusted: bool,
    /// `None` without root.
    pub private: Option<Private>,
}

pub fn look(cfg: &AppConfig, config: Option<&Path>, by_hand: &Path) -> System {
    let unit = crate::current_unit();
    let shown = Command::new("systemctl")
        .args(["show", unit, "-p", "ActiveState", "-p", "UnitFileState"])
        .args(["-p", "ActiveEnterTimestamp"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    let mut system = System {
        config: config.map(Path::to_path_buf),
        config_trusted: config.is_none_or(|p| config::check_trusted(p).is_ok()),
        private: root.then(|| look_closer(cfg, by_hand)),
        ..System::default()
    };
    (system.mode, system.since, system.at_boot) = read_unit(unit, &shown);
    system
}

fn read_unit(unit: &str, shown: &str) -> (Mode, String, bool) {
    let get = |key: &str| {
        let mut pairs = shown.lines().filter_map(|l| l.split_once('='));
        pairs.find(|(k, _)| *k == key).map_or("", |(_, v)| v)
    };
    let mode = match (get("ActiveState"), unit) {
        ("active", "vortexwall-enforce") => Mode::Enforcing,
        ("active", _) => Mode::DryRun,
        _ => Mode::Stopped,
    };
    // "Wed 2026-12-23 14:53:40 PST"
    let mut words = get("ActiveEnterTimestamp").split(' ').skip(1);
    let day = words.next().unwrap_or_default();
    let time = words.next().and_then(|t| t.get(..5)).unwrap_or_default();
    let since = format!("{day} {time}").trim().to_string();
    (mode, since, get("UnitFileState") == "enabled")
}

fn look_closer(cfg: &AppConfig, by_hand: &Path) -> Private {
    let now = unix_now();
    let text = |e: std::io::Error| e.to_string();
    let dir = blocklist::default_dir();
    Private {
        table: nft::is_ready().map_err(text),
        bans: nft::bans_with_time()
            .map(|bans| bans.into_iter().map(|(n, left)| (n, now + left)).collect())
            .map_err(text),
        paused_until: nft::paused().ok().flatten().map(|left| now + left),
        state: State::load(&state::default_path()),
        lists: cfg
            .blocklists
            .iter()
            .map(|name| {
                let list = blocklist::load(name, &dir, SystemTime::now(), true);
                List {
                    name: blocklist::label(name),
                    age: list.as_ref().ok().and_then(|l| l.age).map(|a| a.as_secs()),
                    entries: list.map(|l| l.nets.len()),
                }
            })
            .collect(),
        names: names::status(&cfg.allowlist_names, &dir, now),
        blocked: blocked::read(by_hand),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Check {
    Ok,
    Problem,
    Unknown,
}

/// Is everything in order? What was looked at, and how it is.
pub fn checks(cfg: &AppConfig, system: &System) -> Vec<(Check, String, String)> {
    let ok = |good: bool| if good { Check::Ok } else { Check::Problem };
    let mut all = Vec::new();
    let mut add = |check, name: &str, text: String| all.push((check, name.to_string(), text));

    let boot = match system.at_boot {
        true => "starts at boot",
        false => "does not start at boot",
    };
    let (running, what) = match system.mode {
        Mode::Enforcing => (true, format!("enforcing since {}, {boot}", system.since)),
        Mode::DryRun => (
            true,
            format!("only watching since {}, {boot}", system.since),
        ),
        Mode::Stopped => (false, "not running".to_string()),
    };
    add(ok(running && system.at_boot), "Service", what);

    match &system.config {
        None => add(
            Check::Ok,
            "Config",
            "no file, using the defaults. To make one: vortexwall --guided-setup".into(),
        ),
        Some(path) => {
            let (who, trusted) = match system.config_trusted {
                true => ("only root can change it", true),
                false => ("others can change it, so no real bans", false),
            };
            add(ok(trusted), "Config", format!("{who}: {}", path.display()));
        }
    }
    let mut filters: Vec<&str> = cfg.watch.iter().map(|w| w.filter.as_str()).collect();
    filters.sort_unstable();
    filters.dedup();
    let mut filters = format!("{}: none could be fooled", filters.join(", "));
    // Easy to forget after trying one out.
    let reported: Vec<String> = (cfg.watch.iter().enumerate())
        .filter(|(_, watch)| watch.alert_only)
        .map(|(index, _)| cfg.label(index))
        .collect();
    if !reported.is_empty() {
        filters += &format!(". Only reported: {}", reported.join(", "));
    }
    add(Check::Ok, "Filters", filters);

    let Some(private) = &system.private else {
        for name in ["Firewall table", "Ban history", "Blocklists"] {
            add(Check::Unknown, name, "only root can check".into());
        }
        return all;
    };
    add_private(system.mode == Mode::Enforcing, private, &mut add);
    all
}

fn add_private(enforcing: bool, private: &Private, add: &mut dyn FnMut(Check, &str, String)) {
    let (check, text) = match &private.table {
        Ok(true) => (Check::Ok, "in place".to_string()),
        Ok(false) if enforcing => (Check::Problem, "missing; rebuilt within a minute".into()),
        Ok(false) => (Check::Ok, "none, which is right when not enforcing".into()),
        Err(e) => (
            Check::Problem,
            printable(e.lines().next().unwrap_or_default()),
        ),
    };
    add(check, "Firewall table", text);
    match &private.state {
        Ok(state) => {
            let n = state.offenders.len();
            let some = if n == 1 { "address" } else { "addresses" };
            add(Check::Ok, "Ban history", format!("{n} {some} on record"));
        }
        Err(e) => add(Check::Problem, "Ban history", printable(e)),
    }
    match &private.blocked {
        Ok(entries) if entries.is_empty() => {}
        Ok(entries) => add(
            Check::Ok,
            "Blocked by hand",
            format!("{} listed", entries.len()),
        ),
        Err(e) => add(Check::Problem, "Blocked by hand", printable(e)),
    }
    for list in &private.lists {
        let (check, text) = match (&list.entries, list.age) {
            (Err(why), _) => (Check::Problem, printable(why)),
            (Ok(entries), None) => (Check::Ok, format!("{entries} listed, your own file")),
            // The timer runs daily; two days means it failed at least once.
            (Ok(entries), Some(age)) => (
                if age < 2 * 86_400 {
                    Check::Ok
                } else {
                    Check::Problem
                },
                format!("{entries} listed, {} old", duration(age)),
            ),
        };
        add(check, &list.name, text);
    }
    for (name, found) in &private.names {
        let (check, text) = match found {
            Ok(found) => match unix_now().saturating_sub(found.at) {
                // Asked every five minutes.
                age @ 3600.. => (
                    Check::Problem,
                    format!(
                        "no answer for {}, was {}",
                        duration(age),
                        names::list(&found.ips)
                    ),
                ),
                _ => (
                    Check::Ok,
                    format!("never banned, now {}", names::list(&found.ips)),
                ),
            },
            Err(why) => (Check::Problem, why.clone()),
        };
        add(check, name, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_running_unit_decides_the_mode() {
        let shown = "ActiveState=active\nUnitFileState=enabled\nActiveEnterTimestamp=Wed 2026-12-23 14:53:40 PST\n";
        assert_eq!(
            read_unit("vortexwall-enforce", shown),
            (Mode::Enforcing, "2026-12-23 14:53".to_string(), true)
        );
        assert_eq!(read_unit("vortexwall", shown).0, Mode::DryRun);
        let off = "ActiveState=inactive\nUnitFileState=\nActiveEnterTimestamp=\n";
        assert_eq!(
            read_unit("vortexwall", off),
            (Mode::Stopped, String::new(), false)
        );
    }
}
