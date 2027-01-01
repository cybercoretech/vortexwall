//! What systemd, nftables and the disk say right now.

use crate::config::{self, AppConfig};
use crate::net::Net;
use crate::state::State;
use crate::{blocked, blocklist, nft, state, unix_now};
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
        blocked: blocked::read(by_hand),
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
