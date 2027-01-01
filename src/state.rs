//! What has to outlive a restart: who was banned before (repeat offenders
//! stay out longer) and who logged in (they are not locked out).

use crate::net::Net;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// All times are seconds since 1970.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub times: u32,
    pub banned_at: u64,
    pub until: u64,
    /// The log that caught it. Empty in history written before 0.4.
    #[serde(default)]
    pub source: String,
    /// The log lines behind the latest ban.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub offenders: BTreeMap<Net, Record>,
    /// Last successful login from each address.
    pub logins: BTreeMap<Net, u64>,
}

/// systemd passes the service's own directory in `$STATE_DIRECTORY`.
pub fn default_dir() -> PathBuf {
    std::env::var_os("STATE_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/vortexwall"))
}

pub fn default_path() -> PathBuf {
    default_dir().join("state.json")
}

impl State {
    /// A missing file is a fresh start; an unreadable or damaged one is an
    /// error for the caller to decide about.
    pub fn load(path: &Path) -> Result<State, String> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("{} is damaged: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(format!("can't read {}: {e}", path.display())),
        }
    }

    /// Written to a temporary file first, so a crash can't leave half a file.
    /// Owner-only: people do type passwords into the username prompt.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(serde_json::to_string(self)?.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    }

    /// The latest ban of an address. `None` if it never had one.
    pub fn find(&self, ip: &IpAddr) -> Option<(Net, Record)> {
        let mut records = self.offenders.iter();
        let (net, record) = records.find(|(net, _)| net.contains(ip))?;
        Some((*net, record.clone()))
    }
}

impl Record {
    /// Why this address is, or was last, banned.
    pub fn explain(&self, net: &Net, now: u64) -> String {
        let status = if self.until > now {
            format!("ban ends in {}", duration(self.until - now))
        } else {
            format!("last ban ended {} ago", duration(now - self.until))
        };
        let plural = if self.times == 1 { "time" } else { "times" };
        let mut text = format!("{net}: banned {} {plural}, {status}\n", self.times);
        for line in &self.evidence {
            text.push_str(&format!("  {}\n", printable(line)));
        }
        text
    }
}

/// Log text is the attacker's; don't let it drive the terminal, or reorder
/// what is shown around it.
pub fn printable(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

/// "2d 3h", "4h 10m", "45s": the two largest units.
pub fn duration(secs: u64) -> String {
    let parts = [
        (secs / 86_400, "d"),
        (secs / 3600 % 24, "h"),
        (secs / 60 % 60, "m"),
        (secs % 60, "s"),
    ];
    let shown: Vec<String> = parts
        .iter()
        .skip_while(|(n, _)| *n == 0)
        .take(2)
        .filter(|(n, _)| *n > 0)
        .map(|(n, unit)| format!("{n}{unit}"))
        .collect();
    if shown.is_empty() {
        "0s".to_string()
    } else {
        shown.join(" ")
    }
}

#[cfg(test)]
mod tests;
