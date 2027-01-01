//! Shared blocklists: addresses other people already caught. Off by default,
//! and download-only — nothing about this machine is ever sent anywhere.
//!
//! Downloading happens in a separate service (`--update-blocklists`) that has
//! no power over the firewall; the daemon that has it has no network access.

use crate::net::Net;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

/// Addresses change hands, so a list that stopped updating is dropped.
const MAX_AGE: Duration = Duration::from_secs(7 * 86_400);
/// The providers ask for no more than about one download a day.
const MIN_AGE: Duration = Duration::from_secs(20 * 3600);

pub struct Source {
    pub name: &'static str,
    /// (file name, address)
    files: &'static [(&'static str, &'static str)],
}

pub const SOURCES: &[Source] = &[
    Source {
        name: "blocklist-de-ssh",
        files: &[(
            "blocklist-de-ssh.txt",
            "https://lists.blocklist.de/lists/ssh.txt",
        )],
    },
    Source {
        name: "spamhaus-drop",
        files: &[
            (
                "spamhaus-drop-v4.json",
                "https://www.spamhaus.org/drop/drop_v4.json",
            ),
            (
                "spamhaus-drop-v6.json",
                "https://www.spamhaus.org/drop/drop_v6.json",
            ),
        ],
    },
];

pub fn find(name: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.name == name)
}

/// systemd passes the service's own directory in `$CACHE_DIRECTORY`.
pub fn default_dir() -> PathBuf {
    std::env::var_os("CACHE_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/cache/vortexwall"))
}

/// Never blocked, whatever a list says: private, local and special ranges.
const RESERVED: [&str; 13] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
    "::/16",
    "64:ff9b::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// The usable entries of a list: one address or range per line, or one JSON
/// object per line with a "cidr". Everything else is skipped.
fn parse(text: &str) -> Vec<Net> {
    let reserved: Vec<Net> = RESERVED.iter().filter_map(|r| r.parse().ok()).collect();
    text.lines()
        .filter_map(|line| {
            if line.starts_with('{') {
                let entry: serde_json::Value = serde_json::from_str(line).ok()?;
                entry.get("cidr")?.as_str()?.parse().ok()
            } else {
                line.split(['#', ';']).next()?.trim().parse().ok()
            }
        })
        .filter(|net: &Net| !net.is_huge() && !reserved.iter().any(|r| r.overlaps(net)))
        .collect()
}

/// Everything on the chosen lists, from the last download.
pub fn read(names: &[String], dir: &Path, now: SystemTime) -> Vec<Net> {
    let files = names.iter().filter_map(|n| find(n)).flat_map(|s| s.files);
    let mut nets: Vec<Net> = files
        .filter_map(|(file, _)| {
            let path = dir.join(file);
            if age(&path, now)? > MAX_AGE {
                return None;
            }
            Some(parse(&std::fs::read_to_string(path).ok()?))
        })
        .flatten()
        .collect();
    nets.sort_unstable();
    nets.dedup();
    nets
}

/// `None` if the file isn't there.
fn age(path: &Path, now: SystemTime) -> Option<Duration> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(now.duration_since(modified).unwrap_or_default())
}

/// How long ago a list was last downloaded, and whether it is still in use.
/// `None` if it never was. A list of several files is as old as its oldest.
pub fn freshness(name: &str, dir: &Path, now: SystemTime) -> Option<(Duration, bool)> {
    let files = find(name)?.files.iter();
    let ages: Option<Vec<Duration>> = files.map(|(file, _)| age(&dir.join(file), now)).collect();
    let oldest = ages?.into_iter().max()?;
    Some((oldest, oldest <= MAX_AGE))
}

/// Download the chosen lists. One that fails keeps its previous copy.
/// Returns how many failed.
pub fn update(names: &[String], dir: &Path) -> usize {
    let mut failed = 0;
    for (file, url) in names.iter().filter_map(|n| find(n)).flat_map(|s| s.files) {
        let path = dir.join(file);
        if age(&path, SystemTime::now()).is_some_and(|age| age < MIN_AGE) {
            println!("[blocklists] {file}: downloaded less than a day ago, skipped");
            continue;
        }
        match download(url, &path) {
            Ok(count) => println!("[blocklists] {file}: {count} entries"),
            Err(e) => {
                eprintln!("[blocklists] {file}: {e}");
                failed += 1;
            }
        }
    }
    failed
}

fn download(url: &str, path: &Path) -> io::Result<usize> {
    let part = path.with_extension("part");
    let output = Command::new("curl")
        .args(["-fsSL", "--proto", "=https", "--max-time", "60"])
        .args(["--max-filesize", "20000000", "--user-agent"])
        .arg(concat!(
            "vortexwall/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/cybercoretech/vortexwall)"
        ))
        .arg("-o")
        .arg(&part)
        .arg(url)
        .output()?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(io::Error::other(format!("download failed: {why}")));
    }
    // An error page or an emptied list must not replace a good copy.
    let count = parse(&std::fs::read_to_string(&part)?).len();
    if count == 0 {
        return Err(io::Error::other(
            "no addresses in the download, kept the old copy",
        ));
    }
    std::fs::rename(&part, path)?;
    Ok(count)
}

#[cfg(test)]
mod tests;
