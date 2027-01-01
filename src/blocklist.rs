//! Blocklists: addresses other people already caught, and lists of your own, as
//! a file or a web address. Off by default, and download-only — nothing about this machine is ever sent anywhere.
//!
//! Downloading happens in a separate service (`--update-blocklists`) that has
//! no power over the firewall; the daemon that has it has no network access.

use crate::config;
use crate::net::Net;
use crate::state::{duration, printable};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

/// Why an address can't be on a list, if so.
pub fn check(net: &Net) -> Result<(), String> {
    if net.is_huge() {
        return Err(format!("{net} is too big, that must be a mistake"));
    }
    let reserved = |r: &str| r.parse().is_ok_and(|r: Net| r.overlaps(net));
    if RESERVED.iter().any(|r| reserved(r)) {
        return Err(format!("{net} is a private or special address"));
    }
    Ok(())
}

/// What one line of a list means: an address or range at its start, or a JSON
/// object with a "cidr". `None`: nothing, like a comment.
pub fn entry(line: &str) -> Result<Option<Net>, String> {
    let found: Net = if line.starts_with('{') {
        let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
            return Err("not valid JSON".to_string());
        };
        match entry.get("cidr").and_then(|cidr| cidr.as_str()) {
            Some(cidr) => cidr.parse()?,
            None => return Ok(None),
        }
    } else {
        let words = line.split(['#', ';']).next().unwrap_or_default();
        let first = |c: char| c.is_whitespace() || c == ',';
        match words
            .trim()
            .split(first)
            .next()
            .map(|w| w.trim_matches('"'))
        {
            None | Some("") => return Ok(None),
            Some(word) => word.parse()?,
        }
    };
    check(&found).map(|()| Some(found))
}

/// The usable entries of a list.
fn parse(text: &str) -> Vec<Net> {
    text.lines().filter_map(|l| entry(l).ok()?).collect()
}

/// One entry of `blocklists` in the config.
pub enum List<'a> {
    Known(&'static Source),
    File(&'a Path),
    Url(&'a str),
}

pub fn list(name: &str) -> Result<List<'_>, String> {
    if let Some(known) = find(name) {
        return Ok(List::Known(known));
    }
    if name.starts_with('/') {
        return Ok(List::File(Path::new(name)));
    }
    let Some((scheme, rest)) = name.split_once("://") else {
        let known: Vec<&str> = SOURCES.iter().map(|s| s.name).collect();
        return Err(format!(
            "unknown blocklist \"{name}\"; use {}, the full path of a file, or an https:// address",
            known.join(", ")
        ));
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    // Whoever can change a list on its way here can have anyone blocked.
    if scheme != "https" || host.is_empty() {
        return Err(format!(
            "blocklist \"{}\" must be an https:// address",
            label(name)
        ));
    }
    if host.contains('@') {
        return Err("a blocklist address can't have a password in it".to_string());
    }
    if name.contains(|c: char| c.is_control() || c.is_whitespace() || "\"\\".contains(c)) {
        return Err(format!(
            "blocklist \"{}\" has a character in it that can't be in an address",
            label(name)
        ));
    }
    Ok(List::Url(name))
}

/// What to call a list. An address can have a secret behind the "?".
pub fn label(name: &str) -> String {
    printable(name.split('?').next().unwrap_or(name))
}

/// Where the download of a web address is kept (its FNV-1a hash).
fn file_name(url: &str) -> String {
    let hash = url.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("own-{hash:016x}.txt")
}

/// (file name, address) of everything a list downloads.
fn downloads(list: &List) -> Vec<(String, String)> {
    match list {
        List::Known(source) => {
            let files = source.files.iter();
            files.map(|(f, u)| (f.to_string(), u.to_string())).collect()
        }
        List::File(_) => Vec::new(),
        List::Url(url) => vec![(file_name(url), url.to_string())],
    }
}

#[derive(Default)]
pub struct Loaded {
    pub nets: Vec<Net>,
    /// Lines that should be an address but can't be used, and why.
    pub skipped: Vec<String>,
    /// Since the download. `None` for a file of your own.
    pub age: Option<Duration>,
}

impl Loaded {
    fn add(&mut self, text: &str) {
        for (index, line) in text.lines().enumerate() {
            match entry(line) {
                Ok(net) => self.nets.extend(net),
                Err(why) => {
                    let start: String = printable(line).chars().take(40).collect();
                    let number = index + 1;
                    self.skipped
                        .push(format!("line {number}: \"{start}\": {why}"));
                }
            }
        }
    }
}

/// What is on one list, from the file or the last download. `enforce`: it
/// decides on real bans, so only root may have written the file.
pub fn load(name: &str, dir: &Path, now: SystemTime, enforce: bool) -> Result<Loaded, String> {
    let list = list(name)?;
    let mut loaded = Loaded::default();
    if let List::File(path) = list {
        let text = std::fs::read_to_string(path).map_err(|e| format!("can't be read: {e}"))?;
        if enforce {
            config::check_trusted(path)?;
        }
        loaded.add(&text);
        return Ok(loaded);
    }
    for (file, _) in downloads(&list) {
        let path = dir.join(file);
        let age = age(&path, now).ok_or("never downloaded; is its timer on?")?;
        if age > MAX_AGE {
            return Err(format!("{} old, too old to use", duration(age.as_secs())));
        }
        loaded.age = loaded.age.max(Some(age));
        loaded.add(&std::fs::read_to_string(path).map_err(|e| e.to_string())?);
    }
    Ok(loaded)
}

/// Everything on the chosen lists, and what is wrong with any of them.
pub fn read(names: &[String], dir: &Path, now: SystemTime) -> (Vec<Net>, Vec<String>) {
    let (mut nets, mut problems) = (Vec::new(), Vec::new());
    for name in names {
        match load(name, dir, now, true) {
            Ok(loaded) => nets.extend(loaded.nets),
            Err(why) => problems.push(format!("{}: {why}", label(name))),
        }
    }
    (nets, problems)
}

/// `None` if the file isn't there.
fn age(path: &Path, now: SystemTime) -> Option<Duration> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(now.duration_since(modified).unwrap_or_default())
}

/// Download the chosen lists. One that fails keeps its previous copy.
/// Returns how many failed.
pub fn update(names: &[String], dir: &Path) -> usize {
    let mut failed = 0;
    for name in names {
        let Ok(list) = list(name) else { continue };
        let name = label(name);
        for (file, url) in downloads(&list) {
            let path = dir.join(file);
            let fresh = age(&path, SystemTime::now()).is_some_and(|age| age < MIN_AGE);
            // Your own server can be asked as often as you like.
            if fresh && matches!(list, List::Known(_)) {
                println!("[blocklists] {name}: downloaded less than a day ago, skipped");
                continue;
            }
            match download(&url, &path) {
                Ok(count) => println!("[blocklists] {name}: {count} entries"),
                Err(e) => {
                    eprintln!("[blocklists] {name}: {e}");
                    failed += 1;
                }
            }
        }
    }
    failed
}

fn download(url: &str, path: &Path) -> io::Result<usize> {
    let part = path.with_extension("part");
    let mut curl = Command::new("curl")
        .args([
            "-fsSL",
            "--globoff",
            "--proto",
            "=https",
            "--max-time",
            "60",
        ])
        .args(["--max-filesize", "20000000", "--user-agent"])
        .arg(concat!(
            "vortexwall/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/cybercoretech/vortexwall)"
        ))
        .arg("-o")
        .arg(&part)
        // Not as an argument, where every user could see a secret in it.
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = curl.stdin.take() {
        // `list` refused quotes, backslashes and line breaks.
        stdin.write_all(format!("url = \"{url}\"\n").as_bytes())?;
    }
    let output = curl.wait_with_output()?;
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
