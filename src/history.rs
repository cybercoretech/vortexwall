//! What already happened, read back from the logs, and what other settings
//! would have made of it. Nothing here touches the firewall.

use crate::config::{AppConfig, WatchConfig};
use crate::detector;
use crate::engine::{Action, Engine, Seen};
use crate::lines::{Lines, MAX_LINE};
use crate::net::Net;
use crate::reader::{Journal, JOURNAL_FIELDS};
use crate::state::State;
use jiff::{civil, tz::TimeZone, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::process::{Command, Stdio};

/// Only the end of a bigger log file is read.
const MAX_FILE: u64 = 100_000_000;

/// One log line that matters, already read.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Entry {
    /// Which `[[watch]]` it is from.
    pub watch: usize,
    pub at: u64,
    pub seen: Seen,
}

/// Hand every line of one log since `since` to `each`, with its time.
/// Returns false if the log couldn't be read, or its lines have no times.
pub fn read(watch: &WatchConfig, since: u64, until: u64, mut each: impl FnMut(u64, &str)) -> bool {
    match &watch.file {
        Some(file) => {
            let Ok(mut file) = std::fs::File::open(file) else {
                return false;
            };
            let size = file.metadata().map_or(0, |m| m.len());
            let skipped = size.saturating_sub(MAX_FILE);
            if file.seek(SeekFrom::Start(skipped)).is_err() {
                return false;
            }
            let (mut lines, mut timed) = (0u64, 0u64);
            each_line(file.take(MAX_FILE), |raw| {
                let line = String::from_utf8_lossy(raw);
                lines += 1;
                if let Some(at) = line_time(&line) {
                    timed += 1;
                    if (since..=until).contains(&at) {
                        each(at, &line);
                    }
                }
            });
            lines == 0 || timed > 0
        }
        None => {
            let mut journal = Journal::default();
            let child = Command::new("journalctl")
                .args(watch.journal())
                .args(["-o", "json", "--all", "-q", "--no-pager", JOURNAL_FIELDS])
                .arg(format!("--since=@{since}"))
                .arg(format!("--until=@{until}"))
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            let Ok(mut child) = child else { return false };
            if let Some(stdout) = child.stdout.take() {
                each_line(stdout, |raw| {
                    if let Some((at, line)) = journal_entry(raw, &mut journal) {
                        each(at, &line);
                    }
                });
            }
            child.wait().is_ok()
        }
    }
}

fn each_line(input: impl Read, mut each: impl FnMut(&[u8])) {
    let mut input = BufReader::new(input);
    let mut lines = Lines::new(MAX_LINE);
    while let Ok(bytes @ [_, ..]) = input.fill_buf() {
        lines.feed(bytes, &mut each);
        let read = bytes.len();
        input.consume(read);
    }
    lines.finish(each);
}

fn journal_entry(raw: &[u8], journal: &mut Journal) -> Option<(u64, String)> {
    let entry: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let micros: u64 = entry.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
    Some((micros / 1_000_000, journal.message(&entry)?))
}

/// When a line in a log file was written, for the formats the built-in
/// filters read from files. Times without a zone are local.
fn line_time(line: &str) -> Option<u64> {
    if line.starts_with('{') {
        return json_time(&serde_json::from_str(line).ok()?);
    }
    // Squid: seconds. Home Assistant: a date, a time and a zone. Keycloak: a
    // date and a time with a comma in it.
    let mut words = line.split(' ');
    let (first, second) = (words.next()?, words.next().unwrap_or_default());
    if let Some(secs) = first.parse::<f64>().ok().filter(|secs| *secs > 1e9) {
        return Some(secs as u64);
    }
    // PostgreSQL: the same with a zone by name.
    if words.next() == Some("UTC") {
        return format!("{first} {second}Z").parse().ok().and_then(unix);
    }
    // rsyslog: 2026-12-31T23:05:03.590123+01:00.
    if let Ok(at) = first.parse() {
        return unix(at);
    }
    if let Some(at) = written_time(&format!("{first} {}", second.replace(',', "."))) {
        return Some(at);
    }
    // vsftpd: Fri Jan  1 06:12:45 2027.
    let vsftpd = line.split(" [pid ").next().unwrap_or_default();
    if let Ok(at) = civil::DateTime::strptime("%a %b %e %H:%M:%S %Y", vsftpd) {
        return local_time(at);
    }
    // logrus and Grafana: a named field.
    let named = line.strip_prefix("time=\"").or_else(|| {
        let (_, rest) = line.split_once(" t=")?;
        line.starts_with("logger=").then_some(rest)
    });
    if let Some(at) = named.and_then(|t| t.split(['"', ' ']).next()?.parse::<Timestamp>().ok()) {
        return at.as_second().try_into().ok();
    }
    // nginx: [31/Dec/2026:23:05:03 +0000]. Vaultwarden: [2026-12-31 23:05:03.123].
    let mut brackets = line.split('[').skip(1).filter_map(|s| s.split(']').next());
    brackets.find_map(|text| {
        if let Ok(t) = Timestamp::strptime("%d/%b/%Y:%H:%M:%S %z", text) {
            return t.as_second().try_into().ok();
        }
        written_time(text)
    })
}

/// "2026-12-31 23:05:03.123", with or without "+01:00".
fn written_time(text: &str) -> Option<u64> {
    let at = match Timestamp::strptime("%Y-%m-%d %H:%M:%S%.f%:z", text) {
        Ok(at) => at,
        Err(_) => {
            return local_time(civil::DateTime::strptime("%Y-%m-%d %H:%M:%S%.f", text).ok()?);
        }
    };
    at.as_second().try_into().ok()
}

fn unix(at: Timestamp) -> Option<u64> {
    at.as_second().try_into().ok()
}

/// A time without a zone is in the zone of this computer.
fn local_time(at: civil::DateTime) -> Option<u64> {
    let at = at.to_zoned_datetime(TimeZone::system()).ok()?.timestamp();
    at.as_second().try_into().ok()
}

/// The time in a JSON line, under the names programs commonly use for it.
fn json_time(entry: &serde_json::Value) -> Option<u64> {
    let names = ["ts", "time", "timestamp", "@timestamp", "Timestamp", "t"];
    names.iter().find_map(|name| {
        let value = entry.get(name)?;
        if let Some(text) = value.as_str() {
            // Without a zone it is UTC: programs log JSON for other programs.
            let text = text.trim_end_matches(" UTC");
            let at = text
                .parse::<Timestamp>()
                .or_else(|_| format!("{text}Z").parse());
            return at.ok()?.as_second().try_into().ok();
        }
        // Seconds, or else milliseconds.
        let number = value.as_f64()?;
        let secs = if number > 1e11 {
            number / 1000.0
        } else {
            number
        };
        (secs > 0.0).then_some(secs as u64)
    })
}

/// What a set of settings would have done.
#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    /// Addresses that failed at least once.
    pub failed: usize,
    pub banned: BTreeSet<Net>,
    /// Would have been banned, if not for the lockout guard.
    pub spared: BTreeSet<Net>,
}

/// Run the real engine over past log lines. Logins from before `since` still
/// teach the lockout guard, as they would have.
pub fn replay(cfg: &AppConfig, entries: &[Entry], since: u64) -> Outcome {
    let mut engine = Engine::new(cfg.clone(), State::default());
    let mut failed = BTreeSet::new();
    let mut outcome = Outcome::default();
    for entry in entries {
        match entry.seen {
            Seen::Login(_) => {}
            _ if entry.at < since => continue,
            Seen::Ssh(event) => {
                failed.insert(engine.block(event.ip));
            }
            Seen::Failed(ip) | Seen::Probe { ip, .. } => {
                failed.insert(engine.block(ip));
            }
        }
        match engine.take(entry.watch, &entry.seen, "", entry.at) {
            Some(Action::Ban(ban)) => {
                engine.confirm(&ban, entry.at);
                outcome.banned.insert(ban.net);
            }
            Some(Action::Spared(net)) => {
                outcome.spared.insert(net);
            }
            Some(Action::Protected(ip)) => {
                failed.remove(&engine.block(ip));
            }
            _ => {}
        }
    }
    outcome.failed = failed.len();
    outcome
}

/// An address someone logged in from over SSH.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Login {
    pub net: Net,
    /// A private address, which is never banned.
    pub private: bool,
    /// The failures that came closest to a ban, and when that was.
    pub worst: usize,
    pub at: u64,
}

/// Every address that logged in since `since`, the clumsiest first.
pub fn logins(cfg: &AppConfig, entries: &[Entry], since: u64) -> Vec<Login> {
    // Never reaches a ban, so failures keep adding up inside the window.
    let mut endless = cfg.clone();
    endless.threshold = usize::MAX;
    for watch in &mut endless.watch {
        watch.threshold = watch.threshold.and(Some(usize::MAX));
    }
    let mut engine = Engine::new(endless, State::default());
    // How close each one came: failures, and how many would be a ban.
    let mut closest: BTreeMap<Net, (usize, usize)> = BTreeMap::new();
    let recent = entries.iter().filter(|e| e.at >= since);
    let mut found: BTreeMap<Net, Login> = BTreeMap::new();
    for entry in recent.clone() {
        if let Seen::Login(ip) = entry.seen {
            let net = engine.block(ip);
            found.entry(net).or_insert(Login {
                net,
                private: detector::is_never_bannable(&ip),
                worst: 0,
                at: entry.at,
            });
        }
    }
    for entry in recent {
        // Nobody is ever banned for these.
        if cfg.watch.get(entry.watch).is_some_and(|w| w.alert_only) {
            continue;
        }
        let ip = match entry.seen {
            // Blocked connections say nothing about how well someone logs in.
            Seen::Login(_) | Seen::Probe { .. } => continue,
            Seen::Ssh(event) => event.ip,
            Seen::Failed(ip) => ip,
        };
        let net = engine.block(ip);
        let Some(login) = found.get_mut(&net) else {
            continue;
        };
        engine.take(entry.watch, &entry.seen, "", entry.at);
        let failures = engine.failures(engine.counter(entry.watch), &net);
        let limit = cfg.limits(entry.watch).threshold;
        let (most, of) = closest.entry(net).or_insert((0, 1));
        if failures.saturating_mul(*of) > most.saturating_mul(limit) {
            (*most, *of) = (failures, limit);
            (login.worst, login.at) = (failures, entry.at);
        }
    }
    let mut found: Vec<Login> = found.into_values().collect();
    found.sort_by_key(|l| std::cmp::Reverse((l.worst, !l.private, l.at)));
    found
}

#[cfg(test)]
mod tests;
