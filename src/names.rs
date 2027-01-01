//! Names in the allowlist, for addresses that change: `allowlist_names`.
//!
//! Looking them up happens in a separate service (`--update-names`), because
//! the daemon has no access to the network. It only reads the result.

use crate::net::Net;
use crate::state::duration;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

/// Without an answer for this long, the last one is probably wrong by now.
const MAX_AGE: u64 = 7 * 86_400;
/// Most addresses one name can allow.
const MAX_ADDRESSES: usize = 16;

/// The last answer for a name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    pub ips: Vec<IpAddr>,
    pub at: u64,
}

fn file(dir: &Path) -> PathBuf {
    dir.join("names.json")
}

/// Like "home.example.com". Its last part starts with a letter, so an address
/// with a typo in it is never taken for a name.
pub fn check(name: &str) -> Result<(), String> {
    let part = |part: &str| {
        (1..=63).contains(&part.len())
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    let last = name.rsplit_once('.').map_or("", |(_, last)| last);
    let good = name.len() <= 253
        && name.split('.').all(part)
        && last.starts_with(|c: char| c.is_ascii_alphabetic());
    match good {
        true => Ok(()),
        false => Err(format!(
            "allowlist_names: \"{name}\" is not a name like home.example.com \
             (addresses go in allowlist)"
        )),
    }
}

fn read(dir: &Path) -> BTreeMap<String, Found> {
    let text = std::fs::read_to_string(file(dir)).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_default()
}

/// The last answer for each name, or why there is none to use.
pub fn status(names: &[String], dir: &Path, now: u64) -> Vec<(String, Result<Found, String>)> {
    let mut known = read(dir);
    let status = names.iter().map(|name| {
        let found = match known.remove(name) {
            None => Err("not looked up yet; is vortexwall-names.timer on?".to_string()),
            Some(found) => match now.saturating_sub(found.at) {
                age if age > MAX_AGE => Err(format!("the last answer is {} old", duration(age))),
                _ => Ok(found),
            },
        };
        (name.clone(), found)
    });
    status.collect()
}

/// What the names stand for now, and what is wrong with any of them.
/// `v6_prefix`: a home has a whole block, and its devices change addresses.
pub fn load(names: &[String], dir: &Path, now: u64, v6_prefix: u8) -> (Vec<Net>, Vec<String>) {
    let (mut nets, mut problems) = (Vec::new(), Vec::new());
    for (name, found) in status(names, dir, now) {
        match found {
            Ok(found) => nets.extend(found.ips.iter().map(|ip| Net::block(*ip, v6_prefix))),
            Err(why) => problems.push(format!("{name}: {why}")),
        }
    }
    (nets, problems)
}

pub fn resolve(name: &str) -> io::Result<Vec<IpAddr>> {
    Ok((name, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
}

/// Look every name up. One that fails keeps its last answer. Returns how many
/// failed.
pub fn update(
    names: &[String],
    dir: &Path,
    now: u64,
    resolve: impl Fn(&str) -> io::Result<Vec<IpAddr>>,
) -> io::Result<usize> {
    let mut known = read(dir);
    known.retain(|name, _| names.contains(name));
    let mut failed = 0;
    for name in names {
        let answer = resolve(name).and_then(|mut ips| {
            ips.retain(|ip| !ip.is_unspecified() && !ip.is_multicast());
            ips.sort_unstable();
            ips.dedup();
            ips.truncate(MAX_ADDRESSES);
            match ips.is_empty() {
                true => Err(io::Error::other("no address")),
                false => Ok(ips),
            }
        });
        match answer {
            Ok(ips) => {
                if known.get(name).is_none_or(|before| before.ips != ips) {
                    println!("[names] {name}: {}", list(&ips));
                }
                known.insert(name.clone(), Found { ips, at: now });
            }
            Err(e) => {
                eprintln!("[names] {name}: {e}");
                failed += 1;
            }
        }
    }
    let part = dir.join("names.part");
    std::fs::write(&part, serde_json::to_string(&known)?)?;
    std::fs::rename(&part, file(dir))?;
    Ok(failed)
}

pub fn list(ips: &[IpAddr]) -> String {
    let ips: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
    ips.join(", ")
}

#[cfg(test)]
mod tests;
