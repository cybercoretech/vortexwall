//! Addresses blocked for good, by hand: `blocked.txt`, next to the config.
//! A plain text file, so it can also be edited or copied to another server.

use crate::config::AppConfig;
use crate::engine::Engine;
use crate::net::Net;
use crate::state::{self, printable, State};
use crate::{blocklist, nft, unix_now};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const HEADER: &str = "\
# Blocked for good by VortexWall, one address or range per line.
# Changes here are picked up within a minute.
";

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub net: Net,
    /// What is behind the # on its line.
    pub note: String,
}

/// Where the file is. `config`: the one given on the command line.
pub fn path(config: Option<&Path>) -> PathBuf {
    config
        .and_then(Path::parent)
        .unwrap_or(Path::new("/etc/vortexwall"))
        .join("blocked.txt")
}

/// Everything blocked by hand. No file is the same as an empty one.
pub fn read(path: &Path) -> Result<Vec<Entry>, String> {
    Ok(text(path)?.lines().filter_map(entry).collect())
}

fn text(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other.map_err(|e| format!("{}: {e}", path.display())),
    }
}

fn entry(line: &str) -> Option<Entry> {
    let (_, note) = line.split_once('#').unwrap_or((line, ""));
    Some(Entry {
        net: blocklist::entry(line).ok()??,
        note: printable(note.trim()),
    })
}

/// Block an address or range for good. Returns what to tell the user.
///
/// One that logged in recently may be the user's own, so that needs `force`.
pub fn add(
    path: &Path,
    cfg: &AppConfig,
    net: Net,
    note: &str,
    force: bool,
) -> Result<String, String> {
    blocklist::check(&net)?;
    if let Some(own) = cfg.allowlist.iter().find(|own| own.overlaps(&net)) {
        if !net.covers(own) {
            return Err(format!(
                "{net} is on the allowlist ({own}), which always wins"
            ));
        }
    }
    let now = unix_now();
    let state = State::load(&state::default_path()).unwrap_or_default();
    let logins = Engine::new(cfg.clone(), state).trusted_logins(now);
    guard(&net, &logins, force)?;

    let before = text(path)?;
    if before.lines().filter_map(entry).any(|e| e.net == net) {
        return Ok(format!("{net} is already blocked for good"));
    }
    let day = jiff::ZonedDateTime::now().strftime("%Y-%m-%d").to_string();
    save(path, &with(&before, &net, &format!("{day} {note}")))?;
    // The daemon does it within a minute anyway.
    match nft::block(net) {
        Ok(()) if !force => Ok(format!("{net} is blocked for good")),
        _ => Ok(format!(
            "{net} is blocked for good, within a minute if VortexWall is enforcing"
        )),
    }
}

/// Don't let anyone lock themselves out by accident.
fn guard(net: &Net, logins: &[Net], force: bool) -> Result<(), String> {
    match logins.iter().find(|login| login.overlaps(net)) {
        Some(login) if !force => Err(format!(
            "{login} logged in here recently, and could be you. Use --block {net} --force if it isn't"
        )),
        _ => Ok(()),
    }
}

fn with(before: &str, net: &Net, note: &str) -> String {
    let mut text = if before.is_empty() { HEADER } else { before }.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("{net}  # {}\n", printable(note.trim())));
    text
}

/// Take an entry off. Returns what to tell the user.
pub fn remove(path: &Path, net: Net) -> Result<String, String> {
    let before = text(path)?;
    let Some(after) = without(&before, &net) else {
        let around = before
            .lines()
            .filter_map(entry)
            .find(|e| e.net.covers(&net));
        return Err(match around {
            Some(e) => format!("{net} is part of {0}: use --unblock {0}", e.net),
            None => format!("{net} isn't in {}", path.display()),
        });
    };
    save(path, &after)?;
    Ok(format!("{net} can connect again within a minute"))
}

fn without(before: &str, net: &Net) -> Option<String> {
    let gone = |line: &&str| entry(line).is_some_and(|e| e.net == *net);
    before.lines().any(|line| gone(&line)).then(|| {
        let kept = before.lines().filter(|line| !gone(line));
        kept.map(|line| format!("{line}\n")).collect()
    })
}

/// In one step, so the daemon never reads half a file.
fn save(path: &Path, text: &str) -> Result<(), String> {
    let write = || {
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let part = path.with_extension("part");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&part)?;
        file.write_all(text.as_bytes())?;
        // The service isn't root, and root's umask may keep it from reading.
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        fs::rename(&part, path)
    };
    write().map_err(|e: io::Error| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Net {
        s.parse().unwrap()
    }

    #[test]
    fn entries_come_and_go_and_the_rest_of_the_file_stays() {
        let one = with("", &net("203.0.113.9"), "2026-12-31 scanner");
        assert!(one.starts_with(HEADER));
        let mine = format!("{one}# my notes\n198.51.100.0/24 # old");
        let two = with(&mine, &net("2001:db8::/48"), "a\nb");
        let entries: Vec<Entry> = two.lines().filter_map(entry).collect();
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.net, e.note.as_str()))
                .collect::<Vec<_>>(),
            [
                (net("203.0.113.9"), "2026-12-31 scanner"),
                (net("198.51.100.0/24"), "old"),
                // A note can't add a line of its own.
                (net("2001:db8::/48"), "a?b"),
            ]
        );
        let back = without(&two, &net("203.0.113.9")).unwrap();
        assert!(back.contains("# my notes\n198.51.100.0/24 # old\n"));
        assert!(!back.contains("203.0.113.9"));
        assert_eq!(without(&back, &net("198.51.100.7")), None, "only a part");
    }

    #[test]
    fn saving_and_removing_work_on_disk() {
        let dir = std::env::temp_dir().join(format!("vortexwall-blocked-{}", std::process::id()));
        let path = path(Some(&dir.join("config.toml")));
        assert_eq!(read(&path), Ok(vec![]), "no file yet");
        save(&path, &with("", &net("203.0.113.0/24"), "x")).unwrap();
        assert_eq!(read(&path).unwrap()[0].net, net("203.0.113.0/24"));
        let err = remove(&path, net("203.0.113.9")).unwrap_err();
        assert!(err.contains("--unblock 203.0.113.0/24"), "{err}");
        remove(&path, net("203.0.113.0/24")).unwrap();
        assert_eq!(read(&path), Ok(vec![]));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn refuses_what_would_lock_someone_out_or_do_nothing() {
        let cfg: AppConfig = toml::from_str("allowlist = [\"203.0.113.0/24\"]").unwrap();
        let never = Path::new("/nonexistent/blocked.txt");
        for (bad, why) in [
            ("192.168.1.5", "private"),
            ("8.0.0.0/7", "too big"),
            ("203.0.113.9", "allowlist"),
        ] {
            let err = add(never, &cfg, net(bad), "", true).unwrap_err();
            assert!(err.contains(why), "{err}");
        }
        let logins = [net("198.51.100.7")];
        let err = guard(&net("198.51.100.0/24"), &logins, false).unwrap_err();
        assert!(err.contains("could be you"), "{err}");
        assert_eq!(guard(&net("198.51.100.0/24"), &logins, true), Ok(()));
        assert_eq!(guard(&net("198.51.100.8"), &logins, false), Ok(()));
    }
}
