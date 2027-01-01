//! Notes for the daemon about bans someone lifted with `--unban`, `--teardown`
//! or the terminal interface, so it doesn't put them back after a reboot.
//!
//! Those run as root, while the directory belongs to the service's own user,
//! which must not be able to trick root into writing elsewhere. So every note
//! is a new file: creating one never follows a link or touches a file that is
//! already there.

use crate::net::Net;
use crate::{state, unix_now};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const PREFIX: &str = "lifted-";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lift {
    /// Seconds since 1970.
    pub at: u64,
    /// `None`: every ban.
    pub net: Option<Net>,
}

/// Tell the daemon, now or when it next starts.
pub fn note(net: Option<Net>) -> io::Result<()> {
    let lift = Lift {
        at: unix_now(),
        net,
    };
    match leave(&state::default_dir(), &lift) {
        // No directory: the service never ran, so it has nothing to put back.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io::Error::other(format!(
            "lifted, but it may come back after a reboot: {e}"
        ))),
        Ok(()) => Ok(()),
    }
}

fn leave(dir: &Path, lift: &Lift) -> io::Result<()> {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = dir.join(format!("{PREFIX}{unique}-{}", std::process::id()));
    let mut file = fs::File::create_new(path)?;
    let what = lift.net.map_or("all".to_string(), |net| net.to_string());
    file.write_all(format!("{} {what}\n", lift.at).as_bytes())?;
    // Root's umask may keep the service from reading it. The directory itself
    // is closed to everyone else.
    file.set_permissions(fs::Permissions::from_mode(0o644))
}

/// Read and remove every note.
pub fn take(dir: &Path) -> Vec<Lift> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut lifts = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(PREFIX) {
            continue;
        }
        let path = entry.path();
        let text = fs::read_to_string(&path).unwrap_or_default();
        // Still being written: leave it for next time.
        if text.is_empty() {
            continue;
        }
        match parse(&text) {
            Some(lift) => lifts.push(lift),
            None => eprintln!("[bans] ignored a damaged note: {}", path.display()),
        }
        if let Err(e) = fs::remove_file(&path) {
            eprintln!("[bans] couldn't remove {}: {e}", path.display());
        }
    }
    lifts
}

fn parse(text: &str) -> Option<Lift> {
    let (at, what) = text.trim_end().split_once(' ')?;
    let net = match what {
        "all" => None,
        net => Some(net.parse().ok()?),
    };
    Some(Lift {
        at: at.parse().ok()?,
        net,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_are_read_once() {
        let dir = std::env::temp_dir().join(format!("vortexwall-lifts-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let one = Lift {
            at: 5,
            net: Some("2001:db8:1:2::/64".parse().unwrap()),
        };
        let all = Lift { at: 6, net: None };
        leave(&dir, &one).unwrap();
        leave(&dir, &all).unwrap();
        for entry in fs::read_dir(&dir).unwrap() {
            let mode = entry.unwrap().metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o444, 0o444, "the service must be able to read it");
        }
        fs::write(dir.join("lifted-damaged"), "x").unwrap();
        fs::write(dir.join("state.json"), "{}").unwrap();

        let mut lifts = take(&dir);
        lifts.sort_by_key(|lift| lift.at);
        assert_eq!(lifts, vec![one, all]);
        assert!(take(&dir).is_empty());
        assert!(dir.join("state.json").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_note_can_not_be_forged_into_something_else() {
        assert_eq!(parse("5 everything"), None);
        assert_eq!(parse("soon all"), None);
        assert_eq!(parse(""), None);
    }
}
