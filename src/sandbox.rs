//! Locks up the process that reads the logs. Strangers choose what is in
//! them, so if they ever find a hole in the reading, there must be nothing
//! behind it.

use landlock::{
    path_beneath_rules, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, ABI,
};
use rustix::thread::{self, CapabilitySet, CapabilitySets};

/// Give up everything but reading, for this thread, the ones it starts, and
/// every program they run. There is no way back. Returns how much of it this
/// kernel can enforce.
pub fn enter() -> Result<&'static str, String> {
    drop_privileges().map_err(|e| format!("couldn't give up privileges: {e}"))?;
    match restrict().map_err(|e| format!("couldn't set up the sandbox: {e}"))? {
        RulesetStatus::FullyEnforced => Ok("sandboxed"),
        RulesetStatus::PartiallyEnforced => Ok("sandboxed, as far as this older kernel can"),
        RulesetStatus::NotEnforced => {
            Ok("without privileges, but this kernel has no Landlock to sandbox it")
        }
    }
}

fn drop_privileges() -> rustix::io::Result<()> {
    // Root may need this one to read logs that belong to others. The service
    // doesn't have it in the first place.
    let held = thread::capabilities(None)?.permitted;
    let keep = held & CapabilitySet::DAC_READ_SEARCH;
    thread::set_no_new_privs(true)?;
    thread::clear_ambient_capability_set()?;
    thread::set_capabilities(
        None,
        CapabilitySets {
            effective: keep,
            permitted: keep,
            inheritable: CapabilitySet::empty(),
        },
    )
}

/// No writing, no network, and no signals to other processes.
fn restrict() -> Result<RulesetStatus, landlock::RulesetError> {
    let abi = ABI::V6;
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))?
        .handle_access(AccessNet::from_all(abi))?
        .scope(Scope::from_all(abi))?
        .create()?
        .add_rules(path_beneath_rules(["/"], AccessFs::from_read(abi)))?
        .add_rules(path_beneath_rules(["/dev/null"], AccessFs::WriteFile))?
        .restrict_self()?;
    Ok(status.ruleset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    // The sandbox holds for one thread, so the other tests don't notice.
    #[test]
    fn nothing_but_reading_is_left() {
        let file = std::env::temp_dir().join(format!("vortexwall-sandbox-{}", std::process::id()));
        std::fs::write(&file, "before").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (path, address) = (file.clone(), listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let how_much = enter().unwrap();
            let left = thread::capabilities(None).unwrap();
            assert!((left.permitted - CapabilitySet::DAC_READ_SEARCH).is_empty());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");
            if how_much != "sandboxed" {
                eprintln!("not tested further: {how_much}");
                return;
            }
            assert!(std::fs::write(&path, "after").is_err());
            assert!(std::fs::remove_file(&path).is_err());
            assert!(std::net::TcpStream::connect(address).is_err());
            // Programs it runs are locked up too, and can't signal us.
            let shell = Command::new("sh")
                .args(["-c", "kill -0 $PPID"])
                .stderr(Stdio::null())
                .status();
            assert!(!shell.unwrap().success());
        })
        .join()
        .unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "before");
        std::fs::remove_file(&file).unwrap();
    }
}
