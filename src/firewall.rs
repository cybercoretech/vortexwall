//! Keeps what is in nftables the way the daemon wants it: after a restart,
//! a reboot, or another tool wiping the ruleset. nftables stays the authority
//! on what is banned right now; the engine's history is used to rebuild it.

use crate::engine::Engine;
use crate::net::Net;
use crate::{blocked, blocklist, config, nft, unix_now};
use std::io;
use std::path::Path;
use std::time::SystemTime;

/// The addresses blocklists block, and the ones they may not.
#[derive(Default, PartialEq)]
struct Lists {
    blocked: Vec<Net>,
    allowed: Vec<Net>,
}

/// What this daemon has put in the firewall, besides the bans: those are in
/// the engine's history.
#[derive(Default)]
pub struct Firewall {
    lists: Lists,
    /// What was wrong with the lists, to report it once.
    problems: Vec<String>,
    /// When a pause ends, so a rebuilt table keeps it.
    paused_until: u64,
}

/// Get the firewall ready at startup, with the bans from before.
///
/// If the table is still there, only the daemon was restarted, and a ban that
/// is missing from it was lifted. If it is gone, so are all bans: the machine
/// was restarted, or another tool wiped the firewall. Then they are put back.
pub fn start(engine: &mut Engine, table_survived: bool) -> io::Result<()> {
    let now = unix_now();
    if table_survived {
        return follow_bans(engine);
    }
    let bans = engine.active_bans(now);
    if !bans.is_empty() {
        nft::restore(&bans)?;
        println!("[bans] put back {} from before", bans.len());
    }
    Ok(())
}

/// Take over what nftables says about bans, and lift the ones of addresses that
/// are on the allowlist by now: a name can stand for a new one any time.
fn follow_bans(engine: &mut Engine) -> io::Result<()> {
    let mut listed = nft::list_banned()?;
    for net in listed.iter().filter(|net| engine.is_allowlisted(net)) {
        nft::lift(*net)?;
        println!("[bans] lifted {net}: it is on the allowlist now");
    }
    listed.retain(|net| !engine.is_allowlisted(net));
    engine.keep_only(&listed, unix_now());
    Ok(())
}

/// Bring the blocklists in the firewall up to date: after a new download, a
/// new login, an address blocked by hand, or a rebuilt table.
pub fn refresh_lists(
    firewall: &mut Firewall,
    cfg: &config::AppConfig,
    by_hand: &Path,
    engine: &Engine,
) -> io::Result<()> {
    let (mut nets, mut problems) = blocklist::read(
        &cfg.blocklists,
        &blocklist::default_dir(),
        SystemTime::now(),
    );
    let trusted = match by_hand.exists() {
        true => config::check_trusted(by_hand).and_then(|()| blocked::read(by_hand)),
        false => Ok(Vec::new()),
    };
    let by_hand: Vec<Net> = match trusted {
        Ok(entries) => entries.iter().map(|e| e.net).collect(),
        Err(e) => {
            problems.push(e);
            Vec::new()
        }
    };
    nets.extend(&by_hand);
    nets.sort_unstable();
    nets.dedup();
    for problem in problems.iter().filter(|p| !firewall.problems.contains(p)) {
        eprintln!("[blocklists] not used: {problem}");
    }
    firewall.problems = problems;

    let wanted = Lists {
        allowed: match nets.is_empty() {
            true => Vec::new(),
            false => engine.never_blocked(&by_hand, unix_now()),
        },
        blocked: nets,
    };
    if wanted == firewall.lists {
        return Ok(());
    }
    nft::set_blocklists(&wanted.blocked, &wanted.allowed)?;
    if wanted.blocked != firewall.lists.blocked {
        println!(
            "[blocklists] blocking {} listed addresses and ranges",
            wanted.blocked.len()
        );
    }
    firewall.lists = wanted;
    Ok(())
}

/// Rebuild the table, with every unexpired ban, if something removed it.
pub fn check_table(firewall: &mut Firewall, engine: &mut Engine) -> io::Result<()> {
    if nft::is_ready()? {
        follow_bans(engine)?;
        firewall.paused_until = nft::paused()?.map_or(0, |left| unix_now() + left);
        return Ok(());
    }
    let bans = engine.active_bans(unix_now());
    eprintln!(
        "[nftables] table was removed by something else — rebuilding it with {} ban(s)",
        bans.len()
    );
    nft::setup()?;
    if let Some(left @ 1..) = firewall.paused_until.checked_sub(unix_now()) {
        nft::pause(left)?;
    }
    let lists = &firewall.lists;
    nft::set_blocklists(&lists.blocked, &lists.allowed)?;
    nft::restore(&bans)
}

/// Ban a block. If nftables refuses, the table may just have been wiped, so
/// check it and try once more before giving up.
pub fn ban(net: Net, secs: u64, firewall: &mut Firewall, engine: &mut Engine) -> io::Result<()> {
    if nft::ban(net, secs).is_err() {
        check_table(firewall, engine)?;
        nft::ban(net, secs)?;
    }
    Ok(())
}
