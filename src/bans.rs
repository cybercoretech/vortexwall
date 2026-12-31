//! The bans this daemon has placed, kept so they can be put back if another
//! tool wipes the nftables ruleset (a firewall reload that starts with
//! `flush ruleset`, for example). nftables stays the authority on what is
//! banned right now; this is only the memory needed to rebuild it.

use crate::net::Net;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct ActiveBans(BTreeMap<Net, u64>);

impl ActiveBans {
    pub fn add(&mut self, net: Net, until: u64) {
        self.0.insert(net, until);
    }

    /// Forget every ban that nftables no longer lists: expired, or lifted by
    /// hand with `--unban`.
    pub fn keep_only(&mut self, listed: &[Net]) {
        self.0.retain(|net, _| listed.contains(net));
    }

    /// Bans that haven't expired, with the seconds each has left.
    pub fn remaining(&self, now: u64) -> Vec<(Net, u64)> {
        self.0
            .iter()
            .filter(|(_, until)| **until > now)
            .map(|(net, until)| (*net, *until - now))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "198.51.100.7";
    const B: &str = "203.0.113.9";

    #[test]
    fn remaining_gives_unexpired_bans_their_time_left() {
        let now = 1_000_000;
        let mut bans = ActiveBans::default();
        bans.add(A.parse().unwrap(), now + 60);
        bans.add(B.parse().unwrap(), now + 5);
        assert_eq!(bans.remaining(now + 20), vec![(A.parse().unwrap(), 40)]);
    }

    // `--unban` edits nftables behind the daemon's back; a later rebuild
    // must not bring that ban back.
    #[test]
    fn a_manual_unban_is_not_restored() {
        let now = 1_000_000;
        let mut bans = ActiveBans::default();
        bans.add(A.parse().unwrap(), now + 60);
        bans.add(B.parse().unwrap(), now + 60);
        bans.keep_only(&[B.parse().unwrap()]);
        assert_eq!(bans.remaining(now), vec![(B.parse().unwrap(), 60)]);
    }
}
