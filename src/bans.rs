//! The bans this daemon has placed, kept so they can be put back if another
//! tool wipes the nftables ruleset (a firewall reload that starts with
//! `flush ruleset`, for example). nftables stays the authority on what is
//! banned right now; this is only the memory needed to rebuild it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct ActiveBans(BTreeMap<IpAddr, Instant>);

impl ActiveBans {
    pub fn add(&mut self, ip: IpAddr, until: Instant) {
        self.0.insert(ip, until);
    }

    /// Forget every ban that nftables no longer lists: expired, or lifted by
    /// hand with `--unban`.
    pub fn keep_only(&mut self, listed: &[IpAddr]) {
        self.0.retain(|ip, _| listed.contains(ip));
    }

    /// Bans that haven't expired, with the time each has left.
    pub fn remaining(&self, now: Instant) -> Vec<(IpAddr, Duration)> {
        self.0
            .iter()
            .filter(|(_, until)| **until > now)
            .map(|(ip, until)| (*ip, *until - now))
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
        let now = Instant::now();
        let mut bans = ActiveBans::default();
        bans.add(A.parse().unwrap(), now + Duration::from_secs(60));
        bans.add(B.parse().unwrap(), now + Duration::from_secs(5));
        assert_eq!(
            bans.remaining(now + Duration::from_secs(20)),
            vec![(A.parse().unwrap(), Duration::from_secs(40))]
        );
    }

    // `--unban` edits nftables behind the daemon's back; a later rebuild
    // must not bring that ban back.
    #[test]
    fn a_manual_unban_is_not_restored() {
        let now = Instant::now();
        let mut bans = ActiveBans::default();
        bans.add(A.parse().unwrap(), now + Duration::from_secs(60));
        bans.add(B.parse().unwrap(), now + Duration::from_secs(60));
        bans.keep_only(&[B.parse().unwrap()]);
        assert_eq!(
            bans.remaining(now),
            vec![(B.parse().unwrap(), Duration::from_secs(60))]
        );
    }
}
