//! The decisions: which log lines lead to which bans. No I/O and no clock —
//! the caller passes the time in — so every rule here is plainly testable.

use crate::config::AppConfig;
use crate::detector::{self, AuthEvent, FailureTracker, Kind};
use crate::lifts::Lift;
use crate::net::Net;
use crate::state::{Record, State};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;

const DAY: u64 = 86_400;

#[derive(Debug)]
pub struct Ban {
    pub net: Net,
    pub secs: u64,
    /// The log that caught it; the caller fills this in.
    pub source: String,
    pub evidence: Vec<String>,
}

#[derive(Debug)]
pub enum Action {
    /// Ban it, then report back with `Engine::confirm`.
    Ban(Ban),
    /// Crossed the threshold, but someone logged in from there recently.
    Spared(Net),
    /// Crossed the threshold, but too many bans happened this minute.
    Throttled(Net),
    /// A loopback or private address failed to log in.
    Protected(IpAddr),
}

/// What one log line says, once read.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Seen {
    /// A successful SSH login.
    Login(IpAddr),
    /// An sshd failure, tied to its connection.
    Ssh(AuthEvent),
    /// One failed login on any other service.
    Failed(IpAddr),
}

/// Read one line from sshd.
pub fn read_sshd(line: &str) -> Option<Seen> {
    match detector::parse_login(line) {
        Some(ip) => Some(Seen::Login(ip)),
        None => detector::parse(line).map(Seen::Ssh),
    }
}

/// Read a successful login, with its time, from a `journalctl -o short-unix`
/// line.
pub fn read_past_login(line: &str) -> Option<(IpAddr, u64)> {
    let (prefix, message) = line.split_once(": ")?;
    let when = prefix.split(['.', ' ']).next()?.parse().ok()?;
    Some((detector::parse_login(message)?, when))
}

pub struct Engine {
    cfg: AppConfig,
    tracker: FailureTracker,
    state: State,
    recent_bans: VecDeque<u64>,
}

impl Engine {
    pub fn new(cfg: AppConfig, state: State) -> Self {
        Self {
            tracker: FailureTracker::new(cfg.window_secs, cfg.threshold, cfg.max_tracked),
            cfg,
            state,
            recent_bans: VecDeque::new(),
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn tracker(&self) -> &FailureTracker {
        &self.tracker
    }

    /// The range an address is counted and banned as.
    pub fn block(&self, ip: IpAddr) -> Net {
        Net::block(ip, self.cfg.ipv6_prefix)
    }

    /// Take in one line from sshd.
    #[cfg(test)]
    pub fn handle(&mut self, line: &str, now: u64) -> Option<Action> {
        self.take(&read_sshd(line)?, line, now)
    }

    /// Take in a line that was read before.
    pub fn take(&mut self, seen: &Seen, line: &str, now: u64) -> Option<Action> {
        match seen {
            Seen::Login(ip) => {
                self.trust(*ip, now);
                None
            }
            Seen::Ssh(event) => self.count(event, line, now),
            Seen::Failed(ip) => self.failed_login(*ip, line, now),
        }
    }

    /// Take in one failed login on any other service.
    pub fn failed_login(&mut self, ip: IpAddr, line: &str, now: u64) -> Option<Action> {
        // Every line is an attempt of its own, so the port doesn't matter.
        let event = AuthEvent {
            ip,
            port: 0,
            kind: Kind::Attempt,
        };
        self.count(&event, line, now)
    }

    /// What blocklists may not touch: the allowlist, and whoever logged in
    /// recently.
    pub fn never_blocked(&self, now: u64) -> Vec<Net> {
        let logins = self.state.logins.keys();
        let trusted = logins.filter(|net| self.is_trusted(net, now));
        self.cfg.allowlist.iter().chain(trusted).copied().collect()
    }

    fn count(&mut self, event: &AuthEvent, line: &str, now: u64) -> Option<Action> {
        if detector::is_never_bannable(&event.ip) {
            return Some(Action::Protected(event.ip));
        }
        if self.cfg.allowlist.iter().any(|net| net.contains(&event.ip)) {
            return None;
        }

        let block = self.block(event.ip);
        let evidence = self.tracker.record(block, event, line, now)?;
        self.tracker.forget(&block);

        if self.is_trusted(&block, now) {
            return Some(Action::Spared(block));
        }
        while self.recent_bans.front().is_some_and(|t| t + 60 <= now) {
            self.recent_bans.pop_front();
        }
        if self.recent_bans.len() >= self.cfg.max_bans_per_minute {
            return Some(Action::Throttled(block));
        }

        // An allowlisted address in the same IPv6 block must stay reachable,
        // so only the offender itself is banned then.
        let net = if self.is_allowlisted(&block) {
            Net::host(event.ip)
        } else {
            block
        };
        Some(Action::Ban(Ban {
            net,
            secs: self.ban_length(&net, now),
            source: String::new(),
            evidence,
        }))
    }

    /// How often this address has been banned, ignoring old history.
    fn earlier_bans(&self, net: &Net, now: u64) -> u32 {
        match self.state.offenders.get(net) {
            Some(record) if record.until + self.cfg.ban_reset_days * DAY > now => record.times,
            _ => 0,
        }
    }

    fn ban_length(&self, net: &Net, now: u64) -> u64 {
        let steps = &self.cfg.ban_growth;
        let step = (self.earlier_bans(net, now) as usize).min(steps.len() - 1);
        self.cfg.ban_secs * u64::from(steps[step])
    }

    /// A ban really happened: remember it, and why.
    pub fn confirm(&mut self, ban: &Ban, now: u64) {
        self.recent_bans.push_back(now);
        let record = Record {
            times: self.earlier_bans(&ban.net, now).saturating_add(1),
            banned_at: now,
            until: now + ban.secs,
            source: ban.source.clone(),
            evidence: ban.evidence.clone(),
        };
        self.state.offenders.insert(ban.net, record);
    }

    /// The bans that should be in the firewall, with the seconds each has left.
    pub fn active_bans(&self, now: u64) -> Vec<(Net, u64)> {
        let offenders = self.state.offenders.iter();
        offenders
            .filter(|(net, record)| {
                record.until > now
                    && !net.is_huge()
                    && !detector::is_never_bannable(&net.first())
                    && !self.is_allowlisted(net)
                    && !self.is_trusted(net, now)
            })
            // Never longer than the ban was, in case the clock went back: some
            // machines start up in the past until they have a network.
            .map(|(net, r)| {
                (
                    *net,
                    (r.until - now).min(r.until - r.banned_at.min(r.until)),
                )
            })
            .filter(|(_, left)| *left > 0)
            .collect()
    }

    /// Someone lifted these bans. They stay in the history, but are over.
    pub fn forgive(&mut self, lifts: &[Lift]) {
        for lift in lifts {
            for (net, record) in &mut self.state.offenders {
                // A ban from after the lift is a new one.
                if record.banned_at <= lift.at && lift.net.is_none_or(|lifted| lifted == *net) {
                    record.until = record.until.min(lift.at);
                }
            }
        }
    }

    /// End every ban that nftables no longer lists: expired, or lifted with
    /// `nft` itself.
    pub fn keep_only(&mut self, listed: &[Net], now: u64) {
        let listed: HashSet<&Net> = listed.iter().collect();
        for (net, record) in &mut self.state.offenders {
            if record.until > now && !listed.contains(net) {
                record.until = now;
            }
        }
    }

    pub fn is_allowlisted(&self, net: &Net) -> bool {
        self.cfg.allowlist.iter().any(|a| a.overlaps(net))
    }

    fn trust(&mut self, ip: IpAddr, when: u64) {
        if self.cfg.trust_login_days > 0 {
            let last = self.state.logins.entry(self.block(ip)).or_default();
            *last = when.max(*last);
        }
    }

    pub fn is_trusted(&self, block: &Net, now: u64) -> bool {
        self.state
            .logins
            .get(block)
            .is_some_and(|last| last + self.cfg.trust_login_days * DAY > now)
    }

    /// Learn from a login that happened before the daemon started.
    pub fn learn_login(&mut self, ip: IpAddr, when: u64) {
        self.trust(ip, when);
    }

    /// Drop everything too old to matter, and keep the history bounded.
    pub fn prune(&mut self, now: u64) {
        self.tracker.prune(now);
        let (reset, trust) = (
            self.cfg.ban_reset_days * DAY,
            self.cfg.trust_login_days * DAY,
        );
        self.state.offenders.retain(|_, r| r.until + reset > now);
        self.state.logins.retain(|_, last| *last + trust > now);

        let max = self.cfg.max_tracked;
        if self.state.offenders.len() > max {
            let mut ends: Vec<u64> = self.state.offenders.values().map(|r| r.until).collect();
            ends.sort_unstable();
            let cutoff = ends[ends.len() - max];
            self.state.offenders.retain(|_, r| r.until >= cutoff);
        }
    }
}

#[cfg(test)]
mod tests;
