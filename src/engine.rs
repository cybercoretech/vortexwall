//! The decisions: which log lines lead to which bans. No I/O and no clock —
//! the caller passes the time in — so every rule here is plainly testable.

use crate::config::{AppConfig, Limits};
use crate::detector::{self, AuthEvent, FailureTracker, Kind};
use crate::lifts::Lift;
use crate::net::Net;
use crate::state::{Record, State};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

const DAY: u64 = 86_400;
/// What goes on without a ban isn't reported again for this long, in seconds.
const QUIET: u64 = 3600;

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
    /// Tried many ports, but may not be banned for it.
    Scanned(Net),
    /// Crossed the threshold of a log that only reports.
    Alerted(Net),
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
    /// The firewall refused a connection to this port.
    Probe { ip: IpAddr, port: u16 },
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

/// Failures of one log with its own limits, or of all logs without.
struct Counter {
    limits: Limits,
    alert_only: bool,
    failures: FailureTracker,
}

/// An address with failures that could still lead to a ban.
pub struct Standing {
    pub net: Net,
    /// Which count this is, for `Engine::failures`.
    pub counter: usize,
    pub failures: usize,
    pub threshold: usize,
}

pub struct Engine {
    cfg: AppConfig,
    /// The first is the shared one.
    counters: Vec<Counter>,
    /// The counter of each `[[watch]]`.
    counter_of: Vec<usize>,
    state: State,
    recent_bans: VecDeque<u64>,
    /// What was reported without a ban, by which count, and when.
    reported: HashMap<(usize, Net), u64>,
    /// What `allowlist_names` stands for now.
    named: Vec<Net>,
}

impl Engine {
    pub fn new(cfg: AppConfig, state: State) -> Self {
        let counter = |limits: Limits, alert_only: bool| Counter {
            failures: FailureTracker::new(limits.window_secs, limits.threshold, cfg.max_tracked),
            limits,
            alert_only,
        };
        let mut counters = vec![counter(cfg.general_limits(), false)];
        let mut counter_of = Vec::new();
        for (index, watch) in cfg.watch.iter().enumerate() {
            if watch.has_own_limits() {
                counters.push(counter(cfg.limits(index), watch.alert_only));
                counter_of.push(counters.len() - 1);
            } else {
                counter_of.push(0);
            }
        }
        Self {
            counters,
            counter_of,
            cfg,
            state,
            recent_bans: VecDeque::new(),
            reported: HashMap::new(),
            named: Vec::new(),
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Which count a log's failures go to.
    pub fn counter(&self, watch: usize) -> usize {
        self.counter_of.get(watch).copied().unwrap_or(0)
    }

    /// Failures counted so far, over all addresses and logs.
    pub fn counted(&self) -> u64 {
        self.counters.iter().map(|c| c.failures.counted).sum()
    }

    /// Failures of one address inside the window of one count.
    pub fn failures(&self, counter: usize, net: &Net) -> usize {
        let counter = self.counters.get(counter);
        counter.map_or(0, |c| c.failures.failures(net))
    }

    /// Every address with failures inside a window, if it can be banned.
    pub fn standing(&self) -> impl Iterator<Item = Standing> + '_ {
        let counters = self.counters.iter().enumerate();
        let all = counters
            .filter(|(_, c)| !c.alert_only)
            .flat_map(|(counter, c)| {
                c.failures.standing().map(move |(net, failures)| Standing {
                    net,
                    counter,
                    failures,
                    threshold: c.limits.threshold,
                })
            });
        all.filter(|s| !detector::is_never_bannable(&s.net.first()))
    }

    /// The range an address is counted and banned as.
    pub fn block(&self, ip: IpAddr) -> Net {
        Net::block(ip, self.cfg.ipv6_prefix)
    }

    /// Take in one line from sshd.
    #[cfg(test)]
    pub fn handle(&mut self, line: &str, now: u64) -> Option<Action> {
        self.take(0, &read_sshd(line)?, line, now)
    }

    /// Take in a line that was read before, from the log with this index.
    pub fn take(&mut self, watch: usize, seen: &Seen, line: &str, now: u64) -> Option<Action> {
        match seen {
            Seen::Login(ip) => {
                self.trust(*ip, now);
                None
            }
            Seen::Ssh(event) => self.count(watch, event, line, now),
            Seen::Failed(ip) => {
                // Every line is an attempt of its own, so the port doesn't matter.
                let event = AuthEvent {
                    ip: *ip,
                    port: 0,
                    kind: Kind::Attempt,
                };
                self.count(watch, &event, line, now)
            }
            Seen::Probe { ip, port } => {
                // A notice counts once per address and port, so this counts
                // how many different ports were tried.
                let event = AuthEvent {
                    ip: *ip,
                    port: *port,
                    kind: Kind::Notice,
                };
                if self.may_be_banned_for_scanning(watch, ip, now) {
                    self.count(watch, &event, line, now)
                } else {
                    self.count_scan(watch, &event, line, now)
                }
            }
        }
    }

    fn may_be_banned_for_scanning(&self, watch: usize, ip: &IpAddr, now: u64) -> bool {
        let alert_only = self.cfg.watch.get(watch).is_some_and(|w| w.alert_only);
        !alert_only && !detector::is_never_bannable(ip) && !self.is_trusted(&self.block(*ip), now)
    }

    /// Like `count`, for an address that is only worth a message.
    fn count_scan(
        &mut self,
        watch: usize,
        event: &AuthEvent,
        line: &str,
        now: u64,
    ) -> Option<Action> {
        if self.allowlist().any(|net| net.contains(&event.ip)) {
            return None;
        }
        let block = self.block(event.ip);
        let index = self.counter(watch);
        let counter = self.counters.get_mut(index)?;
        counter.failures.record(block, event, line, now)?;
        counter.failures.forget(&block);
        self.is_news(index, block, now)
            .then_some(Action::Scanned(block))
    }

    /// Whether to report an address that won't be banned, or if that was
    /// done a short while ago.
    fn is_news(&mut self, counter: usize, block: Net, now: u64) -> bool {
        let reported = self.reported.get(&(counter, block));
        if reported.is_some_and(|at| at + QUIET > now) {
            return false;
        }
        // Source addresses can be made up, so there could be any number.
        if self.reported.len() >= self.cfg.max_tracked {
            return false;
        }
        self.reported.insert((counter, block), now);
        true
    }

    /// Whoever logged in recently.
    pub fn trusted_logins(&self, now: u64) -> Vec<Net> {
        let logins = self.state.logins.keys();
        let trusted = logins.filter(|net| self.is_trusted(net, now));
        trusted.copied().collect()
    }

    /// What blocklists may not touch: the allowlist, and whoever logged in
    /// recently. A login could be stolen, so blocking by hand beats that one.
    pub fn never_blocked(&self, by_hand: &[Net], now: u64) -> Vec<Net> {
        let mut nets = self.trusted_logins(now);
        nets.retain(|net| !by_hand.iter().any(|blocked| blocked.overlaps(net)));
        nets.extend(self.allowlist());
        nets
    }

    fn count(&mut self, watch: usize, event: &AuthEvent, line: &str, now: u64) -> Option<Action> {
        if detector::is_never_bannable(&event.ip) {
            return Some(Action::Protected(event.ip));
        }
        if self.allowlist().any(|net| net.contains(&event.ip)) {
            return None;
        }

        let block = self.block(event.ip);
        let index = self.counter(watch);
        let counter = self.counters.get_mut(index)?;
        let evidence = counter.failures.record(block, event, line, now)?;
        counter.failures.forget(&block);
        let (ban_secs, alert_only) = (counter.limits.ban_secs, counter.alert_only);

        if self.is_trusted(&block, now) {
            return Some(Action::Spared(block));
        }
        if alert_only {
            return self
                .is_news(index, block, now)
                .then_some(Action::Alerted(block));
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
        // Lines still on their way mustn't add up to a second, longer ban.
        for counter in &mut self.counters {
            counter.failures.forget(&block);
        }
        Some(Action::Ban(Ban {
            net,
            secs: self.ban_length(&net, ban_secs, now),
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

    fn ban_length(&self, net: &Net, ban_secs: u64, now: u64) -> u64 {
        let steps = &self.cfg.ban_growth;
        let step = (self.earlier_bans(net, now) as usize).min(steps.len() - 1);
        ban_secs * u64::from(steps[step])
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
        self.allowlist().any(|a| a.overlaps(net))
    }

    fn allowlist(&self) -> impl Iterator<Item = &Net> {
        self.cfg.allowlist.iter().chain(&self.named)
    }

    /// What `allowlist_names` stands for from now on.
    pub fn allow_names(&mut self, nets: Vec<Net>) {
        self.named = nets;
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
        for counter in &mut self.counters {
            counter.failures.prune(now);
        }
        self.reported.retain(|_, at| *at + QUIET > now);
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
