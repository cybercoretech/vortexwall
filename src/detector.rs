//! Turns raw journal lines into ban decisions: match known sshd auth-failure
//! messages, extract the source IP, track a sliding per-IP failure window,
//! and decide when a threshold's been crossed. No I/O here — `nft`
//! shell-outs and journal tailing live in their own modules so this stays
//! trivially unit-testable.

use crate::net::Net;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::OnceLock;

/// What one sshd line says about the connection it belongs to. A single bad
/// login logs several lines, so the tracker needs to tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// One rejected credential. Every one counts.
    Attempt,
    /// A sign of failure that accompanies attempts ("Invalid user ...").
    /// Counts only if nothing else has on this connection.
    Notice,
    /// Like `Notice`, and also the last line sshd logs for the connection.
    Closed,
}

/// One auth-failure line, tied to the client connection it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    pub ip: IpAddr,
    pub port: u16,
    pub kind: Kind,
}

/// sshd messages that indicate a failed/rejected auth attempt.
///
/// The username, disconnect reason and certificate ID in these lines are
/// text the *client* chose, so a loose match lets a stranger write someone
/// else's address into the log and get it banned. Every pattern therefore
/// covers the whole line (`^...$`) and takes the address from the fixed spot
/// where sshd itself writes it: hard against the end of the line, or hard
/// against the start. Never add a pattern that ends in free text after a
/// username. "Failed publickey" lines with a trailing key description are
/// left out for that reason; their connection still counts when it closes.
fn patterns() -> &'static [(Kind, Regex)] {
    static PATTERNS: OnceLock<Vec<(Kind, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        const FROM: &str = r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)";
        const PEER: &str = r"(?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)";
        [
            // sshd logs a "none" probe before the real attempt, not a guess.
            (Kind::Notice, format!(r"^Failed none for .* {FROM} ssh2$")),
            (Kind::Attempt, format!(r"^Failed \S+ for .* {FROM} ssh2$")),
            (Kind::Notice, format!(r"^Invalid user .* {FROM}$")),
            (
                Kind::Notice,
                format!(r"^(?:error: )?maximum authentication attempts exceeded for .* {FROM} ssh2 \[preauth\]$"),
            ),
            (
                Kind::Notice,
                format!(r"^Received disconnect {FROM}:\d+:.*\[preauth\]$"),
            ),
            (
                Kind::Closed,
                format!(r"^(?:Connection closed by|Connection reset by|Disconnected from) (?:(?:invalid|authenticating) user .* )?{PEER} \[preauth\]$"),
            ),
        ]
        .into_iter()
        .map(|(kind, p)| (kind, Regex::new(&p).expect("hardcoded regex must compile")))
        .collect()
    })
}

/// Parse one journal line. `None` for lines that don't indicate a failure
/// (successful logins, informational lines, anything else).
pub fn parse(line: &str) -> Option<AuthEvent> {
    patterns().iter().find_map(|(kind, re)| {
        let caps = re.captures(line)?;
        Some(AuthEvent {
            ip: caps["ip"].parse().ok()?,
            port: caps["port"].parse().ok()?,
            kind: *kind,
        })
    })
}

/// The source address of a successful login. The username can't hold spaces
/// here, which pins the address to the first "from": sshd only accepts real
/// accounts, but the certificate ID later in the line is still free text.
pub fn parse_login(line: &str) -> Option<IpAddr> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let re = PATTERN.get_or_init(|| {
        Regex::new(r"^Accepted \S+ for \S+ from ([0-9a-fA-F:.]+) port \d+ ssh2(?:: .*)?$")
            .expect("hardcoded regex must compile")
    });
    re.captures(line)?[1].parse().ok()
}

/// True for loopback and every RFC1918/RFC4193 private range. These can
/// never be banned, full stop, regardless of what's in the config —
/// they're the ranges every LAN this box has ever been on (home, a
/// neighbor's, a library) uses, so banning one is banning a network you're
/// physically on right now.
///
/// Also protected: link-local addresses, and 100.64.0.0/10 (RFC 6598 shared
/// address space). The latter isn't routable on the public internet, and it's
/// the range Tailscale assigns to tailnet devices, so a ban there would cut
/// off this box's own machines (bans drop *all* traffic from the address, not
/// just SSH). Tailscale's IPv6 range (fd7a:115c:a1e0::/48) is already inside
/// fc00::/7. IPv4 addresses in IPv6 form follow the IPv4 rules.
pub fn is_never_bannable(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_shared_address_space(&v4)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || (first & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
                || (first & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
        }
    }
}

/// 100.64.0.0/10 (RFC 6598). `Ipv4Addr::is_shared` is still unstable.
fn is_shared_address_space(v4: &std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    a == 100 && (b & 0xc0) == 64
}

/// How far one connection has been counted.
struct Connection {
    last_seen: u64,
    /// Its one count so far came from a `Notice`, so the attempt that notice
    /// announced must not be counted a second time.
    notice_only: bool,
}

/// How many log lines to keep per address, and how much of each.
const EVIDENCE_LINES: usize = 10;
pub const EVIDENCE_CHARS: usize = 300;

#[derive(Default)]
struct Offender {
    failures: VecDeque<u64>,
    connections: HashMap<(IpAddr, u16), Connection>,
    evidence: VecDeque<String>,
}

impl Offender {
    fn prune(&mut self, now: u64, window: u64) {
        self.failures.retain(|t| now.saturating_sub(*t) <= window);
        self.connections
            .retain(|_, c| now.saturating_sub(c.last_seen) <= window);
    }
}

/// Sliding-window failure tracker, per address block. Times are in seconds.
pub struct FailureTracker {
    window: u64,
    threshold: usize,
    max_tracked: usize,
    history: HashMap<Net, Offender>,
    /// Failures counted so far, over all addresses.
    pub counted: u64,
}

impl FailureTracker {
    pub fn new(window: u64, threshold: usize, max_tracked: usize) -> Self {
        Self {
            window,
            threshold,
            max_tracked,
            history: HashMap::new(),
            counted: 0,
        }
    }

    /// Record one failure line at `now`. Returns the log lines behind it
    /// exactly once per ban-worthy streak — the transition from "under
    /// threshold" to "at or over threshold" within the window. A connection
    /// counts once, plus once for every credential it tries after the first.
    pub fn record(
        &mut self,
        block: Net,
        event: &AuthEvent,
        line: &str,
        now: u64,
    ) -> Option<Vec<String>> {
        if self.history.len() >= self.max_tracked && !self.history.contains_key(&block) {
            self.drop_stalest();
        }
        let offender = self.history.entry(block).or_default();
        offender.prune(now, self.window);

        let connection = (event.ip, event.port);
        let counts = match offender.connections.get_mut(&connection) {
            None => true,
            Some(c) => {
                c.last_seen = now;
                event.kind == Kind::Attempt && !std::mem::take(&mut c.notice_only)
            }
        };
        if event.kind == Kind::Closed {
            // The port may come back as a new connection, which must count.
            offender.connections.remove(&connection);
        } else {
            offender
                .connections
                .entry(connection)
                .or_insert(Connection {
                    last_seen: now,
                    notice_only: event.kind == Kind::Notice,
                });
        }

        if offender.evidence.len() == EVIDENCE_LINES {
            offender.evidence.pop_front();
        }
        offender
            .evidence
            .push_back(line.chars().take(EVIDENCE_CHARS).collect());

        if counts {
            offender.failures.push_back(now);
            self.counted += 1;
        }
        (counts && offender.failures.len() == self.threshold)
            .then(|| offender.evidence.iter().cloned().collect())
    }

    /// Failures inside the window, for every address that has any.
    pub fn standing(&self) -> impl Iterator<Item = (Net, usize)> + '_ {
        let all = self.history.iter();
        all.map(|(net, offender)| (*net, offender.failures.len()))
    }

    pub fn failures(&self, block: &Net) -> usize {
        self.history.get(block).map_or(0, |o| o.failures.len())
    }

    /// Make room by dropping the address that has been quiet the longest, so
    /// a flood of new addresses can't exhaust memory.
    fn drop_stalest(&mut self) {
        let stalest = self
            .history
            .iter()
            .min_by_key(|(_, offender)| offender.failures.back().copied())
            .map(|(block, _)| *block);
        if let Some(block) = stalest {
            self.history.remove(&block);
        }
    }

    /// Drop tracking state for a block — call this once it's been dealt with,
    /// so a stale count doesn't linger after the ban itself expires.
    pub fn forget(&mut self, block: &Net) {
        self.history.remove(block);
    }

    /// Drop every block with nothing left inside the window, so addresses
    /// that failed once and never came back don't pile up in memory.
    pub fn prune(&mut self, now: u64) {
        let window = self.window;
        self.history.retain(|_, offender| {
            offender.prune(now, window);
            !offender.failures.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offender(line: &str) -> Option<IpAddr> {
        parse(line).map(|event| event.ip)
    }

    fn event(ip: IpAddr, port: u16, kind: Kind) -> AuthEvent {
        AuthEvent { ip, port, kind }
    }

    fn record(tracker: &mut FailureTracker, event: &AuthEvent, now: u64) -> bool {
        tracker
            .record(Net::host(event.ip), event, "", now)
            .is_some()
    }

    /// Feed raw log lines through the parser into a tracker, returning how
    /// many times the threshold fired.
    fn feed(tracker: &mut FailureTracker, lines: &[&str]) -> usize {
        let now = 1_000_000;
        lines
            .iter()
            .filter_map(|line| parse(line))
            .filter(|event| record(tracker, event, now))
            .count()
    }

    #[test]
    fn extracts_ip_from_failed_password() {
        let line = "Failed password for root from 198.51.100.7 port 51422 ssh2";
        assert_eq!(offender(line), Some("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn extracts_ip_from_invalid_user() {
        let line = "Invalid user admin from 203.0.113.9 port 33000";
        assert_eq!(offender(line), Some("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn extracts_ip_from_preauth_disconnect() {
        let line = "Connection closed by invalid user test 192.0.2.5 port 44000 [preauth]";
        assert_eq!(offender(line), Some("192.0.2.5".parse().unwrap()));
    }

    // Captured verbatim from this system's real journal (Arch Linux,
    // openssh's sshd-session split, 2026-09-12) — not a synthetic guess at
    // the format. sshd-session's actual output differs slightly from
    // classic monolithic sshd (e.g. omits "port"'s preceding "from" on the
    // preauth-disconnect line), which is exactly the kind of drift a
    // memory-written regex can miss.
    #[test]
    fn matches_real_invalid_user_line() {
        let line = "Invalid user nonexistentuser123 from 127.0.0.1 port 51164";
        assert_eq!(offender(line), Some("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn matches_real_preauth_disconnect_line() {
        let line =
            "Connection closed by invalid user nonexistentuser123 127.0.0.1 port 51164 [preauth]";
        assert_eq!(offender(line), Some("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn ignores_unrelated_lines() {
        let line = "Accepted publickey for alice from 198.51.100.7 port 51422 ssh2";
        assert_eq!(offender(line), None);
    }

    #[test]
    fn loopback_and_private_ranges_never_bannable() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.5.5",
            "192.168.1.50",
            "169.254.1.1",
            "::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_never_bannable(&ip), "{ip} should be protected");
        }
        for ip in ["198.51.100.7", "203.0.113.9", "8.8.8.8"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_never_bannable(&ip), "{ip} should NOT be protected");
        }
    }

    #[test]
    fn tailscale_and_cgnat_ranges_never_bannable() {
        // 100.64.0.0/10 edges + a typical tailnet address, and Tailscale IPv6.
        for ip in [
            "100.64.0.0",
            "100.101.102.103",
            "100.127.255.255",
            "fd7a:115c:a1e0::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_never_bannable(&ip), "{ip} should be protected");
        }
        // Just outside 100.64.0.0/10 on both sides: ordinary public space.
        for ip in ["100.63.255.255", "100.128.0.0"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_never_bannable(&ip), "{ip} should NOT be protected");
        }
    }

    #[test]
    fn tracker_fires_exactly_once_at_threshold() {
        let mut tracker = FailureTracker::new(600, 3, 100);
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let t0 = 1_000_000;
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0));
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0));
        assert!(record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0)); // 3rd failure crosses threshold=3
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0)); // 4th: already over, no re-fire
    }

    #[test]
    fn tracker_prunes_outside_window() {
        let mut tracker = FailureTracker::new(10, 2, 100);
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let t0 = 1_000_000;
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0));
        // second failure long after the window closed — should NOT combine
        // with the first to cross the threshold
        let t1 = t0 + 30;
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t1));
    }

    #[test]
    fn forget_resets_the_count() {
        let mut tracker = FailureTracker::new(600, 2, 100);
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let t0 = 1_000_000;
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0)); // 1st, under threshold=2
        assert!(record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0)); // 2nd, crosses threshold=2
        tracker.forget(&Net::host(ip));
        assert!(!record(&mut tracker, &event(ip, 1000, Kind::Attempt), t0)); // restarted from zero -> back to 1, under threshold
    }

    // sshd logs the username and the disconnect reason exactly as the client
    // sent them, so both are attacker-controlled text inside a trusted line.
    // Whatever they contain, only the address sshd itself wrote may count.
    const REAL: &str = "203.0.113.9";
    const FORGED: &str = "198.51.100.7";

    #[test]
    fn forged_usernames_never_change_the_offender() {
        let real: IpAddr = REAL.parse().unwrap();
        for user in [
            format!("Invalid user x from {FORGED} port 22"),
            format!("Failed password for x from {FORGED} port 22"),
            format!("Failed password for x from {FORGED} port 22 ssh2"),
            format!("x {FORGED} port 22 [preauth]"),
            format!("x {FORGED} on"),
            format!("Received disconnect from {FORGED} port 22:11: x"),
        ] {
            for line in [
                format!("Invalid user {user} from {REAL} port 5000"),
                format!("Failed password for invalid user {user} from {REAL} port 5000 ssh2"),
                format!("Connection closed by invalid user {user} {REAL} port 5000 [preauth]"),
            ] {
                assert_eq!(offender(&line), Some(real), "{line}");
            }
        }
    }

    #[test]
    fn forged_disconnect_reason_never_changes_the_offender() {
        for reason in [
            format!("Failed password for x from {FORGED} port 22 ssh2"),
            format!("Invalid user x from {FORGED} port 22"),
            format!("Connection closed by {FORGED} port 22"),
        ] {
            let line = format!("Received disconnect from {REAL} port 5000:11: {reason} [preauth]");
            assert_eq!(offender(&line), Some(REAL.parse().unwrap()), "{line}");
        }
    }

    #[test]
    fn failure_text_inside_other_messages_is_ignored() {
        for line in [
            format!("Accepted password for x from {REAL} port 5000 ssh2: Invalid user x from {FORGED} port 22"),
            format!("Unable to negotiate with {REAL} port 5000: Invalid user x from {FORGED} port 22"),
        ] {
            assert_eq!(offender(&line), None, "{line}");
        }
    }

    #[test]
    fn link_local_and_mapped_private_ipv6_never_bannable() {
        for ip in [
            "fe80::1",
            "febf::1",
            "::ffff:192.168.1.50",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_never_bannable(&ip), "{ip} should be protected");
        }
        let public: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert!(!is_never_bannable(&public));
    }

    #[test]
    fn parses_every_failure_format_sshd_writes() {
        for (line, kind) in [
            ("Failed password for root from 203.0.113.9 port 5000 ssh2", Kind::Attempt),
            ("Failed keyboard-interactive/pam for root from 203.0.113.9 port 5000 ssh2", Kind::Attempt),
            ("Failed none for invalid user bob from 203.0.113.9 port 5000 ssh2", Kind::Notice),
            ("Invalid user  from 203.0.113.9 port 5000", Kind::Notice),
            ("error: maximum authentication attempts exceeded for root from 203.0.113.9 port 5000 ssh2 [preauth]", Kind::Notice),
            ("Received disconnect from 203.0.113.9 port 5000:11: Bye Bye [preauth]", Kind::Notice),
            ("Disconnected from authenticating user root 203.0.113.9 port 5000 [preauth]", Kind::Closed),
            ("Connection reset by invalid user bob 203.0.113.9 port 5000 [preauth]", Kind::Closed),
            ("Connection closed by 2001:db8::9 port 5000 [preauth]", Kind::Closed),
        ] {
            let got = parse(line).unwrap_or_else(|| panic!("not recognized: {line}"));
            assert_eq!((got.port, got.kind), (5000, kind), "{line}");
        }
    }

    #[test]
    fn normal_logout_is_not_a_failure() {
        assert_eq!(
            parse("Received disconnect from 203.0.113.9 port 5000:11: disconnected by user"),
            None
        );
        assert_eq!(
            parse("Disconnected from user alice 203.0.113.9 port 5000"),
            None
        );
    }

    // The certificate ID in a rejected-key line is chosen by the client.
    #[test]
    fn certificate_ids_cannot_forge_an_offender() {
        let line = format!("Failed publickey for x from {REAL} port 5000 ssh2: ED25519-CERT SHA256:abc ID y from {FORGED} port 22 ssh2 (serial 0) CA ED25519 SHA256:def");
        assert_ne!(offender(&line), Some(FORGED.parse().unwrap()));
    }

    #[test]
    fn one_bad_login_counts_once_however_many_lines_it_logs() {
        let mut tracker = FailureTracker::new(600, 2, 100);
        let login = [
            "Invalid user bob from 203.0.113.9 port 5000",
            "Failed none for invalid user bob from 203.0.113.9 port 5000 ssh2",
            "Failed password for invalid user bob from 203.0.113.9 port 5000 ssh2",
            "Connection closed by invalid user bob 203.0.113.9 port 5000 [preauth]",
        ];
        assert_eq!(feed(&mut tracker, &login), 0);
        assert_eq!(
            feed(
                &mut tracker,
                &["Invalid user bob from 203.0.113.9 port 5001"]
            ),
            1
        );
    }

    #[test]
    fn every_password_guess_on_one_connection_counts() {
        let mut tracker = FailureTracker::new(600, 3, 100);
        let guess = "Failed password for root from 203.0.113.9 port 5000 ssh2";
        assert_eq!(feed(&mut tracker, &[guess, guess]), 0);
        assert_eq!(feed(&mut tracker, &[guess]), 1);
    }

    #[test]
    fn reusing_a_source_port_does_not_hide_new_connections() {
        let mut tracker = FailureTracker::new(600, 3, 100);
        let probe = "Connection closed by authenticating user root 203.0.113.9 port 5000 [preauth]";
        assert_eq!(feed(&mut tracker, &[probe, probe]), 0);
        assert_eq!(feed(&mut tracker, &[probe]), 1);
    }

    #[test]
    fn prune_forgets_addresses_that_went_quiet() {
        let mut tracker = FailureTracker::new(10, 5, 100);
        let t0 = 1_000_000;
        record(
            &mut tracker,
            &event(REAL.parse().unwrap(), 1, Kind::Attempt),
            t0,
        );
        record(
            &mut tracker,
            &event(FORGED.parse().unwrap(), 1, Kind::Attempt),
            t0 + 9,
        );
        tracker.prune(t0 + 15);
        assert_eq!(tracker.history.len(), 1);
    }
}
