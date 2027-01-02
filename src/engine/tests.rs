use super::*;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const BAD: &str = "203.0.113.9";

fn engine(toml: &str) -> Engine {
    let cfg: AppConfig = toml::from_str(toml).unwrap();
    crate::config::validate(&cfg).unwrap();
    Engine::new(cfg, State::default())
}

fn failed(ip: &str, port: u16) -> String {
    format!("Failed password for root from {ip} port {port} ssh2")
}

/// Log failures from `ip` until something other than "keep counting" happens.
fn attack(engine: &mut Engine, ip: &str, now: u64) -> Action {
    for port in 1..=100 {
        if let Some(action) = engine.handle(&failed(ip, port), now) {
            return action;
        }
    }
    panic!("100 failures from {ip} caused nothing");
}

/// Attack and carry the ban out, returning what was banned and for how long.
fn ban(engine: &mut Engine, ip: &str, now: u64) -> (String, u64) {
    match attack(engine, ip, now) {
        Action::Ban(ban) => {
            engine.confirm(&ban, now);
            (ban.net.to_string(), ban.secs)
        }
        other => panic!("expected a ban, got {other:?}"),
    }
}

#[test]
fn repeat_offenders_are_banned_for_longer() {
    let mut e = engine("");
    let mut now = NOW;
    let mut lengths = Vec::new();
    for _ in 0..5 {
        let (_, secs) = ban(&mut e, BAD, now);
        lengths.push(secs);
        now += secs + 60;
    }
    assert_eq!(lengths, [3600, 4 * 3600, DAY, 7 * DAY, 7 * DAY]);
}

#[test]
fn a_long_quiet_spell_resets_the_ban_length() {
    let mut e = engine("");
    let (_, first) = ban(&mut e, BAD, NOW);
    assert_eq!(ban(&mut e, BAD, NOW + first + 29 * DAY).1, 4 * 3600);
    assert_eq!(ban(&mut e, BAD, NOW + 100 * DAY).1, 3600);
}

#[test]
fn a_ban_nftables_refused_does_not_lengthen_the_next_one() {
    let mut e = engine("");
    assert!(matches!(attack(&mut e, BAD, NOW), Action::Ban(_)));
    assert_eq!(ban(&mut e, BAD, NOW).1, 3600);
}

#[test]
fn ipv6_attackers_cannot_hop_addresses_inside_their_block() {
    let mut e = engine("threshold = 3");
    assert!(e.handle(&failed("2001:db8:1:2::1", 1), NOW).is_none());
    assert!(e.handle(&failed("2001:db8:1:2::2", 1), NOW).is_none());
    match e.handle(&failed("2001:db8:1:2:ffff::3", 1), NOW) {
        Some(Action::Ban(ban)) => assert_eq!(ban.net.to_string(), "2001:db8:1:2::/64"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_allowlisted_neighbour_keeps_its_block_from_being_banned() {
    let mut e = engine(r#"allowlist = ["2001:db8:1:2::1"]"#);
    assert_eq!(ban(&mut e, "2001:db8:1:2::bad", NOW).0, "2001:db8:1:2::bad");
}

#[test]
fn allowlisted_ranges_are_never_acted_on() {
    let mut e = engine(r#"allowlist = ["203.0.113.0/24"]"#);
    for port in 1..50 {
        assert!(e.handle(&failed(BAD, port), NOW).is_none());
    }
}

#[test]
fn an_address_that_logged_in_recently_is_spared() {
    let mut e = engine("");
    let login = format!("Accepted publickey for alice from {BAD} port 9 ssh2: ED25519 SHA256:abc");
    assert!(e.handle(&login, NOW).is_none());
    assert!(matches!(
        attack(&mut e, BAD, NOW + 29 * DAY),
        Action::Spared(_)
    ));
    assert!(matches!(
        attack(&mut e, BAD, NOW + 31 * DAY),
        Action::Ban(_)
    ));
}

#[test]
fn the_lockout_guard_can_be_turned_off() {
    let mut e = engine("trust_login_days = 0");
    e.handle(
        &format!("Accepted password for alice from {BAD} port 9 ssh2"),
        NOW,
    );
    assert!(matches!(attack(&mut e, BAD, NOW), Action::Ban(_)));
}

// A failed login with this username must not whitelist the attacker.
#[test]
fn a_forged_login_earns_no_trust() {
    let mut e = engine("");
    for line in [
        format!("Invalid user Accepted password for alice from {BAD} port 9 ssh2 from {BAD} port 9"),
        format!("Failed password for invalid user x Accepted password for alice from {BAD} port 9 ssh2 from {BAD} port 9 ssh2"),
    ] {
        e.handle(&line, NOW);
    }
    assert!(matches!(attack(&mut e, BAD, NOW), Action::Ban(_)));
}

#[test]
fn past_logins_from_the_journal_count_as_trust() {
    let mut e = engine("");
    let (ip, when) = read_past_login(&format!(
        "{}.123456 host sshd-session[42]: Accepted password for alice from {BAD} port 9 ssh2",
        NOW - DAY
    ))
    .unwrap();
    e.learn_login(ip, when);
    assert!(matches!(attack(&mut e, BAD, NOW), Action::Spared(_)));
}

#[test]
fn private_addresses_are_reported_as_protected() {
    let mut e = engine("");
    assert!(matches!(
        e.handle(&failed("192.168.1.50", 1), NOW),
        Some(Action::Protected(_))
    ));
}

#[test]
fn bans_per_minute_are_capped() {
    let mut e = engine("max_bans_per_minute = 2");
    ban(&mut e, "203.0.113.1", NOW);
    ban(&mut e, "203.0.113.2", NOW + 10);
    assert!(matches!(
        attack(&mut e, "203.0.113.3", NOW + 20),
        Action::Throttled(_)
    ));
    ban(&mut e, "203.0.113.3", NOW + 61);
}

#[test]
fn tracked_addresses_are_capped_dropping_the_stalest() {
    let mut e = engine("threshold = 2\nmax_tracked = 2");
    e.handle(&failed("203.0.113.1", 1), NOW);
    e.handle(&failed("203.0.113.2", 1), NOW + 1);
    e.handle(&failed("203.0.113.3", 1), NOW + 2);
    // .1 was pushed out and starts over; .3 is still one short.
    assert!(matches!(
        e.handle(&failed("203.0.113.3", 2), NOW + 3),
        Some(Action::Ban(_))
    ));
    assert!(e.handle(&failed("203.0.113.1", 2), NOW + 4).is_none());
}

#[test]
fn a_ban_keeps_the_log_lines_behind_it() {
    let mut e = engine("threshold = 2");
    e.handle(&failed(BAD, 1), NOW);
    let Some(Action::Ban(ban)) = e.handle(&failed(BAD, 2), NOW) else {
        panic!()
    };
    assert_eq!(ban.evidence, [failed(BAD, 1), failed(BAD, 2)]);
    e.confirm(&ban, NOW);
    let record = &e.state().offenders[&ban.net];
    assert_eq!((record.times, record.until), (1, NOW + 3600));
    assert_eq!(record.evidence, ban.evidence);
}

#[test]
fn prune_drops_history_that_no_longer_matters() {
    let mut e = engine("");
    e.handle(
        "Accepted password for alice from 203.0.113.50 port 9 ssh2",
        NOW,
    );
    ban(&mut e, BAD, NOW);
    e.prune(NOW + 10 * DAY);
    assert_eq!((e.state().offenders.len(), e.state().logins.len()), (1, 1));
    e.prune(NOW + 40 * DAY);
    assert_eq!((e.state().offenders.len(), e.state().logins.len()), (0, 0));
}

#[test]
fn failures_from_other_services_add_up_with_sshd() {
    let mut e = engine("threshold = 3");
    let ip = BAD.parse().unwrap();
    assert!(e.handle(&failed(BAD, 1), NOW).is_none());
    assert!(e.take(0, &Seen::Failed(ip), "nginx line", NOW).is_none());
    match e.take(0, &Seen::Failed(ip), "nginx line", NOW) {
        Some(Action::Ban(ban)) => assert_eq!(ban.evidence.len(), 3),
        other => panic!("expected a ban, got {other:?}"),
    }
}

#[test]
fn blocklists_spare_the_allowlist_and_recent_logins() {
    let mut e = engine("allowlist = ['203.0.113.0/24']");
    e.handle(
        "Accepted publickey for a from 198.51.100.7 port 1 ssh2",
        NOW,
    );
    let spared = |by_hand: &[Net], now| -> Vec<String> {
        e.never_blocked(by_hand, now)
            .iter()
            .map(Net::to_string)
            .collect()
    };
    assert_eq!(spared(&[], NOW + 1), ["198.51.100.7", "203.0.113.0/24"]);
    // A login can be stolen: blocking by hand beats it, but not the allowlist.
    let all = [
        "198.51.100.0/24".parse().unwrap(),
        "203.0.113.5".parse().unwrap(),
    ];
    assert_eq!(spared(&all, NOW + 1), ["203.0.113.0/24"]);
    assert_eq!(spared(&[], NOW + 31 * DAY), ["203.0.113.0/24"]);
}

fn net(s: &str) -> Net {
    s.parse().unwrap()
}

#[test]
fn unexpired_bans_are_put_back_with_their_time_left() {
    let mut e = engine("");
    ban(&mut e, BAD, NOW);
    assert_eq!(e.active_bans(NOW + 600), vec![(net(BAD), 3000)]);
    assert!(e.active_bans(NOW + 3600).is_empty());
}

// Without a battery-backed clock a machine starts up in the past.
#[test]
fn a_clock_that_went_back_does_not_lengthen_a_ban() {
    let mut e = engine("");
    ban(&mut e, BAD, NOW);
    assert_eq!(e.active_bans(NOW - 90 * DAY), vec![(net(BAD), 3600)]);
}

#[test]
fn a_lifted_ban_is_over_but_still_counts_as_history() {
    let mut e = engine("");
    ban(&mut e, BAD, NOW);
    ban(&mut e, "198.51.100.7", NOW);
    let lift = |at, net| Lift { at, net };

    e.forgive(&[lift(NOW + 60, Some(net(BAD)))]);
    assert_eq!(e.active_bans(NOW + 60), vec![(net("198.51.100.7"), 3540)]);
    assert_eq!(ban(&mut e, BAD, NOW + 120).1, 4 * 3600, "the 2nd ban");

    // Noticed late: the newer ban must stay.
    e.forgive(&[lift(NOW + 60, Some(net(BAD)))]);
    assert_eq!(e.active_bans(NOW + 120).len(), 2);

    e.forgive(&[lift(NOW + 180, None)]);
    assert!(e.active_bans(NOW + 180).is_empty());
}

#[test]
fn a_ban_missing_from_the_firewall_is_over() {
    let mut e = engine("");
    ban(&mut e, BAD, NOW);
    ban(&mut e, "198.51.100.7", NOW);
    e.keep_only(&[net(BAD)], NOW + 60);
    assert_eq!(e.active_bans(NOW + 60), vec![(net(BAD), 3540)]);
}

#[test]
fn allowlisted_and_known_addresses_are_not_put_back() {
    let mut e = engine("");
    ban(&mut e, BAD, NOW);
    ban(&mut e, "198.51.100.7", NOW);
    let cfg = toml::from_str("allowlist = [\"203.0.113.0/24\"]").unwrap();
    let mut e = Engine::new(cfg, e.state().clone());
    assert_eq!(e.active_bans(NOW).len(), 1);
    e.handle(
        "Accepted password for alice from 198.51.100.7 port 1 ssh2",
        NOW,
    );
    assert!(e.active_bans(NOW).is_empty());
}

#[test]
fn a_damaged_history_can_not_ban_a_private_address() {
    let mut e = engine("");
    ban(&mut e, BAD, NOW);
    let mut state = e.state().clone();
    let record = state.offenders[&net(BAD)].clone();
    for wrong in ["192.168.1.5", "fd00:1:2:3::/64", "0.0.0.0/0"] {
        state.offenders.insert(net(wrong), record.clone());
    }
    let e = Engine::new(toml::from_str("").unwrap(), state);
    assert_eq!(e.active_bans(NOW), vec![(net(BAD), 3600)]);
}

/// The second and third log share the general limits, the first has its own.
const OWN: &str = "threshold = 3\n\
    [[watch]]\nservice = 'web'\nfilter = 'nginx'\nthreshold = 2\nwindow_secs = 60\nban_secs = 120\n\
    [[watch]]\nservice = 'sshd'\n\
    [[watch]]\nservice = 'mail'\nfilter = 'postfix'";

fn fail_on(e: &mut Engine, watch: usize, now: u64) -> Option<Action> {
    e.take(watch, &Seen::Failed(BAD.parse().unwrap()), "", now)
}

#[test]
fn a_log_with_its_own_limits_counts_on_its_own() {
    let mut e = engine(OWN);
    // One short everywhere: failures don't add up across the two counts.
    assert!(fail_on(&mut e, 0, NOW).is_none());
    assert!(fail_on(&mut e, 1, NOW).is_none());
    assert!(fail_on(&mut e, 2, NOW).is_none());
    // Its own window has passed, so this is the first failure again.
    assert!(fail_on(&mut e, 0, NOW + 61).is_none());
    match fail_on(&mut e, 0, NOW + 62) {
        Some(Action::Ban(ban)) => assert_eq!(ban.secs, 120),
        other => panic!("{other:?}"),
    }
}

#[test]
fn logs_without_their_own_limits_add_up() {
    let mut e = engine(OWN);
    assert!(fail_on(&mut e, 1, NOW).is_none());
    assert!(fail_on(&mut e, 2, NOW).is_none());
    assert!(matches!(fail_on(&mut e, 1, NOW), Some(Action::Ban(_))));
}

#[test]
fn a_ban_clears_every_count_and_repeats_are_remembered_across_logs() {
    let mut e = engine(OWN);
    assert!(fail_on(&mut e, 1, NOW).is_none());
    let (_, secs) = ban(&mut e, BAD, NOW);
    assert_eq!(secs, 120, "handle() is the first log");
    for _ in 0..2 {
        assert!(fail_on(&mut e, 1, NOW).is_none(), "started over");
    }
    match fail_on(&mut e, 1, NOW) {
        Some(Action::Ban(ban)) => assert_eq!(ban.secs, 4 * 3600),
        other => panic!("{other:?}"),
    }
}

const SCAN: &str = "[[watch]]\nservice = \"sshd\"\n[[watch]]\nfilter = \"port-scan\"";

/// One blocked connection to each of these ports; what the last one caused.
fn knock(engine: &mut Engine, ip: &str, ports: &[u16], now: u64) -> Option<Action> {
    let ip = ip.parse().unwrap();
    let mut last = None;
    for port in ports {
        last = engine.take(1, &Seen::Probe { ip, port: *port }, "a blocked packet", now);
    }
    last
}

#[test]
fn trying_many_ports_is_a_ban() {
    let mut e = engine(SCAN);
    assert!(knock(&mut e, BAD, &[21, 22, 23, 80], NOW).is_none());
    let Some(Action::Ban(ban)) = knock(&mut e, BAD, &[443], NOW) else {
        panic!("no ban");
    };
    assert_eq!((ban.net.to_string(), ban.secs), (BAD.to_string(), 3600));
    assert_eq!(ban.evidence.len(), 5);
}

#[test]
fn the_same_port_over_and_over_is_not_a_scan() {
    let mut e = engine(SCAN);
    assert!(knock(&mut e, BAD, &[443; 50], NOW).is_none());
    // Nor are a few ports now and then.
    for i in 0..20 {
        let port = 1000 + i as u16;
        assert!(knock(&mut e, BAD, &[port], NOW + i * 61).is_none());
    }
}

#[test]
fn blocked_ports_do_not_add_up_with_failed_logins() {
    let mut e = engine(SCAN);
    knock(&mut e, BAD, &[1, 2, 3, 4], NOW);
    assert!(e.handle(&failed(BAD, 9), NOW).is_none());
}

#[test]
fn a_scan_from_the_own_network_is_reported_but_never_banned() {
    for home in ["192.168.0.10", "100.64.1.2", "fd00::5"] {
        let mut e = engine(SCAN);
        let found = knock(&mut e, home, &[1, 2, 3, 7, 9], NOW);
        assert!(matches!(found, Some(Action::Scanned(_))), "{home}");
    }
}

#[test]
fn a_scan_that_goes_on_is_reported_once_an_hour() {
    let mut e = engine(SCAN);
    let home = "192.168.0.10";
    let mut reports = 0;
    for i in 0..3600u64 {
        let found = knock(&mut e, home, &[i as u16], NOW + i);
        reports += usize::from(found.is_some());
        e.prune(NOW + i);
    }
    assert_eq!(reports, 1);
    let later = knock(&mut e, home, &[1, 2, 3, 4, 5], NOW + 2 * 3600);
    assert!(matches!(later, Some(Action::Scanned(_))));
}

#[test]
fn known_addresses_and_alert_only_are_reported_not_banned() {
    let ports = [1, 2, 3, 4, 5];
    let mut e = engine(SCAN);
    e.learn_login(BAD.parse().unwrap(), NOW - DAY);
    let found = knock(&mut e, BAD, &ports, NOW);
    assert!(matches!(found, Some(Action::Scanned(_))));

    let mut e = engine(&format!("{SCAN}\nalert_only = true"));
    let found = knock(&mut e, BAD, &ports, NOW);
    assert!(matches!(found, Some(Action::Scanned(_))));
}

#[test]
fn the_allowlist_silences_scan_reports() {
    let mut e = engine(&format!("allowlist = [\"192.168.0.10\"]\n{SCAN}"));
    assert!(knock(&mut e, "192.168.0.10", &[1, 2, 3, 4, 5, 6], NOW).is_none());
}

#[test]
fn an_address_that_can_not_be_banned_is_not_close_to_a_ban() {
    let mut e = engine(SCAN);
    knock(&mut e, "192.168.0.10", &[1, 2, 3], NOW);
    knock(&mut e, BAD, &[1, 2, 3], NOW);
    let near: Vec<String> = e.standing().map(|s| s.net.to_string()).collect();
    assert_eq!(near, [BAD]);
}

#[test]
fn addresses_of_names_are_allowlisted_until_they_change() {
    let mut e = engine("threshold = 1\nallowlist = [\"198.51.100.0/24\"]");
    let net = |text: &str| text.parse::<Net>().unwrap();
    e.allow_names(vec![net("203.0.113.5")]);
    assert!(e.handle(&failed("203.0.113.5", 1), NOW).is_none());
    assert!(e.is_allowlisted(&net("203.0.113.5")) && e.is_allowlisted(&net("198.51.100.7")));
    assert!(e.never_blocked(&[], NOW).contains(&net("203.0.113.5")));
    e.allow_names(vec![net("203.0.113.6")]);
    assert!(matches!(
        e.handle(&failed("203.0.113.5", 2), NOW),
        Some(Action::Ban(_))
    ));
    assert!(e.is_allowlisted(&net("198.51.100.7")));
}

/// An app that may only be reported, next to sshd with the general limits.
const TRIED_OUT: &str = "[[watch]]\nservice = 'sshd'\n\
    [[watch]]\nfile = '/srv/app.log'\nfilter = 'nginx'\nalert_only = true";

/// Failed logins on the app in `TRIED_OUT`.
fn fail_on_app(engine: &mut Engine, ip: &str, times: usize, now: u64) -> Option<Action> {
    let seen = Seen::Failed(ip.parse().unwrap());
    (0..times).fold(None, |found, _| engine.take(1, &seen, "", now).or(found))
}

#[test]
fn an_alert_only_log_reports_and_never_bans() {
    let mut e = engine(TRIED_OUT);
    assert!(fail_on_app(&mut e, BAD, 4, NOW).is_none());
    let found = fail_on_app(&mut e, BAD, 1, NOW);
    assert!(matches!(found, Some(Action::Alerted(net)) if net.to_string() == BAD));
    assert!(e.active_bans(NOW).is_empty());
    // Going on is one message an hour, not one for every five failures.
    assert!(fail_on_app(&mut e, BAD, 50, NOW + 60).is_none());
    let later = fail_on_app(&mut e, BAD, 5, NOW + 2 * 3600);
    assert!(matches!(later, Some(Action::Alerted(_))));
}

#[test]
fn failures_on_an_alert_only_log_do_not_add_up_to_a_ban_elsewhere() {
    let mut e = engine(TRIED_OUT);
    fail_on_app(&mut e, BAD, 4, NOW);
    assert!(e.handle(&failed(BAD, 1), NOW).is_none());
    assert!(matches!(attack(&mut e, BAD, NOW), Action::Ban(_)));
}

#[test]
fn an_alert_about_one_log_does_not_silence_another() {
    let mut e = engine(&format!("{TRIED_OUT}\n{SCAN}\nalert_only = true"));
    fail_on_app(&mut e, BAD, 5, NOW);
    for port in 1..=5 {
        let ip = BAD.parse().unwrap();
        let found = e.take(2, &Seen::Probe { ip, port }, "", NOW);
        assert_eq!(found.is_some(), port == 5, "{port}");
    }
}

#[test]
fn an_alert_only_log_still_knows_who_is_protected() {
    let mut e = engine(&format!("allowlist = [\"198.51.100.7\"]\n{TRIED_OUT}"));
    assert!(fail_on_app(&mut e, "198.51.100.7", 50, NOW).is_none());
    let home = fail_on_app(&mut e, "192.168.0.10", 1, NOW);
    assert!(matches!(home, Some(Action::Protected(_))));
    e.learn_login(BAD.parse().unwrap(), NOW - DAY);
    let known = fail_on_app(&mut e, BAD, 5, NOW);
    assert!(matches!(known, Some(Action::Spared(_))));
}

#[test]
fn nobody_is_close_to_a_ban_on_an_alert_only_log() {
    let mut e = engine(TRIED_OUT);
    fail_on_app(&mut e, BAD, 4, NOW);
    assert_eq!(e.standing().count(), 0);
    e.handle(&failed(BAD, 1), NOW);
    assert_eq!(e.standing().count(), 1);
}
