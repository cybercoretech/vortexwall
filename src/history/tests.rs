use super::*;
use crate::engine::read_sshd;
use std::io::Write;

const DAY: u64 = 86_400;
const NOW: u64 = 1_798_750_000;

fn cfg(toml: &str) -> AppConfig {
    toml::from_str(toml).unwrap()
}

fn fail(ip: &str, at: u64) -> Entry {
    let line = format!(
        "Failed password for root from {ip} port {} ssh2",
        at % 60_000
    );
    Entry {
        at,
        watch: 0,
        seen: read_sshd(&line).unwrap(),
    }
}

fn login(ip: &str, at: u64) -> Entry {
    Entry {
        at,
        watch: 0,
        seen: Seen::Login(ip.parse().unwrap()),
    }
}

fn nets(list: &[&str]) -> BTreeSet<Net> {
    list.iter().map(|n| n.parse().unwrap()).collect()
}

fn burst(ip: &str, n: u64, at: u64) -> Vec<Entry> {
    (0..n).map(|i| fail(ip, at + i)).collect()
}

#[test]
fn stricter_settings_ban_more() {
    let mut past = burst("203.0.113.9", 5, NOW);
    past.extend(burst("203.0.113.10", 3, NOW + 100));
    past.push(fail("192.168.1.5", NOW + 200));
    let normal = replay(&cfg(""), &past, 0);
    assert_eq!(normal.banned, nets(&["203.0.113.9"]));
    assert_eq!(normal.failed, 2, "private addresses don't count");
    let strict = replay(&cfg("threshold = 3"), &past, 0);
    assert_eq!(strict.banned, nets(&["203.0.113.9", "203.0.113.10"]));
}

#[test]
fn only_the_chosen_days_are_replayed_but_older_logins_still_protect() {
    let mut past = burst("203.0.113.9", 5, NOW - 9 * DAY);
    past.push(login("198.51.100.50", NOW - 8 * DAY));
    past.extend(burst("198.51.100.50", 5, NOW));
    let outcome = replay(&cfg(""), &past, NOW - 7 * DAY);
    assert_eq!(outcome.banned, nets(&[]));
    assert_eq!(outcome.spared, nets(&["198.51.100.50"]));
}

#[test]
fn logins_show_the_worst_run_of_failures() {
    let mut past = burst("198.51.100.50", 2, NOW);
    past.extend(burst("198.51.100.50", 7, NOW + 5000));
    past.push(login("198.51.100.50", NOW + 5010));
    past.push(login("192.168.1.5", NOW));
    past.extend(burst("203.0.113.9", 9, NOW));
    let found = logins(&cfg(""), &past, 0);
    assert_eq!(found.len(), 2, "only addresses that got in");
    assert_eq!((found[0].worst, found[0].at), (7, NOW + 5006));
    assert!(!found[0].private && found[1].private);
}

#[test]
fn a_replay_keeps_to_each_logs_own_limits() {
    let cfg = cfg("[[watch]]\nservice = 'sshd'\n[[watch]]\nservice = 'web'\nthreshold = 2");
    let on_web = |mut entry: Entry| {
        entry.watch = 1;
        entry
    };
    let mut past = burst("198.51.100.50", 4, NOW);
    past.extend(burst("203.0.113.9", 2, NOW).into_iter().map(on_web));
    past.push(on_web(fail("198.51.100.50", NOW + 9)));
    past.push(login("198.51.100.50", NOW + 10));
    assert_eq!(replay(&cfg, &past, 0).banned, nets(&["203.0.113.9"]));
    // 4 of 5 is closer to a ban than 1 of 2.
    assert_eq!(logins(&cfg, &past, 0)[0].worst, 4);
}

#[test]
fn log_files_are_read_with_their_own_times() {
    assert_eq!(
        line_time(r#"1.2.3.4 - bob [31/Dec/2026:23:05:03 +0100] "GET / HTTP/1.1" 401 1"#),
        Some(1_798_754_703)
    );
    let now = jiff::ZonedDateTime::now();
    let line = format!(
        "[{}][vaultwarden::api][ERROR] x",
        now.strftime("%Y-%m-%d %H:%M:%S%.3f")
    );
    assert_eq!(line_time(&line), Some(now.timestamp().as_second() as u64));
    assert_eq!(line_time("bad login [bob] from 1.2.3.4"), None);
    // Keycloak puts a comma before the milliseconds.
    assert_eq!(
        line_time("2026-12-31 23:05:03,860 WARN  [org.keycloak.events] (x) y"),
        line_time("2026-12-31 23:05:03.860 x"),
    );
    assert!(line_time("2026-12-31 23:05:03,860 x").is_some());
    // PostgreSQL names the zone; rsyslog writes the time as one word.
    for line in [
        "2026-12-31 22:05:03.844 UTC [5] 1.2.3.4 FATAL:  x",
        r#"{"timestamp":"2026-12-31 22:05:03.844 UTC","user":"x"}"#,
        "2026-12-31T23:05:03.590123+01:00 host haproxy[6]: 1.2.3.4:5 x",
    ] {
        assert_eq!(line_time(line), Some(1_798_754_703), "{line}");
    }
    // vsftpd writes the day without a leading zero, and the year last.
    for (vsftpd, usual) in [
        (
            "Thu Dec 31 23:05:03 2026 [pid 5] [bob] FAIL",
            "2026-12-31 23:05:03 x",
        ),
        (
            "Fri Jan  1 06:12:45 2027 [pid 5] CONNECT",
            "2027-01-01 06:12:45 x",
        ),
    ] {
        assert!(line_time(vsftpd).is_some(), "{vsftpd}");
        assert_eq!(line_time(vsftpd), line_time(usual));
    }
    for line in [
        r#"{"level":"info","ts":1798754703.46,"msg":"x"}"#,
        r#"{"time":"2026-12-31T22:05:03Z","msg":"x"}"#,
        r#"{"time":"2026-12-31T23:05:03+01:00","msg":"x"}"#,
        r#"{"timestamp":1798754703460}"#,
        // Not the time a visitor put in a field.
        r#"{"agent":"[01/Jan/2020:00:00:00 +0000]","ts":1798754703}"#,
    ] {
        assert_eq!(line_time(line), Some(1_798_754_703), "{line}");
    }
    for line in [
        "2026-12-31 22:05:03.068+00:00 WARNING (MainThread) [x] bad",
        "1798754703.756      0 1.2.3.4 TCP_DENIED/407 1 GET http://x/ - HIER_NONE/- -",
        "time=\"2026-12-31T22:05:03Z\" level=error msg=\"x\"",
        "logger=context userId=0 uname= t=2026-12-31T22:05:03.35Z level=info",
        r#"{"timestamp": "2026-12-31T22:05:03.458286"}"#,
        r#"{"Timestamp":"2026-12-31T22:05:03.4718318+00:00"}"#,
    ] {
        assert_eq!(line_time(line), Some(1_798_754_703), "{line}");
    }
    assert_eq!(line_time(r#"{"a":"[31/Dec/2026:23:05:03 +0100]"}"#), None);
}

#[test]
fn a_file_without_times_is_reported_not_guessed() {
    let path = std::env::temp_dir().join(format!("vortexwall-history-{}", std::process::id()));
    let mut file = std::fs::File::create(&path).unwrap();
    writeln!(file, "bad login bob from 1.2.3.4").unwrap();
    let watch = WatchConfig {
        service: None,
        file: Some(path.clone()),
        filter: "x".into(),
        ..WatchConfig::default()
    };
    let mut lines = 0;
    assert!(!read(&watch, 0, NOW, |_, _| lines += 1));
    writeln!(file, "[31/Dec/2026:00:00:00 +0000] bad login").unwrap();
    assert!(read(&watch, 0, u64::MAX, |_, _| lines += 1));
    assert_eq!(lines, 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn journal_entries_keep_their_time() {
    let raw = br#"{"MESSAGE":"hi","__REALTIME_TIMESTAMP":"1798750000123456"}"#;
    let entry = journal_entry(raw, &mut Journal::default());
    assert_eq!(entry, Some((NOW, "hi".to_string())));
}

#[test]
fn failures_that_are_only_reported_bring_nobody_closer_to_a_ban() {
    let cfg = cfg("[[watch]]\nservice = 'sshd'\n[[watch]]\nservice = 'web'\nalert_only = true");
    let mut past = burst("198.51.100.50", 9, NOW);
    for entry in &mut past {
        entry.watch = 1;
    }
    past.push(login("198.51.100.50", NOW + 10));
    assert_eq!(logins(&cfg, &past, 0)[0].worst, 0);
    assert_eq!(replay(&cfg, &past, 0).banned, nets(&[]));
}
