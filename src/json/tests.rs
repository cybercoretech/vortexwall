use super::*;

const NOW: u64 = 1_798_750_000;

fn net(s: &str) -> Net {
    s.parse().unwrap()
}

fn state() -> State {
    let mut state = State::default();
    state.offenders.insert(
        net("203.0.113.9"),
        Record {
            times: 2,
            banned_at: NOW - 60,
            until: NOW + 3540,
            source: "sshd".into(),
            evidence: vec!["Invalid user \"\u{202e}x\u{1b}[2J from 203.0.113.9".into()],
        },
    );
    state
}

fn by_hand() -> Vec<Entry> {
    vec![Entry {
        net: net("198.51.100.0/24"),
        note: "scraper".into(),
    }]
}

#[test]
fn bans_say_when_they_end_and_what_caught_them() {
    let current = [(net("203.0.113.9"), 3540), (net("192.0.2.7"), 60)];
    assert_eq!(
        bans(&current, &state(), &by_hand(), Some(300), NOW),
        json!({
            "version": 1,
            "ok": true,
            "bans": [
                {"net": "203.0.113.9", "until": NOW + 3540, "banned_at": NOW - 60,
                 "times": 2, "source": "sshd"},
                // Banned with --test-ban: nothing on record.
                {"net": "192.0.2.7", "until": NOW + 60, "banned_at": null,
                 "times": null, "source": null},
            ],
            "blocked": [{"net": "198.51.100.0/24", "note": "scraper"}],
            "paused_until": NOW + 300,
        })
    );
}

#[test]
fn why_gives_every_reason() {
    let mut reasons = Reasons {
        ip: "203.0.113.9".parse().unwrap(),
        ban: state().find(&"203.0.113.9".parse().unwrap()),
        by_hand: by_hand(),
        lists: vec![("spamhaus-drop".into(), net("203.0.113.0/24"))],
        allowlisted: true,
    };
    let all = reasons.json(NOW);
    assert_eq!(all["ban"]["active"], true);
    assert_eq!(all["ban"]["net"], "203.0.113.9");
    assert_eq!(all["by_hand"][0]["note"], "scraper");
    assert_eq!(
        all["lists"],
        json!([{"name": "spamhaus-drop", "net": "203.0.113.0/24"}])
    );
    assert_eq!(all["allowlisted"], true);
    // Log text is the attacker's, and someone may print this.
    let printed = all.to_string();
    assert!(!printed.contains(['\u{202e}', '\u{1b}']), "{printed}");
    assert!(!printed.contains("\\u001b"), "{printed}");
    assert_eq!(reasons.json(NOW + 9999)["ban"]["active"], false);

    let text = reasons.text(NOW);
    for part in [
        "banned 2 times",
        "for good: scraper",
        "on the list spamhaus-drop",
        "allowlist",
    ] {
        assert!(text.contains(part), "{text}");
    }
    reasons = Reasons {
        ban: None,
        by_hand: vec![],
        lists: vec![],
        ..reasons
    };
    assert!(reasons.text(NOW).contains("no ban on record"));
    assert_eq!(reasons.json(NOW)["ban"], json!(null));
}

#[test]
fn health_is_ok_unless_something_is_wrong() {
    let check = |check| (check, "Service".to_string(), "x".to_string());
    let mut system = System::default();
    let fine = health(&system, &[check(Check::Ok), check(Check::Unknown)]);
    assert_eq!(fine["ok"], true);
    assert_eq!(fine["mode"], "stopped");
    assert_eq!(fine["bans"], json!(null), "only root knows");
    assert_eq!(fine["checks"][1]["status"], "unknown");
    system.mode = Mode::Enforcing;
    let bad = health(&system, &[check(Check::Ok), check(Check::Problem)]);
    assert_eq!(bad["ok"], false);
    assert_eq!(bad["mode"], "enforcing");
}

#[test]
fn errors_are_json_too() {
    assert_eq!(
        error("can't read \"x\""),
        json!({"version": 1, "ok": false, "error": "can't read \"x\""})
    );
}
