use super::*;
use std::os::unix::fs::PermissionsExt;

/// A fresh directory per test, inside cargo's own scratch space.
fn dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vortexwall-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample() -> State {
    let mut state = State::default();
    state.logins.insert("198.51.100.7".parse().unwrap(), 5);
    state.offenders.insert(
        "2001:db8:1:2::/64".parse().unwrap(),
        Record {
            times: 2,
            banned_at: 10,
            until: 20,
            source: "sshd".into(),
            evidence: vec!["line".into()],
        },
    );
    state
}

#[test]
fn survives_a_save_and_load() {
    let path = dir("roundtrip").join("state.json");
    sample().save(&path).unwrap();
    assert_eq!(State::load(&path).unwrap(), sample());
}

// The evidence holds usernames, and people do type passwords into that box.
#[test]
fn is_readable_by_its_owner_only() {
    let path = dir("mode").join("state.json");
    sample().save(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_missing_file_is_an_empty_state() {
    assert_eq!(
        State::load(&dir("missing").join("none.json")).unwrap(),
        State::default()
    );
}

#[test]
fn a_damaged_file_is_an_error_not_an_empty_state() {
    let path = dir("damaged").join("state.json");
    std::fs::write(&path, "{ not json").unwrap();
    assert!(State::load(&path).is_err());
}

#[test]
fn report_explains_a_ban_and_hides_control_characters() {
    let mut state = sample();
    let net = "2001:db8:1:2::/64".parse().unwrap();
    state.offenders.get_mut(&net).unwrap().evidence = vec!["bad \u{1b}[2J user".into()];
    let text = state
        .find(&"2001:db8:1:2::77".parse().unwrap())
        .map(|(net, record)| record.explain(&net, 15))
        .unwrap();
    assert!(
        text.contains("2001:db8:1:2::/64") && text.contains("banned 2 times"),
        "{text}"
    );
    assert!(text.contains("bad") && !text.contains('\u{1b}'), "{text}");
    assert!(state.find(&"203.0.113.1".parse().unwrap()).is_none());
}

#[test]
fn history_from_before_0_4_still_loads() {
    let old = r#"{"offenders":{"203.0.113.9":{"times":2,"banned_at":1,"until":2,"evidence":[]}},"logins":{}}"#;
    let state: State = serde_json::from_str(old).unwrap();
    let record = &state.offenders[&"203.0.113.9".parse().unwrap()];
    assert_eq!((record.times, record.source.as_str()), (2, ""));
}

#[test]
fn log_text_cannot_steer_the_terminal() {
    assert_eq!(printable("a\u{1b}[2Jb\u{202e}c\n"), "a?[2Jb?c?");
}
