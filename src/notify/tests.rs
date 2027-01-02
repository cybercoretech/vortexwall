use super::*;

fn event(net: &str, at: u64) -> Event {
    Event {
        at,
        net: net.to_string(),
        secs: 3600,
        source: "sshd".to_string(),
        times: 1,
        scan: false,
        alert: false,
    }
}

fn scan(net: &str) -> Event {
    Event {
        secs: 0,
        source: "kernel log".to_string(),
        scan: true,
        ..event(net, 0)
    }
}

#[test]
fn scans_are_told_apart_from_bans() {
    let all = settings(SLACK);
    let only = all.message(vec![scan("192.168.0.10")]);
    assert_eq!(
        only.title,
        "VortexWall saw 1 address scanning ports on web1"
    );
    assert_eq!(only.text, "192.168.0.10 tried many ports (not banned)");
    let both = all.message(vec![event("198.51.100.1", 0), scan("192.168.0.10")]);
    assert_eq!(
        both.title,
        "VortexWall banned 1 address and saw 1 scanning ports on web1"
    );

    // Programs reading "bans" must not take a scan for one.
    let hook = settings("[[send]]\ntype = \"webhook\"\nurl = \"https://example.org\"");
    let request = hook.send[0].request(&both).unwrap().replace('\\', "");
    let (bans, scans) = request.split_once("\"scans\":").unwrap();
    assert!(bans.contains("198.51.100.1\",\"secs") && !bans.contains("\"net\":\"192.168"));
    assert!(scans.contains("\"net\":\"192.168.0.10\""), "{scans}");
}

#[test]
fn alerts_are_told_apart_from_bans() {
    let alert = Event {
        secs: 0,
        source: "nginx".to_string(),
        alert: true,
        ..event("203.0.113.9", 0)
    };
    let only = settings(SLACK).message(vec![alert.clone()]);
    assert_eq!(
        only.title,
        "VortexWall reported 1 address without a ban on web1"
    );
    assert_eq!(
        only.text,
        "203.0.113.9 kept failing (nginx), not banned because of alert_only"
    );
    let all = settings(SLACK).message(vec![
        event("198.51.100.1", 0),
        scan("192.168.0.10"),
        alert.clone(),
        alert,
    ]);
    assert_eq!(
        all.title,
        "VortexWall banned 1 address, saw 1 scanning ports and reported 2 without a ban on web1"
    );

    // Programs reading "bans" must not take an alert for one.
    let hook = settings("[[send]]\ntype = \"webhook\"\nurl = \"https://example.org\"");
    let request = hook.send[0].request(&all).unwrap().replace('\\', "");
    let (alerts, others) = request.split_once("\"bans\":").unwrap();
    assert!(alerts.contains("\"alerts\":[") && alerts.contains("203.0.113.9"));
    assert!(!others
        .split("\"message\"")
        .next()
        .unwrap()
        .contains("203.0.113.9"));
}

#[test]
fn events_written_by_an_older_version_still_work() {
    let old = r#"{"at":1,"net":"198.51.100.1","secs":3600,"source":"sshd","times":1}"#;
    assert_eq!(
        serde_json::from_str::<Event>(old).unwrap(),
        event("198.51.100.1", 1)
    );
}

fn settings(text: &str) -> Settings {
    parse(text).unwrap()
}

const SLACK: &str = "name = \"web1\"\n[[send]]\ntype = \"slack\"\nurl = \"https://example.org\"\n";

#[test]
fn a_long_list_is_cut_short() {
    let bans = (0..25).map(|i| event(&format!("198.51.100.{i}"), 0));
    let message = settings(SLACK).message(bans.collect());
    assert_eq!(message.title, "VortexWall banned 25 addresses on web1");
    assert_eq!(message.text.lines().count(), 21);
    assert!(message.text.ends_with("and 5 more"), "{}", message.text);
}

#[test]
fn events_are_taken_once_and_old_ones_dropped() {
    let dir = std::env::temp_dir().join(format!("vortexwall-notify-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join(EVENTS);
    append(&file, &event("198.51.100.1", 1000)).unwrap();
    append(&file, &event("198.51.100.2", 1000 + MAX_AGE)).unwrap();
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let taken = take(&dir, 1001 + MAX_AGE).unwrap();
    assert_eq!(taken, vec![event("198.51.100.2", 1000 + MAX_AGE)]);
    assert!(!file.exists());

    // With no notifier running the file must not grow forever.
    fs::write(&file, vec![b'x'; MAX_EVENTS_SIZE as usize + 1]).unwrap();
    append(&file, &event("198.51.100.3", 5)).unwrap();
    assert!(fs::metadata(&file).unwrap().len() < 200);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_setting_can_not_add_options_for_curl() {
    assert_eq!(
        option("user", "a\"\nurl = \"x\\"),
        "user = \"a\\\"\\nurl = \\\"x\\\\\"\n"
    );
}

#[test]
fn mail_is_encrypted_unless_it_stays_on_this_machine() {
    for (url, tls) in [
        ("smtps://mail.example.org", Ok(true)),
        ("smtp://mail.example.org:587", Ok(true)),
        ("smtp://localhost.example.org", Ok(true)),
        ("smtp://localhost:25", Ok(false)),
        ("smtp://[::1]:25", Ok(false)),
    ] {
        assert_eq!(mail_needs_tls(url), tls, "{url}");
    }
    assert!(mail_needs_tls("smtp://localhost:x@mail.example.org").is_err());
    assert!(mail_needs_tls("http://localhost").is_err());
}

#[test]
fn the_example_file_is_valid() {
    let example = include_str!("../../notify.example.toml");
    assert_eq!(settings(example).send.len(), 1);
    // And so is everything commented out in it.
    let all: Vec<&str> = example
        .lines()
        .map(|line| line.strip_prefix("# ").unwrap_or(line))
        .filter(|line| line.starts_with("[[") || line.contains(" = "))
        .collect();
    assert_eq!(settings(&all.join("\n")).send.len(), 7);
}

#[test]
fn mistakes_are_explained_without_showing_secrets() {
    let wrong = |text: &str| parse(text).unwrap_err();
    assert!(wrong("send = []").contains("[[send]]"));
    let typo = "[[send]]\ntype = \"gotify\"\nurl = \"https://x\"\ntokne = \"hunter2\"";
    assert!(wrong(typo).contains("tokne"), "{}", wrong(typo));
    assert!(!wrong(typo).contains("hunter2"));
    assert!(wrong("[[send]]\ntype = \"slack\"\nurl = \"file:///etc/passwd\"").contains("https://"));
}
