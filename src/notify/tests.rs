use super::*;

fn event(net: &str, at: u64) -> Event {
    Event {
        at,
        net: net.to_string(),
        secs: 3600,
        source: "sshd".to_string(),
        times: 1,
    }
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
