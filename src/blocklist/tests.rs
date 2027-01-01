use super::*;

const DAY: Duration = Duration::from_secs(86_400);

#[test]
fn a_list_is_a_name_a_file_or_an_address() {
    assert!(matches!(list("spamhaus-drop"), Ok(List::Known(_))));
    assert!(matches!(
        list("/etc/vortexwall/mine.txt"),
        Ok(List::File(_))
    ));
    assert!(matches!(
        list("https://example.com/a.txt"),
        Ok(List::Url(_))
    ));
    for (bad, why) in [
        ("firehol", "spamhaus-drop"),
        ("mine.txt", "full path"),
        ("http://example.com/a.txt", "https"),
        ("https://bob:secret@example.com/a.txt", "password"),
        ("https://example.com/a\"\nurl = \"x", "character"),
        ("https://", "https"),
    ] {
        let err = list(bad).map(|_| ()).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
    }
    let long = "https://example.com/a.txt?token=secret";
    assert_eq!(label(long), "https://example.com/a.txt");
    assert!(!file_name(long).contains('/'));
    assert_ne!(file_name(long), file_name("https://example.com/a.txt"));
}

#[test]
fn says_which_lines_of_your_own_list_it_cannot_use() {
    let dir = dir("own");
    let path = dir.join("mine.txt");
    std::fs::write(
        &path,
        "# mine\n203.0.113.9 seen twice\n\"198.51.100.0/24\",spam\nexample.com\n10.0.0.1\n",
    )
    .unwrap();
    let name = path.to_str().unwrap();
    let mine = load(name, &dir, SystemTime::now() + 90 * DAY, false).unwrap();
    assert_eq!(mine.nets, [net("203.0.113.9"), net("198.51.100.0/24")]);
    assert_eq!(mine.skipped.len(), 2);
    assert!(
        mine.skipped[0].starts_with("line 4: \"example.com\""),
        "{:?}",
        mine.skipped
    );
    assert!(mine.skipped[1].contains("private"), "{:?}", mine.skipped);
    assert_eq!(mine.age, None, "your own file doesn't get too old");
    // Whoever can write it can have anyone banned.
    let err = load(name, &dir, SystemTime::now(), true)
        .map(|_| ())
        .unwrap_err();
    assert!(err.contains("other than root"), "{err}");
    assert!(load("/nonexistent", &dir, SystemTime::now(), false).is_err());
}

fn net(s: &str) -> Net {
    s.parse().unwrap()
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vortexwall-lists-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn reads_plain_and_json_lists() {
    let text = "# comment\n; comment\n\n198.51.100.7\r\n{\"cidr\":\"203.0.113.0/24\",\"sblid\":\"X\"}\n{\"type\":\"metadata\"}\n2001:db8::/32 ; note\nnot an address\n";
    assert_eq!(
        parse(text),
        [
            net("198.51.100.7"),
            net("203.0.113.0/24"),
            net("2001:db8::/32")
        ]
    );
}

#[test]
fn never_takes_private_or_huge_ranges_from_a_list() {
    for bad in [
        "10.0.0.0/8",
        "192.168.1.5",
        "172.16.0.0/12",
        "100.64.0.0/10",
        "127.0.0.1",
        "169.254.0.0/16",
        "0.0.0.0/0",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "8.0.0.0/7",
        "::/0",
        "::1",
        "fc00::/7",
        "fe80::1",
        "2000::/3",
    ] {
        assert_eq!(parse(bad), [], "{bad}");
    }
}

#[test]
fn an_old_or_missing_download_is_not_used() {
    let dir = dir("age");
    let source = find("blocklist-de-ssh").unwrap();
    let load = |now| {
        load("blocklist-de-ssh", &dir, now, true)
            .map(|l| l.nets)
            .map_err(|e| e.split(' ').next().unwrap().to_string())
    };
    let _ = std::fs::remove_file(dir.join(source.files[0].0));
    let now = SystemTime::now();
    assert_eq!(load(now), Err("never".into()));
    std::fs::write(dir.join(source.files[0].0), "198.51.100.7\n").unwrap();
    // Not the time from before: the file would be a moment younger than 8 days.
    let now = SystemTime::now();
    assert_eq!(load(now), Ok(vec![net("198.51.100.7")]));
    assert_eq!(load(now + 8 * DAY), Err("8d".into()));
}

#[test]
fn downloads_are_encrypted_and_known() {
    for source in SOURCES {
        assert!(source
            .files
            .iter()
            .all(|(_, url)| url.starts_with("https://")));
    }
    assert!(find("firehol-level1").is_none());
}
