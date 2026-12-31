use super::*;

const DAY: Duration = Duration::from_secs(86_400);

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
    let names = ["blocklist-de-ssh".to_string()];
    let _ = std::fs::remove_file(dir.join(source.files[0].0));
    let now = SystemTime::now();
    assert_eq!(read(&names, &dir, now), []);
    std::fs::write(dir.join(source.files[0].0), "198.51.100.7\n").unwrap();
    assert_eq!(read(&names, &dir, now), [net("198.51.100.7")]);
    assert_eq!(read(&names, &dir, now + 8 * DAY), []);
    assert_eq!(read(&[], &dir, now), [], "off unless asked for");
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
