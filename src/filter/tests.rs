use super::*;

const LINE: &str = "login failed for bob from 203.0.113.9 port 22";

fn filter(pattern: &str, line: &str) -> Result<Filter, String> {
    Filter::load(
        "test",
        &format!("description = 'd'\nmatch = ['{pattern}']\n[[example]]\nline = '{line}'\nip = '203.0.113.9'\n"),
    )
}

#[test]
fn every_built_in_filter_passes_its_own_checks() {
    for (name, text) in BUILT_IN {
        if let Err(e) = Filter::load(name, text) {
            panic!("{e}");
        }
    }
}

#[test]
fn finds_the_address_whatever_the_username_says() {
    let f = filter("login failed for <TEXT> from <IP> port <NUM>", LINE).unwrap();
    assert_eq!(f.parse(LINE), "203.0.113.9".parse().ok());
    let hostile = "login failed for x from 6.6.6.6 port 1 from 203.0.113.9 port 22";
    assert_eq!(f.parse(hostile), "203.0.113.9".parse().ok());
    assert_eq!(f.parse("login ok for bob from 203.0.113.9 port 22"), None);
    assert_eq!(
        f.parse(&format!("{LINE} and more")),
        None,
        "whole line only"
    );
}

#[test]
fn refuses_a_filter_that_a_username_can_fool() {
    // Free text on both sides of the address: either end can be faked.
    for (pattern, line) in [
        ("login failed for <TEXT> from <IP> port <TEXT>", LINE),
        (
            "user=<<TEXT>>, rip=<IP>, <TEXT>",
            "user=<bob>, rip=203.0.113.9, TLS",
        ),
        ("<TEXT> rip=<IP><TEXT>", "bob rip=203.0.113.9"),
    ] {
        let err = filter(pattern, line).map(|_| ()).unwrap_err();
        assert!(err.contains("fool"), "{pattern}: {err}");
    }
}

#[test]
fn a_dovecot_username_cannot_pose_as_the_address() {
    // The shape a real Dovecot 2.3 logs, with the username filling in the rest.
    let line = "imap-login: Disconnected: Aborted login by logging out (auth failed, 1 attempts in 6 secs): user=<a>, method=PLAIN, rip=6.6.6.6, lip=1.1.1.1, TLS, session=<x>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.1, secured, session=<soVhEPZjwsd/AAAB>";
    let dovecot = find("dovecot", Path::new("/"), true).unwrap();
    assert_eq!(dovecot.parse(line), "203.0.113.9".parse().ok());
}

#[test]
fn a_line_that_reads_two_ways_bans_nobody() {
    let p = Pattern::new("<TEXT> rip=<IP> <TEXT>").unwrap();
    assert_eq!(p.address("a rip=6.6.6.6 b rip=203.0.113.9 c"), None);
    assert_eq!(p.address("a rip=203.0.113.9 c"), "203.0.113.9".parse().ok());
}

#[test]
fn symbols_in_a_pattern_are_plain_text() {
    let f = filter("a.b*(c) [<IP>]", "a.b*(c) [203.0.113.9]").unwrap();
    assert_eq!(f.parse("aXbb(c) [203.0.113.9]"), None);
}

#[test]
fn ignored_lines_win_over_matches() {
    let toml = "description='d'\nmatch=['fail <IP> <TEXT>']\nignore=['fail <IP> server down']\n\
        [[example]]\nline='fail 203.0.113.9 bad'\nip='203.0.113.9'\n\
        [[example]]\nline='fail 203.0.113.9 server down'\n";
    let f = Filter::load("t", toml).unwrap();
    assert_eq!(f.parse("fail 203.0.113.9 server down"), None);
    assert!(f.parse("fail 203.0.113.9 bad").is_some());
}

#[test]
fn mistakes_are_explained() {
    for (toml, want) in [
        ("match=['x <IP>']", "description"),
        ("description='d'\nmatch=[]", "match"),
        (
            "description='d'\nmatch=['no address']\n[[example]]\nline='x'\nip='1.1.1.1'",
            "<IP>",
        ),
        (
            "description='d'\nmatch=['<IP> <IP>']\n[[example]]\nline='x'\nip='1.1.1.1'",
            "<IP>",
        ),
        (
            "description='d'\nmatch=['<IP> <USER>']\n[[example]]\nline='x'\nip='1.1.1.1'",
            "<USER>",
        ),
        ("description='d'\nmatch=['x <IP>']", "example"),
        (
            "description='d'\nmatch=['x <IP>']\n[[example]]\nline='y 1.1.1.1'\nip='1.1.1.1'",
            "y 1.1.1.1",
        ),
        ("description='d'\nmatch=['x <IP>']\nmaybe=1", "maybe"),
    ] {
        let err = Filter::load("mine", toml).map(|_| ()).unwrap_err();
        assert!(err.contains(want) && err.contains("mine"), "{want}: {err}");
    }
}

#[test]
fn filter_names_cannot_leave_the_folder() {
    let dir = std::path::Path::new("/nonexistent");
    for bad in ["../x", "a/b", "", ".hidden", "A B"] {
        let err = find(bad, dir, false).map(|_| ()).unwrap_err();
        assert!(err.contains("letters"), "{bad}: {err}");
    }
    assert!(find("nginx", dir, true).is_ok(), "built-ins need no file");
    let err = find("mine", dir, false).map(|_| ()).unwrap_err();
    assert!(
        err.contains("nginx") && err.contains("/nonexistent/mine.toml"),
        "{err}"
    );
}
