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
    for built_in in BUILT_IN {
        if let Err(e) = built_in.load() {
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
    let p = Pattern::new("<TEXT> rip=<IP> <TEXT>", &Lists::new()).unwrap();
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

const JSON: &str = r#"
description = "d"
format = "json"
ip = "client.ip"
match = [{ status = [401, 403], user.name = "<TEXT>", ok = false }]
ignore = [{ msg = "probe <NUM>" }]
[[example]]
line = '{"client":{"ip":"203.0.113.9"},"status":401,"user":{"name":"bob"},"ok":false}'
ip = "203.0.113.9"
"#;

fn json(line: &str) -> Option<String> {
    let filter = Filter::load("j", JSON).unwrap();
    filter.parse(line).map(|ip| ip.to_string())
}

#[test]
fn json_lines_are_matched_by_field() {
    let good = r#"{"status":403,"ok":false,"user":{"name":""},"client":{"ip":"203.0.113.9"}}"#;
    assert_eq!(json(good).as_deref(), Some("203.0.113.9"));
    for (from, to) in [
        ("403", "200"),
        ("403", "\"403\""),
        ("false", "true"),
        ("\"name\":\"\"", "\"name\":5"),
        ("\"name\"", "\"nick\""),
        ("203.0.113.9", "someone"),
        ("{\"status\"", "{\"msg\":\"probe 7\",\"status\""),
        ("}}", "}"),
        ("}}", "}} {}"),
    ] {
        let line = good.replace(from, to);
        assert_ne!(line, good);
        assert_eq!(json(&line), None, "{line}");
    }
}

#[test]
fn json_fields_can_be_lists_have_dots_or_a_port() {
    let line =
        r#"{"status":401,"ok":false,"user.name":["x","y"],"client":{"ip":"[2001:db8::9]:443"}}"#;
    assert_eq!(json(line).as_deref(), Some("2001:db8::9"));
    let line = r#"{"status":401,"ok":false,"user":{"name":"x"},"client.ip":"203.0.113.9:80"}"#;
    assert_eq!(json(line).as_deref(), Some("203.0.113.9"));
}

#[test]
fn a_json_field_given_twice_bans_nobody() {
    // What a username does in a log that doesn't escape its quotes.
    for line in [
        r#"{"client":{"ip":"203.0.113.9"},"status":401,"ok":false,"user":{"name":"x"},"client":{"ip":"6.6.6.6"}}"#,
        r#"{"client":{"ip":"203.0.113.9","ip":"6.6.6.6"},"status":401,"ok":false,"user":{"name":"x"}}"#,
    ] {
        assert_eq!(json(line), None, "{line}");
    }
}

#[test]
fn deeply_nested_json_is_refused_not_followed() {
    let deep = format!("{{\"a\":{}", "[".repeat(200_000));
    assert_eq!(json(&deep), None);
}

#[test]
fn mistakes_in_a_json_filter_are_explained() {
    for (from, to, want) in [
        ("client.ip\"", "request.headers.X-Real-Ip\"", "visitor"),
        ("client.ip\"", "x_forwarded_for\"", "visitor"),
        ("format = \"json\"", "", "json"),
        ("\"json\"", "\"xml\"", "xml"),
        ("<TEXT>", "<USER>", "<USER>"),
        ("<TEXT>", "<IP>", "<IP>"),
        ("ip = \"client.ip\"", "", "<IP>"),
        ("false }", "0.5 }", "0.5"),
        ("[401, 403]", "[]", "status"),
        ("match = [{", "match = [{}, {", "match"),
        ("match = [{", "match = ['x <IP>', {", "x <IP>"),
        ("match = [{", "match = [{ other = 1 }, {", "example"),
    ] {
        let text = JSON.replacen(from, to, 1);
        assert_ne!(text, JSON, "{from}");
        let err = Filter::load("mine", &text).map(|_| ()).unwrap_err();
        assert!(err.contains(want) && err.contains("mine"), "{want}: {err}");
    }
}

#[test]
fn a_json_field_can_hold_the_address_in_its_text() {
    let load = |pattern: &str| {
        let text = format!(
            "description='d'\nformat='json'\nmatch=[{{ level='warn', msg='{pattern}' }}]\n\
             [[example]]\nline='{{\"level\":\"warn\",\"msg\":\"fail bob from 203.0.113.9 now\"}}'\nip='203.0.113.9'\n"
        );
        Filter::load("t", &text)
    };
    let filter = load("fail <TEXT> from <IP> now").unwrap();
    let line = r#"{"level":"warn","msg":"fail x from 6.6.6.6 now from 203.0.113.9 now"}"#;
    assert_eq!(filter.parse(line), "203.0.113.9".parse().ok());
    // The same test for forged text as in any other filter.
    let err = load("fail <TEXT> from <IP> <TEXT>")
        .map(|_| ())
        .unwrap_err();
    assert!(err.contains("fool"), "{err}");
}

#[test]
fn one_name_covers_every_format_a_program_can_log_in() {
    let web = "203.0.113.9 - - [01/Jan/2027:03:22:26 +0000] \"POST /blog/wp-login.php HTTP/1.1\" 200 1 \"-\" \"-\"";
    let caddy = r#"{"msg":"handled request","status":200,"request":{"client_ip":"203.0.113.9","method":"POST","uri":"/wp-login.php"}}"#;
    let filter = find("wordpress", Path::new("/"), true).unwrap();
    for line in [web, caddy] {
        assert!(filter.parse(line).is_some(), "{line}");
        let other = line.replace("wp-login", "other");
        assert_eq!(filter.parse(&other), None, "{other}");
        let gitea = line.replace("/wp-login.php", "/user/login");
        for name in ["gitea", "forgejo"] {
            let filter = find(name, Path::new("/"), true).unwrap();
            assert!(filter.parse(&gitea).is_some(), "{name}: {gitea}");
        }
    }
}

#[test]
fn every_built_in_filter_is_documented() {
    let readme = include_str!("../../README.md");
    let config = include_str!("../../config.example.toml");
    for BuiltIn { name, .. } in BUILT_IN {
        assert!(readme.contains(&format!("`{name}`")), "{name}");
        assert!(config.contains(name), "{name}");
    }
}

#[test]
fn a_list_of_words_stands_for_any_of_them() {
    let load = |lists: &str, pattern: &str| {
        let text = format!(
            "description='d'\nmatch=['{pattern}']\n[lists]\n{lists}\n\
             [[example]]\nline='203.0.113.9 asks /.env now'\nip='203.0.113.9'\n"
        );
        Filter::load("t", &text)
    };
    let filter = load("BAD = ['/.env', '/a+b']", "<IP> asks <BAD> now").unwrap();
    let parse = |path: &str| filter.parse(&format!("203.0.113.9 asks {path} now"));
    assert!(parse("/.env").is_some() && parse("/a+b").is_some());
    assert!(parse("/xenv").is_none() && parse("/aab").is_none());
    for (lists, pattern, want) in [
        ("BAD = []", "<IP> asks <BAD> now", "BAD"),
        ("BAD = ['']", "<IP> asks <BAD> now", "BAD"),
        ("bad = ['/.env']", "<IP> asks <TEXT> now", "bad"),
        ("TEXT = ['/.env']", "<IP> asks <TEXT> now", "TEXT"),
        ("BAD = ['/.env']", "<IP> asks <OTHER> now", "OTHER"),
    ] {
        let err = load(lists, pattern).map(|_| ()).unwrap_err();
        assert!(err.contains(want), "{lists}: {err}");
    }
}

#[test]
fn probing_counts_only_where_the_server_said_no() {
    let filter = find("web-scanner", Path::new("/"), true).unwrap();
    let asks = |path: &str, status: u16| {
        let lines = [
            format!(
                r#"203.0.113.9 - - [01/Jan/2027:03:22:26 +0000] "GET {path} HTTP/1.1" {status} 1 "-" "-""#
            ),
            format!(
                r#"example.com:443 203.0.113.9 - - [01/Jan/2027:03:22:26 +0000] "GET {path} HTTP/1.1" {status} 1 "-" "-""#
            ),
            format!(
                r#"{{"msg":"handled request","status":{status},"request":{{"client_ip":"203.0.113.9","method":"GET","uri":"{path}"}}}}"#
            ),
            format!(
                r#"{{"ClientHost":"203.0.113.9","DownstreamStatus":{status},"RequestPath":"{path}"}}"#
            ),
        ];
        let found = lines.map(|line| filter.parse(&line).is_some());
        assert!(found.iter().all(|f| *f == found[0]), "{path}: {found:?}");
        found[0]
    };
    for path in [
        "/.env",
        "/.env.local",
        "/app/.env",
        "/.git/config",
        "/wp-login.php",
        "/blog/wp-login.php?x=1",
        "/phpmyadmin/index.php",
    ] {
        assert!(asks(path, 404) && asks(path, 403), "{path}");
        // Someone really runs this here.
        assert!(!asks(path, 200) && !asks(path, 302), "{path}");
    }
    // Things browsers, feed readers and search engines ask for.
    for path in [
        "/",
        "/favicon.ico",
        "/robots.txt",
        "/.well-known/security.txt",
        "/apple-touch-icon.png",
        "/feed",
        "/environment",
        "/search?q=/.env",
        "/docs/wp-login",
    ] {
        assert!(!asks(path, 404), "{path}");
    }
}

#[test]
fn every_filter_can_be_listed_with_a_block_that_works() {
    let all = catalog();
    assert_eq!(all.len(), BUILT_IN.len() + 2, "and sshd and port-scan");
    for one in &all {
        assert!(!one.description.contains("PROGRAM"), "{}", one.name);
        let cfg: crate::config::AppConfig = toml::from_str(&one.block()).unwrap();
        crate::config::validate(&cfg).unwrap();
        assert_eq!(cfg.watch[0].filter, one.name);
    }
}

#[test]
fn a_page_cannot_get_its_visitors_banned_for_probing() {
    let filter = find("web-scanner", Path::new("/"), true).unwrap();
    let nginx = |referer: &str, site: &str| {
        format!(
            r#"203.0.113.9 - - [01/Jan/2027:05:07:20 +0000] "GET /.env HTTP/1.1" 404 154 "{referer}" "x" "{site}""#
        )
    };
    let caddy = |headers: &str| {
        format!(
            r#"{{"msg":"handled request","status":404,"request":{{"client_ip":"203.0.113.9","uri":"/.env","headers":{{{headers}}}}}}}"#
        )
    };
    let traefik = |headers: &str| {
        format!(
            r#"{{"ClientHost":"203.0.113.9","DownstreamStatus":404,"RequestPath":"/.env"{headers}}}"#
        )
    };
    for bot in [
        nginx("-", "-"),
        nginx("-", "none"),
        caddy(""),
        caddy(r#""Sec-Fetch-Site":["none"]"#),
        traefik(""),
    ] {
        assert!(filter.parse(&bot).is_some(), "{bot}");
    }
    for visitor in [
        nginx("https://evil.example/", "-"),
        nginx("-", "cross-site"),
        // A picture in a post on your own forum.
        nginx("-", "same-origin"),
        caddy(r#""Sec-Fetch-Site":["cross-site"]"#),
        caddy(r#""Referer":["https://evil.example/"]"#),
        traefik(r#","request_Sec-Fetch-Site":"cross-site""#),
        traefik(r#","request_Referer":"https://evil.example/""#),
    ] {
        assert_eq!(filter.parse(&visitor), None, "{visitor}");
    }
}

#[test]
fn quoted_text_needs_proof_that_the_program_escapes_quotes() {
    let filter = |example: &str| {
        let toml = format!(
            "description = 'x'\nmatch = ['user=\"<QUOTED>\" ip=<IP> agent=\"<QUOTED>\"']\n[[example]]\nline = '''{example}'''\nip = '203.0.113.9'\n"
        );
        Filter::load("mine", &toml)
    };
    let err = filter(r#"user="bob" ip=203.0.113.9 agent="x""#)
        .map(|_| ())
        .unwrap_err();
    assert!(err.contains("escape"), "{err}");

    for proof in [
        r#"user="a\" b" ip=203.0.113.9 agent="x""#,
        r#"user="a\x22 b" ip=203.0.113.9 agent="x""#,
    ] {
        let filter = filter(proof).unwrap();
        // What an attacker types stays inside its quotes, and can't hide the
        // real address either.
        let line =
            r#"user="a\" ip=6.6.6.6 agent=\"" ip=203.0.113.7 agent="\" ip=6.6.6.5 agent=\"""#;
        assert_eq!(filter.parse(line), "203.0.113.7".parse().ok());
        assert_eq!(
            filter.parse(r#"user="a" b" ip=203.0.113.7 agent="x""#),
            None
        );
    }

    // Without quotes around it, escaping doesn't help.
    let toml = "description = 'x'\nmatch = ['user=<QUOTED> ip=<IP><TEXT>']\n[[example]]\nline = '''user=a\\\"b ip=203.0.113.9 x'''\nip = '203.0.113.9'\n";
    let err = Filter::load("mine", toml).map(|_| ()).unwrap_err();
    assert!(err.contains("could fool"), "{err}");
}

#[test]
fn an_ipv4_address_written_as_ipv6_counts_as_ipv4() {
    let real = "203.0.113.9".parse().ok();
    let proxmox = find("proxmox", Path::new("/nonexistent"), false).unwrap();
    let line = "authentication failure; rhost=::ffff:203.0.113.9 user=root@pam msg=x";
    assert_eq!(proxmox.parse(line), real);
    let json = Filter::load(
        "mine",
        "description = 'x'\nformat = 'json'\nip = 'from'\nmatch = [{ ok = false }]\n[[example]]\nline = '''{\"ok\":false,\"from\":\"::ffff:203.0.113.9\"}'''\nip = '203.0.113.9'\n",
    );
    assert_eq!(json.map(|_| ()), Ok(()));
}

#[test]
fn plain_text_ends_at_a_quote() {
    let filter = Filter::load(
        "mine",
        r#"
description = "x"
match = ['user="<PLAIN>" ip="<IP>" agent="<PLAIN>"']
[[example]]
line = 'user="bob b" ip="203.0.113.9" agent="x"'
ip = "203.0.113.9"
"#,
    )
    .unwrap();
    let parse = |line: &str| filter.parse(line);
    assert_eq!(
        parse(r#"user="" ip="203.0.113.7" agent="""#),
        "203.0.113.7".parse().ok()
    );
    assert_eq!(
        parse(r#"user="a" ip="6.6.6.6" agent="b" ip="203.0.113.7" agent="x""#),
        None
    );
}

#[test]
fn some_filters_only_read_what_a_program_sent_to_syslog() {
    for name in ["asterisk", "mariadb"] {
        assert!(find(name, Path::new("/"), true).unwrap().syslog, "{name}");
    }
    assert!(!find("postfix", Path::new("/"), true).unwrap().syslog);

    let filter = find("mariadb", Path::new("/"), true).unwrap();
    let mut watch = crate::config::WatchConfig {
        service: Some("mariadb".to_string()),
        ..Default::default()
    };
    filter.restrict(&mut watch).unwrap();
    assert_eq!(watch.journal(), ["-u", "mariadb", "_TRANSPORT=syslog"]);

    let mut file = crate::config::WatchConfig {
        file: Some("/var/log/mysql/error.log".into()),
        filter: "mariadb".to_string(),
        ..Default::default()
    };
    let err = filter.restrict(&mut file).unwrap_err();
    assert!(err.contains("service"), "{err}");
}
