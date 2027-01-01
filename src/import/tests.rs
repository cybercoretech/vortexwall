use super::*;
use crate::config::AppConfig;
use std::fs;
use std::path::PathBuf;

/// A made-up /etc/fail2ban, removed again at the end of the test.
struct Etc(PathBuf);

impl Etc {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("vw-import-{}-{name}", std::process::id()));
        fs::create_dir_all(dir.join("jail.d")).unwrap();
        for (file, text) in files {
            fs::write(dir.join(file), text).unwrap();
        }
        Etc(dir)
    }

    fn import(&self) -> (AppConfig, Import) {
        let import = import(&self.0, &|unit| unit == "ssh").unwrap();
        let cfg = toml::from_str(&import.config).expect(&import.config);
        crate::config::validate(&cfg).unwrap();
        (cfg, import)
    }
}

impl Drop for Etc {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const DEFAULTS: &str = "
[INCLUDES]
before = paths.conf
[DEFAULT]
bantime = 10m
findtime = 10m
maxretry = 5
enabled = false
mode = normal
filter = %(__name__)s[mode=%(mode)s]
[sshd]
logpath = %(sshd_log)s
[postfix-sasl]
filter = postfix[mode=auth]
[nginx-http-auth]
logpath = %(nginx_error_log)s
[apache-auth]
logpath = /var/log/apache2/error.log
[recidive]
logpath = /var/log/fail2ban.log
";
const PATHS: &str = "[DEFAULT]\nsshd_log = /var/log/auth.log\n";

fn watched(cfg: &AppConfig) -> Vec<(String, &str)> {
    let watch = cfg.watch.iter();
    watch.map(|w| (w.source(), w.filter.as_str())).collect()
}

#[test]
fn settings_are_layered_like_fail2ban_does_it() {
    let etc = Etc::new(
        "layers",
        &[
            ("jail.conf", DEFAULTS),
            ("paths.conf", PATHS),
            ("jail.d/a.conf", "[sshd]\nenabled = true\nmaxretry = 9\n"),
            (
                "jail.local",
                "[DEFAULT]\n# mine\nbantime = 1h 30m ; longer\nmaxretry = 4\n[sshd]\nmaxretry = 3\n",
            ),
            ("jail.d/z.local", "[sshd]\nfindtime: 1d\n"),
        ],
    );
    let (cfg, import) = etc.import();
    assert_eq!(
        (cfg.threshold, cfg.window_secs, cfg.ban_secs),
        (3, 86_400, 5400)
    );
    assert_eq!(watched(&cfg), vec![("ssh".to_string(), "sshd")]);
    assert_eq!(import.carried, vec!["sshd"]);
    assert!(import.skipped.is_empty(), "{:?}", import.skipped);
}

#[test]
fn addresses_to_ignore_become_the_allowlist() {
    let etc = Etc::new(
        "ignoreip",
        &[
            ("jail.conf", DEFAULTS),
            (
                "jail.local",
                "[DEFAULT]\noffice = 198.51.100.0/24\nignoreip = 127.0.0.1/8 ::1, %(office)s\n    2001:db8::/48\n    home.example.org\n[sshd]\nenabled = true\nignoreip = %(default/ignoreip)s 203.0.113.9\n",
            ),
        ],
    );
    let (cfg, import) = etc.import();
    let allowed: Vec<String> = cfg.allowlist.iter().map(|n| n.to_string()).collect();
    assert_eq!(
        allowed,
        vec!["198.51.100.0/24", "203.0.113.9", "2001:db8::/48"]
    );
    assert_eq!(cfg.allowlist_names, ["home.example.org"]);
    assert!(import
        .check
        .iter()
        .any(|c| c.contains("vortexwall-names.timer")));
}

#[test]
fn every_enabled_jail_is_carried_over_or_reported() {
    let etc = Etc::new(
        "jails",
        &[
            ("jail.conf", DEFAULTS),
            (
                "jail.local",
                "[sshd]\nenabled = true\n[postfix-sasl]\nenabled = yes\nmaxretry = 2\n[nginx-http-auth]\nenabled = 1\nlogpath = /nowhere/error.log\n[apache-auth]\nenabled = true\n[recidive]\nenabled = true\n[vaultwarden]\nenabled = true\nlogpath = /srv/vw.log\n",
            ),
        ],
    );
    let (cfg, import) = etc.import();
    assert_eq!(
        watched(&cfg),
        vec![
            ("/var/log/apache2/access.log".to_string(), "apache"),
            ("/nowhere/access.log".to_string(), "nginx"),
            ("postfix".to_string(), "postfix"),
            ("ssh".to_string(), "sshd"),
            ("/srv/vw.log".to_string(), "vaultwarden"),
        ]
    );
    let skipped: Vec<&str> = import.skipped.iter().map(|(j, _)| j.as_str()).collect();
    assert_eq!(skipped, vec!["recidive"]);
    let check = import.check.join("\n");
    let postfix = cfg.watch.iter().find(|w| w.filter == "postfix").unwrap();
    assert_eq!((postfix.threshold, postfix.window_secs), (Some(2), None));
    let own = cfg.watch.iter().filter(|w| w.has_own_limits()).count();
    assert_eq!(own, 1, "only where it differs");
    assert!(check.contains("/nowhere/access.log"), "{check}");
    assert!(!check.contains("only failed mail"), "{check}");
}

#[test]
fn jails_people_write_for_popular_apps_are_recognised() {
    let mut local = String::new();
    for (jail, file) in [
        ("asterisk", "messages"),
        ("authelia", "authelia.log"),
        ("dropbear", "auth.log"),
        ("exim", "mainlog"),
        ("exim-spam", "mainlog"),
        ("gitea", "gitea.log"),
        ("grafana", "grafana.log"),
        ("gitlab", "production.log"),
        ("haproxy-http-auth", "haproxy.log"),
        ("hass", "home-assistant.log"),
        ("jellyfin", "log_20270101.log"),
        ("keycloak", "keycloak.log"),
        ("mysqld-auth", "error.log"),
        ("nextcloud", "nextcloud.log"),
        ("npm", "proxy-host-2_access.log"),
        ("postgresql", "postgresql.log"),
        ("proftpd", "proftpd.log"),
        ("proxmox", "daemon.log"),
        ("roundcube-auth", "errors.log"),
        ("squid", "access.log"),
        ("vsftpd", "vsftpd.log"),
    ] {
        local += &format!("[{jail}]\nenabled = true\nlogpath = /srv/{file}\n");
    }
    let etc = Etc::new("apps", &[("jail.conf", DEFAULTS), ("jail.local", &local)]);
    let (cfg, import) = etc.import();
    assert_eq!(
        watched(&cfg),
        vec![
            ("/srv/authelia.log".to_string(), "authelia"),
            ("dropbear".to_string(), "dropbear"),
            ("/srv/mainlog".to_string(), "exim"),
            ("/srv/grafana.log".to_string(), "grafana"),
            ("/srv/haproxy.log".to_string(), "haproxy"),
            ("/srv/home-assistant.log".to_string(), "home-assistant"),
            ("/srv/nextcloud.log".to_string(), "nextcloud"),
            (
                "/srv/proxy-host-2_access.log".to_string(),
                "nginx-proxy-manager"
            ),
            ("/srv/proftpd.log".to_string(), "proftpd"),
            ("pvedaemon".to_string(), "proxmox"),
            ("/srv/access.log".to_string(), "squid"),
            ("/srv/vsftpd.log".to_string(), "vsftpd"),
        ]
    );
    // These need another log than fail2ban read.
    let skipped: Vec<&str> = import.skipped.iter().map(|(j, _)| j.as_str()).collect();
    assert_eq!(
        skipped,
        vec![
            "asterisk",
            "exim-spam",
            "gitea",
            "gitlab",
            "jellyfin",
            "keycloak",
            "mysqld-auth",
            "postgresql",
            "roundcube-auth"
        ]
    );
    for (jail, why) in import.skipped.iter().filter(|(j, _)| j != "exim-spam") {
        assert!(why.contains("docs/apps.md"), "{jail}: {why}");
    }
    let check = import.check.join("\n");
    assert!(check.contains("grafana: read"), "{check}");
}

#[test]
fn ban_times_grow_like_before_and_stay_within_a_year() {
    let growth = |name: &str, settings: &str| {
        let local = format!("[DEFAULT]\n{settings}\n[sshd]\nenabled = true\n");
        let etc = Etc::new(name, &[("jail.conf", DEFAULTS), ("jail.local", &local)]);
        let (cfg, _) = etc.import();
        (cfg.ban_secs, cfg.ban_growth)
    };
    assert_eq!(growth("g1", ""), (600, vec![1, 4, 24, 168]));
    assert_eq!(
        growth("g2", "bantime.increment = true\nbantime.maxtime = 1h"),
        (600, vec![1, 2, 4, 6])
    );
    assert_eq!(
        growth(
            "g3",
            "bantime.increment = true\nbantime.multipliers = 1 5 30"
        ),
        (600, vec![1, 5, 30])
    );
    assert_eq!(growth("g4", "bantime = -1"), (365 * 86_400, vec![1]));
    assert_eq!(growth("g5", "bantime = 5w"), (35 * 86_400, vec![1, 4]));
}

#[test]
fn a_ban_too_long_to_grow_is_shortened_and_reported() {
    let etc = Etc::new(
        "long",
        &[
            ("jail.conf", DEFAULTS),
            (
                "jail.local",
                "[sshd]\nenabled = true\n[dovecot]\nenabled = true\nbantime = -1\n",
            ),
        ],
    );
    let (cfg, import) = etc.import();
    let dovecot = cfg.watch.iter().find(|w| w.filter == "dovecot").unwrap();
    assert_eq!(dovecot.ban_secs, Some(365 * 86_400 / 168));
    let check = import.check.join("\n");
    assert!(check.contains("dovecot: bans start at"), "{check}");
}

#[test]
fn two_jails_on_one_log_with_different_limits_are_reported() {
    let etc = Etc::new(
        "twice",
        &[
            ("jail.conf", DEFAULTS),
            (
                "jail.local",
                "[sshd]\nenabled = true\n[sshd-slow]\nenabled = true\nfilter = sshd\nmaxretry = 20\n",
            ),
        ],
    );
    let (cfg, import) = etc.import();
    assert_eq!((cfg.watch.len(), cfg.threshold), (1, 5));
    let check = import.check.join("\n");
    assert!(check.contains("sshd-slow"), "{check}");
}

#[test]
fn broken_settings_are_reported_not_guessed() {
    let etc = Etc::new(
        "broken",
        &[
            ("jail.conf", DEFAULTS),
            (
                "jail.local",
                "[sshd]\nenabled = true\nbantime = %(nothing)s\nfindtime = soon\nmaxretry = %(maxretry)s\n",
            ),
        ],
    );
    let (cfg, import) = etc.import();
    assert_eq!(
        (cfg.threshold, cfg.window_secs, cfg.ban_secs),
        (5, 600, 600)
    );
    for setting in ["bantime", "findtime", "maxretry"] {
        assert!(
            import.check.iter().any(|c| c.contains(setting)),
            "{setting}: {:?}",
            import.check
        );
    }
}

#[test]
fn includes_that_go_in_circles_end() {
    let etc = Etc::new(
        "circle",
        &[
            (
                "jail.conf",
                "[INCLUDES]\nbefore = a.conf\n[sshd]\nenabled = true\n",
            ),
            ("a.conf", "[INCLUDES]\nafter = jail.conf\n b.conf\n"),
            ("b.conf", "[DEFAULT]\nmaxretry = 7\n"),
        ],
    );
    assert_eq!(etc.import().0.threshold, 7);
}

#[test]
fn nothing_to_import_is_an_error() {
    let etc = Etc::new("none", &[("jail.conf", DEFAULTS)]);
    assert!(import(&etc.0, &|_| false).is_err());
    assert!(import(Path::new("/nowhere"), &|_| false).is_err());
}

#[test]
fn times_are_read_like_fail2ban_writes_them() {
    for (text, secs) in [
        ("600", Some(600)),
        ("10m", Some(600)),
        ("1d12h", Some(129_600)),
        ("1h 30min", Some(5400)),
        ("2 weeks", Some(1_209_600)),
        ("1mo", Some(2_629_800)),
        ("-1", Some(-1)),
        ("", None),
        ("soon", None),
        ("10x", None),
    ] {
        assert_eq!(seconds(text), secs, "{text}");
    }
}

#[test]
fn jails_for_probing_become_the_web_scanner_filter() {
    let local = "[nginx-http-auth]\nenabled = true\nlogpath = /srv/error.log\n\
                 [nginx-botsearch]\nenabled = true\nlogpath = /srv/error.log\nmaxretry = 2\n";
    let etc = Etc::new("probing", &[("jail.conf", DEFAULTS), ("jail.local", local)]);
    let (cfg, import) = etc.import();
    let log = "/srv/access.log".to_string();
    assert_eq!(
        watched(&cfg),
        vec![(log.clone(), "web-scanner"), (log, "nginx")]
    );
    assert!(import.skipped.is_empty());
    let check = import.check.join("\n");
    assert!(!check.contains("already watched"), "{check}");
}
