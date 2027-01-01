use super::*;
use std::io::Cursor;

fn program(filter: &'static str, kind: &'static str, source: &str) -> Program {
    Program {
        filter,
        kind,
        source: source.to_string(),
        failures: 0,
        addresses: BTreeSet::new(),
    }
}

fn machine() -> Machine {
    Machine {
        programs: vec![
            program("sshd", "service", "sshd"),
            program("nginx", "file", "/var/log/nginx/access.log"),
        ],
        ..Machine::default()
    }
}

/// The config for these answers, and everything that was shown.
fn answer(machine: &Machine, answers: &str) -> (AppConfig, String) {
    let mut shown = Vec::new();
    let text = questions(machine, &mut Cursor::new(answers), &mut shown).unwrap();
    let cfg = toml::from_str(&text).unwrap();
    assert_eq!(config::validate(&cfg), Ok(()), "{text}");
    (cfg, String::from_utf8(shown).unwrap())
}

fn watched(cfg: &AppConfig) -> Vec<(String, &str)> {
    let all = cfg.watch.iter();
    all.map(|w| (w.source(), w.filter.as_str())).collect()
}

const ENTER: &str = "\n\n\n\n\n\n\n\n\n\n";

#[test]
fn pressing_enter_all_the_way_gives_a_careful_config() {
    let (cfg, _) = answer(&machine(), ENTER);
    assert_eq!(
        watched(&cfg),
        [
            ("sshd".to_string(), "sshd"),
            ("/var/log/nginx/access.log".to_string(), "nginx"),
        ]
    );
    assert_eq!(
        (cfg.threshold, cfg.window_secs, cfg.ban_secs),
        (5, 600, 3600)
    );
    assert!(cfg.allowlist.is_empty() && cfg.blocklists.is_empty());
}

#[test]
fn every_answer_ends_up_in_the_config() {
    let mut machine = machine();
    machine.ufw = true;
    // Not all, ssh, not nginx; port scans; strict; an address; blocklists.
    let (cfg, _) = answer(&machine, "n\ny\nn\ny\n3\n203.0.113.0/24, 198.51.100.7\ny\n");
    assert_eq!(
        watched(&cfg),
        [
            ("sshd".to_string(), "sshd"),
            ("kernel log".to_string(), "port-scan"),
        ]
    );
    assert_eq!(
        (cfg.threshold, cfg.window_secs, cfg.ban_secs),
        (3, 3600, 86400)
    );
    assert_eq!(cfg.allowlist.len(), 2);
    assert_eq!(cfg.blocklists, ["blocklist-de-ssh", "spamhaus-drop"]);
}

#[test]
fn bots_are_looked_for_in_the_logs_that_were_chosen() {
    let (cfg, _) = answer(&machine(), "y\ny\n\n\n\n");
    let log = "/var/log/nginx/access.log".to_string();
    assert_eq!(
        watched(&cfg)[1..],
        [(log.clone(), "nginx"), (log, "web-scanner")]
    );
}

#[test]
fn a_typo_is_asked_again() {
    let (cfg, shown) = answer(
        &machine(),
        "maybe\ny\nn\n9\n2\n203.0.113\n0.0.0.0/0\n203.0.113.5\nn\n",
    );
    assert_eq!(cfg.allowlist, ["203.0.113.5".parse::<Net>().unwrap()]);
    assert!(
        shown.contains("y or n") && shown.contains("\"203.0.113\" is not"),
        "{shown}"
    );
}

#[test]
fn names_are_taken_as_well() {
    let (cfg, _) = answer(&machine(), "y\nn\n2\nhome.example.com, 203.0.113.5\nn\n");
    assert_eq!(cfg.allowlist, ["203.0.113.5".parse::<Net>().unwrap()]);
    assert_eq!(cfg.allowlist_names, ["home.example.com"]);
}

#[test]
fn nothing_to_watch_is_said_at_once() {
    let stops = |machine: &Machine, answers: &str| {
        let mut shown = Vec::new();
        let error = questions(machine, &mut Cursor::new(answers), &mut shown).unwrap_err();
        let shown = String::from_utf8(shown).unwrap();
        assert!(!shown.contains("When is an address banned?"), "{shown}");
        error.to_string()
    };
    assert!(stops(&Machine::default(), "").contains("no program"));
    // Every log refused, one by one.
    assert!(stops(&machine(), "n\nn\nn\n").contains("nothing was chosen"));

    let scans = Machine {
        ufw: true,
        ..Machine::default()
    };
    let (cfg, _) = answer(&scans, "y\n2\n\nn\n");
    assert_eq!(cfg.watch.len(), 1);
}

#[test]
fn an_early_end_makes_no_config() {
    let err = questions(&machine(), &mut Cursor::new("y\n"), &mut Vec::new()).unwrap_err();
    assert!(err.to_string().contains("nothing was changed"), "{err}");
}

#[test]
fn logs_that_show_cloudflare_are_left_out_unless_you_insist() {
    let mut machine = machine();
    machine.programs[1].failures = 9;
    machine.programs[1].addresses = ["172.64.0.5".parse().unwrap()].into();
    let (cfg, shown) = answer(&machine, ENTER);
    assert_eq!(watched(&cfg), [("sshd".to_string(), "sshd")]);
    assert!(shown.contains("Cloudflare"), "{shown}");
}

#[test]
fn whoever_logged_in_is_only_allowlisted_if_you_say_so() {
    let mut machine = machine();
    machine.client = Some("203.0.113.5".parse().unwrap());
    let (cfg, shown) = answer(&machine, ENTER);
    assert!(cfg.allowlist.is_empty() && shown.contains("203.0.113.5"));
    let (cfg, _) = answer(&machine, "y\nn\n2\ny\n\nn\n");
    assert_eq!(cfg.allowlist, ["203.0.113.5".parse::<Net>().unwrap()]);
}

#[test]
fn proxies_are_recognised() {
    let warn = |ips: &[&str]| {
        let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        proxy_warning(&ips)
    };
    assert_eq!(warn(&[]), None);
    assert_eq!(warn(&["203.0.113.5", "10.0.0.2"]), None);
    assert!(warn(&["172.18.0.1"]).unwrap().contains("private"));
    assert!(warn(&["203.0.113.5", "2606:4700::1"])
        .unwrap()
        .contains("Cloudflare"));
}

#[test]
fn containers_are_recognised_by_name() {
    for (name, filter) in [
        ("authelia", Some("authelia")),
        ("authentik-server-1", Some("authentik")),
        ("home_authentik-server_1", Some("authentik")),
        ("immich_server", Some("immich")),
        ("keycloak", Some("keycloak")),
        ("authentik-worker-1", None),
        ("nginx", None),
        ("authelia\"]\n", None),
    ] {
        assert_eq!(container_filter(name), filter, "{name}");
    }
}

#[test]
fn a_group_is_only_needed_for_logs_others_cannot_read() {
    assert_eq!(access(0o100644, 4), Access::Open);
    assert_eq!(access(0o100640, 4), Access::Group(4));
    assert_eq!(access(0o100600, 4), Access::Closed);
    // Never hand the service everything root's group can read.
    assert_eq!(access(0o100640, 0), Access::Closed);
}

#[test]
fn an_old_config_is_kept() {
    let dir = std::env::temp_dir().join(format!("vortexwall-guide-{}", std::process::id()));
    let path = dir.join("config.toml");
    assert_eq!(save(&path, "one").unwrap(), None);
    let old = save(&path, "two").unwrap().unwrap();
    assert_eq!(fs::read_to_string(&old).unwrap(), "one");
    assert_eq!(fs::read_to_string(&path).unwrap(), "two");
    let third = save(&path, "three").unwrap().unwrap();
    assert_ne!(third, old);
    fs::remove_dir_all(&dir).unwrap();
}
