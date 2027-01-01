use super::*;

const NOW: u64 = 1_800_000_000;
const HOME: &str = "home.example.com";

struct Dir(PathBuf);

impl Dir {
    fn new(test: &str) -> Self {
        let name = format!("vortexwall-names-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn names(all: &[&str]) -> Vec<String> {
    all.iter().map(|n| n.to_string()).collect()
}

fn answers(ips: &[&str]) -> impl Fn(&str) -> io::Result<Vec<IpAddr>> {
    let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
    move |_| Ok(ips.clone())
}

fn nets(all: &[&str]) -> Vec<Net> {
    all.iter().map(|n| n.parse().unwrap()).collect()
}

#[test]
fn a_name_stands_for_its_latest_addresses() {
    let dir = Dir::new("latest");
    let home = names(&[HOME]);
    let first = answers(&["203.0.113.5", "2001:db8:1:2:3::4"]);
    assert_eq!(update(&home, &dir.0, NOW, first).unwrap(), 0);
    let (found, problems) = load(&home, &dir.0, NOW + 60, 64);
    // Everybody in a home shares the IPv6 block, with changing addresses.
    assert_eq!(found, nets(&["203.0.113.5", "2001:db8:1:2::/64"]));
    assert!(problems.is_empty(), "{problems:?}");

    update(&home, &dir.0, NOW + 300, answers(&["203.0.113.77"])).unwrap();
    assert_eq!(
        load(&home, &dir.0, NOW + 300, 64).0,
        nets(&["203.0.113.77"])
    );
}

#[test]
fn a_failed_lookup_keeps_the_old_address_for_a_week() {
    let dir = Dir::new("failed");
    let home = names(&[HOME]);
    update(&home, &dir.0, NOW, answers(&["203.0.113.5"])).unwrap();
    let broken = |_: &str| Err(io::Error::other("no answer"));
    assert_eq!(update(&home, &dir.0, NOW + 300, broken).unwrap(), 1);
    // An answer without addresses is a failure too.
    assert_eq!(update(&home, &dir.0, NOW + 600, answers(&[])).unwrap(), 1);
    assert_eq!(load(&home, &dir.0, NOW + 600, 64).0.len(), 1);

    let (found, problems) = load(&home, &dir.0, NOW + 8 * 86_400, 64);
    assert!(
        found.is_empty() && problems[0].contains("old"),
        "{problems:?}"
    );
}

#[test]
fn names_that_left_the_config_no_longer_count() {
    let dir = Dir::new("left");
    let both = names(&[HOME, "work.example.com"]);
    update(&both, &dir.0, NOW, answers(&["203.0.113.5"])).unwrap();
    assert_eq!(load(&[], &dir.0, NOW, 64), (vec![], vec![]));
    update(&names(&[HOME]), &dir.0, NOW, answers(&["203.0.113.6"])).unwrap();
    let (found, problems) = load(&both, &dir.0, NOW, 64);
    assert_eq!(found, nets(&["203.0.113.6"]));
    assert!(problems[0].contains("work.example.com"), "{problems:?}");
}

#[test]
fn a_name_never_looked_up_is_a_problem() {
    let dir = Dir::new("never");
    let (found, problems) = load(&names(&[HOME]), &dir.0, NOW, 64);
    assert!(
        found.is_empty() && problems[0].contains("timer"),
        "{problems:?}"
    );
}

#[test]
fn one_name_cannot_allow_half_the_internet() {
    let dir = Dir::new("many");
    let home = names(&[HOME]);
    let many = |_: &str| Ok((0..200).map(|n| IpAddr::from([203, 0, 113, n])).collect());
    update(&home, &dir.0, NOW, many).unwrap();
    assert_eq!(load(&home, &dir.0, NOW, 64).0.len(), MAX_ADDRESSES);
    update(
        &home,
        &dir.0,
        NOW,
        answers(&["0.0.0.0", "::", "203.0.113.5"]),
    )
    .unwrap();
    assert_eq!(load(&home, &dir.0, NOW, 64).0, nets(&["203.0.113.5"]));
}

#[test]
fn only_real_names_are_accepted() {
    for good in [HOME, "a-b.duckdns.org", "xn--bcher-kva.example"] {
        assert_eq!(check(good), Ok(()), "{good}");
    }
    for bad in [
        "",
        "localhost",
        "198.51.100.7",
        "198.51.100.1O",
        "-x.example.com",
        "a..b",
        "a b.com",
        "x.com/24",
        "2001:db8::1",
        "*.example.com",
    ] {
        assert!(check(bad).is_err(), "{bad}");
    }
}
