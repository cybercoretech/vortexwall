use super::*;

fn net(s: &str) -> Net {
    s.parse().unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn parses_addresses_and_ranges() {
    assert_eq!(net("198.51.100.7").to_string(), "198.51.100.7");
    assert_eq!(net("198.51.100.7/32").to_string(), "198.51.100.7");
    assert_eq!(net("2001:db8:1:2::/64").to_string(), "2001:db8:1:2::/64");
    // Host bits are dropped, so "my address/24" means the network it's in.
    assert_eq!(net("198.51.100.7/24").to_string(), "198.51.100.0/24");
}

#[test]
fn rejects_malformed_ranges() {
    for bad in [
        "",
        "example.com",
        "198.51.100.0/33",
        "2001:db8::/129",
        "198.51.100.0/",
        "198.51.100/24",
        "1.2.3.4/+8",
    ] {
        assert!(bad.parse::<Net>().is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn contains_respects_the_prefix_and_family() {
    assert!(net("198.51.100.0/24").contains(&ip("198.51.100.255")));
    assert!(!net("198.51.100.0/24").contains(&ip("198.51.101.0")));
    assert!(net("198.51.100.0/24").contains(&ip("::ffff:198.51.100.9")));
    assert!(!net("0.0.0.0/0").contains(&ip("2001:db8::1")));
    assert!(net("::/0").contains(&ip("2001:db8::1")));
}

#[test]
fn overlaps_works_in_both_directions() {
    let (big, small) = (net("2001:db8:1:2::/64"), net("2001:db8:1:2::9"));
    assert!(big.overlaps(&small) && small.overlaps(&big));
    assert!(!big.overlaps(&net("2001:db8:1:3::9")));
    assert!(!net("0.0.0.0/0").overlaps(&net("::/0")));
}

#[test]
fn block_groups_ipv6_but_never_ipv4() {
    assert_eq!(
        Net::block(ip("2001:db8:1:2:a:b:c:d"), 64),
        net("2001:db8:1:2::/64")
    );
    assert_eq!(Net::block(ip("198.51.100.7"), 64), net("198.51.100.7"));
    assert_eq!(
        Net::block(ip("::ffff:198.51.100.7"), 64),
        net("198.51.100.7")
    );
}

#[test]
fn a_block_covers_only_what_is_smaller_and_inside() {
    let net = |s: &str| s.parse::<Net>().unwrap();
    let block = net("2001:db8:1:2::/64");
    assert!(block.covers(&net("2001:db8:1:2::5")));
    assert!(!block.covers(&block));
    assert!(!block.covers(&net("2001:db8:1:3::5")));
    assert!(!net("2001:db8:1:2::5").covers(&block));
}
