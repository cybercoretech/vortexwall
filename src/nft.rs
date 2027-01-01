//! All the actual firewall interaction — shells out to `nft`, same pattern
//! as `wraithflow --admin` shelling out to `systemctl`. Everything lives in
//! its own `inet vortexwall` table, kept deliberately separate from `ufw`'s
//! own tables (both ultimately run on the same nftables kernel subsystem,
//! but as independent tables neither tool needs to know about the other).

use crate::net::Net;
use std::io;
use std::net::IpAddr;
use std::process::{Command, Output};

const TABLE: &str = "inet vortexwall";
const SET4: &str = "blackhole";
/// Holds whole IPv6 blocks. Before 0.2 this was `blackhole6`, which could only
/// hold single addresses; nftables can't change that on an existing set.
const SET6: &str = "blackhole6_blocks";
/// While this holds an IP version, everything from it passes: a pause. The
/// entries expire by themselves, so nothing has to be running to end one.
const PAUSED: &str = "paused";
const NOT_FOUND: &str = "No such file or directory";

/// Idempotent — safe to call on every startup. `add` (not `create`)
/// throughout, which nft treats as a no-op if the thing already exists.
///
/// The chain hooks `prerouting` at priority `-300` (the "raw" tier) —
/// before connection tracking, before `ufw`'s filter-tier rules run.
/// Banned traffic is dropped as early and cheaply as nftables allows.
pub fn setup() -> io::Result<()> {
    run_script(&format!(
        r#"
add table {table}
add set {table} blackhole {{ type ipv4_addr; flags timeout; }}
add set {table} {SET6} {{ type ipv6_addr; flags interval, timeout; }}
add set {table} {PAUSED} {{ type nf_proto; flags timeout; }}
add set {table} allowed4 {{ type ipv4_addr; flags interval; auto-merge; }}
add set {table} allowed6 {{ type ipv6_addr; flags interval; auto-merge; }}
add set {table} blocklist4 {{ type ipv4_addr; flags interval; auto-merge; }}
add set {table} blocklist6 {{ type ipv6_addr; flags interval; auto-merge; }}
flush set {table} blocklist4
flush set {table} blocklist6
add chain {table} drop_blackholed {{ type filter hook prerouting priority -300; policy accept; }}
flush chain {table} drop_blackholed
add rule {table} drop_blackholed meta nfproto @{PAUSED} accept
add rule {table} drop_blackholed ip saddr @blackhole drop
add rule {table} drop_blackholed ip6 saddr @{SET6} drop
add rule {table} drop_blackholed ip saddr @allowed4 accept
add rule {table} drop_blackholed ip6 saddr @allowed6 accept
add rule {table} drop_blackholed ip saddr @blocklist4 drop
add rule {table} drop_blackholed ip6 saddr @blocklist6 drop
"#,
        table = TABLE
    ))?;
    // Left behind by an upgrade from 0.1; failing means it isn't there.
    let _ = run_script(&format!("delete set {TABLE} blackhole6"));
    Ok(())
}

/// Removes the entire table — every rule, every currently-banned IP, gone.
/// Not an error if it doesn't exist (nothing to tear down).
pub fn teardown() -> io::Result<()> {
    let output = nft()
        .args(["delete", "table"])
        .args(TABLE.split_whitespace())
        .output()?;
    if output.status.success() || stderr_of(&output).contains(NOT_FOUND) {
        Ok(())
    } else {
        Err(nft_error("delete table", &output))
    }
}

fn set_name(net: &Net) -> &'static str {
    if net.is_ipv4() {
        SET4
    } else {
        SET6
    }
}

pub fn ban(net: Net, secs: u64) -> io::Result<()> {
    let add = format!(
        "add element {TABLE} {} {{ {net} timeout {}s }}\n",
        set_name(&net),
        secs.max(1)
    );
    let Err(first) = run_script(&add) else {
        return Ok(());
    };
    // nftables refuses a block when an address inside it is already banned.
    // Swap those smaller bans for the new one, all in one step.
    let inside: Vec<Net> = list_banned()?
        .into_iter()
        .filter(|banned| banned.overlaps(&net))
        .collect();
    if inside.is_empty() {
        return Err(first);
    }
    run_script(&(delete_elements(&inside) + &add))
}

/// Put many bans back in one step.
pub fn restore(bans: &[(Net, u64)]) -> io::Result<()> {
    if bans.is_empty() {
        return Ok(());
    }
    run_script(&restore_script(bans))
}

fn restore_script(bans: &[(Net, u64)]) -> String {
    bans.iter()
        // nftables refuses an address inside a block that is also listed.
        .filter(|(net, _)| net.is_ipv4() || !bans.iter().any(|(other, _)| other.covers(net)))
        .map(|(net, left)| {
            let set = set_name(net);
            format!("add element {TABLE} {set} {{ {net} timeout {left}s }}\n")
        })
        .collect()
}

/// Replace what the shared blocklists block, and what they may never block.
/// All in one step, so there is no moment without either.
pub fn set_blocklists(blocked: &[Net], allowed: &[Net]) -> io::Result<()> {
    let mut script = String::new();
    for (name, nets) in [("allowed", allowed), ("blocklist", blocked)] {
        for (family, v4) in [("4", true), ("6", false)] {
            let members: Vec<String> = nets
                .iter()
                .filter(|net| net.is_ipv4() == v4)
                .map(Net::to_string)
                .collect();
            script.push_str(&format!("flush set {TABLE} {name}{family}\n"));
            if !members.is_empty() {
                script.push_str(&format!(
                    "add element {TABLE} {name}{family} {{ {} }}\n",
                    members.join(", ")
                ));
            }
        }
    }
    run_script(&script)
}

/// Add one address or range to what the blocklists block, ahead of the
/// daemon, which does the same within a minute.
pub fn block(net: Net) -> io::Result<()> {
    let family = if net.is_ipv4() { "4" } else { "6" };
    run_script(&format!(
        "add element {TABLE} blocklist{family} {{ {net} }}\n"
    ))
}

fn delete_elements(nets: &[Net]) -> String {
    nets.iter()
        .map(|net| format!("delete element {TABLE} {} {{ {net} }}\n", set_name(net)))
        .collect()
}

/// Lift whatever ban covers this address. Returns what was lifted.
pub fn unban(ip: IpAddr) -> io::Result<Vec<Net>> {
    let covering: Vec<Net> = list_banned()?
        .into_iter()
        .filter(|net| net.contains(&ip))
        .collect();
    if !covering.is_empty() {
        run_script(&delete_elements(&covering))?;
    }
    Ok(covering)
}

/// Lift exactly this ban.
pub fn lift(net: Net) -> io::Result<()> {
    run_script(&delete_elements(&[net]))
}

/// Let everything through for a while. Bans and blocklists stay in place and
/// keep running down; they apply again when the pause ends.
pub fn pause(secs: u64) -> io::Result<()> {
    run_script(&format!(
        "flush set {TABLE} {PAUSED}\n\
         add element {TABLE} {PAUSED} {{ ipv4 timeout {secs}s, ipv6 timeout {secs}s }}\n"
    ))
}

pub fn resume() -> io::Result<()> {
    run_script(&format!("flush set {TABLE} {PAUSED}\n"))
}

/// Seconds left of a pause; `None` when there isn't one.
pub fn paused() -> io::Result<Option<u64>> {
    let listing = list_set(PAUSED)?;
    Ok(parse_timed(&listing).first().map(|(_, left)| *left))
}

/// Every current ban, with the seconds it has left.
pub fn bans_with_time() -> io::Result<Vec<(Net, u64)>> {
    let listings = [list_set(SET4)?, list_set(SET6)?];
    Ok(listings
        .iter()
        .flat_map(|listing| parse_timed(listing))
        .filter_map(|(net, left)| Some((net.parse().ok()?, left)))
        .collect())
}

/// `nft`'s text listing of one of our sets; empty if it isn't there.
fn list_set(set: &str) -> io::Result<String> {
    let output = nft()
        .args(["list", "set"])
        .args(TABLE.split_whitespace())
        .arg(set)
        .output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else if stderr_of(&output).contains(NOT_FOUND) {
        Ok(String::new())
    } else {
        Err(nft_error("list set", &output))
    }
}

/// The entries of a set listing, each with the seconds until it expires.
fn parse_timed(listing: &str) -> Vec<(String, u64)> {
    let entries = listing
        .split_once("elements = {")
        .and_then(|(_, rest)| rest.split_once('}'))
        .map_or("", |(entries, _)| entries);
    entries
        .split(',')
        .filter_map(|entry| {
            let mut words = entry.split_whitespace();
            let name = words.next()?;
            words.find(|word| *word == "expires")?;
            Some((name.to_string(), parse_duration(words.next()?)?))
        })
        .collect()
}

/// "1h59m58s960ms" in whole seconds.
fn parse_duration(text: &str) -> Option<u64> {
    let mut rest = text;
    let mut secs = 0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        secs += match &rest[..unit] {
            "d" => n * 86_400,
            "h" => n * 3600,
            "m" => n * 60,
            "s" => n,
            "ms" => 0,
            _ => return None,
        };
        rest = &rest[unit..];
    }
    (!text.is_empty()).then_some(secs)
}

/// Every current ban, parsed from `nft`'s plain-text set listing.
/// A missing table means nothing is banned; any other failure (most often:
/// not root) is an error, so "couldn't look" never reads as "no bans".
pub fn list_banned() -> io::Result<Vec<Net>> {
    let mut nets = Vec::new();
    for set in [SET4, SET6] {
        let output = nft()
            .args(["list", "set"])
            .args(TABLE.split_whitespace())
            .arg(set)
            .output()?;
        nets.extend(parse_set_listing(
            output.status.success(),
            &String::from_utf8_lossy(&output.stdout),
            &stderr_of(&output),
        )?);
    }
    Ok(nets)
}

fn parse_set_listing(ok: bool, stdout: &str, stderr: &str) -> io::Result<Vec<Net>> {
    if !ok {
        return if stderr.contains(NOT_FOUND) {
            Ok(Vec::new())
        } else {
            Err(io::Error::other(format!(
                "nft could not list bans: {}",
                stderr.trim()
            )))
        };
    }
    Ok(stdout
        .split(|c: char| c == ',' || c == '{' || c == '}' || c.is_whitespace())
        .filter_map(|token| token.parse().ok())
        .collect())
}

/// Whether the drop rules are still loaded. Another tool can remove them at
/// any time (`nft flush ruleset`), which would otherwise go unnoticed.
pub fn is_ready() -> io::Result<bool> {
    let output = nft()
        .args(["list", "chain"])
        .args(TABLE.split_whitespace())
        .arg("drop_blackholed")
        .output()?;
    if output.status.success() {
        Ok(rules_present(&String::from_utf8_lossy(&output.stdout)))
    } else if stderr_of(&output).contains(NOT_FOUND) {
        Ok(false)
    } else {
        Err(nft_error("list chain", &output))
    }
}

fn rules_present(listing: &str) -> bool {
    [
        format!("ip saddr @{SET4} drop"),
        format!("ip6 saddr @{SET6} drop"),
    ]
    .iter()
    .all(|rule| listing.lines().any(|line| line.trim() == rule))
}

/// `nft`, with its messages pinned to English: `NOT_FOUND` is matched on.
fn nft() -> Command {
    let mut cmd = Command::new("nft");
    cmd.env("LC_ALL", "C");
    cmd
}

/// Runs an nft script via `nft -f -`, fed over stdin.
fn run_script(script: &str) -> io::Result<()> {
    use std::io::Write;
    let mut child = nft()
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        // A script can hold thousands of addresses; its start says enough.
        let start: String = script.trim().chars().take(200).collect();
        Err(nft_error(&start, &output))
    }
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn nft_error(what: &str, output: &Output) -> io::Error {
    io::Error::other(format!("nft failed on `{}`: {}", what, stderr_of(output)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_name_picks_the_matching_family() {
        let v4: Net = "198.51.100.7".parse().unwrap();
        let v6: Net = "2001:db8::1".parse().unwrap();
        assert_eq!(set_name(&v4), "blackhole");
        assert_eq!(set_name(&v6), SET6);
    }

    #[test]
    fn listing_bans_reports_a_permission_error() {
        let err = parse_set_listing(
            false,
            "",
            "Error: Could not process rule: Operation not permitted\n",
        );
        assert!(err.is_err(), "no permission must never look like no bans");
    }

    #[test]
    fn listing_bans_treats_a_missing_table_as_empty() {
        let stderr = "Error: No such file or directory\nlist set inet vortexwall blackhole\n";
        assert!(parse_set_listing(false, "", stderr).unwrap().is_empty());
    }

    #[test]
    fn listing_bans_reads_both_families() {
        let stdout = "table inet vortexwall {\n\tset blackhole {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 198.51.100.7 timeout 1h expires 59m2s, 2001:db8:1:2::/64 timeout 1h expires 3s }\n\t}\n}\n";
        let want: Vec<Net> = vec![
            "198.51.100.7".parse().unwrap(),
            "2001:db8:1:2::/64".parse().unwrap(),
        ];
        assert_eq!(parse_set_listing(true, stdout, "").unwrap(), want);
    }

    #[test]
    fn rules_present_needs_both_drop_rules() {
        let full = "chain drop_blackholed {\n\ttype filter hook prerouting priority raw; policy accept;\n\tip saddr @blackhole drop\n\tip6 saddr @blackhole6_blocks drop\n}";
        assert!(rules_present(full));
        assert!(!rules_present(
            &full.replace("\tip saddr @blackhole drop\n", "")
        ));
        assert!(!rules_present(""));
    }

    #[test]
    fn bans_come_with_their_time_left() {
        let listing = "table inet vortexwall {\n\tset blackhole {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 198.51.100.7 timeout 1h expires 59m58s960ms,\n\t\t\t     203.0.113.9 timeout 7d expires 6d23h1m2s }\n\t}\n}";
        assert_eq!(
            parse_timed(listing),
            vec![
                ("198.51.100.7".to_string(), 3598),
                ("203.0.113.9".to_string(), 6 * 86_400 + 23 * 3600 + 62),
            ]
        );
        assert_eq!(
            parse_timed("table inet vortexwall {\n\tset x {\n\t}\n}"),
            vec![]
        );
    }

    #[test]
    fn restoring_leaves_out_addresses_inside_a_banned_block() {
        let bans: Vec<(Net, u64)> = ["203.0.113.9", "2001:db8:1:2::5", "2001:db8:1:2::/64"]
            .iter()
            .map(|net| (net.parse().unwrap(), 60))
            .collect();
        assert_eq!(
            restore_script(&bans),
            "add element inet vortexwall blackhole { 203.0.113.9 timeout 60s }\n\
             add element inet vortexwall blackhole6_blocks { 2001:db8:1:2::/64 timeout 60s }\n"
        );
    }

    #[test]
    fn a_pause_is_read_back_in_seconds() {
        let listing = "elements = { ipv4 timeout 15m expires 14m59s500ms,\n ipv6 timeout 15m expires 14m59s500ms }";
        assert_eq!(parse_timed(listing)[0], ("ipv4".to_string(), 899));
    }

    #[test]
    fn a_duration_needs_numbers_with_known_units() {
        assert_eq!(parse_duration("500ms"), Some(0));
        assert_eq!(parse_duration("2s"), Some(2));
        assert_eq!(parse_duration("1h30"), None);
        assert_eq!(parse_duration("5w"), None);
        assert_eq!(parse_duration(""), None);
    }
}
