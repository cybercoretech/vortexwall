//! All the actual firewall interaction — shells out to `nft`, same pattern
//! as `wraithflow --admin` shelling out to `systemctl`. Everything lives in
//! its own `inet vortexwall` table, kept deliberately separate from `ufw`'s
//! own tables (both ultimately run on the same nftables kernel subsystem,
//! but as independent tables neither tool needs to know about the other).

use std::io;
use std::net::IpAddr;
use std::process::{Command, Output};
use std::time::Duration;

const TABLE: &str = "inet vortexwall";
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
add set {table} blackhole6 {{ type ipv6_addr; flags timeout; }}
add chain {table} drop_blackholed {{ type filter hook prerouting priority -300; policy accept; }}
flush chain {table} drop_blackholed
add rule {table} drop_blackholed ip saddr @blackhole drop
add rule {table} drop_blackholed ip6 saddr @blackhole6 drop
"#,
        table = TABLE
    ))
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

fn set_name(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "blackhole",
        IpAddr::V6(_) => "blackhole6",
    }
}

pub fn ban(ip: IpAddr, duration: Duration) -> io::Result<()> {
    let secs = duration.as_secs().max(1);
    run_script(&format!(
        "add element {table} {set} {{ {ip} timeout {secs}s }}",
        table = TABLE,
        set = set_name(&ip)
    ))
}

pub fn unban(ip: IpAddr) -> io::Result<()> {
    run_script(&format!(
        "delete element {table} {set} {{ {ip} }}",
        table = TABLE,
        set = set_name(&ip)
    ))
}

/// Every currently-banned IP, parsed from `nft`'s plain-text set listing.
/// A missing table means nothing is banned; any other failure (most often:
/// not root) is an error, so "couldn't look" never reads as "no bans".
pub fn list_banned() -> io::Result<Vec<IpAddr>> {
    let mut ips = Vec::new();
    for set in ["blackhole", "blackhole6"] {
        let output = nft()
            .args(["list", "set"])
            .args(TABLE.split_whitespace())
            .arg(set)
            .output()?;
        ips.extend(parse_set_listing(
            output.status.success(),
            &String::from_utf8_lossy(&output.stdout),
            &stderr_of(&output),
        )?);
    }
    Ok(ips)
}

fn parse_set_listing(ok: bool, stdout: &str, stderr: &str) -> io::Result<Vec<IpAddr>> {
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
    ["ip saddr @blackhole drop", "ip6 saddr @blackhole6 drop"]
        .iter()
        .all(|rule| listing.lines().any(|line| line.trim() == *rule))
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
    child.stdin.take().unwrap().write_all(script.as_bytes())?;
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(nft_error(script, &output))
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
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(set_name(&v4), "blackhole");
        assert_eq!(set_name(&v6), "blackhole6");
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
        let stdout = "table inet vortexwall {\n\tset blackhole {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 198.51.100.7 timeout 1h expires 59m2s, 2001:db8::1 timeout 1h expires 3s }\n\t}\n}\n";
        let want: Vec<IpAddr> = vec![
            "198.51.100.7".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        assert_eq!(parse_set_listing(true, stdout, "").unwrap(), want);
    }

    #[test]
    fn rules_present_needs_both_drop_rules() {
        let full = "chain drop_blackholed {\n\ttype filter hook prerouting priority raw; policy accept;\n\tip saddr @blackhole drop\n\tip6 saddr @blackhole6 drop\n}";
        assert!(rules_present(full));
        assert!(!rules_present(
            &full.replace("\tip saddr @blackhole drop\n", "")
        ));
        assert!(!rules_present(""));
    }
}
