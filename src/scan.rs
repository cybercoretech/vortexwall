//! Blocked connections, from the lines `ufw` has the kernel write. Trying many
//! ports in a short time is a port scan.

use crate::engine::Seen;

/// Read one line from the kernel's log. Only the start of a TCP connection
/// counts: an answer to something this machine asked earlier can arrive after
/// the firewall forgot about it, and would otherwise look like a scan.
pub fn read(line: &str) -> Option<Seen> {
    let fields = ["[UFW BLOCK] ", "[UFW LIMIT BLOCK] "]
        .iter()
        .find_map(|start| line.strip_prefix(start))?;
    let get = |name: &str| {
        let mut words = fields.split(' ');
        words.find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
    };
    let flag = |name: &str| fields.split(' ').any(|word| word == name);

    let incoming = get("IN").is_some_and(|interface| !interface.is_empty());
    let starts = get("PROTO") == Some("TCP") && flag("SYN") && !flag("ACK");
    if !incoming || !starts {
        return None;
    }
    Some(Seen::Probe {
        ip: get("SRC")?.parse().ok()?,
        port: get("DPT")?.parse().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The format of a real line, 2026-12-31.
    const SYN: &str = "[UFW BLOCK] IN=enp5s0 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:02:08:00 SRC=192.168.88.10 DST=192.168.88.7 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=10219 DF PROTO=TCP SPT=38812 DPT=2 WINDOW=65535 RES=0x00 SYN URGP=0 ";

    fn probe(ip: &str, port: u16) -> Option<Seen> {
        let ip = ip.parse().unwrap();
        Some(Seen::Probe { ip, port })
    }

    #[test]
    fn a_blocked_connection_gives_the_address_and_port() {
        assert_eq!(read(SYN), probe("192.168.88.10", 2));
        let v6 = SYN.replace("192.168.88.10", "2001:0db8:0000:0000:0000:0000:0000:0009");
        assert_eq!(read(&v6), probe("2001:db8::9", 2));
        let limited = SYN.replace("[UFW BLOCK]", "[UFW LIMIT BLOCK]");
        assert_eq!(read(&limited), probe("192.168.88.10", 2));
    }

    #[test]
    fn everything_else_is_ignored() {
        for (from, to) in [
            (" SYN ", " ACK SYN "),
            (" SYN ", " ACK "),
            (" SYN ", " RST "),
            ("PROTO=TCP", "PROTO=UDP"),
            ("[UFW BLOCK]", "[UFW ALLOW]"),
            ("[UFW BLOCK]", "usb 1-1: Product: [UFW BLOCK]"),
            // What this machine sends itself.
            ("IN=enp5s0 OUT=", "IN= OUT=enp5s0"),
            ("SRC=192.168.88.10", "SRC=nobody"),
            ("DPT=2", "DPT=99999"),
        ] {
            let line = SYN.replace(from, to);
            assert_ne!(line, SYN);
            assert_eq!(read(&line), None, "{line}");
        }
    }
}
