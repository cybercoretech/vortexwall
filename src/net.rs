//! One address or a range of them ("198.51.100.0/24"). Everything that is
//! banned, trusted or allowlisted is a `Net`, so they can all be compared.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Net {
    /// The first address in the range: host bits are always zero.
    addr: IpAddr,
    len: u8,
}

fn width(ip: &IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

/// Clear every bit after the first `len`.
fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & bits).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & bits).into())
        }
    }
}

impl Net {
    /// Exactly one address. IPv4 written in IPv6 form becomes plain IPv4.
    pub fn host(ip: IpAddr) -> Self {
        let addr = ip.to_canonical();
        Self {
            addr,
            len: width(&addr),
        }
    }

    /// The range one attacker controls: a single IPv4 address, but a whole
    /// block for IPv6, where every customer gets at least a /64 to hop around.
    pub fn block(ip: IpAddr, v6_prefix: u8) -> Self {
        let host = Self::host(ip);
        if host.addr.is_ipv4() {
            return host;
        }
        let len = v6_prefix.min(128);
        Self {
            addr: mask(host.addr, len),
            len,
        }
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.len) == self.addr
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        self.contains(&other.addr) || other.contains(&self.addr)
    }

    /// The first address in the range.
    pub fn first(&self) -> IpAddr {
        self.addr
    }

    /// Bigger than `other`, and all of `other` is in it.
    pub fn covers(&self, other: &Net) -> bool {
        self.len < other.len && self.contains(&other.addr)
    }

    /// Bigger than anything one owner plausibly has: a mistake in a list.
    pub fn is_huge(&self) -> bool {
        self.len < if self.is_ipv4() { 8 } else { 16 }
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }
}

impl FromStr for Net {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("\"{s}\" is not an IP address or range (like 198.51.100.0/24)");
        let Some((addr, len)) = s.split_once('/') else {
            return s.parse().map(Net::host).map_err(|_| bad());
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        if !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let len: u8 = len.parse().map_err(|_| bad())?;
        if len > width(&addr) {
            return Err(bad());
        }
        Ok(Self {
            addr: mask(addr, len),
            len,
        })
    }
}

impl TryFrom<String> for Net {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Net> for String {
    fn from(net: Net) -> String {
        net.to_string()
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.len == width(&self.addr) {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.len)
        }
    }
}

#[cfg(test)]
mod tests;
