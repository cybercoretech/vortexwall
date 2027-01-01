//! What `--json` prints, for scripts and dashboards: one object on one line.
//! Names and meanings stay the same as long as "version" does; new ones may
//! be added. All times are seconds since 1970.

use crate::blocked::Entry;
use crate::net::Net;
use crate::state::{printable, Record, State};
use crate::tui::system::{Check, Mode, System};
use serde_json::{json, Value};
use std::net::IpAddr;

const VERSION: u32 = 1;

/// An answer, with what every answer has.
pub fn answer(ok: bool, mut value: Value) -> Value {
    value["version"] = json!(VERSION);
    value["ok"] = json!(ok);
    value
}

pub fn error(why: &str) -> Value {
    answer(false, json!({ "error": printable(why) }))
}

fn by_hand(entries: &[Entry]) -> Value {
    let entry = |e: &Entry| json!({"net": e.net, "note": e.note});
    entries.iter().map(entry).collect()
}

/// `current`: each ban in the firewall, and the seconds it has left.
pub fn bans(
    current: &[(Net, u64)],
    state: &State,
    blocked: &[Entry],
    pause_left: Option<u64>,
    now: u64,
) -> Value {
    let ban = |(net, left): &(Net, u64)| {
        let record = state.offenders.get(net);
        json!({
            "net": net,
            "until": now + left,
            "banned_at": record.map(|r| r.banned_at),
            "times": record.map(|r| r.times),
            "source": record.map(|r| &r.source),
        })
    };
    answer(
        true,
        json!({
            "bans": current.iter().map(ban).collect::<Value>(),
            "blocked": by_hand(blocked),
            "paused_until": pause_left.map(|left| now + left),
        }),
    )
}

/// Everything known against an address.
pub struct Reasons {
    pub ip: IpAddr,
    /// Its latest ban, which may be over.
    pub ban: Option<(Net, Record)>,
    pub by_hand: Vec<Entry>,
    /// The blocklists it is on, and the entry it is in.
    pub lists: Vec<(String, Net)>,
    pub allowlisted: bool,
}

impl Reasons {
    pub fn json(&self, now: u64) -> Value {
        let ban = self.ban.as_ref().map(|(net, r)| {
            let evidence = r.evidence.iter().map(|line| printable(line));
            json!({
                "net": net,
                "active": r.until > now,
                "until": r.until,
                "banned_at": r.banned_at,
                "times": r.times,
                "source": r.source,
                "evidence": evidence.collect::<Vec<_>>(),
            })
        });
        let list = |(name, net): &(String, Net)| json!({"name": name, "net": net});
        answer(
            true,
            json!({
                "ip": self.ip,
                "ban": ban,
                "by_hand": by_hand(&self.by_hand),
                "lists": self.lists.iter().map(list).collect::<Value>(),
                "allowlisted": self.allowlisted,
            }),
        )
    }

    pub fn text(&self, now: u64) -> String {
        let ban = self.ban.as_ref().map(|(net, r)| r.explain(net, now));
        let mut text = ban.unwrap_or_default();
        for Entry { net, note } in &self.by_hand {
            text.push_str(&format!("{net}: blocked for good: {note}\n"));
        }
        for (name, net) in &self.lists {
            text.push_str(&format!("{net}: on the list {name}\n"));
        }
        let listed = !(self.by_hand.is_empty() && self.lists.is_empty());
        if listed && self.allowlisted {
            text.push_str("It can connect anyway: it is on the allowlist.\n");
        }
        if text.is_empty() {
            text = format!("{} has no ban on record, and is on no list.\n", self.ip);
        }
        text
    }
}

pub fn health(system: &System, checks: &[(Check, String, String)]) -> Value {
    let check = |(check, name, text): &(Check, String, String)| {
        let status = match check {
            Check::Ok => "ok",
            Check::Problem => "problem",
            Check::Unknown => "unknown",
        };
        json!({"name": name, "status": status, "text": text})
    };
    let private = system.private.as_ref();
    let bans = private.and_then(|p| p.bans.as_ref().ok());
    let blocked = private.and_then(|p| p.blocked.as_ref().ok());
    answer(
        checks.iter().all(|(check, ..)| *check != Check::Problem),
        json!({
            "mode": match system.mode {
                Mode::Enforcing => "enforcing",
                Mode::DryRun => "dry-run",
                Mode::Stopped => "stopped",
            },
            // Without root these are null.
            "bans": bans.map(Vec::len),
            "blocked": blocked.map(Vec::len),
            "paused_until": private.and_then(|p| p.paused_until),
            "checks": checks.iter().map(check).collect::<Value>(),
        }),
    )
}

#[cfg(test)]
mod tests;
