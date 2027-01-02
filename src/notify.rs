//! Messages about new bans. The daemon can't reach the internet and the part
//! that sends messages can't touch the firewall: the daemon leaves a line per
//! ban in a directory of its own, and `--notify`, a separate service, reads
//! it. The lines never hold log text, which may contain passwords.

use crate::engine::Ban;
use crate::net::Net;
use crate::state::{duration, printable};
use crate::unix_now;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

const EVENTS: &str = "bans.jsonl";
/// Nobody is reading them, or there are far more than anyone will read.
const MAX_EVENTS_SIZE: u64 = 256 * 1024;
/// Older news isn't worth a message, in seconds.
const MAX_AGE: u64 = 3600;
/// Most bans listed in one message.
const MAX_LISTED: usize = 20;
/// Waits before trying a channel again, in seconds.
const RETRIES: [u64; 3] = [2, 30, 120];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Seconds since 1970.
    at: u64,
    net: String,
    secs: u64,
    source: String,
    /// How often this address has been banned, this one included.
    times: u32,
    /// Not a ban: an address that tried many ports.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scan: bool,
    /// Not a ban: an address that reached the limit of a log that only reports.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    alert: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// What to call this machine; its hostname if left out.
    name: Option<String>,
    /// Gather bans this long, so a wave of them is one message.
    #[serde(default = "default_wait")]
    wait_secs: u64,
    send: Vec<Channel>,
}

fn default_wait() -> u64 {
    30
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Channel {
    Ntfy {
        url: String,
        topic: String,
        token: Option<String>,
    },
    Discord {
        url: String,
    },
    Slack {
        url: String,
    },
    Telegram {
        #[serde(default = "telegram_url")]
        url: String,
        token: String,
        chat: String,
    },
    Gotify {
        url: String,
        token: String,
    },
    Webhook {
        url: String,
        token: Option<String>,
    },
    Email {
        url: String,
        from: String,
        to: Vec<String>,
        username: Option<String>,
        password: Option<String>,
    },
}

fn telegram_url() -> String {
    "https://api.telegram.org".to_string()
}

struct Message {
    title: String,
    text: String,
    bans: Vec<Event>,
    scans: Vec<Event>,
    alerts: Vec<Event>,
}

enum Failure {
    /// Worth another try: no connection, or the server is having trouble.
    Later(String),
    /// Trying again won't help.
    Final(String),
}

/// `$RUNTIME_DIRECTORY`, which systemd shares between the two services.
fn events_dir() -> Option<PathBuf> {
    std::env::var_os("RUNTIME_DIRECTORY").map(PathBuf::from)
}

/// Leave word of a ban for the notifier.
pub fn record(ban: &Ban, times: u32, now: u64) {
    pass_on(&Event {
        at: now,
        net: ban.net.to_string(),
        secs: ban.secs,
        source: ban.source.clone(),
        times,
        scan: false,
        alert: false,
    });
}

/// Leave word of a port scan that isn't a ban.
pub fn record_scan(net: &Net, source: String, now: u64) {
    pass_on(&Event {
        scan: true,
        ..without_ban(net, source, now)
    });
}

/// Leave word of an address that reached the limit of a log with `alert_only`.
pub fn record_alert(net: &Net, source: String, now: u64) {
    pass_on(&Event {
        alert: true,
        ..without_ban(net, source, now)
    });
}

fn without_ban(net: &Net, source: String, now: u64) -> Event {
    Event {
        at: now,
        net: net.to_string(),
        secs: 0,
        source,
        times: 0,
        scan: false,
        alert: false,
    }
}

fn pass_on(event: &Event) {
    let Some(dir) = events_dir() else {
        return;
    };
    if let Err(e) = append(&dir.join(EVENTS), event) {
        eprintln!("[notify] couldn't pass on an event: {e}");
    }
}

fn append(path: &Path, event: &Event) -> io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.len() > MAX_EVENTS_SIZE) {
        fs::remove_file(path)?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(format!("{}\n", serde_json::to_string(event)?).as_bytes())
}

/// Take every event out of the directory, leaving out old ones.
fn take(dir: &Path, now: u64) -> io::Result<Vec<Event>> {
    let taken = dir.join("sending");
    fs::rename(dir.join(EVENTS), &taken)?;
    // The daemon may have opened it just before and still be writing.
    sleep(Duration::from_millis(100));
    let text = fs::read_to_string(&taken)?;
    fs::remove_file(&taken)?;
    Ok(text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|event: &Event| event.at + MAX_AGE > now)
        .collect())
}

fn load() -> Result<Settings, String> {
    // systemd hands over a private copy; by hand, read the original.
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .map_or_else(|| PathBuf::from("/etc/vortexwall"), PathBuf::from);
    let path = dir.join("notify.toml");
    let about = |e: String| format!("{}: {e}", path.display());

    let mode = fs::metadata(&path)
        .map_err(|e| about(e.to_string()))?
        .permissions()
        .mode();
    if mode & 0o007 != 0 {
        return Err(about(
            "holds passwords but others can open it. Run chmod 600 on it".to_string(),
        ));
    }
    let text = fs::read_to_string(&path).map_err(|e| about(e.to_string()))?;
    parse(&text).map_err(about)
}

fn parse(text: &str) -> Result<Settings, String> {
    // Not the whole error: it quotes the line, which may hold a password.
    let settings: Settings = toml::from_str(text).map_err(|e| e.message().to_string())?;
    if settings.send.is_empty() {
        return Err("add at least one [[send]]".to_string());
    }
    let message = settings.message(Vec::new());
    for (i, channel) in settings.send.iter().enumerate() {
        channel
            .request(&message)
            .map_err(|e| format!("[[send]] number {}, {}: {e}", i + 1, channel.name()))?;
    }
    Ok(settings)
}

impl Settings {
    fn machine(&self) -> String {
        let hostname = || fs::read_to_string("/proc/sys/kernel/hostname").ok();
        let name = self.name.clone().or_else(hostname).unwrap_or_default();
        printable(name.trim())
    }

    fn message(&self, events: Vec<Event>) -> Message {
        let mut lines: Vec<String> = events.iter().take(MAX_LISTED).map(describe).collect();
        if events.len() > MAX_LISTED {
            lines.push(format!("and {} more", events.len() - MAX_LISTED));
        }
        let (scans, others): (Vec<Event>, Vec<Event>) = events.into_iter().partition(|e| e.scan);
        let (alerts, bans): (Vec<Event>, Vec<Event>) = others.into_iter().partition(|e| e.alert);
        let what = summary(bans.len(), scans.len(), alerts.len());
        Message {
            title: format!("VortexWall {what} on {}", self.machine()),
            text: lines.join("\n"),
            bans,
            scans,
            alerts,
        }
    }

    /// Send to every channel, trying the ones that fail again.
    /// Returns how many never worked.
    fn deliver(&self, message: &Message, retries: &[u64]) -> usize {
        let mut left: Vec<&Channel> = self.send.iter().collect();
        let mut failed = 0;
        for attempt in 0..=retries.len() {
            left.retain(|channel| match channel.send(message) {
                Ok(()) => false,
                Err(Failure::Later(e)) if attempt < retries.len() => {
                    eprintln!("[notify] {}: {e}. Trying again", channel.name());
                    true
                }
                Err(Failure::Later(e) | Failure::Final(e)) => {
                    eprintln!("[notify] {}: {e}. Gave up", channel.name());
                    failed += 1;
                    false
                }
            });
            match retries.get(attempt) {
                Some(wait) if !left.is_empty() => sleep(Duration::from_secs(*wait)),
                _ => break,
            }
        }
        failed
    }
}

/// "banned 2 addresses and saw 1 scanning ports"
fn summary(bans: usize, scans: usize, alerts: usize) -> String {
    let all = [
        ("banned", bans, ""),
        ("saw", scans, " scanning ports"),
        ("reported", alerts, " without a ban"),
    ];
    let mut parts: Vec<String> = Vec::new();
    for (did, count, what) in all.into_iter().filter(|(_, count, _)| *count > 0) {
        let unit = match (parts.is_empty(), count) {
            (false, _) => "",
            (true, 1) => " address",
            (true, _) => " addresses",
        };
        parts.push(format!("{did} {count}{unit}{what}"));
    }
    match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, first)) => format!("{} and {last}", first.join(", ")),
        None => "banned 0 addresses".to_string(),
    }
}

fn describe(ban: &Event) -> String {
    if ban.alert {
        return format!(
            "{} kept failing ({}), not banned because of alert_only",
            printable(&ban.net),
            printable(&ban.source)
        );
    }
    if ban.scan {
        return format!("{} tried many ports (not banned)", printable(&ban.net));
    }
    let again = match ban.times {
        0 | 1 => String::new(),
        n => format!(", ban number {n}"),
    };
    format!(
        "{} for {} ({}){again}",
        printable(&ban.net),
        duration(ban.secs),
        printable(&ban.source)
    )
}

/// A setting for curl. Its quoted strings know a few escapes, and nothing
/// else can end one.
fn option(name: &str, value: &str) -> String {
    let value = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n");
    format!("{name} = \"{value}\"\n")
}

/// Settings end up in headers, where a line break would start a new one.
fn one_line(value: &str) -> Result<&str, String> {
    if value.chars().any(char::is_control) {
        return Err("a setting has a line break or control character in it".to_string());
    }
    Ok(value)
}

fn web_url(url: &str) -> Result<&str, String> {
    if url.starts_with("https://") || url.starts_with("http://") {
        one_line(url).map(|url| url.trim_end_matches('/'))
    } else {
        Err("url must start with https:// (or http://)".to_string())
    }
}

fn post(url: &str, header: Option<String>, body: &serde_json::Value) -> Result<String, String> {
    let mut request = option("url", url)
        + &option("header", "Content-Type: application/json")
        + &option("data-raw", &body.to_string());
    if let Some(header) = header {
        request += &option("header", one_line(&header)?);
    }
    Ok(request)
}

fn bearer(token: &Option<String>) -> Option<String> {
    let token = token.as_ref()?;
    Some(format!("Authorization: Bearer {token}"))
}

/// Mail stays encrypted on its way, except within this machine.
fn mail_needs_tls(url: &str) -> Result<bool, String> {
    if url.starts_with("smtps://") {
        return Ok(true);
    }
    let rest = url
        .strip_prefix("smtp://")
        .ok_or("url must start with smtps:// or smtp://")?;
    let server = rest.split('/').next().unwrap_or_default();
    if server.contains('@') {
        return Err("put the login in username and password, not in the url".to_string());
    }
    let host = match server.strip_prefix("[::1]") {
        Some(_) => "::1",
        None => server.split(':').next().unwrap_or_default(),
    };
    Ok(!matches!(host, "localhost" | "127.0.0.1" | "::1"))
}

impl Channel {
    fn name(&self) -> &'static str {
        match self {
            Channel::Ntfy { .. } => "ntfy",
            Channel::Discord { .. } => "discord",
            Channel::Slack { .. } => "slack",
            Channel::Telegram { .. } => "telegram",
            Channel::Gotify { .. } => "gotify",
            Channel::Webhook { .. } => "webhook",
            Channel::Email { .. } => "email",
        }
    }

    /// What curl has to do, as its config file.
    fn request(&self, message: &Message) -> Result<String, String> {
        let Message {
            title,
            text,
            bans,
            scans,
            alerts,
        } = message;
        let both = format!("{title}\n{text}");
        match self {
            Channel::Ntfy { url, topic, token } => post(
                web_url(url)?,
                bearer(token),
                &json!({"topic": topic, "title": title, "message": text, "tags": ["no_entry"]}),
            ),
            Channel::Discord { url } => post(
                web_url(url)?,
                None,
                &json!({"content": both, "allowed_mentions": {"parse": []}}),
            ),
            Channel::Slack { url } => post(web_url(url)?, None, &json!({"text": both})),
            Channel::Telegram { url, token, chat } => post(
                one_line(&format!("{}/bot{token}/sendMessage", web_url(url)?))?,
                None,
                &json!({"chat_id": chat, "text": both}),
            ),
            Channel::Gotify { url, token } => post(
                &format!("{}/message", web_url(url)?),
                Some(format!("X-Gotify-Key: {token}")),
                &json!({"title": title, "message": text}),
            ),
            Channel::Webhook { url, token } => post(
                web_url(url)?,
                bearer(token),
                &json!({"title": title, "message": text, "bans": bans, "scans": scans, "alerts": alerts}),
            ),
            Channel::Email {
                url,
                from,
                to,
                username,
                password,
            } => {
                if to.is_empty() {
                    return Err("to needs at least one address".to_string());
                }
                let mut request = option("url", one_line(url)?)
                    + &option("mail-from", one_line(from)?)
                    + &option("header", &format!("From: {from}"))
                    + &option("header", &format!("To: {}", one_line(&to.join(", "))?))
                    + &option("header", &format!("Subject: {title}"))
                    + &option("header", &format!("Date: {}", mail_date()))
                    + &option("form-string", &format!("={}", text.replace('\n', "\r\n")));
                for address in to {
                    request += &option("mail-rcpt", address);
                }
                if mail_needs_tls(url)? {
                    request += "ssl-reqd\n";
                }
                if let (Some(username), Some(password)) = (username, password) {
                    request += &option("user", one_line(&format!("{username}:{password}"))?);
                }
                Ok(request)
            }
        }
    }

    fn send(&self, message: &Message) -> Result<(), Failure> {
        let request = self.request(message).map_err(Failure::Final)?;
        let status = curl(&request).map_err(|e| Failure::Later(e.to_string()))?;
        match status {
            _ if matches!(self, Channel::Email { .. }) => Ok(()),
            200..=299 => Ok(()),
            408 | 429 | 500..=599 => Err(Failure::Later(format!("the server answered {status}"))),
            _ => Err(Failure::Final(format!("the server answered {status}"))),
        }
    }
}

fn mail_date() -> String {
    let now = jiff::ZonedDateTime::now();
    now.strftime("%a, %d %b %Y %H:%M:%S %z").to_string()
}

/// Returns the server's status code. The request goes through a pipe, because
/// everyone on the machine can read a program's arguments.
fn curl(request: &str) -> io::Result<u32> {
    let mut child = Command::new("curl")
        // First: don't read the user's own curl settings.
        .arg("-q")
        .args(["--silent", "--show-error", "--max-time", "20"])
        .args(["--proto", "=https,http,smtps,smtp"])
        .args(["--user-agent", "vortexwall", "--output", "/dev/null"])
        .args(["--write-out", "%{response_code}", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::other(format!("couldn't run curl: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(request.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(printable(why.trim())));
    }
    let status = String::from_utf8_lossy(&output.stdout);
    Ok(status.trim().parse().unwrap_or(0))
}

fn places(n: usize) -> String {
    format!("{n} {}", if n == 1 { "place" } else { "places" })
}

/// Send messages about new bans until stopped.
pub fn run() -> Result<(), String> {
    let settings = load()?;
    let dir = events_dir().ok_or("run this as a service: vortexwall-notify")?;
    println!("[notify] ready, sending to {}", places(settings.send.len()));
    loop {
        if dir.join(EVENTS).exists() {
            sleep(Duration::from_secs(settings.wait_secs));
            match take(&dir, unix_now()) {
                Ok(bans) if bans.is_empty() => {}
                Ok(bans) => {
                    settings.deliver(&settings.message(bans), &RETRIES);
                }
                Err(e) => eprintln!("[notify] couldn't read the new bans: {e}"),
            }
        }
        sleep(Duration::from_secs(1));
    }
}

/// Send one message right now, to see whether the settings work.
pub fn test() -> Result<(), String> {
    let settings = load()?;
    let message = Message {
        title: format!("VortexWall on {}", settings.machine()),
        text: "This is a test. Messages about bans will arrive here.".to_string(),
        bans: Vec::new(),
        scans: Vec::new(),
        alerts: Vec::new(),
    };
    match settings.deliver(&message, &[]) {
        0 => {
            println!("[notify] sent to {}", places(settings.send.len()));
            Ok(())
        }
        failed => Err(format!("{failed} of {} didn't work", settings.send.len())),
    }
}

#[cfg(test)]
mod tests;
