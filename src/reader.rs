//! Reading the logs, in a process of its own. Strangers decide what is in a
//! log, so whatever takes it apart gets no say over the firewall: the daemon
//! starts this program a second time with `--read-logs`, which locks itself
//! up (see `sandbox`) and sends back short reports. The daemon believes none
//! of them blindly, and applies every rule about who may be banned itself.

use crate::config::{self, AppConfig, WatchConfig};
use crate::detector::EVIDENCE_CHARS;
use crate::engine::{self, Seen};
use crate::filter::Filter;
use crate::lines::{Lines, MAX_LINE};
use crate::{load_config, sandbox, scan, unix_now, Args};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

/// A line from one of the watched logs, and which one.
pub type Line = (usize, String);

/// Longest report the daemon accepts: a log line of `EVIDENCE_CHARS`, with
/// every character escaped, and some room.
const MAX_REPORT: usize = 8 * 1024;

/// One line from the log reader to the daemon.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum Report {
    /// Someone logged in over SSH before the daemon started.
    PastLogin { ip: IpAddr, at: u64 },
    /// That was all of them; from here on it is live.
    Ready,
    Seen {
        /// Which `[[watch]]`.
        watch: usize,
        seen: Seen,
        /// The log line, for `--why`.
        line: String,
    },
}

/// How to understand one watched log.
#[derive(Clone)]
pub enum Reader {
    Sshd,
    PortScan,
    Filter(Filter),
}

impl Reader {
    pub fn read(&self, line: &str) -> Option<Seen> {
        match self {
            Reader::Sshd => engine::read_sshd(line),
            Reader::PortScan => scan::read(line),
            Reader::Filter(filter) => filter.parse(line).map(Seen::Failed),
        }
    }
}

/// Start the log reader. Dropping the `Child` stops it. The receiver closes
/// when it stops, or sends something it shouldn't.
pub fn start(
    config: Option<&Path>,
    dry_run: bool,
    cfg: &AppConfig,
) -> io::Result<(Child, mpsc::Receiver<Report>)> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("--read-logs");
    if dry_run {
        command.arg("--dry-run");
    }
    if let Some(path) = config {
        command.arg("--config").arg(path);
    }
    let mut child = command
        // Nothing is sent: it closes when the daemon is gone.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take();
    let watches = cfg.watch.clone();
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        let Some(stdout) = stdout else { return };
        let mut lines = LineReader::new(stdout, MAX_REPORT);
        while let Some(raw) = lines.next().await {
            let Some(report) = parse_report(&raw, &watches) else {
                eprintln!("[reader] sent something it shouldn't");
                return;
            };
            if tx.send(report).await.is_err() {
                return;
            }
        }
    });
    Ok((child, rx))
}

/// `None` if the reader can't honestly have sent this.
fn parse_report(raw: &[u8], watches: &[WatchConfig]) -> Option<Report> {
    let report = serde_json::from_slice(raw).ok()?;
    if let Report::Seen { watch, seen, .. } = &report {
        // Only sshd can vouch for a login.
        let fits = match watches.get(*watch)?.filter.as_str() {
            config::SSHD => matches!(seen, Seen::Login(_) | Seen::Ssh(_)),
            config::PORT_SCAN => matches!(seen, Seen::Probe { .. }),
            _ => matches!(seen, Seen::Failed(_)),
        };
        if !fits {
            return None;
        }
    }
    Some(report)
}

/// `--read-logs`: what runs in the second process. Must be called before any
/// other thread exists, because the sandbox only holds for later ones.
pub fn main(args: &Args) -> Result<(), String> {
    let how_much = sandbox::enter()?;
    eprintln!("[reader] {how_much}");
    let (cfg, readers) = load_config(args, !args.dry_run).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let done = runtime.block_on(read_logs(&cfg, &readers));
    // Ends journalctl and tail as well.
    runtime.shutdown_timeout(Duration::from_secs(1));
    done.map_err(|e| e.to_string())
}

async fn read_logs(cfg: &AppConfig, readers: &[Reader]) -> io::Result<()> {
    // Start tailing before reading the past, so no login falls in between.
    let (tx, mut rx) = mpsc::channel::<Line>(256);
    for (index, watch) in cfg.watch.iter().enumerate() {
        tokio::spawn(follow(index, watch.clone(), tx.clone(), false));
    }
    drop(tx);
    for (ip, at) in past_logins(cfg).await {
        send(&Report::PastLogin { ip, at })?;
    }
    send(&Report::Ready)?;

    let mut daemon = tokio::io::stdin();
    let mut nothing = [0u8; 1];
    loop {
        let (watch, line) = tokio::select! {
            line = rx.recv() => match line {
                Some(line) => line,
                None => return Ok(()),
            },
            _ = daemon.read(&mut nothing) => return Ok(()),
        };
        if let Some(seen) = readers[watch].read(&line) {
            let line = line.chars().take(EVIDENCE_CHARS).collect();
            send(&Report::Seen { watch, seen, line })?;
        }
    }
}

fn send(report: &Report) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", serde_json::to_string(report)?)?;
    stdout.flush()
}

/// Reads line by line, skipping lines over `max` bytes.
struct LineReader<R> {
    input: BufReader<R>,
    lines: Lines,
    ready: VecDeque<Vec<u8>>,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    fn new(input: R, max: usize) -> Self {
        Self {
            input: BufReader::new(input),
            lines: Lines::new(max),
            ready: VecDeque::new(),
        }
    }

    /// `None` at the end.
    async fn next(&mut self) -> Option<Vec<u8>> {
        while self.ready.is_empty() {
            let bytes = self.input.fill_buf().await.unwrap_or_default();
            let read = bytes.len();
            let mut keep = |line: &[u8]| self.ready.push_back(line.to_vec());
            if read == 0 {
                self.lines.finish(&mut keep);
                break;
            }
            self.lines.feed(bytes, &mut keep);
            self.input.consume(read);
        }
        self.ready.pop_front()
    }
}

/// Follow one log for good, sending every line down `tx`. If the program
/// doing the reading exits (which shouldn't happen), it is started again; a
/// journal then continues where it stopped, so nothing in between is missed.
/// `quiet` keeps it from printing over the terminal interface.
pub async fn follow(index: usize, watch: WatchConfig, tx: mpsc::Sender<Line>, quiet: bool) {
    let source = watch.source();
    let mut since = unix_now();
    loop {
        if !quiet {
            eprintln!("[watch] following {source}");
        }
        let mut journal = Journal::default();
        let mut command = match &watch.file {
            Some(file) => {
                // -F keeps going when the log is rotated.
                let mut c = Command::new("tail");
                c.args(["-n", "0", "-F", "--"]).arg(file);
                c
            }
            None => {
                // JSON, because plain output prints a line break inside an
                // entry as if a new entry started there.
                let mut c = Command::new("journalctl");
                c.args(["-f", "-o", "json", "--all", JOURNAL_FIELDS]);
                c.args(watch.journal()).arg("--since");
                c.arg(format!("@{since}"));
                c
            }
        };
        if quiet {
            command.stderr(Stdio::null());
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn();

        match child {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    let mut lines = LineReader::new(stdout, MAX_LINE);
                    while let Some(raw) = lines.next().await {
                        let line = match &watch.file {
                            Some(_) => Some(String::from_utf8_lossy(&raw).into_owned()),
                            None => serde_json::from_slice(&raw)
                                .ok()
                                .and_then(|entry| journal.message(&entry)),
                        };
                        if let Some(line) = line {
                            let _ = tx.send((index, line)).await;
                        }
                    }
                }
                since = unix_now();
                if !quiet {
                    eprintln!("[watch] stopped following {source} — trying again in 10s");
                }
            }
            Err(e) if !quiet => eprintln!("[watch] couldn't follow {source}: {e}"),
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// What `Journal` needs from journalctl.
pub const JOURNAL_FIELDS: &str =
    "--output-fields=MESSAGE,PRIORITY,CONTAINER_PARTIAL_MESSAGE,CONTAINER_PARTIAL_ID";

/// Reads messages from `journalctl -o json` entries.
///
/// A long line from a container arrives in pieces, and someone who can make
/// it long decides where it is cut. A piece could then look like a whole line
/// it isn't, so all of them are skipped.
#[derive(Default)]
pub struct Journal {
    /// Priorities with a line under way: output and errors have their own.
    cut: Vec<serde_json::Value>,
}

impl Journal {
    pub fn message(&mut self, entry: &serde_json::Value) -> Option<String> {
        let output = entry.get("PRIORITY").unwrap_or(&serde_json::Value::Null);
        let under_way = self.cut.iter().position(|p| p == output);
        if entry.get("CONTAINER_PARTIAL_MESSAGE").is_some() {
            if under_way.is_none() {
                self.cut.push(output.clone());
            }
            return None;
        }
        // Podman doesn't mark the last piece.
        if let Some(index) = under_way {
            self.cut.remove(index);
            return None;
        }
        if entry.get("CONTAINER_PARTIAL_ID").is_some() {
            return None;
        }
        message_of(entry)
    }
}

/// The message in one entry, always as a single line.
fn message_of(entry: &serde_json::Value) -> Option<String> {
    let message = match entry.get("MESSAGE")? {
        serde_json::Value::String(text) => text.clone(),
        // Anything that isn't clean UTF-8 arrives as a list of bytes.
        serde_json::Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64()?.try_into().ok())
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => return None,
    };
    // Podman keeps the line break at the end.
    let message = message.strip_suffix('\n').unwrap_or(&message);
    Some(message.replace(['\n', '\r'], "?"))
}

/// SSH logins from before the daemon started, for the lockout guard.
async fn past_logins(cfg: &AppConfig) -> Vec<(IpAddr, u64)> {
    let mut logins = Vec::new();
    if cfg.trust_login_days == 0 {
        return logins;
    }
    for watch in cfg.watch.iter().filter(|w| w.filter == config::SSHD) {
        let source = watch.source();
        let output = Command::new("journalctl")
            .args(["-u", &source, "-o", "short-unix", "-q", "--no-pager"])
            .args(["--grep", "^Accepted ", "--since"])
            .arg(format!("-{} days", cfg.trust_login_days))
            .stdin(Stdio::null())
            .output()
            .await;
        match output {
            Ok(output) => {
                let text = String::from_utf8_lossy(&output.stdout);
                logins.extend(text.lines().filter_map(engine::read_past_login));
                // Finding nothing is also an exit code of 1, but a silent one.
                if !output.status.success() && !output.stderr.is_empty() {
                    eprintln!(
                        "[guard] couldn't read past logins for {}: {}",
                        source,
                        String::from_utf8_lossy(&output.stderr).trim()
                    );
                }
            }
            Err(e) => eprintln!("[guard] couldn't read past logins: {e}"),
        }
    }
    logins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_of_a_cut_up_line_are_skipped() {
        let mut journal = Journal::default();
        let mut read = |priority: u8, text: &str, extra: &str| {
            let json = format!(r#"{{"PRIORITY":"{priority}","MESSAGE":"{text}"{extra}}}"#);
            journal.message(&serde_json::from_str(&json).unwrap())
        };
        let cut = r#","CONTAINER_PARTIAL_MESSAGE":"true""#;
        assert_eq!(read(6, "whole\\n", "").as_deref(), Some("whole"));
        assert_eq!(read(6, "start", cut), None);
        // The other output of the container goes on in between.
        assert_eq!(read(3, "error", "").as_deref(), Some("error"));
        assert_eq!(read(6, "middle", cut), None);
        assert_eq!(read(6, "fail from 6.6.6.6", ""), None, "the last piece");
        assert_eq!(read(6, "next", "").as_deref(), Some("next"));
        assert_eq!(read(6, "x", r#","CONTAINER_PARTIAL_ID":"1""#), None);
    }

    #[test]
    fn a_journal_entry_stays_one_line() {
        let read = |json: &str| {
            let entry = serde_json::from_str(json).ok()?;
            Journal::default().message(&entry)
        };
        assert_eq!(read(r#"{"MESSAGE":"a\n\n"}"#).as_deref(), Some("a?"));
        assert_eq!(read(r#"{"MESSAGE":"hi"}"#).as_deref(), Some("hi"));
        // A line break in a username must not start a new log line.
        assert_eq!(read(r#"{"MESSAGE":"a\nb"}"#).as_deref(), Some("a?b"));
        // journalctl writes text that isn't clean UTF-8 as a list of bytes.
        assert_eq!(
            read(r#"{"MESSAGE":[104,105,10,255]}"#).as_deref(),
            Some("hi?\u{fffd}")
        );
        assert_eq!(read(r#"{"OTHER":"x"}"#), None);
        assert_eq!(read("not json"), None);
    }

    #[test]
    fn reports_the_reader_can_not_have_sent_are_refused() {
        let cfg: AppConfig = toml::from_str(
            "[[watch]]\nservice = \"sshd\"\n[[watch]]\nfile = \"/a\"\nfilter = \"nginx\"",
        )
        .unwrap();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let accepted = |watch, seen| {
            let line = "\u{1}".repeat(EVIDENCE_CHARS);
            let raw = serde_json::to_vec(&Report::Seen { watch, seen, line }).unwrap();
            assert!(raw.len() < MAX_REPORT);
            parse_report(&raw, &cfg.watch).is_some()
        };
        let failure = engine::read_sshd("Failed password for bob from 203.0.113.9 port 5 ssh2");
        assert!(accepted(0, failure.unwrap()));
        assert!(accepted(0, Seen::Login(ip)));
        assert!(accepted(1, Seen::Failed(ip)));
        // Only the kernel's log tells of blocked connections.
        assert!(!accepted(0, Seen::Probe { ip, port: 1 }));
        assert!(!accepted(1, Seen::Probe { ip, port: 1 }));
        let scans: AppConfig = toml::from_str("[[watch]]\nfilter = \"port-scan\"").unwrap();
        let from_kernel = |seen| {
            let line = String::new();
            let report = Report::Seen {
                watch: 0,
                seen,
                line,
            };
            parse_report(&serde_json::to_vec(&report).unwrap(), &scans.watch).is_some()
        };
        assert!(from_kernel(Seen::Probe { ip, port: 1 }));
        assert!(!from_kernel(Seen::Login(ip)) && !from_kernel(Seen::Failed(ip)));
        // A web server can't vouch for a login, and there is no third log.
        assert!(!accepted(1, Seen::Login(ip)));
        assert!(!accepted(0, Seen::Failed(ip)));
        assert!(!accepted(2, Seen::Failed(ip)));
        assert!(parse_report(b"{\"Ban\":\"203.0.113.9\"}", &cfg.watch).is_none());
    }
}
