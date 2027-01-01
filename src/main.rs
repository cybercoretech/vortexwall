mod bans;
mod blocklist;
mod config;
mod detector;
mod engine;
mod filter;
mod history;
mod net;
mod nft;
mod state;
mod tui;

use clap::Parser;
use engine::{Action, Engine, Seen};
use filter::Filter;
use net::Net;
use state::State;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(
    name = "vortexwall",
    version,
    about = "Watches auth logs and actively blackholes offending IPs via nftables"
)]
struct Args {
    /// Path to config.toml. Defaults to /etc/vortexwall/config.toml, then
    /// $XDG_CONFIG_HOME/vortexwall/config.toml (usually ~/.config).
    #[arg(short, long)]
    config: Option<std::path::PathBuf>,

    /// Detect and log what *would* be banned without ever touching nftables.
    /// Always start here on a new box or after changing thresholds.
    #[arg(long)]
    dry_run: bool,

    // --- systemd service control ---
    #[arg(long)]
    admin: bool,
    #[arg(long, requires = "admin")]
    start: bool,
    #[arg(long, requires = "admin")]
    stop: bool,
    #[arg(long, requires = "admin")]
    restart: bool,
    #[arg(long, requires = "admin")]
    status: bool,

    // --- nftables management, independent of the systemd service ---
    /// Open the terminal interface: who is close to a ban, every ban and why,
    /// other settings tried on your past logs. Without root you can look at
    /// the logs only.
    #[arg(long)]
    tui: bool,
    /// List currently banned IPs and exit.
    #[arg(long)]
    bans: bool,
    /// Show why an address was banned: the log lines behind it (needs root).
    #[arg(long, value_name = "IP")]
    why: Option<IpAddr>,
    /// Remove one IP's ban immediately and exit.
    #[arg(long, value_name = "IP")]
    unban: Option<String>,
    /// Let everyone in for this many minutes, banned or not. The bans still
    /// running come back by themselves. A reboot ends a pause too.
    #[arg(long, value_name = "MINUTES", value_parser = clap::value_parser!(u64).range(1..=1440))]
    pause: Option<u64>,
    /// End a pause now.
    #[arg(long)]
    resume: bool,
    /// Remove the entire vortexwall nftables table — every rule, every
    /// ban, gone — and exit. Stop the service first, or it rebuilds the table.
    #[arg(long)]
    teardown: bool,

    /// Check the config and every filter it uses, and exit.
    #[arg(long)]
    check: bool,

    /// Download the shared blocklists chosen in the config and exit. Run by
    /// vortexwall-blocklists.timer once a day.
    #[arg(long)]
    update_blocklists: bool,

    /// Create the nftables table/set/chain (idempotent) and exit, without
    /// starting the log-watching loop. For testing the firewall mechanism
    /// in isolation.
    #[arg(long)]
    setup: bool,

    /// Ban one IP immediately and exit, bypassing log detection entirely.
    /// For testing the ban mechanism against a safe, non-real address —
    /// refuses anything in detector::is_never_bannable (loopback/private).
    #[arg(long, value_name = "IP")]
    test_ban: Option<String>,
}

/// Exactly one of `start`/`stop`/`restart`/`status` must be set. Split out
/// from `run_admin` so this selection logic is testable without touching
/// `Command`/process spawning.
fn resolve_admin_action(
    start: bool,
    stop: bool,
    restart: bool,
    status: bool,
) -> Result<&'static str, &'static str> {
    match (start, stop, restart, status) {
        (true, false, false, false) => Ok("start"),
        (false, true, false, false) => Ok("stop"),
        (false, false, true, false) => Ok("restart"),
        (false, false, false, true) => Ok("status"),
        (false, false, false, false) => {
            Err("--admin needs exactly one of --start, --stop, --restart, --status")
        }
        _ => Err("--admin takes exactly one of --start, --stop, --restart, --status, not several at once"),
    }
}

/// Dry-run and enforcement are separate units (see `vortexwall-toggle`), so
/// `--admin` has to act on whichever one is in use: the running one, or with
/// both stopped, the one that would come up at boot.
fn pick_unit(dry_run_active: bool, enforce_active: bool, enforce_enabled: bool) -> &'static str {
    if enforce_active || (enforce_enabled && !dry_run_active) {
        "vortexwall-enforce"
    } else {
        "vortexwall"
    }
}

fn unit_is(state: &str, unit: &str) -> bool {
    std::process::Command::new("systemctl")
        .args([state, "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

fn current_unit() -> &'static str {
    pick_unit(
        unit_is("is-active", "vortexwall"),
        unit_is("is-active", "vortexwall-enforce"),
        unit_is("is-enabled", "vortexwall-enforce"),
    )
}

fn run_admin(args: &Args) -> std::io::Result<i32> {
    let action = match resolve_admin_action(args.start, args.stop, args.restart, args.status) {
        Ok(action) => action,
        Err(msg) => {
            eprintln!("{msg}");
            return Ok(1);
        }
    };

    let mut cmd = if action == "status" {
        let mut c = std::process::Command::new("systemctl");
        c.arg("status");
        c
    } else {
        let mut c = std::process::Command::new("sudo");
        c.args(["systemctl", action]);
        c
    };
    let unit = current_unit();
    cmd.arg(unit);

    use std::io::Write;
    let prefix = if action == "status" { "" } else { "sudo " };
    println!("[admin] running: {}systemctl {} {}", prefix, action, unit);
    std::io::stdout().flush()?;
    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A line from one of the watched logs, and which one.
type Line = (usize, String);

/// Follow one log for good, sending every line down `tx`. If the program
/// doing the reading exits (which shouldn't happen), it is started again; a
/// journal then continues where it stopped, so nothing in between is missed.
/// `quiet` keeps it from printing over the terminal interface.
async fn follow(index: usize, watch: config::WatchConfig, tx: mpsc::Sender<Line>, quiet: bool) {
    let source = watch.source();
    let mut since = unix_now();
    loop {
        if !quiet {
            println!("[watch] following {source}");
        }
        let mut command = match (&watch.service, &watch.file) {
            (None, Some(file)) => {
                // -F keeps going when the log is rotated.
                let mut c = TokioCommand::new("tail");
                c.args(["-n", "0", "-F", "--"]).arg(file);
                c
            }
            _ => {
                // JSON, because plain output prints a line break inside an
                // entry as if a new entry started there.
                let mut c = TokioCommand::new("journalctl");
                c.args(["-f", "-u", &source, "-o", "json", "--all"]);
                c.arg("--output-fields=MESSAGE").arg("--since");
                c.arg(format!("@{since}"));
                c
            }
        };
        if quiet {
            command.stderr(std::process::Stdio::null());
        }
        let child = command
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn();

        match child {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    // Not `lines()`: that gives up at the first invalid UTF-8.
                    let mut lines = BufReader::new(stdout).split(b'\n');
                    while let Ok(Some(raw)) = lines.next_segment().await {
                        let line = if watch.service.is_some() {
                            journal_message(&raw)
                        } else {
                            Some(String::from_utf8_lossy(&raw).into_owned())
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

/// The message in one `journalctl -o json` entry, always as a single line.
fn journal_message(entry: &[u8]) -> Option<String> {
    message_of(&serde_json::from_slice(entry).ok()?)
}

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
    Some(message.replace(['\n', '\r'], "?"))
}

/// Teach the lockout guard about logins from before the daemon started.
async fn learn_past_logins(engine: &mut Engine, cfg: &config::AppConfig) {
    if cfg.trust_login_days == 0 {
        return;
    }
    for watch in cfg.watch.iter().filter(|w| w.filter == config::SSHD) {
        let source = watch.source();
        let output = TokioCommand::new("journalctl")
            .args(["-u", &source, "-o", "short-unix", "-q", "--no-pager"])
            .args(["--grep", "^Accepted ", "--since"])
            .arg(format!("-{} days", cfg.trust_login_days))
            .output()
            .await;
        match output {
            Ok(output) => {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    engine.learn_login(line);
                }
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
    println!(
        "[guard] {} address(es) logged in within {} days and won't be banned automatically",
        engine.state().logins.len(),
        cfg.trust_login_days
    );
}

/// How often to drop stale tracking state and check the table is still there.
const UPKEEP_INTERVAL: Duration = Duration::from_secs(60);

/// The addresses blocklists block, and the ones they may not.
#[derive(Default, PartialEq)]
struct Lists {
    blocked: Vec<Net>,
    allowed: Vec<Net>,
}

/// What this daemon has put in the firewall.
#[derive(Default)]
struct Firewall {
    bans: bans::ActiveBans,
    lists: Lists,
    /// When a pause ends, so a rebuilt table keeps it.
    paused_until: u64,
}

/// Bring the blocklists in the firewall up to date: after a new download, a
/// new login, or a rebuilt table.
fn refresh_lists(
    firewall: &mut Firewall,
    cfg: &config::AppConfig,
    engine: &Engine,
) -> io::Result<()> {
    if cfg.blocklists.is_empty() {
        return Ok(());
    }
    let wanted = Lists {
        blocked: blocklist::read(
            &cfg.blocklists,
            &blocklist::default_dir(),
            SystemTime::now(),
        ),
        allowed: engine.never_blocked(unix_now()),
    };
    if wanted == firewall.lists {
        return Ok(());
    }
    nft::set_blocklists(&wanted.blocked, &wanted.allowed)?;
    if wanted.blocked != firewall.lists.blocked {
        println!(
            "[blocklists] blocking {} listed addresses and ranges",
            wanted.blocked.len()
        );
    }
    firewall.lists = wanted;
    Ok(())
}

/// Rebuild the table, with every unexpired ban, if something removed it.
fn check_table(firewall: &mut Firewall) -> io::Result<()> {
    if nft::is_ready()? {
        firewall.bans.keep_only(&nft::list_banned()?);
        firewall.paused_until = nft::paused()?.map_or(0, |left| unix_now() + left);
        return Ok(());
    }
    let restore = firewall.bans.remaining(unix_now());
    eprintln!(
        "[nftables] table was removed by something else — rebuilding it with {} ban(s)",
        restore.len()
    );
    nft::setup()?;
    if let Some(left @ 1..) = firewall.paused_until.checked_sub(unix_now()) {
        nft::pause(left)?;
    }
    let lists = &firewall.lists;
    nft::set_blocklists(&lists.blocked, &lists.allowed)?;
    for (net, left) in restore {
        nft::ban(net, left)?;
    }
    Ok(())
}

/// Ban a block and remember it. If nftables refuses, the table may just have
/// been wiped, so check it and try once more before giving up.
fn ban(net: Net, secs: u64, firewall: &mut Firewall) -> io::Result<()> {
    if nft::ban(net, secs).is_err() {
        check_table(firewall)?;
        nft::ban(net, secs)?;
    }
    firewall.bans.add(net, unix_now() + secs);
    Ok(())
}

/// Load the saved history. Losing it only makes bans shorter, so a problem
/// is reported and worked around rather than leaving the box unprotected.
fn load_state(path: &Path, dry_run: bool) -> State {
    State::load(path).unwrap_or_else(|e| {
        eprintln!("[state] {e} — starting with an empty history");
        let aside = path.with_extension("damaged");
        if !dry_run && std::fs::rename(path, &aside).is_ok() {
            eprintln!("[state] kept the old file as {}", aside.display());
        }
        State::default()
    })
}

fn invalid(e: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// `enforce`: these settings decide on real bans, so only root may have
/// written them.
fn load_config(args: &Args, enforce: bool) -> io::Result<(config::AppConfig, Vec<Reader>)> {
    let path = args.config.clone().or_else(config::default_config_path);
    let cfg = match &path {
        Some(path) => {
            if enforce {
                config::check_trusted(path).map_err(invalid)?;
            }
            println!("[Configuration] using {}", path.display());
            config::load(path).map_err(invalid)?
        }
        None => {
            println!("[Configuration] no config file found — running with built-in defaults");
            toml::from_str("").map_err(|e| invalid(e.to_string()))?
        }
    };
    config::validate(&cfg).map_err(|e| invalid(format!("Config error: {e}")))?;

    let filters_dir = path
        .as_deref()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("/etc/vortexwall"), Path::to_path_buf)
        .join("filters.d");
    let readers = cfg
        .watch
        .iter()
        .map(|watch| match watch.filter.as_str() {
            config::SSHD => Ok(Reader::Sshd),
            name => filter::find(name, &filters_dir, enforce).map(Reader::Filter),
        })
        .collect::<Result<_, String>>()
        .map_err(invalid)?;
    Ok((cfg, readers))
}

/// How to understand one watched log.
#[derive(Clone)]
enum Reader {
    Sshd,
    Filter(Filter),
}

impl Reader {
    fn read(&self, line: &str) -> Option<Seen> {
        match self {
            Reader::Sshd => engine::read_sshd(line),
            Reader::Filter(filter) => filter.parse(line).map(Seen::Failed),
        }
    }
}

fn check(args: &Args) -> io::Result<()> {
    let (cfg, readers) = load_config(args, false)?;
    for (watch, reader) in cfg.watch.iter().zip(&readers) {
        let what = match reader {
            Reader::Sshd => "sshd: failed SSH logins",
            Reader::Filter(filter) => &filter.description,
        };
        println!("[check] {}: {what}", watch.source());
    }
    for name in &cfg.blocklists {
        let one = std::slice::from_ref(name);
        let count = blocklist::read(one, &blocklist::default_dir(), SystemTime::now()).len();
        println!("[check] blocklist {name}: {count} entries downloaded");
    }
    println!("[check] all good");
    Ok(())
}

fn update_blocklists(args: &Args) -> io::Result<()> {
    let (cfg, _) = load_config(args, false)?;
    if cfg.blocklists.is_empty() {
        println!("[blocklists] none chosen in the config, nothing to download");
        return Ok(());
    }
    match blocklist::update(&cfg.blocklists, &blocklist::default_dir()) {
        0 => Ok(()),
        failed => Err(io::Error::other(format!("{failed} download(s) failed"))),
    }
}

async fn run_daemon(args: Args) -> io::Result<()> {
    let (cfg, readers) = load_config(&args, !args.dry_run)?;
    println!(
        "[Configuration] threshold={} window={}s ban={}s growth={:?} allowlist={} dry_run={} watching={:?}",
        cfg.threshold,
        cfg.window_secs,
        cfg.ban_secs,
        cfg.ban_growth,
        cfg.allowlist.len(),
        args.dry_run,
        cfg.watch.iter().map(|w| w.source()).collect::<Vec<_>>()
    );

    if args.dry_run {
        println!("[nftables] dry-run — skipping table setup, nothing will be touched");
    } else {
        nft::setup()?;
        println!("[nftables] table ready (inet vortexwall)");
    }

    let state_path = state::default_path();
    let mut engine = Engine::new(cfg.clone(), load_state(&state_path, args.dry_run));

    // Start tailing before reading the past, so no login falls in between.
    let (tx, mut rx) = mpsc::channel::<Line>(256);
    for (index, watch) in cfg.watch.iter().enumerate() {
        tokio::spawn(follow(index, watch.clone(), tx.clone(), false));
    }
    drop(tx); // the loop below exits if all watchers die AND drop their senders
    learn_past_logins(&mut engine, &cfg).await;

    let mut firewall = Firewall::default();
    if args.dry_run && !cfg.blocklists.is_empty() {
        println!("[DRY-RUN] blocklists are chosen but not applied");
    }
    let mut upkeep = tokio::time::interval(UPKEEP_INTERVAL);
    let mut saved = engine.state().clone();
    let mut save = |state: &State| {
        if args.dry_run || *state == saved {
            return;
        }
        match state.save(&state_path) {
            Ok(()) => saved = state.clone(),
            Err(e) => eprintln!("[state] couldn't save {}: {e}", state_path.display()),
        }
    };

    loop {
        let (index, line) = tokio::select! {
            line = rx.recv() => match line {
                Some(line) => line,
                None => break,
            },
            _ = upkeep.tick() => {
                engine.prune(unix_now());
                if !args.dry_run {
                    let checked = check_table(&mut firewall)
                        .and_then(|()| refresh_lists(&mut firewall, &cfg, &engine));
                    if let Err(e) = checked {
                        eprintln!("[ERROR] nftables check failed: {e}");
                    }
                }
                save(engine.state());
                continue;
            }
        };

        let now = unix_now();
        let action = readers[index]
            .read(&line)
            .and_then(|seen| engine.take(&seen, &line, now));
        match action {
            None => {}
            Some(Action::Protected(ip)) => println!(
                "[protected] {ip} had an auth failure but is loopback/private — never a ban candidate"
            ),
            Some(Action::Spared(net)) => println!(
                "[spared] {net} reached the threshold but logged in successfully within {} days",
                cfg.trust_login_days
            ),
            Some(Action::Throttled(net)) => eprintln!(
                "[limit] {net} not banned: already {} bans this minute (max_bans_per_minute)",
                cfg.max_bans_per_minute
            ),
            Some(Action::Ban(mut decision)) => {
                decision.source = cfg.watch[index].source();
                let length = state::duration(decision.secs);
                if args.dry_run {
                    println!(
                        "[DRY-RUN] would ban {} for {length} (threshold {} reached)",
                        decision.net, cfg.threshold
                    );
                    engine.confirm(&decision, now);
                    continue;
                }
                match ban(decision.net, decision.secs, &mut firewall) {
                    Ok(()) => {
                        // Saved first, so --why already knows a ban you see here.
                        engine.confirm(&decision, now);
                        save(engine.state());
                        println!(
                            "[BANNED] {} for {length} (threshold {} reached)",
                            decision.net, cfg.threshold
                        );
                    }
                    Err(e) => eprintln!("[ERROR] failed to ban {}: {e}", decision.net),
                }
            }
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();

    if args.admin {
        return match run_admin(&args) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("[admin] error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.check || args.update_blocklists {
        let done = if args.check {
            check(&args)
        } else {
            update_blocklists(&args)
        };
        return match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("[error] {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.tui {
        return match tui::run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("[tui] {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.teardown {
        return match nft::teardown() {
            Ok(()) => {
                println!("[teardown] inet vortexwall table removed — every rule and ban is gone");
                if unit_is("is-active", "vortexwall-enforce") {
                    println!("[teardown] vortexwall-enforce is still running and will rebuild the table within a minute — stop that service first");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[teardown] failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.pause.is_some() || args.resume {
        let done = match args.pause {
            Some(minutes) => nft::pause(minutes * 60),
            None => nft::resume(),
        };
        return match (done, args.pause) {
            (Ok(()), Some(minutes)) => {
                println!("[pause] everyone can connect for {minutes} minute(s) — end it sooner with --resume");
                ExitCode::SUCCESS
            }
            (Ok(()), None) => {
                println!("[pause] over — bans and blocklists apply again");
                ExitCode::SUCCESS
            }
            (Err(e), _) => {
                eprintln!("[pause] failed (needs root, and a VortexWall 0.4 or later that is enforcing): {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.setup {
        return match nft::setup() {
            Ok(()) => {
                println!("[setup] inet vortexwall table ready");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[setup] failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(ip_str) = &args.test_ban {
        let ip: IpAddr = match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => {
                eprintln!("[test-ban] not a valid IP address: {ip_str}");
                return ExitCode::FAILURE;
            }
        };
        if detector::is_never_bannable(&ip) {
            eprintln!("[test-ban] refusing — {ip} is loopback or a private range, never bannable");
            return ExitCode::FAILURE;
        }
        return match nft::ban(Net::host(ip), 60) {
            Ok(()) => {
                println!("[test-ban] {ip} banned for 60s — check with --bans");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[test-ban] failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(ip) = &args.why {
        return match State::load(&state::default_path()) {
            Ok(state) => {
                match state.explain(ip, unix_now()) {
                    Some(text) => print!("{text}"),
                    None => println!("{ip} has no ban on record."),
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[why] {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.bans {
        return match nft::list_banned() {
            Ok(ips) if ips.is_empty() => {
                println!("No IPs currently banned.");
                ExitCode::SUCCESS
            }
            Ok(ips) => {
                for ip in ips {
                    println!("{ip}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[bans] failed to list: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(ip_str) = &args.unban {
        let ip: IpAddr = match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => {
                eprintln!("[unban] not a valid IP address: {ip_str}");
                return ExitCode::FAILURE;
            }
        };
        return match nft::unban(ip) {
            Ok(lifted) if lifted.is_empty() => {
                println!("[unban] {ip} is not banned");
                ExitCode::SUCCESS
            }
            Ok(lifted) => {
                for net in lifted {
                    println!("[unban] {net} removed");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[unban] failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    match run_daemon(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[Critical Failure] {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_admin_action_maps_each_single_flag() {
        assert_eq!(resolve_admin_action(true, false, false, false), Ok("start"));
        assert_eq!(resolve_admin_action(false, true, false, false), Ok("stop"));
        assert_eq!(
            resolve_admin_action(false, false, true, false),
            Ok("restart")
        );
        assert_eq!(
            resolve_admin_action(false, false, false, true),
            Ok("status")
        );
    }

    #[test]
    fn resolve_admin_action_rejects_no_flags_and_multiple_flags() {
        assert!(resolve_admin_action(false, false, false, false).is_err());
        assert!(resolve_admin_action(true, true, false, false).is_err());
    }

    #[test]
    fn admin_acts_on_the_unit_that_is_really_in_use() {
        // (dry-run active, enforce active, enforce enabled)
        assert_eq!(pick_unit(false, true, true), "vortexwall-enforce");
        assert_eq!(pick_unit(true, false, false), "vortexwall");
        // Both stopped: come back in the mode last chosen with the toggle.
        assert_eq!(pick_unit(false, false, true), "vortexwall-enforce");
        assert_eq!(pick_unit(false, false, false), "vortexwall");
        // Dry-run started by hand while enforcement is only enabled for boot.
        assert_eq!(pick_unit(true, false, true), "vortexwall");
    }

    #[test]
    fn a_journal_entry_stays_one_line() {
        let read = |json: &str| journal_message(json.as_bytes());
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
}
