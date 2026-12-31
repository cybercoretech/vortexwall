mod bans;
mod config;
mod detector;
mod engine;
mod net;
mod nft;
mod state;

use clap::Parser;
use engine::{Action, Engine};
use net::Net;
use state::State;
use std::io;
use std::net::IpAddr;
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
    /// List currently banned IPs and exit.
    #[arg(long)]
    bans: bool,
    /// Show why an address was banned: the log lines behind it (needs root).
    #[arg(long, value_name = "IP")]
    why: Option<IpAddr>,
    /// Remove one IP's ban immediately and exit.
    #[arg(long, value_name = "IP")]
    unban: Option<String>,
    /// Remove the entire vortexwall nftables table — every rule, every
    /// ban, gone — and exit. Stop the service first, or it rebuilds the table.
    #[arg(long)]
    teardown: bool,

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

/// Tails one systemd unit's journal, sending every line down `tx`. If
/// journalctl exits (which shouldn't happen under `-f`), it is restarted from
/// where it stopped, so nothing logged in between is missed.
async fn watch_service(service: String, tx: mpsc::Sender<String>) {
    let mut since = unix_now();
    loop {
        println!("[watch] tailing journal for {service}");
        let child = TokioCommand::new("journalctl")
            .args(["-f", "-u", &service, "-o", "cat", "--since"])
            .arg(format!("@{since}"))
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn();

        match child {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    // Not `lines()`: that gives up at the first invalid UTF-8.
                    let mut lines = BufReader::new(stdout).split(b'\n');
                    while let Ok(Some(line)) = lines.next_segment().await {
                        let _ = tx.send(String::from_utf8_lossy(&line).into_owned()).await;
                    }
                }
                since = unix_now();
                eprintln!("[watch] journalctl for {service} exited — restarting in 10s");
            }
            Err(e) => eprintln!("[watch] failed to spawn journalctl for {service}: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Teach the lockout guard about logins from before the daemon started.
async fn learn_past_logins(engine: &mut Engine, cfg: &config::AppConfig) {
    if cfg.trust_login_days == 0 {
        return;
    }
    for watch in &cfg.watch {
        let output = TokioCommand::new("journalctl")
            .args(["-u", &watch.service, "-o", "short-unix", "-q", "--no-pager"])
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
                        watch.service,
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

/// Rebuild the table, with every unexpired ban, if something removed it.
fn check_table(bans: &mut bans::ActiveBans) -> io::Result<()> {
    if nft::is_ready()? {
        bans.keep_only(&nft::list_banned()?);
        return Ok(());
    }
    let restore = bans.remaining(unix_now());
    eprintln!(
        "[nftables] table was removed by something else — rebuilding it with {} ban(s)",
        restore.len()
    );
    nft::setup()?;
    for (net, left) in restore {
        nft::ban(net, left)?;
    }
    Ok(())
}

/// Ban a block and remember it. If nftables refuses, the table may just have
/// been wiped, so check it and try once more before giving up.
fn ban(net: Net, secs: u64, bans: &mut bans::ActiveBans) -> io::Result<()> {
    if nft::ban(net, secs).is_err() {
        check_table(bans)?;
        nft::ban(net, secs)?;
    }
    bans.add(net, unix_now() + secs);
    Ok(())
}

/// Load the saved history. Losing it only makes bans shorter, so a problem
/// is reported and worked around rather than leaving the box unprotected.
fn load_state(path: &std::path::Path, dry_run: bool) -> State {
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

fn load_config(args: &Args) -> io::Result<config::AppConfig> {
    let path = args.config.clone().or_else(config::default_config_path);
    let cfg = match &path {
        Some(path) => {
            if !args.dry_run {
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
    Ok(cfg)
}

async fn run_daemon(args: Args) -> io::Result<()> {
    let cfg = load_config(&args)?;
    println!(
        "[Configuration] threshold={} window={}s ban={}s growth={:?} allowlist={} dry_run={} watching={:?}",
        cfg.threshold,
        cfg.window_secs,
        cfg.ban_secs,
        cfg.ban_growth,
        cfg.allowlist.len(),
        args.dry_run,
        cfg.watch.iter().map(|w| &w.service).collect::<Vec<_>>()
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
    let (tx, mut rx) = mpsc::channel::<String>(256);
    for w in &cfg.watch {
        tokio::spawn(watch_service(w.service.clone(), tx.clone()));
    }
    drop(tx); // the loop below exits if all watchers die AND drop their senders
    learn_past_logins(&mut engine, &cfg).await;

    let mut bans = bans::ActiveBans::default();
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
        let line = tokio::select! {
            line = rx.recv() => match line {
                Some(line) => line,
                None => break,
            },
            _ = upkeep.tick() => {
                engine.prune(unix_now());
                if !args.dry_run {
                    if let Err(e) = check_table(&mut bans) {
                        eprintln!("[ERROR] nftables check failed: {e}");
                    }
                }
                save(engine.state());
                continue;
            }
        };

        let now = unix_now();
        match engine.handle(&line, now) {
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
            Some(Action::Ban(decision)) => {
                let length = state::duration(decision.secs);
                if args.dry_run {
                    println!(
                        "[DRY-RUN] would ban {} for {length} (threshold {} reached)",
                        decision.net, cfg.threshold
                    );
                    engine.confirm(&decision, now);
                    continue;
                }
                match ban(decision.net, decision.secs, &mut bans) {
                    Ok(()) => {
                        println!(
                            "[BANNED] {} for {length} (threshold {} reached)",
                            decision.net, cfg.threshold
                        );
                        engine.confirm(&decision, now);
                        save(engine.state());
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
}
