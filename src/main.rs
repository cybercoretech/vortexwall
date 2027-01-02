mod blocked;
mod blocklist;
mod config;
mod detector;
mod engine;
mod filter;
mod firewall;
mod guide;
mod history;
mod import;
mod json;
mod lifts;
mod lines;
mod names;
mod net;
mod nft;
mod notify;
mod reader;
mod sandbox;
mod scan;
mod state;
mod tui;

use clap::Parser;
use engine::{Action, Engine};
use firewall::Firewall;
use json::Reasons;
use net::Net;
use reader::{Reader, Report};
use serde_json::{json, Value};
use state::State;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tui::system::{self, Check};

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
    /// Say whether everything is in order, and fail if it isn't. Without root
    /// some of it can't be checked.
    #[arg(long)]
    health: bool,
    /// Answer in JSON, for scripts: with --bans, --why, --check or --health.
    #[arg(long)]
    json: bool,
    /// Remove one IP's ban immediately and exit.
    #[arg(long, value_name = "IP")]
    unban: Option<String>,
    /// Block an address or range for good (needs root). It goes into
    /// blocked.txt, next to the config.
    #[arg(long, value_name = "IP or RANGE")]
    block: Option<Net>,
    /// Why, to remember it later.
    #[arg(long, requires = "block", default_value = "")]
    note: String,
    /// Block it even though it logged in here recently.
    #[arg(long, requires = "block")]
    force: bool,
    /// Take an address or range out of blocked.txt.
    #[arg(long, value_name = "IP or RANGE")]
    unblock: Option<Net>,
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

    /// The daemon runs itself a second time with this, to read the logs.
    #[arg(long, hide = true)]
    read_logs: bool,

    /// Check the config and every filter it uses, and exit.
    #[arg(long)]
    check: bool,

    /// Start here: looks at what this computer runs, asks a few questions, and
    /// writes the config. Nothing changes before the end. Needs root, unless
    /// --config names another file.
    #[arg(long)]
    guided_setup: bool,

    /// Print a config made from fail2ban's settings, and say what couldn't be
    /// carried over. Changes nothing. Reads /etc/fail2ban unless you give
    /// another directory.
    #[arg(long, value_name = "DIR", num_args = 0..=1, default_missing_value = "/etc/fail2ban")]
    import_fail2ban: Option<PathBuf>,

    /// Download the blocklists chosen in the config and exit. Run by
    /// vortexwall-blocklists.timer once a day.
    #[arg(long)]
    update_blocklists: bool,
    /// Look up the addresses of allowlist_names in the config and exit. Run by
    /// vortexwall-names.timer every five minutes.
    #[arg(long)]
    update_names: bool,

    /// Send a message about every new ban, until stopped. Run by
    /// vortexwall-notify.service.
    #[arg(long)]
    notify: bool,
    /// Send a test message to every place in /etc/vortexwall/notify.toml.
    #[arg(long)]
    test_notify: bool,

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

/// How often to drop stale tracking state and check the table is still there.
const UPKEEP_INTERVAL: Duration = Duration::from_secs(60);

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

fn note_lift(net: Option<Net>) {
    if let Err(e) = lifts::note(net) {
        eprintln!("[bans] {e}");
    }
}

fn invalid(e: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// `enforce`: these settings decide on real bans, so only root may have
/// written them.
fn load_config(args: &Args, enforce: bool) -> io::Result<(config::AppConfig, Vec<Reader>)> {
    let path = args.config.clone().or_else(config::default_config_path);
    let mut cfg = match &path {
        Some(path) => {
            if enforce {
                config::check_trusted(path).map_err(invalid)?;
            }
            eprintln!("[Configuration] using {}", path.display());
            config::load(path).map_err(invalid)?
        }
        None => {
            eprintln!("[Configuration] no config file found — running with built-in defaults");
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
        .iter_mut()
        .map(|watch| match watch.filter.as_str() {
            config::SSHD => Ok(Reader::Sshd),
            config::PORT_SCAN => Ok(Reader::PortScan),
            name => {
                let filter = filter::find(name, &filters_dir, enforce)?;
                filter.restrict(watch)?;
                Ok(Reader::Filter(filter))
            }
        })
        .collect::<Result<_, String>>()
        .map_err(invalid)?;
    Ok((cfg, readers))
}

/// The limits for one log, in words.
fn limits(cfg: &config::AppConfig, watch: usize) -> String {
    let limits = cfg.limits(watch);
    let own = match cfg.watch.get(watch) {
        Some(watch) if watch.alert_only => {
            let ports = if watch.is_port_scan() { " ports" } else { "" };
            return format!(
                "{}{ports} within {} is a message, never a ban",
                limits.threshold,
                state::duration(limits.window_secs)
            );
        }
        Some(watch) if watch.has_own_limits() => ", counted apart from the other logs",
        _ => "",
    };
    format!(
        "{} within {} is a ban of {}{own}",
        limits.threshold,
        state::duration(limits.window_secs),
        state::duration(limits.ban_secs)
    )
}

fn check(args: &Args) -> io::Result<()> {
    let (cfg, readers) = load_config(args, false)?;
    for (index, reader) in readers.iter().enumerate() {
        let what = match reader {
            Reader::Sshd => "sshd: failed SSH logins",
            Reader::PortScan => "blocked connections to many ports",
            Reader::Filter(filter) => &filter.description,
        };
        println!("[check] {}: {what}", cfg.label(index));
        println!("[check]   {}", limits(&cfg, index));
        if let (Reader::Filter(filter), Some(watch)) = (reader, cfg.watch.get(index)) {
            if let Some(warning) = guide::proxy_warning(&guide::failures(watch, filter)) {
                println!("[check]   WARNING: {warning}");
                println!("[check]   See {}", import::APPS);
            }
        }
    }
    for name in &cfg.blocklists {
        let (name, dir) = (name.as_str(), blocklist::default_dir());
        let label = blocklist::label(name);
        match blocklist::load(name, &dir, SystemTime::now(), false) {
            Ok(list) => {
                println!("[check] blocklist {label}: {} listed", list.nets.len());
                for line in list.skipped.iter().take(5) {
                    println!("[check]   not used: {line}");
                }
                if let Some(more @ 1..) = list.skipped.len().checked_sub(5) {
                    println!("[check]   and {more} more lines");
                }
            }
            Err(why) => println!("[check] blocklist {label}: {why}"),
        }
        if name.starts_with('/') {
            if let Err(why) = config::check_trusted(Path::new(name)) {
                println!("[check]   {why}");
            }
        }
    }
    for (name, found) in names::status(&cfg.allowlist_names, &blocklist::default_dir(), unix_now())
    {
        match found {
            Ok(found) => println!(
                "[check] never banned: {name}, now {}",
                names::list(&found.ips)
            ),
            Err(why) => println!("[check] never banned: {name}: {why}"),
        }
    }
    let by_hand = blocked::read(&blocked::path(args.config.as_deref())).map_err(invalid)?;
    if !by_hand.is_empty() {
        println!("[check] blocked by hand: {} listed", by_hand.len());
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

fn update_names(args: &Args) -> io::Result<()> {
    let (cfg, _) = load_config(args, false)?;
    if cfg.allowlist_names.is_empty() {
        println!("[names] none in the config, nothing to look up");
        return Ok(());
    }
    let (names, dir) = (&cfg.allowlist_names, blocklist::default_dir());
    match names::update(names, &dir, unix_now(), names::resolve)? {
        0 => Ok(()),
        failed => Err(io::Error::other(format!("{failed} name(s) have no answer"))),
    }
}

/// The config, with what its names stand for now in the allowlist. For a
/// single look: the daemon keeps them apart, because they change.
fn load_with_names(args: &Args) -> io::Result<(config::AppConfig, Vec<Reader>)> {
    let (mut cfg, readers) = load_config(args, false)?;
    let (dir, prefix) = (blocklist::default_dir(), cfg.ipv6_prefix);
    let (nets, _) = names::load(&cfg.allowlist_names, &dir, unix_now(), prefix);
    cfg.allowlist.extend(nets);
    Ok((cfg, readers))
}

/// Every reason an address is blocked, or was.
fn why(args: &Args, ip: IpAddr) -> Result<Reasons, String> {
    let ban = State::load(&state::default_path())?.find(&ip);
    let (cfg, _) = load_with_names(args).map_err(|e| e.to_string())?;
    let mut by_hand = blocked::read(&blocked::path(args.config.as_deref()))?;
    by_hand.retain(|entry| entry.net.contains(&ip));
    let dir = blocklist::default_dir();
    let on = |name: &String| {
        // --check reports a list that can't be used.
        let list = blocklist::load(name, &dir, SystemTime::now(), false).ok()?;
        let net = list.nets.into_iter().find(|net| net.contains(&ip))?;
        Some((blocklist::label(name), net))
    };
    Ok(Reasons {
        ip,
        ban,
        by_hand,
        lists: cfg.blocklists.iter().filter_map(on).collect(),
        allowlisted: cfg.allowlist.iter().any(|net| net.contains(&ip)),
    })
}

fn bans_json(args: &Args) -> Result<Value, String> {
    let text = |e: io::Error| e.to_string();
    Ok(json::bans(
        &nft::bans_with_time().map_err(text)?,
        &State::load(&state::default_path())?,
        &blocked::read(&blocked::path(args.config.as_deref()))?,
        nft::paused().map_err(text)?,
        unix_now(),
    ))
}

fn check_json(args: &Args) -> Result<Value, String> {
    let (cfg, _) = load_config(args, false).map_err(|e| e.to_string())?;
    let watches = cfg.watch.iter().enumerate().map(|(index, watch)| {
        let limits = cfg.limits(index);
        json!({
            "source": watch.source(),
            "filter": watch.filter,
            "threshold": limits.threshold,
            "window_secs": limits.window_secs,
            "ban_secs": limits.ban_secs,
            "alert_only": watch.alert_only,
        })
    });
    let lists = cfg.blocklists.iter().map(|name| {
        let list = blocklist::load(name, &blocklist::default_dir(), SystemTime::now(), false);
        let trusted = match name.starts_with('/') {
            true => config::check_trusted(Path::new(name)),
            false => Ok(()),
        };
        json!({
            "name": blocklist::label(name),
            "entries": list.as_ref().ok().map(|l| l.nets.len()),
            "not_used": list.as_ref().map(|l| l.skipped.as_slice()).unwrap_or_default(),
            "error": list.as_ref().err().or(trusted.as_ref().err()),
        })
    });
    let dir = blocklist::default_dir();
    let names = names::status(&cfg.allowlist_names, &dir, unix_now());
    let names = names.iter().map(|(name, found)| {
        json!({
            "name": name,
            "addresses": found.as_ref().ok().map(|f| &f.ips),
            "error": found.as_ref().err(),
        })
    });
    let by_hand = blocked::read(&blocked::path(args.config.as_deref()))?;
    Ok(json::answer(
        true,
        json!({
            "watch": watches.collect::<Value>(),
            "blocklists": lists.collect::<Value>(),
            "allowlist_names": names.collect::<Value>(),
            "blocked": by_hand.len(),
        }),
    ))
}

/// The Health screen for scripts: fails when something is wrong.
fn health(args: &Args) -> Result<(Value, String), String> {
    let (cfg, _) = load_config(args, false).map_err(|e| e.to_string())?;
    let path = args.config.clone().or_else(config::default_config_path);
    let by_hand = blocked::path(args.config.as_deref());
    let system = system::look(&cfg, path.as_deref(), &by_hand);
    let checks = system::checks(&cfg, &system);
    let line = |(check, name, text): &(Check, String, String)| {
        let mark = match check {
            Check::Ok => "ok",
            Check::Problem => "!!",
            Check::Unknown => "??",
        };
        format!("{mark}  {name}: {text}\n")
    };
    Ok((
        json::health(&system, &checks),
        checks.iter().map(line).collect(),
    ))
}

/// `--health`, and everything that can answer in JSON.
fn report(args: &Args) -> ExitCode {
    let answer = if args.health {
        health(args).map(|(answer, text)| {
            if !args.json {
                print!("{text}");
            }
            answer
        })
    } else if let Some(ip) = args.why {
        why(args, ip).map(|reasons| reasons.json(unix_now()))
    } else if args.bans {
        bans_json(args)
    } else if args.check {
        check_json(args)
    } else {
        Err("--json goes with --bans, --why, --check or --health".to_string())
    };
    let answer = answer.unwrap_or_else(|e| {
        if !args.json {
            eprintln!("[health] {e}");
        }
        json::error(&e)
    });
    if args.json {
        println!("{answer}");
    }
    match answer["ok"] == true {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}

fn block_or_unblock(args: &Args) -> Result<String, String> {
    let path = blocked::path(args.config.as_deref());
    if let Some(net) = args.unblock {
        return blocked::remove(&path, net);
    }
    let net = args.block.ok_or("nothing to block")?;
    let (cfg, _) = load_with_names(args).map_err(|e| e.to_string())?;
    blocked::add(&path, &cfg, net, &args.note, args.force)
}

async fn run_daemon(args: Args) -> io::Result<()> {
    let (cfg, _) = load_config(&args, !args.dry_run)?;
    println!(
        "[Configuration] threshold={} window={}s ban={}s growth={:?} allowlist={} dry_run={} watching={:?}",
        cfg.threshold,
        cfg.window_secs,
        cfg.ban_secs,
        cfg.ban_growth,
        cfg.allowlist.len(),
        args.dry_run,
        (0..cfg.watch.len())
            .map(|index| cfg.label(index))
            .collect::<Vec<_>>()
    );

    for (index, watch) in cfg.watch.iter().enumerate() {
        if watch.has_own_limits() {
            println!(
                "[Configuration] {}: {}",
                cfg.label(index),
                limits(&cfg, index)
            );
        }
    }

    let mut table_survived = false;
    if args.dry_run {
        println!("[nftables] dry-run — skipping table setup, nothing will be touched");
    } else {
        table_survived = nft::is_ready()?;
        nft::setup()?;
        println!("[nftables] table ready (inet vortexwall)");
    }

    let (state_dir, state_path) = (state::default_dir(), state::default_path());
    let loaded = load_state(&state_path, args.dry_run);
    let mut engine = Engine::new(cfg.clone(), loaded.clone());

    let by_hand = blocked::path(args.config.as_deref());
    let path = args.config.clone().or_else(config::default_config_path);
    let (_reader, mut reports) = reader::start(path.as_deref(), args.dry_run, &cfg)?;
    let stopped = || io::Error::other("the log reader stopped, so nothing would be noticed");
    loop {
        match reports.recv().await.ok_or_else(stopped)? {
            Report::PastLogin { ip, at } => engine.learn_login(ip, at.min(unix_now())),
            Report::Ready => break,
            Report::Seen { .. } => {}
        }
    }
    if cfg.trust_login_days > 0 {
        println!(
            "[guard] {} address(es) logged in within {} days and won't be banned automatically",
            engine.state().logins.len(),
            cfg.trust_login_days
        );
    }

    let mut firewall = Firewall::default();
    if !args.dry_run {
        engine.forgive(&lifts::take(&state_dir));
        if let Err(e) = firewall::start(&mut engine, table_survived) {
            eprintln!("[ERROR] couldn't put the earlier bans back: {e}");
        }
    }
    if args.dry_run && !cfg.blocklists.is_empty() {
        println!("[DRY-RUN] blocklists are chosen but not applied");
    }
    let mut upkeep = tokio::time::interval(UPKEEP_INTERVAL);
    let mut unknown_names = Vec::new();
    let mut saved = loaded;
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
        let report = tokio::select! {
            report = reports.recv() => report.ok_or_else(stopped)?,
            _ = upkeep.tick() => {
                engine.prune(unix_now());
                let dir = blocklist::default_dir();
                let (nets, problems) =
                    names::load(&cfg.allowlist_names, &dir, unix_now(), cfg.ipv6_prefix);
                engine.allow_names(nets);
                if problems != unknown_names {
                    problems.iter().for_each(|p| eprintln!("[names] {p}"));
                    unknown_names = problems;
                }
                if !args.dry_run {
                    engine.forgive(&lifts::take(&state_dir));
                    let checked = firewall::check_table(&mut firewall, &mut engine)
                        .and_then(|()| firewall::refresh_lists(&mut firewall, &cfg, &by_hand, &engine));
                    if let Err(e) = checked {
                        eprintln!("[ERROR] nftables check failed: {e}");
                    }
                }
                save(engine.state());
                continue;
            }
        };

        let Report::Seen { watch, seen, line } = report else {
            continue;
        };
        let now = unix_now();
        match engine.take(watch, &seen, &line, now) {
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
            Some(Action::Alerted(net)) => {
                let limits = cfg.limits(watch);
                let window = state::duration(limits.window_secs);
                let source = cfg.label(watch);
                println!(
                    "[alert] {net} failed {} times within {window} on {source}, not banned (alert_only)",
                    limits.threshold
                );
                notify::record_alert(&net, source, now);
            }
            Some(Action::Scanned(net)) => {
                let limits = cfg.limits(watch);
                let window = state::duration(limits.window_secs);
                println!("[scan] {net} tried {} ports within {window}", limits.threshold);
                notify::record_scan(&net, cfg.label(watch), now);
            }
            Some(Action::Ban(mut decision)) => {
                decision.source = cfg.label(watch);
                let length = state::duration(decision.secs);
                let threshold = cfg.limits(watch).threshold;
                if args.dry_run {
                    println!(
                        "[DRY-RUN] would ban {} for {length} (threshold {threshold} reached)",
                        decision.net
                    );
                    engine.confirm(&decision, now);
                    continue;
                }
                match firewall::ban(decision.net, decision.secs, &mut firewall, &mut engine) {
                    Ok(()) => {
                        // Saved first, so --why already knows a ban you see here.
                        engine.confirm(&decision, now);
                        save(engine.state());
                        println!(
                            "[BANNED] {} for {length} (threshold {threshold} reached)",
                            decision.net
                        );
                        let record = engine.state().offenders.get(&decision.net);
                        notify::record(&decision, record.map_or(1, |r| r.times), now);
                    }
                    Err(e) => eprintln!("[ERROR] failed to ban {}: {e}", decision.net),
                }
            }
        }
    }
}

/// `vortexwall --bans | head -1`: println! panics once nobody reads the output.
/// That is no crash, so end quietly, with the status a shell gives that.
fn stop_quietly_without_reader() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let message = panic.payload().downcast_ref::<String>();
        if message.is_some_and(|m| m.starts_with("failed printing to") && m.contains("Broken pipe"))
        {
            std::process::exit(141);
        }
        report(panic);
    }));
}

fn main() -> ExitCode {
    stop_quietly_without_reader();
    let args = Args::parse();
    if args.read_logs {
        return match reader::main(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("[reader] {e}");
                ExitCode::FAILURE
            }
        };
    }
    run(args)
}

#[tokio::main]
async fn run(args: Args) -> ExitCode {
    if args.admin {
        return match run_admin(&args) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("[admin] error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.json || args.health {
        return report(&args);
    }

    if args.guided_setup {
        return match guide::run(args.config.as_deref()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("\n[setup] {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(dir) = &args.import_fail2ban {
        return match import::run(dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("[import] {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.check || args.update_blocklists || args.update_names {
        let done = if args.check {
            check(&args)
        } else if args.update_names {
            update_names(&args)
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

    if args.notify || args.test_notify {
        let done = if args.notify {
            notify::run()
        } else {
            notify::test()
        };
        return match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("[notify] {e}");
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
                note_lift(None);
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
        return match why(&args, *ip) {
            Ok(reasons) => {
                print!("{}", reasons.text(unix_now()));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[why] {e}");
                ExitCode::FAILURE
            }
        };
    }

    if args.block.is_some() || args.unblock.is_some() {
        return match block_or_unblock(&args) {
            Ok(done) => {
                println!("[block] {done}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[block] {e}");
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
                let by_hand = blocked::read(&blocked::path(args.config.as_deref()));
                for entry in by_hand.iter().flatten().filter(|e| e.net.contains(&ip)) {
                    println!(
                        "[unban] it is blocked for good: use --unblock {}",
                        entry.net
                    );
                }
                ExitCode::SUCCESS
            }
            Ok(lifted) => {
                for net in lifted {
                    note_lift(Some(net));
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
