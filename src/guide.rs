//! `--guided-setup`: looks at what this computer runs, asks a few questions,
//! and writes the config. Nothing changes before the last question.

use crate::config::{self, AppConfig, WatchConfig};
use crate::engine::{self, Seen};
use crate::filter::{self, Filter};
use crate::import::{self, systemd_has, APPS};
use crate::net::Net;
use crate::{blocklist, detector, history, names, unit_is, unix_now};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const CONFIG: &str = "/etc/vortexwall/config.toml";
const DAYS: u64 = 7;
const LINE: &str = "------------------------------------------------------------";

/// https://www.cloudflare.com/ips, 2026-12-31.
const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Programs that don't log what is needed until you change their settings.
const NEED_A_SETTING: [&str; 4] = ["asterisk", "haproxy", "mariadb", "postgresql"];

/// A log that can be watched, and what was in it lately.
#[derive(Debug, Clone)]
struct Program {
    filter: &'static str,
    /// "service", "file" or "container".
    kind: &'static str,
    source: String,
    failures: usize,
    addresses: BTreeSet<IpAddr>,
}

impl Program {
    fn is_website(&self) -> bool {
        ["apache", "caddy", "nginx"].contains(&self.filter)
    }

    fn warning(&self) -> Option<String> {
        // Nobody reaches sshd through a web proxy.
        if self.filter == config::SSHD {
            return None;
        }
        proxy_warning(&self.addresses)
    }

    /// As in the config.
    fn block(&self, filter: &str) -> String {
        let source = toml::Value::String(self.source.clone());
        format!(
            "\n[[watch]]\n{} = {source}\nfilter = \"{filter}\"\n",
            self.kind
        )
    }
}

/// What was found here.
#[derive(Debug, Default)]
struct Machine {
    programs: Vec<Program>,
    ufw: bool,
    /// Who logged in over SSH last, from the internet.
    client: Option<IpAddr>,
}

/// Something is wrong if the log shows a proxy instead of its visitors.
pub fn proxy_warning<'a>(ips: impl IntoIterator<Item = &'a IpAddr> + Clone) -> Option<String> {
    let cloudflare: Vec<Net> = CLOUDFLARE.iter().filter_map(|n| n.parse().ok()).collect();
    let mut all = ips.clone().into_iter();
    if all.any(|ip| cloudflare.iter().any(|net| net.contains(ip))) {
        return Some(
            "The log shows addresses of Cloudflare instead of your visitors. A ban would \
             shut out everyone who comes through it."
                .to_string(),
        );
    }
    let mut ips = ips.into_iter().peekable();
    ips.peek()?;
    ips.all(detector::is_never_bannable).then(|| {
        "The log only shows private addresses, which are never banned. If that is your \
         proxy, VortexWall can't see who is behind it."
            .to_string()
    })
}

/// The built-in filter for a container, by its usual name. Compose puts the
/// project in front and a number behind.
fn container_filter(name: &str) -> Option<&'static str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if !name.chars().all(plain) {
        return None;
    }
    let name = name.replace('_', "-");
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-');
    [
        ("authelia", "authelia"),
        ("authentik-server", "authentik"),
        ("immich-server", "immich"),
        ("keycloak", "keycloak"),
    ]
    .into_iter()
    .find(|(usual, _)| name == *usual || name.ends_with(&format!("-{usual}")))
    .map(|(_, filter)| filter)
}

/// Who can read a log file.
#[derive(Debug, PartialEq)]
enum Access {
    Open,
    /// Members of this group.
    Group(u32),
    Closed,
}

fn access(mode: u32, group: u32) -> Access {
    match mode {
        _ if mode & 0o004 != 0 => Access::Open,
        _ if mode & 0o040 != 0 && group != 0 => Access::Group(group),
        _ => Access::Closed,
    }
}

fn group_name(id: u32) -> Option<String> {
    let groups = fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)?.parse() == Ok(id)).then(|| name.to_string())
    })
}

fn programs() -> Vec<Program> {
    let mut found = Vec::new();
    let mut add = |filter, kind, source: &str| {
        found.push(Program {
            filter,
            kind,
            source: source.to_string(),
            failures: 0,
            addresses: BTreeSet::new(),
        });
    };
    if systemd_has("ssh") || systemd_has("sshd") {
        add(config::SSHD, "service", "sshd");
    }
    for (name, usual) in filter::usual_logs() {
        let Some((kind, source)) = usual.split_once(" = ") else {
            continue;
        };
        let source = source.trim_matches('"');
        match (name, kind) {
            // These share the log of a web server: bots are a question of
            // their own, and WordPress has to be added by hand.
            ("web-scanner" | "wordpress", _) => {}
            ("postfix", _) if systemd_has("postfix@") => add(name, "service", "postfix@-"),
            (_, "service") if systemd_has(source) => add(name, "service", source),
            (_, "file") => {
                let others = match name {
                    "apache" => "/var/log/httpd/access_log",
                    "exim" => "/var/log/exim/main.log",
                    "postgresql" => "/var/log/postgresql/postgresql-*-main.log",
                    _ => "",
                };
                let mut files = import::expand(&format!("{source}\n{others}"));
                files.retain(|file| Path::new(file).is_file());
                files.iter().for_each(|file| add(name, "file", file));
            }
            _ => {}
        }
    }
    // Only containers whose output goes to the journal can be watched.
    let names = Command::new("journalctl")
        .args(["-F", "CONTAINER_NAME"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    for name in names.unwrap_or_default().lines() {
        if let Some(filter) = container_filter(name) {
            add(filter, "container", name);
        }
    }
    found
}

fn look() -> Machine {
    let mut machine = Machine {
        programs: programs(),
        ufw: Path::new("/etc/ufw/ufw.conf").exists(),
        client: None,
    };
    let now = unix_now();
    for program in &mut machine.programs {
        let Ok(mut cfg) = toml::from_str::<AppConfig>(&program.block(program.filter)) else {
            continue;
        };
        let Some(watch) = cfg.watch.first_mut() else {
            continue;
        };
        if program.filter == config::SSHD {
            history::read(
                watch,
                now - DAYS * 86400,
                now,
                |_, line| match engine::read_sshd(line) {
                    Some(Seen::Login(ip)) if !detector::is_never_bannable(&ip) => {
                        machine.client = Some(ip);
                    }
                    Some(Seen::Ssh(event)) => {
                        program.failures += 1;
                        program.addresses.insert(event.ip);
                    }
                    _ => {}
                },
            );
        } else if let Ok(filter) = filter::find(program.filter, Path::new("/nonexistent"), false) {
            if filter.restrict(watch).is_ok() {
                let failed = failures(watch, &filter);
                program.failures = failed.len();
                program.addresses = failed.into_iter().collect();
            }
        }
    }
    machine
}

/// The address of every failed login of the last days.
pub fn failures(watch: &WatchConfig, filter: &Filter) -> Vec<IpAddr> {
    let now = unix_now();
    let mut found = Vec::new();
    history::read(watch, now - DAYS * 86400, now, |_, line| {
        found.extend(filter.parse(line));
    });
    found
}

fn ask(input: &mut impl BufRead, out: &mut impl Write, question: &str) -> io::Result<String> {
    write!(out, "{question} ")?;
    out.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "stopped: nothing was changed",
        ));
    }
    Ok(line.trim().to_string())
}

/// Enter takes `default`.
fn yes(
    input: &mut impl BufRead,
    out: &mut impl Write,
    question: &str,
    default: bool,
) -> io::Result<bool> {
    let choices = if default { "[Y/n]" } else { "[y/N]" };
    loop {
        let answer = ask(input, out, &format!("{question} {choices}"))?;
        match answer.to_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => writeln!(out, "Please answer y or n.")?,
        }
    }
}

/// Ask everything, and return the config.
fn questions(
    machine: &Machine,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> io::Result<String> {
    let mut watches = choose_logs(machine, input, out)?;
    if machine.ufw {
        writeln!(
            out,
            "\nPort scans: somebody tries many ports that ufw keeps closed."
        )?;
        if yes(input, out, "Ban strangers who do that?", false)? {
            watches += "\n[[watch]]\nfilter = \"port-scan\"\n";
        }
    }

    if watches.is_empty() {
        let why = match machine.programs.is_empty() {
            true => format!(
                "found no program to watch. If one is running, add it by hand: {}",
                APPS
            ),
            false => "nothing was chosen to watch".to_string(),
        };
        return Err(io::Error::other(why));
    }

    writeln!(
        out,
        "\nWhen is an address banned?\n\
         \x20 1  easy    10 failures in 10 minutes, for 1 hour\n\
         \x20 2  normal   5 failures in 10 minutes, for 1 hour\n\
         \x20 3  strict   3 failures in 1 hour, for 1 day\n\
         Whoever comes back is banned longer each time."
    )?;
    let (threshold, window, ban) = loop {
        match ask(input, out, "Your choice [2]:")?.as_str() {
            "1" => break (10, 600, 3600),
            "" | "2" => break (5, 600, 3600),
            "3" => break (3, 3600, 86400),
            _ => writeln!(out, "Please answer 1, 2 or 3.")?,
        }
    };

    let (allowed, names) = choose_allowed(machine, input, out)?;
    let names: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
    let allowed: Vec<String> = allowed.iter().map(|net| format!("\"{net}\"")).collect();

    writeln!(
        out,
        "\nBlocklists: addresses that attacked others, downloaded once a day from\n\
         blocklist.de and Spamhaus. Nothing about you is sent."
    )?;
    let mut lists = Vec::new();
    if yes(input, out, "Block those too?", false)? {
        let known = blocklist::SOURCES.iter();
        lists.extend(known.map(|list| format!("\"{}\"", list.name)));
    }

    Ok(format!(
        "# Made by vortexwall --guided-setup. config.example.toml explains every setting.\n\n\
         threshold = {threshold}\nwindow_secs = {window}\nban_secs = {ban}\n\
         allowlist = [{}]\nallowlist_names = [{}]\nblocklists = [{}]\n{watches}",
        allowed.join(", "),
        names.join(", "),
        lists.join(", ")
    ))
}

/// Which of the logs to watch, as in the config.
fn choose_logs(
    machine: &Machine,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> io::Result<String> {
    writeln!(
        out,
        "Found here, with the failed logins of the last {DAYS} days:\n"
    )?;
    let (doubtful, good): (Vec<&Program>, Vec<&Program>) =
        machine.programs.iter().partition(|p| p.warning().is_some());
    for program in &good {
        let (name, source) = (program.filter, &program.source);
        write!(out, "  {name:<20} {source}: ")?;
        match program.failures {
            0 => writeln!(out, "none")?,
            n => writeln!(out, "{n}, from {} address(es)", program.addresses.len())?,
        }
        if program.failures == 0 && NEED_A_SETTING.contains(&name) {
            writeln!(out, "{:23}needs a setting in {name} first, see {APPS}", "")?;
        }
    }
    if good.is_empty() {
        writeln!(out, "  nothing that can be watched right away")?;
    }
    writeln!(out)?;

    let mut chosen: Vec<&Program> = Vec::new();
    if !good.is_empty() && yes(input, out, "Watch all of these?", true)? {
        chosen.extend(&good);
    } else {
        for program in &good {
            let question = format!("Watch {} ({})?", program.filter, program.source);
            if yes(input, out, &question, true)? {
                chosen.push(program);
            }
        }
    }
    for program in doubtful {
        let why = program.warning().unwrap_or_default();
        writeln!(out, "\n{} ({}): {why}", program.filter, program.source)?;
        writeln!(out, "How to fix that: {APPS}")?;
        if yes(input, out, "Watch it anyway?", false)? {
            chosen.push(program);
        }
    }
    let mut watches: String = chosen.iter().map(|p| p.block(p.filter)).collect();

    chosen.retain(|program| program.is_website());
    if !chosen.is_empty() {
        writeln!(
            out,
            "\nBots keep asking websites for files like /.env, to find a way in."
        )?;
        if yes(input, out, "Ban them as well?", false)? {
            for website in chosen {
                watches += &website.block("web-scanner");
                watches += "threshold = 3\nwindow_secs = 3600\nban_secs = 86400\n";
            }
        }
    }
    Ok(watches)
}

fn choose_allowed(
    machine: &Machine,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> io::Result<(BTreeSet<Net>, Vec<String>)> {
    let mut allowed = BTreeSet::new();
    writeln!(
        out,
        "\nYour home network is never banned, and neither is an address that logged in\n\
         over SSH in the last 30 days. You can add addresses (203.0.113.5), ranges\n\
         (203.0.113.0/24), and names for an address that changes (home.example.com)."
    )?;
    if let Some(client) = machine.client {
        writeln!(
            out,
            "{client} was the last one from the internet to do that."
        )?;
        if yes(
            input,
            out,
            "Is that you, and should it never be banned?",
            false,
        )? {
            allowed.insert(Net::host(client));
        }
    }
    loop {
        let question = "Others to never ban, with commas [none]:";
        match never_ban(&ask(input, out, question)?) {
            Ok((nets, names)) => {
                allowed.extend(nets);
                return Ok((allowed, names));
            }
            Err(why) => writeln!(out, "{why}")?,
        }
    }
}

/// Addresses and ranges, and names.
fn never_ban(text: &str) -> Result<(Vec<Net>, Vec<String>), String> {
    let (mut nets, mut names) = (Vec::new(), Vec::new());
    for part in text.split([',', ' ']).filter(|part| !part.is_empty()) {
        match part.parse::<Net>() {
            Ok(net) if net.is_huge() => {
                return Err(format!("{net} is too big a part of the internet"));
            }
            Ok(net) => nets.push(net),
            Err(_) if names::check(part).is_ok() => names.push(part.to_string()),
            Err(why) => return Err(why),
        }
    }
    Ok((nets, names))
}

/// Write the config, and return where the old one went.
fn save(path: &Path, text: &str) -> io::Result<Option<PathBuf>> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut old = None;
    if path.exists() {
        let mut names = (1..).map(|n| path.with_extension(format!("toml.old{n}")));
        if let Some(copy) = names.find(|copy| !copy.exists()) {
            fs::copy(path, &copy)?;
            old = Some(copy);
        }
    }
    let new = path.with_extension("toml.new");
    fs::write(&new, text)?;
    fs::set_permissions(&new, fs::Permissions::from_mode(0o644))?;
    fs::rename(&new, path)?;
    Ok(old)
}

/// The service is nobody in particular, so it needs the groups that may read
/// the chosen logs. Says what it did.
fn let_service_read(cfg: &AppConfig, units: &Path) -> io::Result<()> {
    let mut groups = BTreeSet::new();
    for file in cfg.watch.iter().filter_map(|w| w.file.as_ref()) {
        let Ok(meta) = fs::metadata(file) else {
            continue;
        };
        match access(meta.mode(), meta.gid()) {
            Access::Open => {}
            Access::Group(id) => groups.extend(group_name(id)),
            Access::Closed => println!(
                "Only its owner can read {}. Until you change that, VortexWall can't watch it.",
                file.display()
            ),
        }
    }
    let names: Vec<&str> = groups.iter().map(String::as_str).collect();
    for unit in ["vortexwall", "vortexwall-enforce"] {
        let path = units.join(format!("{unit}.service.d/guided-setup.conf"));
        if names.is_empty() && !path.exists() {
            continue;
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let text = format!(
            "# Made by vortexwall --guided-setup, to read the logs in the config.\n\
             [Service]\nSupplementaryGroups={}\n",
            names.join(" ")
        );
        fs::write(&path, text)?;
    }
    if !names.is_empty() {
        println!(
            "To read the logs, the service now has the group(s): {}",
            names.join(", ")
        );
    }
    Ok(())
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    match Command::new("systemctl").args(args).status() {
        Ok(status) if status.success() => Ok(()),
        _ => Err(format!("this failed: systemctl {}", args.join(" "))),
    }
}

pub fn run(path: Option<&Path>) -> Result<(), String> {
    let path = path.unwrap_or(Path::new(CONFIG));
    let system = path == Path::new(CONFIG);
    let root = fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if system && !root {
        return Err("this needs root".to_string());
    }
    let text = |e: io::Error| e.to_string();
    let (input, out) = (&mut io::stdin().lock(), &mut io::stdout());

    println!("VortexWall setup. Enter takes the answer in capitals or [brackets].");
    println!("Nothing changes until the end.\n");
    let settings = settings(input, out).map_err(text)?;
    let cfg: AppConfig = toml::from_str(&settings).map_err(|e| e.to_string())?;
    config::validate(&cfg)?;

    println!("\n{LINE}\n{settings}{LINE}\n");
    if path.exists() {
        println!("This replaces your settings. The old file is kept next to it.");
    }
    let question = format!("Save this as {}?", path.display());
    if !yes(input, out, &question, true).map_err(text)? {
        println!("Nothing was changed.");
        return Ok(());
    }
    if let Some(old) = save(path, &settings).map_err(text)? {
        println!("The old settings are in {}", old.display());
    }
    if !system || !systemd_has("vortexwall") {
        println!(
            "Saved. To look without banning: vortexwall --dry-run -c {}",
            path.display()
        );
        return Ok(());
    }
    let_service_read(&cfg, Path::new("/etc/systemd/system")).map_err(text)?;
    systemctl(&["daemon-reload"])?;
    let download = cfg.blocklists.iter().any(|name| !name.starts_with('/'));
    for (wanted, unit) in [
        (download, "vortexwall-blocklists"),
        (!cfg.allowlist_names.is_empty(), "vortexwall-names"),
    ] {
        if wanted {
            systemctl(&["enable", "--quiet", "--now", &format!("{unit}.timer")])?;
            systemctl(&["start", "--no-block", &format!("{unit}.service")])?;
        }
    }
    start(input, out)
}

/// The config: fail2ban's settings, or from questions.
fn settings(input: &mut impl BufRead, out: &mut impl Write) -> io::Result<String> {
    let fail2ban = Path::new("/etc/fail2ban");
    let question = "fail2ban is installed. Take over its settings?";
    if fail2ban.is_dir() && yes(input, out, question, true)? {
        match import::import(fail2ban, &systemd_has) {
            Ok(result) => {
                import::explain(&result);
                return Ok(result.config);
            }
            Err(why) => writeln!(out, "That didn't work: {why}\n")?,
        }
    }
    writeln!(out, "Looking around...\n")?;
    questions(&look(), input, out)
}

fn start(input: &mut impl BufRead, out: &mut impl Write) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    println!();
    if unit_is("is-active", "vortexwall-enforce") {
        let question = "Use the new settings now? Bans stay real.";
        if yes(input, out, question, true).map_err(text)? {
            systemctl(&["restart", "vortexwall-enforce"])?;
            println!("Done. To look at it: vortexwall --tui");
        }
        return Ok(());
    }
    if yes(input, out, "Start now, without banning anyone yet?", true).map_err(text)? {
        systemctl(&["enable", "--quiet", "vortexwall"])?;
        systemctl(&["restart", "vortexwall"])?;
        println!("\nVortexWall is watching. What to do next:");
    } else {
        println!("\nSaved. What to do next:");
        println!("  systemctl enable --now vortexwall   watch, without banning anyone");
    }
    println!("  vortexwall --tui                    see who is close to a ban");
    println!("  vortexwall-toggle try               real bans, for 10 minutes");
    println!("  vortexwall-toggle keep              real bans for good, if you can still get in");
    if Path::new("/etc/fail2ban").is_dir() {
        println!("Once bans are real, turn fail2ban off: systemctl disable --now fail2ban");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
