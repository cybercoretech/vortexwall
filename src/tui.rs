//! The terminal interface (`--tui`). It watches the same logs as the daemon
//! and asks nftables and systemd for the rest; it never decides on a ban.
//!
//! Events become changes in `app`, `ui` draws the result, and the few things
//! that touch the firewall happen here.

mod app;
pub mod system;
mod ui;

use crate::config::{AppConfig, WatchConfig};
use crate::reader::{follow, Line};
use crate::{blocked, lifts, load_with_names, nft, unix_now, Args};
use app::{App, Effect, Past};
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;
use std::io::{self, IsTerminal};
use std::path::Path;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const REFRESH: Duration = Duration::from_secs(2);
/// How far back Replay can look.
const MONTH: u64 = 30 * 86_400;

pub fn run(args: &Args) -> io::Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(io::Error::other("needs a terminal"));
    }
    let (cfg, readers) = load_with_names(args)?;
    let config_path = args
        .config
        .clone()
        .or_else(crate::config::default_config_path);

    // The daemon's own log says what it really did.
    let mut watches = cfg.watch.clone();
    watches.extend(
        ["vortexwall", "vortexwall-enforce"].map(|unit| WatchConfig {
            service: Some(unit.to_string()),
            ..WatchConfig::default()
        }),
    );
    let (line_tx, mut lines) = mpsc::channel(256);
    for (index, watch) in watches.iter().enumerate() {
        tokio::spawn(follow(index, watch.clone(), line_tx.clone(), true));
    }

    // Reading a month of logs can take a while, so today's come first.
    let (past_tx, past) = std_mpsc::channel();
    let started = unix_now();
    for (days, watches) in [(1, watches.clone()), (MONTH / 86_400, cfg.watch.clone())] {
        let (readers, tx) = (readers.clone(), past_tx.clone());
        std::thread::spawn(move || {
            let since = started.saturating_sub(days * 86_400);
            let _ = tx.send(Past::read(&watches, &readers, since, started));
        });
    }

    let by_hand = blocked::path(args.config.as_deref());
    let system = system::look(&cfg, config_path.as_deref(), &by_hand);
    let mut app = App::new(cfg, readers, system, started);
    let mut terminal = ratatui::init();
    let result = event_loop(
        &mut terminal,
        &mut app,
        &mut lines,
        &past,
        config_path.as_deref(),
        &by_hand,
    );
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    lines: &mut mpsc::Receiver<Line>,
    past: &std_mpsc::Receiver<Past>,
    config_path: Option<&Path>,
    by_hand: &Path,
) -> io::Result<()> {
    let mut looked = Instant::now();
    loop {
        app.now = unix_now();
        while let Ok(past) = past.try_recv() {
            app.add_past(past);
        }
        // New lines wait until the past is in, so they are counted in order.
        while app.today_is_loaded() {
            let Ok((index, line)) = lines.try_recv() else {
                break;
            };
            app.line(index, &line, app.now);
        }
        terminal.draw(|frame| ui::draw(frame, app))?;

        let mut look_again = looked.elapsed() >= REFRESH;
        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Release {
                    match app.key(key) {
                        None => {}
                        Some(Effect::Quit) => return Ok(()),
                        Some(effect) => {
                            app.message = Some(perform(&effect, &app.cfg, by_hand));
                            look_again = true;
                        }
                    }
                }
            }
        }
        if look_again {
            app.set_system(system::look(&app.cfg, config_path, by_hand));
            looked = Instant::now();
        }
    }
}

/// Do it, and say how it went.
fn perform(effect: &Effect, cfg: &AppConfig, by_hand: &Path) -> Result<String, String> {
    let (done, text) = match effect {
        Effect::Pause(minutes) => (nft::pause(minutes * 60), "Paused".to_string()),
        Effect::Resume => (nft::resume(), "Blocking again".to_string()),
        Effect::Unban(net) => (
            nft::lift(*net).and_then(|()| lifts::note(Some(*net))),
            format!("{net} unbanned"),
        ),
        Effect::Block(net, note) => return blocked::add(by_hand, cfg, *net, note, false),
        Effect::Unblock(net) => return blocked::remove(by_hand, *net),
        Effect::Quit => return Ok(String::new()),
    };
    done.map(|()| text).map_err(|e| {
        // nft repeats the whole command; the first line says enough.
        let text = e.to_string();
        crate::state::printable(text.lines().next().unwrap_or_default())
    })
}

#[cfg(test)]
mod tests;
