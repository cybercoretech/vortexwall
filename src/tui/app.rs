//! Everything the screens show, and how keys and log lines change it.

use super::system::{Mode, System};
use super::MONTH;
use crate::config::{AppConfig, WatchConfig};
use crate::engine::{Action, Engine, Seen};
use crate::filter::{self, Choice};
use crate::history::{self, Entry, Login, Outcome};
use crate::net::Net;
use crate::reader::Reader;
use crate::state::{printable, State};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub const HOURS: usize = 24;
/// When a block made by hand ends.
pub const NEVER: u64 = u64::MAX;
const DAY: u64 = 86_400;
/// Lines kept for the log panel: more than any terminal is high.
const LOG_LINES: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tab {
    Live,
    Bans,
    Replay,
    Health,
    Filters,
}

pub const TABS: [(Tab, &str); 5] = [
    (Tab::Live, "Live"),
    (Tab::Bans, "Bans"),
    (Tab::Replay, "Replay"),
    (Tab::Health, "Health"),
    (Tab::Filters, "Filters"),
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dialog {
    Pause,
    Unban(Net),
    Block(Net),
    Help,
}

/// What a key asks for that `app` can't do itself.
#[derive(Debug, PartialEq)]
pub enum Effect {
    Quit,
    Pause(u64),
    Resume,
    Unban(Net),
    /// For good, with a note.
    Block(Net, String),
    Unblock(Net),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tone {
    Plain,
    Ban,
    Good,
}

pub struct LogLine {
    pub at: u64,
    pub tag: String,
    pub text: String,
    pub tone: Tone,
}

/// Lines read back from the logs, oldest first.
pub struct Past {
    /// Only the last day, with the text of each line.
    today: bool,
    /// (time, which log, text)
    lines: Vec<(u64, usize, String)>,
    entries: Vec<Entry>,
    /// Logs that couldn't be used, because their lines have no times.
    untimed: Vec<String>,
}

impl Past {
    pub fn read(watches: &[WatchConfig], readers: &[Reader], since: u64, until: u64) -> Self {
        let today = until.saturating_sub(since) <= DAY;
        let mut past = Past {
            today,
            lines: Vec::new(),
            entries: Vec::new(),
            untimed: Vec::new(),
        };
        for (index, watch) in watches.iter().enumerate() {
            let read = history::read(watch, since, until, |at, line| {
                // Beyond the watched logs are the daemon's own.
                let seen = readers.get(index).map(|r| r.read(line));
                if let Some(Some(seen)) = seen {
                    past.entries.push(Entry {
                        watch: index,
                        at,
                        seen,
                    });
                }
                if today && (seen.is_none() || seen.flatten().is_some()) {
                    past.lines.push((at, index, line.to_string()));
                }
            });
            if !read {
                past.untimed.push(watch.source());
            }
        }
        past.entries.sort_by_key(|e| e.at);
        past.lines.sort_by_key(|l| l.0);
        past
    }
}

/// A filter, and the logs it is used on.
pub struct Listed {
    pub choice: Choice,
    pub logs: Vec<String>,
}

/// An address on its way to a ban.
#[derive(Debug, PartialEq)]
pub struct Near {
    pub net: Net,
    pub failures: usize,
    pub threshold: usize,
    pub source: String,
    pub known: bool,
}

/// The settings Replay tries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Trial {
    pub threshold: usize,
    pub window_secs: u64,
    pub days: u64,
}

pub struct Results {
    pub now: Outcome,
    pub then: Outcome,
    pub logins: Vec<Login>,
}

pub struct App {
    pub cfg: AppConfig,
    readers: Vec<Reader>,
    pub system: System,
    pub now: u64,
    pub tab: Tab,
    pub dialog: Option<Dialog>,
    /// How the last action went.
    pub message: Option<Result<String, String>>,
    pub log: VecDeque<LogLine>,

    engine: Engine,
    /// The log that last reported an address, for each of the engine's counts.
    last_source: HashMap<(usize, Net), usize>,
    /// (time, which log) of each counted failure in the last day.
    failures: VecDeque<(u64, usize)>,
    /// (time, was it a ban) of the daemon's bans and spared addresses.
    deeds: VecDeque<(u64, bool)>,
    today: bool,

    selected: Option<Net>,

    pub trial: Trial,
    /// 0 to 2: failures, within, looking back.
    pub picked: usize,
    pub filters: Vec<Listed>,
    /// The chosen one on the Filters screen.
    pub filter: usize,
    month: Option<Vec<Entry>>,
    pub untimed: Vec<String>,
    pub results: Option<Results>,
}

/// The filters in use first, then the others to choose from.
fn filters(cfg: &AppConfig, readers: &[Reader]) -> Vec<Listed> {
    let mut choices = filter::catalog();
    // Filters of your own.
    for (watch, reader) in cfg.watch.iter().zip(readers) {
        if let Reader::Filter(own) = reader {
            if !choices.iter().any(|c| c.name == watch.filter) {
                choices.push(Choice {
                    name: watch.filter.clone(),
                    description: printable(&own.description),
                    source: "",
                });
            }
        }
    }
    let mut all: Vec<Listed> = choices
        .into_iter()
        .map(|choice| {
            let uses = |w: &&WatchConfig| w.filter == choice.name;
            let logs = cfg.watch.iter().filter(uses).map(|w| match w.alert_only {
                true => format!("{} (message only)", w.source()),
                false => w.source(),
            });
            let logs = logs.collect();
            Listed { choice, logs }
        })
        .collect();
    all.sort_by_key(|f| f.logs.is_empty());
    all
}

impl App {
    pub fn new(cfg: AppConfig, readers: Vec<Reader>, system: System, now: u64) -> Self {
        // The guard's memory, where we may read it.
        let logins = match &system.private {
            Some(private) => private.state.clone().unwrap_or_default().logins,
            None => Default::default(),
        };
        let state = State {
            logins,
            ..State::default()
        };
        let filters = filters(&cfg, &readers);
        Self {
            trial: Self::current(&cfg, 7),
            engine: Engine::new(cfg.clone(), state),
            cfg,
            readers,
            system,
            now,
            tab: Tab::Live,
            dialog: None,
            message: None,
            log: VecDeque::new(),
            last_source: HashMap::new(),
            failures: VecDeque::new(),
            deeds: VecDeque::new(),
            today: false,
            selected: None,
            picked: 0,
            filters,
            filter: 0,
            month: None,
            untimed: Vec::new(),
            results: None,
        }
    }

    fn current(cfg: &AppConfig, days: u64) -> Trial {
        Trial {
            threshold: cfg.threshold,
            window_secs: cfg.window_secs,
            days,
        }
    }

    pub fn today_is_loaded(&self) -> bool {
        self.today
    }

    pub fn add_past(&mut self, past: Past) {
        if past.today {
            for (at, index, line) in &past.lines {
                self.line(*index, line, *at);
            }
            self.today = true;
            return;
        }
        for entry in &past.entries {
            if matches!(entry.seen, Seen::Login(_)) {
                self.engine.take(entry.watch, &entry.seen, "", entry.at);
            }
        }
        self.untimed = past.untimed;
        self.month = Some(past.entries);
        self.replay();
    }

    /// One line from a watched log, or from the daemon's own.
    pub fn line(&mut self, index: usize, line: &str, at: u64) {
        let Some(reader) = self.readers.get(index) else {
            self.daemon_line(line, at);
            return;
        };
        let Some(seen) = reader.read(line) else {
            return;
        };
        let tag = self.cfg.label(index);
        let tag = tag.rsplit('/').next().unwrap_or_default().to_string();
        let (ip, tone) = match seen {
            Seen::Login(ip) => (ip, Tone::Good),
            Seen::Ssh(event) => (event.ip, Tone::Plain),
            Seen::Failed(ip) | Seen::Probe { ip, .. } => (ip, Tone::Plain),
        };
        let net = self.engine.block(ip);
        let counted = self.engine.counted();
        if let Some(Action::Ban(ban)) = self.engine.take(index, &seen, line, at) {
            self.engine.confirm(&ban, at);
        }
        if tone == Tone::Plain {
            // One bad login can be several lines; show only what counts.
            if self.engine.counted() == counted {
                return;
            }
            self.failures.push_back((at, index));
            self.last_source
                .insert((self.engine.counter(index), net), index);
        }
        self.push_log(at, tag, printable(line), tone);
    }

    fn daemon_line(&mut self, line: &str, at: u64) {
        let Some((tag, text)) = line.strip_prefix('[').and_then(|l| l.split_once("] ")) else {
            return;
        };
        let (tag, tone) = match tag {
            "BANNED" => ("ban", Tone::Ban),
            "DRY-RUN" if text.starts_with("would ban ") => ("dry run", Tone::Ban),
            "spared" => ("spared", Tone::Good),
            "limit" => ("limit", Tone::Ban),
            "scan" => ("scan", Tone::Ban),
            "alert" => ("alert", Tone::Ban),
            _ => return,
        };
        match tag {
            "ban" => self.deeds.push_back((at, true)),
            "spared" => self.deeds.push_back((at, false)),
            _ => {}
        }
        let text = text.split(" (threshold").next().unwrap_or(text);
        self.push_log(at, tag.to_string(), printable(text), tone);
    }

    fn push_log(&mut self, at: u64, tag: String, text: String, tone: Tone) {
        if self.log.len() == LOG_LINES {
            self.log.pop_front();
        }
        self.log.push_back(LogLine {
            at,
            tag,
            text,
            tone,
        });
    }

    fn forget_yesterday(&mut self) {
        let start = self.now.saturating_sub(DAY);
        while self.failures.front().is_some_and(|f| f.0 <= start) {
            self.failures.pop_front();
        }
        while self.deeds.front().is_some_and(|d| d.0 <= start) {
            self.deeds.pop_front();
        }
        self.engine.prune(self.now);
        let engine = &self.engine;
        self.last_source
            .retain(|(counter, net), _| engine.failures(*counter, net) > 0);
    }

    /// Whoever is closest to a ban first.
    pub fn nearest(&self) -> Vec<Near> {
        let mut near: Vec<Near> = (self.engine.standing())
            .filter(|s| s.failures > 0)
            .map(|s| Near {
                net: s.net,
                failures: s.failures,
                threshold: s.threshold,
                source: self
                    .last_source
                    .get(&(s.counter, s.net))
                    .map_or(String::new(), |index| {
                        let source = self.cfg.label(*index);
                        source.rsplit('/').next().unwrap_or_default().to_string()
                    }),
                known: self.engine.is_trusted(&s.net, self.now),
            })
            .collect();
        near.sort_by_key(|n| {
            let left = n.threshold.saturating_sub(n.failures);
            (left, std::cmp::Reverse(n.failures), n.net)
        });
        near
    }

    /// Failures in each of the last 24 hours, the current one last.
    pub fn hours(&self) -> [u32; HOURS] {
        let mut hours = [0; HOURS];
        for (at, _) in &self.failures {
            let ago = (self.now.saturating_sub(*at) / 3600) as usize;
            if ago < HOURS {
                hours[HOURS - 1 - ago] += 1;
            }
        }
        hours
    }

    pub fn failures_on(&self, index: usize) -> usize {
        self.failures.iter().filter(|f| f.1 == index).count()
    }

    /// Some log doesn't follow the general limits.
    pub fn limits_vary(&self) -> bool {
        self.cfg.watch.iter().any(|w| w.has_own_limits())
    }

    /// How long a first ban from this log lasts.
    pub fn ban_secs(&self, source: &str) -> u64 {
        let watch = (0..self.cfg.watch.len()).find(|index| self.cfg.label(*index) == source);
        watch.map_or(self.cfg.ban_secs, |index| self.cfg.limits(index).ban_secs)
    }

    /// (bans, spared) in the last day.
    pub fn deeds(&self) -> (usize, usize) {
        let bans = self.deeds.iter().filter(|d| d.1).count();
        (bans, self.deeds.len() - bans)
    }

    /// When the current pause ends.
    pub fn paused_until(&self) -> Option<u64> {
        let until = self.system.private.as_ref()?.paused_until?;
        (until > self.now).then_some(until)
    }

    /// What was written down about an address blocked for good, if it is.
    pub fn blocked(&self, net: &Net) -> Option<&str> {
        let entries = self.system.private.as_ref()?.blocked.as_ref().ok()?;
        let entry = entries.iter().find(|e| e.net == *net)?;
        Some(&entry.note)
    }

    /// Current bans and when each ends, the newest first, then those blocked
    /// for good.
    pub fn bans(&self) -> Vec<(Net, u64)> {
        let Some(private) = &self.system.private else {
            return Vec::new();
        };
        let mut bans = private.bans.clone().unwrap_or_default();
        bans.retain(|(net, until)| *until > self.now && self.blocked(net).is_none());
        let since = |net: &Net| {
            let state = private.state.as_ref().ok();
            state
                .and_then(|s| s.offenders.get(net))
                .map_or(0, |r| r.banned_at)
        };
        bans.sort_by_key(|(net, _)| (std::cmp::Reverse(since(net)), *net));
        let by_hand = private.blocked.iter().flatten();
        bans.extend(by_hand.map(|e| (e.net, NEVER)));
        bans
    }

    /// Where the selection is in `bans`. It follows its address; when that
    /// is gone, the first one is selected.
    pub fn selection(&self, bans: &[(Net, u64)]) -> usize {
        let selected = |net| bans.iter().position(|(n, _)| *n == net);
        self.selected.and_then(selected).unwrap_or(0)
    }

    pub fn set_system(&mut self, system: System) {
        self.system = system;
        self.forget_yesterday();
    }

    fn replay(&mut self) {
        let Some(entries) = &self.month else { return };
        let since = self.now.saturating_sub(self.trial.days * DAY);
        let trial = AppConfig {
            threshold: self.trial.threshold,
            window_secs: self.trial.window_secs,
            ..self.cfg.clone()
        };
        self.results = Some(Results {
            now: history::replay(&self.cfg, entries, since),
            then: history::replay(&trial, entries, since),
            logins: history::logins(&trial, entries, since),
        });
    }

    /// The oldest line Replay has, if the logs don't go back far enough.
    pub fn logs_start(&self) -> Option<u64> {
        let oldest = self.month.as_ref()?.first()?.at;
        (oldest
            > self
                .now
                .saturating_sub(self.trial.days.min(MONTH / DAY) * DAY)
                + DAY)
            .then_some(oldest)
    }

    pub fn key(&mut self, key: KeyEvent) -> Option<Effect> {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Some(Effect::Quit);
        }
        self.message = None;
        if let Some(dialog) = self.dialog {
            return self.dialog_key(dialog, key.code);
        }
        match key.code {
            KeyCode::Char('q') => return Some(Effect::Quit),
            KeyCode::Char('?') => self.dialog = Some(Dialog::Help),
            KeyCode::Char('p') => return self.pause_or_resume(),
            KeyCode::Char(c @ '1'..='5') => self.tab = TABS[c as usize - '1' as usize].0,
            KeyCode::Tab => self.switch(1),
            KeyCode::BackTab => self.switch(TABS.len() - 1),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::Right | KeyCode::Char('l') => self.adjust(1),
            KeyCode::Left | KeyCode::Char('h') => self.adjust(-1),
            KeyCode::Char('r') if self.tab == Tab::Replay => {
                self.trial = Self::current(&self.cfg, 7);
                self.replay();
            }
            KeyCode::Char('u') if self.tab == Tab::Bans => {
                let bans = self.bans();
                let chosen = bans.get(self.selection(&bans));
                self.dialog = chosen.map(|(net, _)| Dialog::Unban(*net));
            }
            KeyCode::Char('b') if self.tab == Tab::Bans => {
                let bans = self.bans();
                let chosen = bans.get(self.selection(&bans));
                let chosen = chosen.filter(|(_, until)| *until != NEVER);
                self.dialog = chosen.map(|(net, _)| Dialog::Block(*net));
                // It moves to the end of the list; stay with it.
                self.selected = chosen.map(|(net, _)| *net).or(self.selected);
            }
            _ => {}
        }
        None
    }

    fn dialog_key(&mut self, dialog: Dialog, key: KeyCode) -> Option<Effect> {
        let effect = match (dialog, key) {
            (Dialog::Pause, KeyCode::Char('1')) => Some(Effect::Pause(5)),
            (Dialog::Pause, KeyCode::Char('2')) => Some(Effect::Pause(15)),
            (Dialog::Pause, KeyCode::Char('3')) => Some(Effect::Pause(60)),
            (Dialog::Unban(net), KeyCode::Char('y')) => Some(match self.blocked(&net) {
                Some(_) => Effect::Unblock(net),
                None => Effect::Unban(net),
            }),
            (Dialog::Block(net), KeyCode::Char('y')) => Some(Effect::Block(net, self.note(&net))),
            (_, KeyCode::Esc | KeyCode::Char('q')) => None,
            (Dialog::Unban(_) | Dialog::Block(_), KeyCode::Char('n')) => None,
            (Dialog::Help, KeyCode::Char('?')) => None,
            _ => return None,
        };
        self.dialog = None;
        effect
    }

    /// What to remember about an address that is now blocked for good.
    fn note(&self, net: &Net) -> String {
        let state = self
            .system
            .private
            .as_ref()
            .and_then(|p| p.state.as_ref().ok());
        let record = state.and_then(|s| s.offenders.get(net));
        record.map_or(String::new(), |r| {
            let plural = if r.times == 1 { "ban" } else { "bans" };
            format!("after {} {plural}, by {}", r.times, r.source)
        })
    }

    fn pause_or_resume(&mut self) -> Option<Effect> {
        if self.paused_until().is_some() {
            return Some(Effect::Resume);
        }
        let table = self.system.private.as_ref().map(|p| p.table == Ok(true));
        match table {
            None => self.message = Some(Err("Pausing needs root".to_string())),
            Some(true) => self.dialog = Some(Dialog::Pause),
            Some(false) => {
                let why = match self.system.mode {
                    Mode::Enforcing => "The firewall table is missing",
                    _ => "Nothing to pause: no real bans",
                };
                self.message = Some(Err(why.to_string()));
            }
        }
        None
    }

    fn switch(&mut self, by: usize) {
        let at = TABS.iter().position(|(t, _)| *t == self.tab).unwrap_or(0);
        self.tab = TABS[(at + by) % TABS.len()].0;
    }

    fn step(&mut self, by: isize) {
        match self.tab {
            Tab::Bans => {
                let bans = self.bans();
                let at = self.selection(&bans).saturating_add_signed(by);
                let at = at.min(bans.len().saturating_sub(1));
                self.selected = bans.get(at).map(|(net, _)| *net);
            }
            Tab::Filters => {
                let last = self.filters.len().saturating_sub(1);
                self.filter = self.filter.saturating_add_signed(by).min(last);
            }
            Tab::Replay => self.picked = self.picked.saturating_add_signed(by).min(2),
            _ => {}
        }
    }

    fn adjust(&mut self, by: isize) {
        if self.tab != Tab::Replay {
            return;
        }
        let (cfg, trial) = (&self.cfg, &mut self.trial);
        match self.picked {
            0 => {
                let most = cfg.threshold.max(20);
                trial.threshold = trial.threshold.saturating_add_signed(by).clamp(1, most);
            }
            1 => {
                let usual = [60, 300, 600, 1800, 3600, 7200, 21_600, DAY];
                trial.window_secs = next(&usual, cfg.window_secs, trial.window_secs, by);
            }
            _ => trial.days = next(&[1, 7, 14, 30], 7, trial.days, by),
        }
        self.replay();
    }
}

/// The option before or after the current one; `own` is an option too.
fn next(usual: &[u64], own: u64, current: u64, by: isize) -> u64 {
    let options: Vec<u64> = usual
        .iter()
        .copied()
        .chain([own])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let at = options.iter().position(|o| *o == current).unwrap_or(0);
    options[at.saturating_add_signed(by).min(options.len() - 1)]
}
