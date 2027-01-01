//! Drawing. Every screen shares one frame: a header, the cards, and a key
//! bar of the same width as the cards, with all text on the same left edge.

use super::app::{App, Dialog, Near, Tab, Tone, HOURS, NEVER, TABS};
use super::system::{Mode, Private};
use crate::state::{duration, printable};
use jiff::{tz::TimeZone, Timestamp};
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Padding, Paragraph, Wrap};
use ratatui::Frame;

const MIN: (u16, u16) = (60, 16);
/// From this height on, the key bar gets a frame like the header's.
const ROOMY: u16 = 24;
/// From this width on, cards sit side by side.
const WIDE: u16 = 90;

struct Theme {
    bg: Color,
    strong: Color,
    text: Color,
    muted: Color,
    line: Color,
    picked: Color,
    ban: Color,
    good: Color,
    warn: Color,
}

impl Theme {
    /// VortexWall's own colors, or the Cybercore theme in `CYBERGRID_THEME`.
    fn load() -> Self {
        let chosen = std::env::var("CYBERGRID_THEME").ok();
        let palette = chosen.and_then(|name| cybercore::schema::load().theme(&name));
        let own = Self {
            bg: Color::Rgb(0x03, 0x03, 0x08),
            strong: Color::Rgb(0xf5, 0xf7, 0xff),
            text: Color::Rgb(0xdf, 0xe2, 0xee),
            muted: Color::Rgb(0x9a, 0x9a, 0xb0),
            line: Color::Rgb(0x4a, 0x4a, 0x5e),
            picked: Color::Rgb(0x2a, 0x2c, 0x52),
            ban: Color::Rgb(0xff, 0x4f, 0x9a),
            good: Color::Rgb(0x8a, 0x95, 0xff),
            warn: Color::Rgb(0xff, 0xb0, 0x72),
        };
        let Some(p) = palette else { return own };
        let hex = |text: &str, fallback| {
            let n = u32::from_str_radix(text.trim_start_matches('#'), 16);
            n.map_or(fallback, Color::from_u32)
        };
        Self {
            bg: hex(&p.bg, own.bg),
            strong: hex(&p.white, own.strong),
            text: hex(&p.white, own.text),
            muted: hex(&p.muted, own.muted),
            line: hex(&p.line, own.line),
            picked: hex(&p.line, own.picked),
            ban: hex(&p.hot_pink, own.ban),
            good: hex(&p.cyan, own.good),
            warn: hex(&p.orange, own.warn),
        }
    }

    fn strong(&self) -> Style {
        Style::new().fg(self.strong).add_modifier(Modifier::BOLD)
    }
    fn muted(&self) -> Style {
        Style::new().fg(self.muted)
    }
    fn badge(&self, color: Color) -> Style {
        let style = Style::new().fg(self.bg).bg(color);
        style.add_modifier(Modifier::BOLD)
    }
    fn picked(&self) -> Style {
        Style::new().fg(self.strong).bg(self.picked)
    }
}

pub fn draw(frame: &mut Frame, app: &App) {
    draw_with(frame, app, &Theme::load());
}

fn draw_with(frame: &mut Frame, app: &App, t: &Theme) {
    let area = frame.area();
    let base = Block::new().style(Style::new().fg(t.text).bg(t.bg));
    frame.render_widget(base, area);
    if area.width < MIN.0 || area.height < MIN.1 {
        let text = format!("Make this window at least {} by {}.", MIN.0, MIN.1);
        frame.render_widget(Paragraph::new(text), area);
        return;
    }

    let bar = if area.height >= ROOMY { 3 } else { 1 };
    let rows = [
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(bar),
    ];
    let [header, body, footer] = Layout::vertical(rows).areas(area);
    draw_header(frame, app, t, header);
    match app.tab {
        Tab::Live => draw_live(frame, app, t, body),
        Tab::Bans => draw_bans(frame, app, t, body),
        Tab::Replay => draw_replay(frame, app, t, body),
        Tab::Health => draw_health(frame, app, t, body),
        Tab::Filters => draw_filters(frame, app, t, body),
    }
    draw_footer(frame, app, t, footer);
    if let Some(dialog) = app.dialog {
        draw_dialog(frame, app, t, dialog, area);
    }
}

fn frame_block(color: Color) -> Block<'static> {
    Block::bordered()
        .border_style(Style::new().fg(color))
        .padding(Padding::horizontal(1))
}

/// Draw a framed card and return the room inside it.
fn card(frame: &mut Frame, t: &Theme, title: &str, area: Rect) -> Rect {
    let block = frame_block(t.line).title(Span::styled(format!(" {title} "), t.strong()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}

fn text<'a>(frame: &mut Frame, area: Rect, lines: impl Into<Vec<Line<'a>>>) {
    frame.render_widget(Paragraph::new(lines.into()), area);
}

fn draw_header(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let block = frame_block(t.line);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let (badge, color) = match (app.paused_until(), app.system.mode) {
        (Some(until), _) => (format!(" PAUSED {} ", duration(until - app.now)), t.warn),
        (None, Mode::Enforcing) => (" ENFORCING ".to_string(), t.ban),
        (None, Mode::DryRun) => (" ONLY WATCHING ".to_string(), t.good),
        (None, Mode::Stopped) => (" NOT RUNNING ".to_string(), t.warn),
    };
    let widths = [Constraint::Min(0), Constraint::Length(badge.len() as u16)];
    let [left, right] = Layout::horizontal(widths).areas(inner);
    let mut spans = vec![Span::styled("VORTEXWALL", t.strong()), Span::raw(" ")];
    if inner.width < 74 {
        spans = vec![Span::styled("VW ", t.strong())];
    }
    for (i, (tab, name)) in TABS.iter().enumerate() {
        let style = if *tab == app.tab {
            t.picked()
        } else {
            t.muted()
        };
        // On a narrow screen only the open one has room for its name.
        let name = match inner.width >= 65 || *tab == app.tab {
            true => format!(" {} {name} ", i + 1),
            false => format!(" {} ", i + 1),
        };
        spans.push(Span::styled(name, style));
    }
    text(frame, left, [Line::from(spans)]);
    text(frame, right, [Line::styled(badge, t.badge(color))]);
}

fn draw_footer(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    // Without a frame, keep the text on the cards' left edge.
    let inner = if area.height == 3 {
        let block = frame_block(t.line);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    } else {
        area.inner(Margin::new(2, 0))
    };

    let pause = match app.paused_until() {
        Some(_) => ("p", "resume"),
        None => ("p", "pause"),
    };
    let mut keys = match app.tab {
        Tab::Live | Tab::Health => vec![("1-5", "screens"), pause],
        Tab::Filters => vec![("↑↓", "choose")],
        Tab::Bans => vec![("↑↓", "pick"), ("u", "unban"), ("b", "block"), pause],
        Tab::Replay => vec![("↑↓", "choose"), ("←→", "change"), ("r", "reset")],
    };
    keys.extend([("?", "help"), ("q", "quit")]);
    let spans: Vec<Span> = keys
        .iter()
        .flat_map(|(key, what)| {
            [
                Span::styled(*key, t.strong()),
                Span::styled(format!(" {what}   "), t.muted()),
            ]
        })
        .collect();
    let keys = Line::from(spans);
    let used = keys.width() as u16;
    text(frame, inner, [keys]);

    let status = match &app.message {
        Some(Ok(done)) => Line::styled(done.as_str(), Style::new().fg(t.good)),
        Some(Err(why)) => Line::styled(why.as_str(), Style::new().fg(t.warn)),
        None if app.system.private.is_none() => Line::styled("not root: logs only", t.muted()),
        None => return,
    };
    // It may cover the keys rather than get lost in a narrow window.
    let room = match inner.width.saturating_sub(used) {
        room if room as usize >= status.width() => room,
        _ => inner.width.min(status.width() as u16 + 1),
    };
    let right = Rect {
        x: inner.right() - room,
        width: room,
        ..inner
    };
    if inner.width.saturating_sub(used) < room {
        frame.render_widget(Clear, right);
        frame.render_widget(Block::new().style(Style::new().bg(t.bg)), right);
    }
    frame.render_widget(Paragraph::new(status).alignment(Alignment::Right), right);
}

/// Cut a card into a main part and `n` lines at its bottom.
fn with_bottom(area: Rect, n: u16) -> [Rect; 2] {
    Layout::vertical([Constraint::Min(0), Constraint::Length(n)]).areas(area)
}

fn clock(at: u64, format: &str) -> String {
    let at = i64::try_from(at).ok();
    let time = at.and_then(|at| Timestamp::from_second(at).ok());
    time.map_or(String::new(), |t| {
        t.to_zoned_datetime(TimeZone::system())
            .strftime(format)
            .to_string()
    })
}

fn minutes(secs: u64) -> String {
    if secs.is_multiple_of(60) && secs < 7200 {
        format!("{} min", secs / 60)
    } else {
        duration(secs)
    }
}

// --- Live -----------------------------------------------------------------

fn draw_live(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    if area.width >= WIDE {
        let top = (area.height * 2 / 5).clamp(8, 16);
        let rows = [Constraint::Length(top), Constraint::Min(0)];
        let [top, log] = Layout::vertical(rows).areas(area);
        let columns = [Constraint::Length(48), Constraint::Min(0)];
        let [left, right] = Layout::horizontal(columns).areas(top);
        draw_nearest(frame, app, t, left);
        draw_day(frame, app, t, right);
        draw_log(frame, app, t, log);
        return;
    }
    // Narrow: one under the other; the chart goes first when it's tight.
    if area.height >= 24 {
        let rows = [
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Min(0),
        ];
        let [near, day, log] = Layout::vertical(rows).areas(area);
        draw_nearest(frame, app, t, near);
        draw_day(frame, app, t, day);
        draw_log(frame, app, t, log);
    } else {
        let rows = [Constraint::Percentage(50), Constraint::Min(0)];
        let [near, log] = Layout::vertical(rows).areas(area);
        draw_nearest(frame, app, t, near);
        draw_log(frame, app, t, log);
    }
}

fn draw_nearest(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let inner = card(frame, t, "Closest to a ban", area);
    let [main, rule] = with_bottom(inner, 1);
    let threshold = app.cfg.threshold;
    let times = if threshold == 1 {
        "failure"
    } else {
        "failures"
    };
    let window = minutes(app.cfg.window_secs);
    let limit = match app.limits_vary() {
        true => format!("{threshold} in {window} is a ban, some logs vary"),
        false => format!("{threshold} {times} in {window} is a ban"),
    };
    text(frame, rule, [Line::styled(limit, t.muted())]);

    let near = app.nearest();
    if near.is_empty() {
        let note = if app.today_is_loaded() {
            "Nobody is failing to log in right now."
        } else {
            "Reading the logs..."
        };
        text(frame, main, [Line::styled(note, t.muted())]);
        return;
    }
    let [address, count, log] = Layout::horizontal([
        Constraint::Min(18),
        Constraint::Length(12),
        Constraint::Length(12),
    ])
    .areas(main);
    let rows = main.height.saturating_sub(1) as usize;
    let column = |title, cell: &dyn Fn(&Near) -> Line<'static>| -> Vec<Line<'static>> {
        let cells = near.iter().take(rows).map(cell);
        std::iter::once(Line::styled(title, t.muted()))
            .chain(cells)
            .collect()
    };
    let known = Style::new().fg(t.good);
    text(
        frame,
        address,
        column("address", &|n| {
            let style = if n.known { known } else { Style::new() };
            Line::styled(n.net.to_string(), style)
        }),
    );
    text(
        frame,
        count,
        column("failures", &|n| {
            let threshold = n.threshold;
            let color = if n.failures + 1 >= threshold {
                t.ban
            } else {
                t.warn
            };
            if threshold > 10 {
                let all = format!("{} of {threshold}", n.failures);
                return Line::styled(all, Style::new().fg(color));
            }
            Line::from(vec![
                Span::styled("■".repeat(n.failures), Style::new().fg(color)),
                Span::styled(
                    "□".repeat(threshold.saturating_sub(n.failures)),
                    Style::new().fg(t.line),
                ),
            ])
        }),
    );
    text(
        frame,
        log,
        column("log", &|n| match n.known {
            true => Line::styled("known login", known),
            false => Line::styled(n.source.clone(), t.muted()),
        }),
    );
}

/// The long card on the right. Chart, hours and totals all start at the same
/// left edge, and the chart runs to the right one.
fn draw_day(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let inner = card(frame, t, "Last 24 hours", area);
    let [chart, footer] = with_bottom(inner, 2);
    let [axis, totals] = with_bottom(footer, 1);

    let hours = app.hours();
    for (y, row) in chart.rows().enumerate() {
        text(frame, row, [chart_row(&hours, chart, y as u16, t)]);
    }
    text(frame, axis, [Line::styled("24 hours ago", t.muted())]);
    let now = Paragraph::new(Line::styled("now", t.muted())).alignment(Alignment::Right);
    frame.render_widget(now, axis);

    let (bans, spared) = app.deeds();
    let failures: u32 = hours.iter().sum();
    let total = |n: String, what: &'static str| {
        [Span::styled(n, t.strong()), Span::styled(what, t.muted())]
    };
    let spans = [
        total(failures.to_string(), " failures   "),
        total(
            bans.to_string(),
            if bans == 1 { " ban   " } else { " bans   " },
        ),
        total(spared.to_string(), " spared"),
    ];
    text(frame, totals, [Line::from(spans.concat())]);
}

/// One row of the bar chart, `y` counted from the top. The bars share out
/// the full width, so no column is left empty at the end.
fn chart_row(hours: &[u32; HOURS], area: Rect, y: u16, t: &Theme) -> Line<'static> {
    const EIGHTHS: [&str; 9] = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
    let most = hours.iter().copied().max().unwrap_or(0).max(1);
    let busiest = hours.iter().rposition(|n| *n == most);
    let below = u32::from(area.height - 1 - y) * 8;
    let spans: Vec<Span> = (0..area.width)
        .map(|x| {
            let hour = usize::from(x) * HOURS / usize::from(area.width);
            let full = u32::from(area.height) * 8;
            let level = (hours[hour] * full).div_ceil(most);
            let part = level.saturating_sub(below).min(8) as usize;
            let color = if Some(hour) == busiest { t.ban } else { t.good };
            Span::styled(EIGHTHS[part], Style::new().fg(color))
        })
        .collect();
    Line::from(spans)
}

fn draw_log(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let inner = card(frame, t, "Log", area);
    if app.log.is_empty() {
        let note = if app.today_is_loaded() {
            "No failed logins in the last 24 hours."
        } else {
            "Reading the logs..."
        };
        let mut lines = vec![Line::styled(note, t.muted())];
        if app.today_is_loaded() && app.system.private.is_none() {
            let why = "Your user may not be allowed to read them: try with root.";
            lines.push(Line::styled(why, t.muted()));
        }
        text(frame, inner, lines);
        return;
    }
    let shown = app.log.len().saturating_sub(inner.height as usize);
    let lines: Vec<Line> = app
        .log
        .iter()
        .skip(shown)
        .map(|line| {
            let (tag, body) = match line.tone {
                Tone::Plain => (Style::new(), t.muted()),
                Tone::Ban => (Style::new().fg(t.ban), Style::new().fg(t.ban)),
                Tone::Good => (Style::new().fg(t.good), Style::new().fg(t.good)),
            };
            Line::from(vec![
                Span::styled(clock(line.at, "%H:%M:%S  "), t.muted()),
                Span::styled(format!("{:<11.10}", line.tag), tag),
                Span::styled(line.text.as_str(), body),
            ])
        })
        .collect();
    text(frame, inner, lines);
}

// --- Bans -----------------------------------------------------------------

fn ordinal(n: u32) -> String {
    let end = match (n % 100, n % 10) {
        (11..=13, _) => "th",
        (_, 1) => "st",
        (_, 2) => "nd",
        (_, 3) => "rd",
        _ => "th",
    };
    format!("{n}{end}")
}

fn needs_root(frame: &mut Frame, t: &Theme, area: Rect, what: &str) {
    text(
        frame,
        area,
        [
            Line::raw(format!("Only root can see {what}.")),
            Line::from(vec![
                Span::styled("Open it with: ", t.muted()),
                Span::styled("sudo vortexwall --tui", t.strong()),
            ]),
        ],
    );
}

fn draw_bans(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let Some(private) = &app.system.private else {
        let inner = card(frame, t, "Active bans", area);
        needs_root(frame, t, inner, "the bans and the history behind them");
        return;
    };
    let rows = [Constraint::Fill(1), Constraint::Fill(1)];
    let [top, bottom] = Layout::vertical(rows).areas(area);
    let bans = app.bans();
    let title = match app.paused_until() {
        Some(_) => format!("Active bans ({}), on hold during the pause", bans.len()),
        None => format!("Active bans ({})", bans.len()),
    };
    let inner = card(frame, t, &title, top);
    if let Err(why) = &private.bans {
        let why = printable(why.lines().next().unwrap_or_default());
        text(frame, inner, [Line::styled(why, Style::new().fg(t.warn))]);
        return;
    }
    if bans.is_empty() {
        let note = match app.system.mode {
            Mode::DryRun => "Nobody: VortexWall is only watching.",
            _ => "Nobody is banned right now.",
        };
        text(frame, inner, [Line::styled(note, t.muted())]);
        card(frame, t, "Why", bottom);
        return;
    }

    let state = private.state.as_ref().ok();
    let record = |net| state.and_then(|s| s.offenders.get(net));
    let chosen = app.selection(&bans);
    let room = inner.height.saturating_sub(1) as usize;
    let first = (chosen + 1).saturating_sub(room);
    let head = format!(
        "{:<28}{:<12}{:<12}{}",
        "address", "ends in", "this is", "caught by"
    );
    let list = bans.iter().enumerate().skip(first).take(room);
    let lines: Vec<Line> = std::iter::once(Line::styled(head, t.muted()))
        .chain(list.map(|(i, (net, until))| {
            let (times, source) = match record(net) {
                Some(r) => (format!("{} ban", ordinal(r.times)), r.source.as_str()),
                None => ("by hand".to_string(), ""),
            };
            let source = source.rsplit('/').next().unwrap_or_default();
            let (left, times, source) = match *until {
                NEVER => ("never".to_string(), "for good".to_string(), "you"),
                until => (duration(until - app.now), times, source),
            };
            let row = format!("{:<28}{left:<12}{times:<12}{source}", net.to_string());
            let width = inner.width as usize;
            if i == chosen {
                Line::styled(format!("{row:<width$}"), t.picked())
            } else {
                Line::raw(row)
            }
        }))
        .collect();
    text(frame, inner, lines);

    let net = bans[chosen].0;
    let inner = card(frame, t, &format!("Why {net} is banned"), bottom);
    if let Some(note) = app.blocked(&net) {
        let lines = [
            Line::raw("You blocked it for good."),
            Line::styled(note, t.muted()),
        ];
        text(frame, inner, lines);
        return;
    }
    let Some(record) = record(&net) else {
        let note = "Nothing on record: it was banned by hand.";
        text(frame, inner, [Line::styled(note, t.muted())]);
        return;
    };
    let steps = &app.cfg.ban_growth;
    let step = (record.times as usize).min(steps.len() - 1);
    let next = duration(app.ban_secs(&record.source) * u64::from(steps[step]));
    let notes = [
        Line::styled(format!("The next ban would last {next}."), t.muted()),
        Line::styled(
            format!(
                "It starts over after {} quiet days.",
                app.cfg.ban_reset_days
            ),
            t.muted(),
        ),
    ];
    let [lines, bottom] = with_bottom(inner, 2);
    text(frame, bottom, notes);
    let skip = record.evidence.len().saturating_sub(lines.height as usize);
    let evidence: Vec<Line> = record
        .evidence
        .iter()
        .skip(skip)
        .map(|line| {
            Line::from(vec![
                Span::styled("■ ", Style::new().fg(t.ban)),
                Span::raw(printable(line)),
            ])
        })
        .collect();
    text(frame, lines, evidence);
}

// --- Replay ---------------------------------------------------------------

fn draw_replay(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let rows = [
        Constraint::Length(area.height.min(20) / 2),
        Constraint::Min(0),
    ];
    let [top, bottom] = Layout::vertical(rows).areas(area);
    let left = if area.width >= WIDE { 40 } else { 28 };
    let columns = [Constraint::Length(left), Constraint::Min(0)];
    let [left, right] = Layout::horizontal(columns).areas(top);

    let inner = card(frame, t, "Try other settings", left);
    let days = match app.trial.days {
        1 => "1 day".to_string(),
        n => format!("{n} days"),
    };
    let settings = [
        ("failures", app.trial.threshold.to_string()),
        ("within", minutes(app.trial.window_secs)),
        ("looking back", days),
    ];
    let width = inner.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    for (i, (name, value)) in settings.iter().enumerate() {
        let value = format!("◂ {value:>7} ▸");
        let gap = width.saturating_sub(name.len() + value.chars().count());
        let row = format!("{name}{}{value}", " ".repeat(gap));
        let style = if i == app.picked {
            t.picked()
        } else {
            Style::new()
        };
        lines.push(Line::styled(row, style));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("Uses your real logs.", t.muted()));
    lines.push(Line::styled("Changes nothing.", t.muted()));
    if app.limits_vary() {
        lines.push(Line::styled("Logs with their own", t.muted()));
        lines.push(Line::styled("limits keep them.", t.muted()));
    }
    text(frame, inner, lines);

    let happened = card(frame, t, "What would have happened", right);
    let title = "Addresses you log in from";
    let below = card(frame, t, title, bottom);
    let Some(results) = &app.results else {
        let note = Line::styled("Reading up to 30 days of logs...", t.muted());
        text(frame, happened, [note]);
        return;
    };

    let (now, then) = (results.now.banned.len(), results.then.banned.len());
    let most = now.max(then).max(1);
    let bar = |n: usize, color| {
        let label = format!(" {n} banned");
        let room = (happened.width as usize).saturating_sub(" 00000 banned".len());
        let length = (n * room).div_ceil(most);
        Line::from(vec![
            Span::styled("█".repeat(length), Style::new().fg(color)),
            Span::styled(label, t.strong()),
        ])
    };
    let difference = match then as i64 - now as i64 {
        0 => "The same number as now.".to_string(),
        n if n > 0 => format!("{n} more than now."),
        n => format!("{} fewer than now.", -n),
    };
    let mut lines = vec![
        Line::styled("your settings now", t.muted()),
        bar(now, t.good),
        Line::styled("these settings", t.muted()),
        bar(then, t.ban),
        Line::raw(""),
        Line::raw(difference),
        Line::styled(
            format!("{} addresses failed at least once.", results.then.failed),
            t.muted(),
        ),
    ];
    if let Some(start) = app.logs_start() {
        let text = format!(
            "The first one in your logs is from {}.",
            clock(start, "%b %-d")
        );
        lines.push(Line::styled(text, t.muted()));
    }
    for log in &app.untimed {
        let text = format!("Left out, no readable times: {log}");
        lines.push(Line::styled(text, Style::new().fg(t.warn)));
    }
    text(frame, happened, lines);

    let changed =
        app.trial.threshold != app.cfg.threshold || app.trial.window_secs != app.cfg.window_secs;
    let [main, keep] = with_bottom(below, if changed { 3 } else { 0 });
    if changed {
        text(
            frame,
            keep,
            [
                Line::styled(
                    "To keep them, put this in /etc/vortexwall/config.toml:",
                    t.muted(),
                ),
                Line::styled(format!("threshold = {}", app.trial.threshold), t.strong()),
                Line::styled(
                    format!("window_secs = {}", app.trial.window_secs),
                    t.strong(),
                ),
            ],
        );
    }
    let warn = Style::new().fg(t.warn);
    let lines: Vec<Line> = results
        .logins
        .iter()
        .map(|login| {
            let when = clock(login.at, "%b %-d");
            let (text, style) = if login.private {
                ("local network, can never be banned".to_string(), t.muted())
            } else if results.then.banned.contains(&login.net) {
                (
                    format!(
                        "! would have been BANNED: {} failures on {when}",
                        login.worst
                    ),
                    warn,
                )
            } else if results.then.spared.contains(&login.net) {
                (
                    format!(
                        "! {} failures on {when}, spared only by the lockout guard",
                        login.worst
                    ),
                    warn,
                )
            } else if login.worst == 0 {
                ("never failed".to_string(), t.muted())
            } else {
                let times = if login.worst == 1 {
                    "failure"
                } else {
                    "failures"
                };
                (
                    format!("not touched: {} {times} on {when}", login.worst),
                    t.muted(),
                )
            };
            Line::from(vec![
                Span::styled(
                    format!("{:<28}", login.net.to_string()),
                    Style::new().fg(t.good),
                ),
                Span::styled(text, style),
            ])
        })
        .collect();
    if lines.is_empty() {
        let note = "No SSH logins in these days.";
        text(frame, main, [Line::styled(note, t.muted())]);
    } else {
        text(frame, main, lines);
    }
}

// --- Health ---------------------------------------------------------------

#[derive(PartialEq)]
enum Check {
    Ok,
    Problem,
    Unknown,
}

fn checks(app: &App) -> Vec<(Check, String, String)> {
    let system = &app.system;
    let ok = |good: bool| if good { Check::Ok } else { Check::Problem };
    let mut all = Vec::new();
    let mut add = |check, name: &str, text: String| all.push((check, name.to_string(), text));

    let boot = match system.at_boot {
        true => "starts at boot",
        false => "does not start at boot",
    };
    let (running, what) = match system.mode {
        Mode::Enforcing => (true, format!("enforcing since {}, {boot}", system.since)),
        Mode::DryRun => (
            true,
            format!("only watching since {}, {boot}", system.since),
        ),
        Mode::Stopped => (false, "not running".to_string()),
    };
    add(ok(running && system.at_boot), "Service", what);

    match &system.config {
        None => add(Check::Ok, "Config", "no file, using the defaults".into()),
        Some(path) => {
            let (who, trusted) = match system.config_trusted {
                true => ("only root can change it", true),
                false => ("others can change it, so no real bans", false),
            };
            add(ok(trusted), "Config", format!("{who}: {}", path.display()));
        }
    }
    let mut filters: Vec<&str> = app.cfg.watch.iter().map(|w| w.filter.as_str()).collect();
    filters.sort_unstable();
    filters.dedup();
    let filters = format!("{}: none could be fooled", filters.join(", "));
    add(Check::Ok, "Filters", filters);

    let Some(private) = &system.private else {
        for name in ["Firewall table", "Ban history", "Blocklists"] {
            add(Check::Unknown, name, "only root can check".into());
        }
        return all;
    };
    add_private(app, private, &mut add);
    all
}

fn add_private(app: &App, private: &Private, add: &mut dyn FnMut(Check, &str, String)) {
    let enforcing = app.system.mode == Mode::Enforcing;
    let (check, text) = match &private.table {
        Ok(true) => (Check::Ok, "in place".to_string()),
        Ok(false) if enforcing => (Check::Problem, "missing; rebuilt within a minute".into()),
        Ok(false) => (Check::Ok, "none, which is right when not enforcing".into()),
        Err(e) => (
            Check::Problem,
            printable(e.lines().next().unwrap_or_default()),
        ),
    };
    add(check, "Firewall table", text);
    match &private.state {
        Ok(state) => {
            let n = state.offenders.len();
            let some = if n == 1 { "address" } else { "addresses" };
            add(Check::Ok, "Ban history", format!("{n} {some} on record"));
        }
        Err(e) => add(Check::Problem, "Ban history", printable(e)),
    }
    match &private.blocked {
        Ok(entries) if entries.is_empty() => {}
        Ok(entries) => add(
            Check::Ok,
            "Blocked by hand",
            format!("{} listed", entries.len()),
        ),
        Err(e) => add(Check::Problem, "Blocked by hand", printable(e)),
    }
    for list in &private.lists {
        let (check, text) = match (&list.entries, list.age) {
            (Err(why), _) => (Check::Problem, printable(why)),
            (Ok(entries), None) => (Check::Ok, format!("{entries} listed, your own file")),
            // The timer runs daily; two days means it failed at least once.
            (Ok(entries), Some(age)) => (
                if age < 2 * 86_400 {
                    Check::Ok
                } else {
                    Check::Problem
                },
                format!("{entries} listed, {} old", duration(age)),
            ),
        };
        add(check, &list.name, text);
    }
}

fn draw_health(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let checks = checks(app);
    let logs = app.cfg.watch.len() as u16 + 3;
    // The list of checks may need the room more than the list of logs does.
    let top = (checks.len() as u16 + 3)
        .max(area.height.saturating_sub(logs) / 2)
        .min(area.height.saturating_sub(4));
    let rows = [Constraint::Length(top), Constraint::Min(0)];
    let [top, bottom] = Layout::vertical(rows).areas(area);

    let inner = card(frame, t, "Is everything in order?", top);
    let lines: Vec<Line> = checks
        .into_iter()
        .map(|(check, name, text)| {
            let (badge, style, tone) = match check {
                Check::Ok => (" ok ", t.badge(t.good), Style::new()),
                Check::Problem => (" !! ", t.badge(t.warn), Style::new().fg(t.warn)),
                Check::Unknown => (" ?? ", t.muted(), t.muted()),
            };
            Line::from(vec![
                Span::styled(badge, style),
                Span::styled(format!("  {name:<18}"), t.strong()),
                Span::styled(text, tone),
            ])
        })
        .collect();
    text(frame, inner, lines);

    let inner = card(frame, t, "Watching", bottom);
    let wide = (inner.width as usize).saturating_sub(43).clamp(18, 48);
    let head = format!(
        "{:<wide$}{:<16}{:<14}last 24 h",
        "log", "filter", "ban after"
    );
    let logs = app.cfg.watch.iter().enumerate().map(|(i, watch)| {
        // The end of a path says more than its start.
        let source = app.cfg.label(i);
        let skip = source.chars().count().saturating_sub(wide - 2);
        let source: String = source.chars().skip(skip).collect();
        let limits = app.cfg.limits(i);
        let window = crate::state::duration(limits.window_secs);
        let after = format!("{} in {window}", limits.threshold);
        Line::from(vec![
            Span::raw(format!("{source:<wide$}")),
            Span::styled(format!("{:<16}", watch.filter), t.muted()),
            Span::styled(format!("{after:<14}"), t.muted()),
            Span::styled(app.failures_on(i).to_string(), t.strong()),
        ])
    });
    let lines: Vec<Line> = std::iter::once(Line::styled(head, t.muted()))
        .chain(logs)
        .collect();
    text(frame, inner, lines);
}

// --- Filters --------------------------------------------------------------

fn draw_filters(frame: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let Some(chosen) = app.filters.get(app.filter) else {
        return;
    };
    let rows = [Constraint::Min(4), Constraint::Length(9)];
    let [top, bottom] = Layout::vertical(rows).areas(area);
    let on = app.filters.iter().filter(|f| !f.logs.is_empty()).count();
    let title = format!("Filters ({on} of {} on)", app.filters.len());
    let inner = card(frame, t, &title, top);
    let room = inner.height as usize;
    let first = (app.filter + 1).saturating_sub(room);
    let width = inner.width as usize;
    let list = app.filters.iter().enumerate().skip(first).take(room);
    let lines: Vec<Line> = list
        .map(|(i, filter)| {
            let (name, what) = (&filter.choice.name, &filter.choice.description);
            let mark = if filter.logs.is_empty() { "" } else { " on " };
            if i == app.filter {
                let row = format!("{mark:<6}{name:<16}{what}");
                return Line::styled(format!("{row:<width$}"), t.picked());
            }
            let badge = match mark {
                "" => Span::raw("    "),
                _ => Span::styled(mark, t.badge(t.good)),
            };
            Line::from(vec![
                badge,
                Span::raw(format!("  {name:<16}")),
                Span::styled(what.as_str(), t.muted()),
            ])
        })
        .collect();
    text(frame, inner, lines);

    let inner = card(frame, t, &chosen.choice.name, bottom);
    let mut lines = vec![Line::raw(chosen.choice.description.as_str())];
    if chosen.logs.is_empty() {
        let how = "To use it, add this to config.toml with the path or name of your own log:";
        lines.push(Line::styled(how, t.muted()));
        let block = chosen.choice.block();
        let block = block
            .lines()
            .map(|l| Line::styled(l.to_string(), t.strong()));
        lines.extend(block);
        lines.push(Line::styled(
            "Then: vortexwall --check. What each app needs: docs/apps.md",
            t.muted(),
        ));
    } else {
        lines.push(Line::raw(format!("Watching {}", chosen.logs.join(", "))));
    }
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    frame.render_widget(paragraph, inner);
}

// --- Dialogs --------------------------------------------------------------

fn draw_dialog(frame: &mut Frame, app: &App, t: &Theme, dialog: Dialog, area: Rect) {
    let option = |key: &'static str, color, what: &'static str| {
        Line::from(vec![
            Span::styled(format!(" {key} "), t.badge(color)),
            Span::raw(format!("  {what}")),
        ])
    };
    let escape = |what: &'static str| {
        Line::from(vec![
            Span::styled("Esc", t.strong()),
            Span::styled(format!("  {what}"), t.muted()),
        ])
    };
    let (title, color, lines) = match dialog {
        Dialog::Pause => (
            "Pause VortexWall?".to_string(),
            t.warn,
            vec![
                Line::raw("Everyone can connect, including banned addresses."),
                Line::raw("It ends by itself, also if you close this screen."),
                Line::raw("Bans that haven't run out by then apply again."),
                Line::raw(""),
                option("1", t.warn, "5 minutes"),
                option("2", t.warn, "15 minutes"),
                option("3", t.warn, "1 hour"),
                Line::raw(""),
                escape("keep blocking"),
            ],
        ),
        Dialog::Block(net) => (
            format!("Block {net} for good?"),
            t.ban,
            vec![
                Line::raw("It stays out until you take it off again,"),
                Line::raw("with u on this screen or with --unblock."),
                Line::raw(""),
                option("y", t.ban, "block for good"),
                Line::raw(""),
                escape("let the ban run out"),
            ],
        ),
        Dialog::Unban(net) if app.blocked(&net).is_some() => (
            format!("Unblock {net}?"),
            t.ban,
            vec![
                Line::raw("You blocked it for good. It can connect again"),
                Line::raw("within a minute."),
                Line::raw(""),
                option("y", t.ban, "unblock"),
                Line::raw(""),
                escape("leave it blocked"),
            ],
        ),
        Dialog::Unban(net) => {
            let private = app.system.private.as_ref();
            let state = private.and_then(|p| p.state.as_ref().ok());
            let record = state.and_then(|s| s.offenders.get(&net));
            let history = record.map_or("It has no history.".to_string(), |r| {
                format!(
                    "Its history stays: the next ban is its {}.",
                    ordinal(r.times + 1)
                )
            });
            (
                format!("Unban {net}?"),
                t.ban,
                vec![
                    Line::raw("It can connect again right away."),
                    Line::raw(history),
                    Line::raw(""),
                    option("y", t.ban, "unban"),
                    Line::raw(""),
                    escape("leave it banned"),
                ],
            )
        }
        Dialog::Help => {
            let keys = [
                ("1 2 3 4 5", "live, bans, replay, health, filters"),
                ("Tab", "next screen"),
                ("↑ ↓", "choose a row (j and k too)"),
                ("← →", "change a setting in Replay"),
                ("u", "unban the chosen address"),
                ("b", "block the chosen address for good"),
                ("p", "pause or resume"),
                ("q", "quit; VortexWall keeps running"),
            ];
            let mut lines: Vec<Line> = keys
                .iter()
                .map(|(key, what)| {
                    Line::from(vec![
                        Span::styled(format!("{key:<11}"), t.strong()),
                        Span::styled(*what, t.muted()),
                    ])
                })
                .collect();
            lines.push(Line::raw(""));
            lines.push(escape("close"));
            ("Keys".to_string(), t.good, lines)
        }
    };
    let (width, height) = (
        56.min(area.width),
        (lines.len() as u16 + 2).min(area.height),
    );
    let place = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, place);
    let block = frame_block(color)
        .style(Style::new().fg(t.text).bg(t.bg))
        .title(Span::styled(format!(" {title} "), t.strong()));
    frame.render_widget(Paragraph::new(lines).block(block), place);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_shown_in_the_local_timezone() {
        let date = std::process::Command::new("date")
            .env("LC_ALL", "C")
            .args(["-d", "@1798754703", "+%H:%M:%S %b %-d"])
            .output()
            .unwrap();
        let expected = String::from_utf8(date.stdout).unwrap();
        assert_eq!(clock(1_798_754_703, "%H:%M:%S %b %-d"), expected.trim());
    }
}
