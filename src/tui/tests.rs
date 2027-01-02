use super::app::{App, Dialog, Effect, Past, Tab};
use super::system::{List, Mode, Private, System};
use super::*;
use crate::config::AppConfig;
use crate::reader::Reader;
use crate::state::{Record, State};
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;

const NOW: u64 = 1_798_750_000;
const SIZES: [(u16, u16); 9] = [
    (60, 16),
    (60, 40),
    (80, 23),
    (80, 24),
    (89, 30),
    (90, 24),
    (100, 30),
    (137, 41),
    (220, 60),
];

fn record(times: u32, source: &str) -> Record {
    Record {
        times,
        banned_at: NOW - u64::from(times),
        until: NOW + 3600,
        source: source.into(),
        evidence: vec!["Failed password for root from 203.0.113.9 port 1 ssh2".into(); 5],
    }
}

fn as_root(bans: &[(&str, u32)]) -> Private {
    let mut state = State::default();
    for (net, times) in bans {
        state
            .offenders
            .insert(net.parse().unwrap(), record(*times, "sshd"));
    }
    Private {
        table: Ok(true),
        bans: Ok(bans
            .iter()
            .map(|(n, _)| (n.parse().unwrap(), NOW + 3600))
            .collect()),
        paused_until: None,
        state: Ok(state),
        lists: vec![],
        names: vec![],
        blocked: Ok(vec![]),
    }
}

fn app_with(toml: &str, private: Option<Private>) -> App {
    let cfg: AppConfig = toml::from_str(toml).unwrap();
    let system = System {
        mode: Mode::Enforcing,
        since: "2026-12-29 14:02".into(),
        at_boot: true,
        config: None,
        config_trusted: true,
        private,
    };
    let mut app = App::new(cfg, vec![Reader::Sshd], system, NOW);
    app.add_past(Past::read(&[], &[], NOW, NOW)); // an empty day
    app
}

fn app() -> App {
    let mut app = app_with(
        "",
        Some(as_root(&[("203.0.113.9", 2), ("2001:db8:1:2::/64", 1)])),
    );
    for i in 0..4 {
        fail(&mut app, "198.51.100.21", NOW - 30 + i);
    }
    // Something in every hour, so the chart has a bar in each.
    for hour in 1..24 {
        fail(&mut app, "198.51.100.77", NOW - hour * 3600);
    }
    app.line(
        1,
        "[BANNED] 203.0.113.9 for 4h (threshold 5 reached)",
        NOW - 5,
    );
    app
}

fn fail(app: &mut App, ip: &str, at: u64) {
    let line = format!(
        "Failed password for root from {ip} port {} ssh2",
        at % 60_000
    );
    app.line(0, &line, at);
}

fn press(app: &mut App, key: KeyCode) -> Option<Effect> {
    app.key(KeyEvent::new(key, KeyModifiers::NONE))
}

fn screen(app: &App, (width, height): (u16, u16)) -> Vec<String> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| ui::draw(frame, app)).unwrap();
    let buffer = terminal.backend().buffer();
    (0..height)
        .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
        .collect()
}

fn column(line: &str, what: &str) -> usize {
    let at = line
        .find(what)
        .unwrap_or_else(|| panic!("no {what:?} in {line:?}"));
    line[..at].chars().count()
}

#[test]
fn the_key_bar_sits_at_the_bottom_in_line_with_the_cards() {
    for size in SIZES {
        let mut app = app();
        for key in ['1', '2', '3', '4', '5'] {
            press(&mut app, KeyCode::Char(key));
            let lines = screen(&app, size);
            let bottom = lines.len() - 1;
            let keys = if size.1 >= 24 {
                // Framed, exactly as wide as the cards and the header.
                for (line, left, right) in [
                    (&lines[0], '┌', '┐'),
                    (&lines[bottom - 2], '┌', '┐'),
                    (&lines[bottom], '└', '┘'),
                ] {
                    assert!(
                        line.starts_with(left) && line.ends_with(right),
                        "{size:?} {line}"
                    );
                }
                &lines[bottom - 1]
            } else {
                &lines[bottom]
            };
            assert!(keys.contains("q quit"), "{size:?} {keys}");
            // The same left edge as the header's text.
            let first = |line: &str| line.chars().position(|c| c != ' ' && c != '│');
            assert_eq!(first(keys), first(&lines[1]), "{size:?} tab {key}");
        }
    }
}

#[test]
fn the_24_hour_card_lines_up_and_fills_its_width() {
    for size in [
        (90, 24),
        (100, 30),
        (113, 33),
        (137, 41),
        (220, 60),
        (60, 40),
    ] {
        let lines = screen(&app(), size);
        let title = lines
            .iter()
            .position(|l| l.contains("Last 24 hours"))
            .unwrap();
        let card = column(&lines[title], "┌ Last 24 hours");
        assert!(
            lines[title].ends_with('┐'),
            "{size:?}: the card reaches the edge"
        );
        let axis = lines
            .iter()
            .position(|l| l.contains("24 hours ago"))
            .unwrap();
        let edge = card + 2;
        assert_eq!(column(&lines[axis], "24 hours ago"), edge, "{size:?}");
        assert!(lines[axis].ends_with("now │"), "{size:?}: {}", lines[axis]);
        let totals = column(&lines[axis + 1], " failures   ");
        let number: String = lines[axis + 1].chars().take(totals).skip(edge).collect();
        assert!(
            number.chars().all(|c| c.is_ascii_digit()) && !number.is_empty(),
            "{number:?}"
        );
        assert!(
            lines[axis + 2].chars().nth(card) == Some('└'),
            "{size:?}: no gap below"
        );
        // A bar in every hour means the bottom row has no holes at all.
        let bars: String = lines[axis - 1].chars().skip(edge).collect();
        let bars = bars.strip_suffix(" │").unwrap();
        assert!(
            !bars.contains(' ') && !bars.contains('│'),
            "{size:?}: {bars:?}"
        );
        assert_eq!(bars.chars().count(), size.0 as usize - edge - 2);
    }
}

#[test]
fn nothing_breaks_at_any_size() {
    for private in [None, Some(as_root(&[("203.0.113.9", 2)]))] {
        let mut app = app_with("threshold = 15\nblocklists = [\"spamhaus-drop\"]", private);
        for width in [1, 2, 59, 60, 61, 73, 74, 89, 90, 91, 130] {
            for height in [1, 2, 15, 16, 17, 20, 23, 24, 25, 30, 31, 45] {
                for key in ['1', '2', 'u', 'b', '3', '?', '4', '5', 'p'] {
                    press(&mut app, KeyCode::Char(key));
                    screen(&app, (width, height));
                    press(&mut app, KeyCode::Esc);
                }
            }
        }
    }
}

#[test]
fn live_shows_who_is_closest_and_what_the_daemon_did() {
    let text = screen(&app(), (100, 30)).join("\n");
    assert!(text.contains("■■■■□"), "{text}");
    assert!(text.contains("203.0.113.9 for 4h"), "{text}");
    assert!(text.contains("1 ban "), "{text}");
    assert!(text.contains("ENFORCING"), "{text}");
}

#[test]
fn one_bad_login_is_one_line_in_the_log() {
    let mut app = app_with("", None);
    app.line(0, "Invalid user bob from 198.51.100.7 port 9", NOW);
    app.line(
        0,
        "Failed password for invalid user bob from 198.51.100.7 port 9 ssh2",
        NOW,
    );
    app.line(
        0,
        "Connection closed by invalid user bob 198.51.100.7 port 9 [preauth]",
        NOW,
    );
    assert_eq!(app.log.len(), 1);
    assert_eq!(app.nearest()[0].failures, 1);
    app.line(0, "pam_unix(sshd:session): session opened", NOW);
    assert_eq!(app.log.len(), 1);
}

#[test]
fn text_from_attackers_cannot_reach_the_terminal() {
    let mut app = app_with("", None);
    app.line(
        0,
        "Failed password for \u{1b}[2Jx from 198.51.100.7 port 9 ssh2",
        NOW,
    );
    assert_eq!(
        app.log[0].text,
        "Failed password for ?[2Jx from 198.51.100.7 port 9 ssh2"
    );
}

#[test]
fn unban_asks_first_and_follows_the_chosen_address() {
    let mut app = app();
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Char('u'));
    let second = "203.0.113.9".parse().unwrap();
    assert_eq!(app.dialog, Some(Dialog::Unban(second)));
    // A new ban pushes the list down while the question is open.
    let mut system = app.system.clone();
    system.private = Some(as_root(&[
        ("203.0.113.9", 2),
        ("2001:db8:1:2::/64", 1),
        ("198.51.100.1", 0),
    ]));
    app.set_system(system);
    assert_eq!(press(&mut app, KeyCode::Enter), None, "only y confirms");
    assert_eq!(
        press(&mut app, KeyCode::Char('y')),
        Some(Effect::Unban(second))
    );
    assert_eq!(app.dialog, None);
}

#[test]
fn a_ban_can_be_made_to_last_and_taken_back() {
    let mut app = app();
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Char('b'));
    let text = screen(&app, (100, 30)).join("\n");
    assert!(text.contains("for good?"), "{text}");
    let Some(Effect::Block(net, note)) = press(&mut app, KeyCode::Char('y')) else {
        panic!("nothing blocked");
    };
    assert_eq!(note, "after 1 ban, by sshd");

    let private = app.system.private.as_mut().unwrap();
    private.blocked = Ok(vec![crate::blocked::Entry { net, note }]);
    let text = screen(&app, (100, 30)).join("\n");
    assert!(text.contains("Active bans (2)"), "listed once: {text}");
    assert!(text.contains("never       for good    you"), "{text}");
    assert!(text.contains("after 1 ban, by sshd"), "{text}");
    press(&mut app, KeyCode::Char('b'));
    assert_eq!(app.dialog, None, "already for good");
    press(&mut app, KeyCode::Char('u'));
    assert!(screen(&app, (100, 30)).join("\n").contains("Unblock"));
    assert_eq!(
        press(&mut app, KeyCode::Char('y')),
        Some(Effect::Unblock(net))
    );
}

#[test]
fn health_shows_each_list() {
    let mut private = as_root(&[]);
    private.lists = vec![
        List {
            name: "/etc/mine.txt".into(),
            entries: Ok(12),
            age: None,
        },
        List {
            name: "https://example.com/a.txt".into(),
            entries: Err("8d old, too old to use".into()),
            age: None,
        },
    ];
    let mut app = app_with("", Some(private));
    press(&mut app, KeyCode::Char('4'));
    let text = screen(&app, (100, 30)).join("\n");
    assert!(text.contains("12 listed, your own file"), "{text}");
    assert!(text.contains("https://example.com/a.txt"), "{text}");
    assert!(text.contains("too old to use"), "{text}");
}

#[test]
fn pause_asks_how_long_and_p_resumes() {
    let mut app = app();
    assert_eq!(press(&mut app, KeyCode::Char('p')), None);
    assert_eq!(press(&mut app, KeyCode::Char('2')), Some(Effect::Pause(15)));
    if let Some(private) = &mut app.system.private {
        private.paused_until = Some(NOW + 840);
    }
    let text = screen(&app, (100, 30)).join("\n");
    assert!(
        text.contains("PAUSED 14m") && text.contains("p resume"),
        "{text}"
    );
    assert_eq!(press(&mut app, KeyCode::Char('p')), Some(Effect::Resume));
}

#[test]
fn without_root_there_is_no_pause_and_no_ban_list() {
    let mut app = app_with("", None);
    press(&mut app, KeyCode::Char('p'));
    assert_eq!(app.dialog, None);
    assert_eq!(app.message, Some(Err("Pausing needs root".into())));
    press(&mut app, KeyCode::Char('2'));
    let text = screen(&app, (80, 24)).join("\n");
    assert!(text.contains("vortexwall --tui"), "{text}");
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(app.dialog, None);
}

#[test]
fn replay_keeps_to_sensible_settings_and_resets() {
    let mut app = app();
    press(&mut app, KeyCode::Char('3'));
    let start = app.trial;
    for _ in 0..50 {
        press(&mut app, KeyCode::Left);
    }
    assert_eq!(app.trial.threshold, 1);
    press(&mut app, KeyCode::Down);
    for _ in 0..50 {
        press(&mut app, KeyCode::Right);
    }
    assert_eq!(app.trial.window_secs, 86_400);
    press(&mut app, KeyCode::Char('r'));
    assert_eq!(app.trial, start);
    assert_eq!(app.tab, Tab::Replay);
}

#[test]
fn health_points_at_problems() {
    let mut private = as_root(&[]);
    private.table = Ok(false);
    let mut app = app_with("", Some(private));
    app.system.at_boot = false;
    press(&mut app, KeyCode::Char('4'));
    let text = screen(&app, (100, 30)).join("\n");
    assert!(text.contains("does not start at boot"), "{text}");
    assert!(text.contains("rebuilt within a minute"), "{text}");
    assert_eq!(text.matches(" !! ").count(), 2, "{text}");
}

#[test]
fn each_log_shows_its_own_limit() {
    let toml =
        "[[watch]]\nservice = 'web'\nthreshold = 3\nban_secs = 60\n[[watch]]\nservice = 'sshd'";
    let mut app = app_with(toml, Some(as_root(&[("203.0.113.9", 1)])));
    fail(&mut app, "198.51.100.21", NOW - 5);
    let all = screen(&app, (100, 30)).join("\n");
    assert!(all.contains("■□□ "), "{all}");
    assert!(all.contains("some logs vary"), "{all}");
    app.tab = Tab::Bans;
    // That ban came from sshd, which has the general limits.
    let all = screen(&app, (100, 30)).join("\n");
    assert!(all.contains("next ban would last 4h"), "{all}");
}

#[test]
fn filters_shows_what_is_used_and_how_to_add_the_rest() {
    let toml = "[[watch]]\nservice = 'sshd'\n[[watch]]\nfile = '/srv/app.log'\nfilter = 'squid'";
    let mut app = app_with(toml, None);
    press(&mut app, KeyCode::Char('5'));
    let lines = screen(&app, (100, 30));
    let row = |name: &str| {
        let found = lines.iter().find(|l| l.contains(&format!(" {name} ")));
        found.unwrap_or_else(|| panic!("no {name}")).clone()
    };
    assert!(row("sshd").contains(" on "), "{}", row("sshd"));
    assert!(row("squid").contains(" on "), "{}", row("squid"));
    assert!(!row("apache").contains(" on "), "{}", row("apache"));
    // The filters in use come first, and say what they watch.
    assert!(lines.join("\n").contains("Watching sshd"), "{lines:?}");
    press(&mut app, KeyCode::Down);
    assert!(screen(&app, (100, 30))
        .join("\n")
        .contains("Watching /srv/app.log"));
    // To the last one, on a screen too small for all of them.
    for _ in 0..50 {
        press(&mut app, KeyCode::Down);
    }
    let all = screen(&app, (80, 24)).join("\n");
    assert!(all.contains("filter = \"wordpress\""), "{all}");
    assert!(all.contains("[[watch]]"), "{all}");
}

#[test]
fn two_filters_on_one_log_are_told_apart() {
    let toml = "[[watch]]\nfile = '/srv/access.log'\nfilter = 'nginx'\n\
                [[watch]]\nfile = '/srv/access.log'\nfilter = 'web-scanner'\nban_secs = 60";
    let app = app_with(toml, None);
    assert_eq!(app.cfg.label(0), "/srv/access.log (nginx)");
    assert_eq!(app.ban_secs(&app.cfg.label(1)), 60);
    assert_eq!(app.ban_secs(&app.cfg.label(0)), 3600);
    assert_eq!(app_with("", None).cfg.label(0), "sshd");
}

#[test]
fn scans_show_up_live_and_the_filter_can_be_found() {
    let mut app = app_with("", None);
    app.line(1, "[scan] 192.168.0.10 tried 5 ports within 1m", NOW);
    assert!(app
        .log
        .iter()
        .any(|l| l.tag == "scan" && l.text.contains("192.168.0.10")));
    let filter = app.filters.iter().find(|f| f.choice.name == "port-scan");
    let block = filter.unwrap().choice.block();
    assert_eq!(block, "[[watch]]\nfilter = \"port-scan\"");
}

#[test]
fn an_alert_only_log_is_shown_as_one() {
    let toml = "[[watch]]\nservice = 'sshd'\n\
                [[watch]]\nfile = '/srv/app.log'\nfilter = 'nginx'\nalert_only = true";
    let mut app = app_with(toml, None);
    app.line(1, "[alert] 203.0.113.9 failed 5 times within 10m", NOW);
    assert!(app
        .log
        .iter()
        .any(|l| l.tag == "alert" && l.text.contains("203.0.113.9")));
    press(&mut app, KeyCode::Char('4'));
    let health = screen(&app, (100, 40)).join("\n");
    assert!(health.contains("message only"), "{health}");
    assert!(health.contains("Only reported: /srv/app.log"), "{health}");
    press(&mut app, KeyCode::Char('5'));
    let all = (0..3).map(|_| {
        let shown = screen(&app, (100, 40)).join("\n");
        press(&mut app, KeyCode::Down);
        shown
    });
    let all: String = all.collect();
    assert!(
        all.contains("Watching /srv/app.log (message only)"),
        "{all}"
    );
    assert!(all.contains("alert_only = true"), "{all}");
}
