//! Filters for services other than sshd: which log lines are failed logins,
//! and where in them the address is.
//!
//! A log line mixes text the program wrote with text a stranger chose, such
//! as a username. If that text can pass for the address, anyone can get
//! anyone banned. So a filter is not a free-form regex but plain text with a
//! few placeholders, and `Filter::load` tries to fool every filter before it
//! accepts it.

mod json;

use json::Json;
use regex::Regex;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

/// A filter that comes with VortexWall. A program that can log in several
/// formats has a file for each, and every one of them counts.
struct BuiltIn {
    name: &'static str,
    /// Where its log usually is, as a line of a `[[watch]]`.
    source: &'static str,
    files: &'static [&'static str],
    /// For the `login-page` templates: the program, and its login page.
    login_page: Option<(&'static str, &'static str)>,
}

const LOGIN_PAGE: &[&str] = &[
    include_str!("../filters/login-page.toml"),
    include_str!("../filters/login-page-caddy.toml"),
    include_str!("../filters/login-page-traefik.toml"),
];

const BUILT_IN: &[BuiltIn] = &[
    BuiltIn {
        name: "apache",
        source: r#"file = "/var/log/apache2/access.log""#,
        files: &[include_str!("../filters/apache.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "authelia",
        source: r#"container = "authelia""#,
        files: &[
            include_str!("../filters/authelia.toml"),
            include_str!("../filters/authelia-json.toml"),
        ],
        login_page: None,
    },
    BuiltIn {
        name: "authentik",
        source: r#"container = "authentik-server-1""#,
        files: &[include_str!("../filters/authentik.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "caddy",
        source: r#"file = "/var/log/caddy/access.log""#,
        files: &[include_str!("../filters/caddy.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "dovecot",
        source: r#"service = "dovecot""#,
        files: &[include_str!("../filters/dovecot.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "forgejo",
        source: r#"file = "/srv/forgejo/gitea/log/access.log""#,
        files: LOGIN_PAGE,
        login_page: Some(("Forgejo", "/user/login")),
    },
    BuiltIn {
        name: "gitea",
        source: r#"file = "/srv/gitea/gitea/log/access.log""#,
        files: LOGIN_PAGE,
        login_page: Some(("Gitea", "/user/login")),
    },
    BuiltIn {
        name: "grafana",
        source: r#"file = "/var/log/grafana/grafana.log""#,
        files: &[
            include_str!("../filters/grafana.toml"),
            include_str!("../filters/grafana-json.toml"),
        ],
        login_page: None,
    },
    BuiltIn {
        name: "home-assistant",
        source: r#"file = "/srv/homeassistant/home-assistant.log""#,
        files: &[include_str!("../filters/home-assistant.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "immich",
        source: r#"container = "immich_server""#,
        files: &[
            include_str!("../filters/immich.toml"),
            include_str!("../filters/immich-json.toml"),
        ],
        login_page: None,
    },
    BuiltIn {
        name: "jellyfin",
        source: r#"file = "/srv/jellyfin/config/log/vortexwall.json""#,
        files: &[include_str!("../filters/jellyfin.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "nextcloud",
        source: r#"file = "/srv/nextcloud/data/nextcloud.log""#,
        files: &[include_str!("../filters/nextcloud.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "nginx",
        source: r#"file = "/var/log/nginx/access.log""#,
        files: &[include_str!("../filters/nginx.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "postfix",
        source: r#"service = "postfix""#,
        files: &[include_str!("../filters/postfix.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "squid",
        source: r#"file = "/var/log/squid/access.log""#,
        files: &[include_str!("../filters/squid.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "traefik",
        source: r#"file = "/var/log/traefik/access.log""#,
        files: &[include_str!("../filters/traefik.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "vaultwarden",
        source: r#"file = "/srv/vaultwarden/vaultwarden.log""#,
        files: &[include_str!("../filters/vaultwarden.toml")],
        login_page: None,
    },
    BuiltIn {
        name: "web-scanner",
        source: r#"file = "/var/log/nginx/access.log""#,
        files: &[
            include_str!("../filters/web-scanner.toml"),
            include_str!("../filters/web-scanner-caddy.toml"),
            include_str!("../filters/web-scanner-traefik.toml"),
        ],
        login_page: None,
    },
    BuiltIn {
        name: "wordpress",
        source: r#"file = "/var/log/apache2/access.log""#,
        files: LOGIN_PAGE,
        login_page: Some(("WordPress", "/wp-login.php")),
    },
];

impl BuiltIn {
    fn load(&self) -> Result<Filter, String> {
        let mut all: Option<Filter> = None;
        for file in self.files {
            let filter = Filter::load(self.name, &self.fill_in(file))?;
            match &mut all {
                None => all = Some(filter),
                Some(all) => all.shapes.extend(filter.shapes),
            }
        }
        all.ok_or_else(|| format!("filter \"{}\" is empty", self.name))
    }

    fn fill_in(&self, file: &'static str) -> Cow<'static, str> {
        match self.login_page {
            None => file.into(),
            Some((program, page)) => file
                .replace("PROGRAM", program)
                .replace("PAGE", page)
                .into(),
        }
    }

    fn description(&self) -> String {
        let text = self.files.first().map(|file| self.fill_in(file));
        text.and_then(|text| toml::from_str::<FilterFile>(&text).ok())
            .map_or(String::new(), |file| file.description)
    }
}

/// A filter to choose from.
pub struct Choice {
    pub name: String,
    pub description: String,
    /// Where its log usually is, as a line of a `[[watch]]`.
    pub source: &'static str,
}

impl Choice {
    /// What to add to the config.
    pub fn block(&self) -> String {
        format!("[[watch]]\n{}\nfilter = \"{}\"", self.source, self.name)
    }
}

/// Every filter that comes with VortexWall.
pub fn catalog() -> Vec<Choice> {
    let sshd = Choice {
        name: crate::config::SSHD.to_string(),
        description: "Failed SSH logins".to_string(),
        source: r#"service = "sshd""#,
    };
    let others = BUILT_IN.iter().map(|one| Choice {
        name: one.name.to_string(),
        description: one.description(),
        source: one.source,
    });
    std::iter::once(sshd).chain(others).collect()
}

/// What a filter file contains.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterFile {
    description: String,
    #[serde(default)]
    format: Format,
    /// For JSON: the field with the address, unless <IP> is in one.
    ip: Option<String>,
    /// Text with placeholders, or for JSON, fields and what they hold.
    #[serde(rename = "match")]
    matches: Vec<toml::Value>,
    #[serde(default)]
    ignore: Vec<toml::Value>,
    #[serde(default, rename = "example")]
    examples: Vec<Example>,
    #[serde(default)]
    lists: Lists,
}

/// Words of the filter's own: `<NAME>` stands for any of them.
type Lists = BTreeMap<String, Vec<String>>;

fn check_lists(lists: &Lists) -> Result<(), String> {
    for (name, words) in lists {
        let taken = PLACEHOLDERS.iter().any(|(p, _)| *p == format!("<{name}>"));
        if taken || name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(format!(
                "a list can't be called \"{name}\"; use capital letters, and no name that is taken"
            ));
        }
        if words.is_empty() || words.iter().any(String::is_empty) {
            return Err(format!(
                "the list {name} has nothing in it, or an empty word"
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Format {
    #[default]
    Text,
    Json,
}

/// A real log line, and the address to find in it (none if the line must
/// not count).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Example {
    line: String,
    ip: Option<IpAddr>,
}

/// The placeholders, and the characters each one stands for.
const PLACEHOLDERS: [(&str, &str); 5] = [
    ("<IP>", "[0-9a-fA-F:.]+"),
    ("<NUM>", "[0-9]+"),
    ("<TOKEN>", "[A-Za-z0-9._:/+=-]+"),
    ("<SPACE>", " +"),
    ("<TEXT>", ".*"),
];

/// One line shape. Kept twice, reading free text as long as possible and as
/// short as possible: if the two disagree on the address, the line can be
/// read two ways and must not get anyone banned.
#[derive(Clone)]
struct Pattern {
    longest: Regex,
    shortest: Regex,
    /// For each placeholder except <IP>: does it stand for free text?
    free_text: Vec<bool>,
}

impl Pattern {
    fn new(text: &str, lists: &Lists) -> Result<Self, String> {
        match Self::parse(text, lists)? {
            (pattern, 1) => Ok(pattern),
            _ => Err(only_one_address(text)),
        }
    }

    /// The pattern, and how many addresses are in it.
    fn parse(text: &str, lists: &Lists) -> Result<(Self, usize), String> {
        let (mut long, mut short) = ("(?s)^".to_string(), "(?s)^".to_string());
        let mut free_text = Vec::new();
        let mut addresses = 0;
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            let found = PLACEHOLDERS.iter().find(|(name, _)| rest.starts_with(name));
            if let Some((name, class)) = found {
                if *name == "<IP>" {
                    addresses += 1;
                    long.push_str(&format!("(?P<ip>{class})"));
                    short.push_str(&format!("(?P<ip>{class})"));
                } else {
                    let n = free_text.len();
                    long.push_str(&format!("(?P<g{n}>{class})"));
                    short.push_str(&format!("(?P<g{n}>{class}?)"));
                    free_text.push(*name == "<TEXT>");
                }
                rest = &rest[name.len()..];
                continue;
            }
            if let Some(name) = unknown_placeholder(rest) {
                if let Some(words) = lists.get(&name[1..name.len() - 1]) {
                    let words: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
                    let any = format!("(?:{})", words.join("|"));
                    long.push_str(&any);
                    short.push_str(&any);
                    rest = &rest[name.len()..];
                    continue;
                }
                return Err(format!(
                    "{name} is not a placeholder; use <IP>, <NUM>, <TOKEN>, <SPACE>, <TEXT> or a list of your own"
                ));
            }
            let literal = regex::escape(c.encode_utf8(&mut [0; 4]));
            long.push_str(&literal);
            short.push_str(&literal);
            rest = &rest[c.len_utf8()..];
        }
        if addresses > 1 {
            return Err(only_one_address(text));
        }
        let compile = |source: String| Regex::new(&(source + "$")).map_err(|e| e.to_string());
        let pattern = Self {
            longest: compile(long)?,
            shortest: compile(short)?,
            free_text,
        };
        Ok((pattern, addresses))
    }

    fn fits(&self, text: &str) -> bool {
        self.longest.is_match(text)
    }

    /// Both readings of the line.
    fn readings(&self, line: &str) -> [Option<IpAddr>; 2] {
        [&self.longest, &self.shortest].map(|re| re.captures(line)?["ip"].parse().ok())
    }

    fn address(&self, line: &str) -> Option<IpAddr> {
        let [a, b] = self.readings(line);
        if a == b {
            a
        } else {
            None
        }
    }
}

fn only_one_address(text: &str) -> String {
    format!("\"{text}\" must contain <IP> exactly once")
}

/// `<USER>` and the like: most likely a typo or a wrong guess.
fn unknown_placeholder(text: &str) -> Option<&str> {
    let (name, _) = text.strip_prefix('<')?.split_once('>')?;
    let shouting = !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase());
    shouting.then(|| &text[..name.len() + 2])
}

#[derive(Clone)]
pub struct Filter {
    pub description: String,
    /// The formats it understands, usually one.
    shapes: Vec<Shape>,
}

#[derive(Clone)]
enum Shape {
    Text(Text),
    Json(Json),
}

#[derive(Clone)]
struct Text {
    matches: Vec<Pattern>,
    ignore: Vec<Pattern>,
}

impl Filter {
    /// Read a filter and put it through its own examples and a set of forged
    /// lines. Every error names the filter.
    pub fn load(name: &str, toml: &str) -> Result<Self, String> {
        Self::check(toml).map_err(|e| format!("filter \"{name}\": {e}"))
    }

    fn check(toml: &str) -> Result<Self, String> {
        let file: FilterFile = toml::from_str(toml).map_err(|e| e.to_string())?;
        if file.matches.is_empty() {
            return Err("match is empty, so it would never find anything".to_string());
        }
        check_lists(&file.lists)?;
        let shape = match (file.format, &file.ip) {
            (Format::Text, None) => {
                Shape::Text(Text::new(&file.matches, &file.ignore, &file.lists)?)
            }
            (Format::Text, Some(_)) => {
                return Err("ip = is for format = \"json\"; use <IP> in the text".to_string())
            }
            (Format::Json, ip) => Shape::Json(Json::new(
                ip.as_deref(),
                &file.matches,
                &file.ignore,
                &file.lists,
            )?),
        };
        let filter = Self {
            shapes: vec![shape],
            description: file.description,
        };

        for example in &file.examples {
            let found = filter.parse(&example.line);
            if found != example.ip {
                let show = |ip: Option<IpAddr>| ip.map_or("nothing".into(), |ip| ip.to_string());
                return Err(format!(
                    "expected {} but found {} in the example: {}",
                    show(example.ip),
                    show(found),
                    example.line
                ));
            }
        }
        for shape in &filter.shapes {
            match shape {
                Shape::Text(text) => text.attack(&file.matches, &file.examples)?,
                Shape::Json(json) => json.attack(&file.examples)?,
            }
        }
        Ok(filter)
    }

    /// The address that failed to log in, if this line says one did.
    pub fn parse(&self, line: &str) -> Option<IpAddr> {
        self.shapes.iter().find_map(|shape| match shape {
            Shape::Text(text) => text.parse(line),
            Shape::Json(json) => json.parse(line),
        })
    }
}

impl Text {
    fn new(matches: &[toml::Value], ignore: &[toml::Value], lists: &Lists) -> Result<Self, String> {
        let compile = |patterns: &[toml::Value]| -> Result<Vec<Pattern>, String> {
            let text = |p: &toml::Value| match p.as_str() {
                Some(text) => Pattern::new(text, lists),
                None => Err(format!("{p}: fields need format = \"json\"")),
            };
            patterns.iter().map(text).collect()
        };
        Ok(Self {
            matches: compile(matches)?,
            ignore: compile(ignore)?,
        })
    }

    /// Try to fool every pattern, with the examples as a start.
    fn attack(&self, written: &[toml::Value], examples: &[Example]) -> Result<(), String> {
        for (pattern, text) in self.matches.iter().zip(written) {
            let mut tried = false;
            for example in examples {
                if let (Some(ip), Some(_)) = (example.ip, pattern.address(&example.line)) {
                    tried = true;
                    if let Some(forged) = self.fooled_by(pattern, &example.line, ip) {
                        return Err(format!(
                            "a stranger could fool this filter into banning someone else, \
                             with a line like: {forged}"
                        ));
                    }
                }
            }
            if !tried {
                return Err(format!("no example with an ip fits {text}; add one"));
            }
        }
        Ok(())
    }

    /// Play the attacker: put every piece of a genuine line that holds an
    /// address, but someone else's, wherever the pattern allows other text.
    /// Returns the first line that gets the wrong address accepted.
    fn fooled_by(&self, pattern: &Pattern, line: &str, real: IpAddr) -> Option<String> {
        let mut victim: IpAddr = [198, 51, 100, 66].into();
        if victim == real {
            victim = [198, 51, 100, 67].into();
        }
        let captures = pattern.longest.captures(line)?;
        let spot = captures.name("ip")?;
        let fake = format!("{}{victim}{}", &line[..spot.start()], &line[spot.end()..]);
        let (from, to) = (spot.start(), spot.start() + victim.to_string().len());

        // Cut only where a word or symbol starts or ends.
        let cuts: Vec<usize> = std::iter::once(0)
            .chain(
                fake.char_indices()
                    .zip(fake.chars().skip(1))
                    .filter_map(|((at, a), b)| {
                        let inside_word = a.is_alphanumeric() && b.is_alphanumeric();
                        (!inside_word).then_some(at + a.len_utf8())
                    }),
            )
            .chain([fake.len()])
            .collect();
        let starts: Vec<usize> = cuts.iter().copied().filter(|c| *c <= from).collect();
        let ends: Vec<usize> = cuts.iter().copied().filter(|c| *c >= to).collect();

        for (n, free) in pattern.free_text.iter().enumerate() {
            let hole = captures.name(&format!("g{n}"))?;
            for start in &starts {
                for end in &ends {
                    let payload = &fake[*start..*end];
                    // The program itself vouches for what these can hold.
                    if !free && !payload.bytes().all(is_token_byte) {
                        continue;
                    }
                    let forged =
                        format!("{}{payload}{}", &line[..hole.start()], &line[hole.end()..]);
                    let fooled = self
                        .matches
                        .iter()
                        .flat_map(|p| p.readings(&forged))
                        .flatten()
                        .any(|ip| ip != real);
                    if fooled {
                        return Some(forged);
                    }
                }
            }
        }
        None
    }

    fn parse(&self, line: &str) -> Option<IpAddr> {
        let ip = self.matches.iter().find_map(|p| p.address(line))?;
        let ignored = self.ignore.iter().any(|p| p.fits(line));
        (!ignored).then_some(ip)
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._:/+=-".contains(&b)
}

/// A built-in filter, or `<name>.toml` from the user's own folder. With
/// `enforce`, that file must be one only root can change.
pub fn find(name: &str, dir: &Path, enforce: bool) -> Result<Filter, String> {
    if let Some(built_in) = BUILT_IN.iter().find(|b| b.name == name) {
        return built_in.load();
    }
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    if name.is_empty() || !name.bytes().all(plain) {
        return Err(format!(
            "filter name \"{name}\" may only use lowercase letters, digits, - and _"
        ));
    }
    let path = dir.join(name).with_extension("toml");
    let text = std::fs::read_to_string(&path).map_err(|e| {
        let known: Vec<&str> = BUILT_IN.iter().map(|b| b.name).collect();
        format!(
            "no filter \"{name}\": {}: {e} (built in: sshd, {})",
            path.display(),
            known.join(", ")
        )
    })?;
    if enforce {
        crate::config::check_trusted(&path)?;
    }
    Filter::load(name, &text)
}

#[cfg(test)]
mod tests;
