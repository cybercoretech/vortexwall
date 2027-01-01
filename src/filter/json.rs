//! Filters for programs that log one JSON object per line. The fields keep
//! what the program says apart from what a visitor says, as long as the
//! address is taken from a field only the program fills in.

use super::{Example, Lists, Pattern, Text};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone)]
pub struct Json {
    /// The field with the address, unless every match has <IP> in one.
    ip: Option<String>,
    matches: Vec<Fields>,
    ignore: Vec<Fields>,
}

/// Fields that must all be there, by their path ("request.client_ip").
type Fields = Vec<(String, Want)>;

/// What a field must hold.
#[derive(Clone)]
enum Want {
    Number(i64),
    Bool(bool),
    Text(Pattern),
    /// Text with the address in it, and how the filter wrote it.
    Address(Pattern, String),
    OneOf(Vec<Want>),
}

impl Json {
    pub fn new(
        ip: Option<&str>,
        matches: &[toml::Value],
        ignore: &[toml::Value],
        lists: &Lists,
    ) -> Result<Self, String> {
        let name = ip.unwrap_or_default().to_lowercase();
        if name.contains("header") || name.contains("forwarded") {
            return Err(format!(
                "ip = \"{name}\" is something a visitor can send, so they could get anyone banned. \
                 Use the field with the address the program itself settled on"
            ));
        }
        let compile = |all: &[toml::Value]| {
            all.iter()
                .map(|table| fields(table, lists))
                .collect::<Result<_, _>>()
        };
        let json = Self {
            ip: ip.map(str::to_string),
            matches: compile(matches)?,
            ignore: compile(ignore)?,
        };
        let wanted = usize::from(ip.is_none());
        let addresses = |fields: &Fields| fields.iter().filter(|f| f.1.has_address()).count();
        if json.matches.iter().any(|m| addresses(m) != wanted) {
            return Err(
                "format = \"json\" needs either ip =, the field with the address, \
                        or <IP> in one field of every match"
                    .to_string(),
            );
        }
        if json.ignore.iter().any(|m| addresses(m) != 0) {
            return Err("<IP> can't be used in ignore; <TEXT> does the same there".to_string());
        }
        Ok(json)
    }

    pub fn parse(&self, line: &str) -> Option<IpAddr> {
        let Strict(entry) = serde_json::from_str(line).ok()?;
        if self.ignore.iter().any(|fields| fits(&entry, fields)) {
            return None;
        }
        let found = self.matches.iter().find(|fields| fits(&entry, fields))?;
        match &self.ip {
            Some(ip) => address(find(&entry, ip)?.as_str()?),
            None => found.iter().find_map(|(path, want)| match want {
                Want::Address(pattern, _) => pattern.address(find(&entry, path)?.as_str()?),
                _ => None,
            }),
        }
    }

    /// Every match needs an example, and text with an address in it has to
    /// stand the same forgeries as a whole line.
    pub fn attack(&self, examples: &[Example]) -> Result<(), String> {
        if let Some(n) = self.untested(examples) {
            return Err(format!(
                "no example with an ip fits match number {n}; add one"
            ));
        }
        for (path, want) in self.matches.iter().flatten() {
            let Want::Address(pattern, written) = want else {
                continue;
            };
            let texts: Vec<Example> = examples
                .iter()
                .filter_map(|example| {
                    let entry: Value = serde_json::from_str(&example.line).ok()?;
                    Some(Example {
                        line: find(&entry, path)?.as_str()?.to_string(),
                        ip: example.ip,
                    })
                })
                .collect();
            let text = Text {
                matches: vec![pattern.clone()],
                ignore: Vec::new(),
            };
            text.attack(&[toml::Value::String(written.clone())], &texts)?;
        }
        Ok(())
    }

    /// The first `match` no example with an address fits, by its number.
    fn untested(&self, examples: &[Example]) -> Option<usize> {
        let entries: Vec<Value> = examples
            .iter()
            .filter(|e| e.ip.is_some())
            .filter_map(|e| serde_json::from_str(&e.line).ok())
            .collect();
        let unused = |fields: &Fields| !entries.iter().any(|entry| fits(entry, fields));
        self.matches.iter().position(unused).map(|n| n + 1)
    }
}

fn fits(entry: &Value, fields: &Fields) -> bool {
    let held = |(path, want): &(String, Want)| find(entry, path).is_some_and(|v| want.holds(v));
    fields.iter().all(held)
}

/// An address, also in the "address:port" some programs write.
fn address(text: &str) -> Option<IpAddr> {
    let with_port = |_| text.parse::<SocketAddr>().map(|a| a.ip());
    let ip: IpAddr = text.parse().or_else(with_port).ok()?;
    Some(ip.to_canonical())
}

/// The value at a path. A name in the log may contain dots itself.
fn find<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let object = value.as_object()?;
    object.get(path).or_else(|| {
        path.match_indices('.')
            .find_map(|(dot, _)| find(object.get(&path[..dot])?, &path[dot + 1..]))
    })
}

fn fields(table: &toml::Value, lists: &Lists) -> Result<Fields, String> {
    let Some(table) = table.as_table() else {
        return Err(format!(
            "with format = \"json\", match and ignore take fields, like {{ status = 401 }}, not {table}"
        ));
    };
    let mut fields = Vec::new();
    flatten("", table, lists, &mut fields)?;
    if fields.is_empty() {
        return Err("an empty match or ignore would fit every line".to_string());
    }
    Ok(fields)
}

/// `a.b = 1` and `"a.b" = 1` mean the same.
fn flatten(
    prefix: &str,
    table: &toml::Table,
    lists: &Lists,
    fields: &mut Fields,
) -> Result<(), String> {
    for (name, value) in table {
        let path = format!("{prefix}{name}");
        match value {
            toml::Value::Table(inner) => flatten(&format!("{path}."), inner, lists, fields)?,
            value => {
                let want = Want::new(value, lists).map_err(|e| format!("{path}: {e}"))?;
                fields.push((path, want));
            }
        }
    }
    Ok(())
}

impl Want {
    fn new(value: &toml::Value, lists: &Lists) -> Result<Self, String> {
        match value {
            toml::Value::Integer(n) => Ok(Want::Number(*n)),
            toml::Value::Boolean(b) => Ok(Want::Bool(*b)),
            toml::Value::String(text) => match Pattern::parse(text, lists)? {
                (pattern, 0) => Ok(Want::Text(pattern)),
                (pattern, _) => Ok(Want::Address(pattern, text.clone())),
            },
            toml::Value::Array(any) if !any.is_empty() => {
                let any: Vec<Want> = any.iter().map(|one| Want::new(one, lists)).collect::<Result<_, _>>()?;
                if any.iter().any(Want::has_address) {
                    return Err("<IP> can't be used in a list".to_string());
                }
                Ok(Want::OneOf(any))
            }
            other => Err(format!(
                "{other} can't be compared; use text, a whole number, true, false, or a list of those"
            )),
        }
    }

    fn has_address(&self) -> bool {
        matches!(self, Want::Address(..))
    }

    /// For a field that is a list itself, one item is enough.
    fn holds(&self, value: &Value) -> bool {
        match (self, value) {
            (_, Value::Array(items)) => items.iter().any(|item| self.holds(item)),
            (Want::OneOf(any), value) => any.iter().any(|want| want.holds(value)),
            (Want::Number(n), value) => value.as_i64() == Some(*n),
            (Want::Bool(b), value) => value.as_bool() == Some(*b),
            (Want::Text(pattern) | Want::Address(pattern, _), Value::String(text)) => {
                pattern.fits(text)
            }
            (Want::Text(_) | Want::Address(..), _) => false,
        }
    }
}

/// JSON in which no name is given twice. Programs that build JSON without
/// escaping quotes let a username add fields; the real one is then still
/// there too, so such a line counts for nothing.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON without repeated names")
    }

    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Strict(items.into()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut object = Map::new();
        while let Some((name, Strict(value))) = map.next_entry::<String, Strict>()? {
            if object.insert(name, value).is_some() {
                return Err(A::Error::custom("a name is given twice"));
            }
        }
        Ok(Strict(object.into()))
    }
}
