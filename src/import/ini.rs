//! Reads fail2ban's settings the way fail2ban does: several files layered
//! over each other, `[INCLUDES]`, a `[DEFAULT]` section and `%(name)s`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

type Section = BTreeMap<String, String>;

/// How deep `%(name)s` may refer to settings that refer to others.
const MAX_DEPTH: usize = 10;

#[derive(Default)]
pub struct Ini {
    defaults: Section,
    sections: BTreeMap<String, Section>,
    /// What a later file replaced, for `%(known/name)s`.
    known: BTreeMap<String, Section>,
    pub files: usize,
}

impl Ini {
    /// `name`.conf, `name`.d/*.conf, `name`.local, `name`.d/*.local; later
    /// ones win.
    pub fn read(dir: &Path, name: &str) -> Result<Ini, String> {
        let mut files = Vec::new();
        for ending in ["conf", "local"] {
            files.push(dir.join(format!("{name}.{ending}")));
            files.extend(files_in(&dir.join(format!("{name}.d")), ending));
        }
        let mut all = Ini::default();
        for file in files.iter().filter(|file| file.exists()) {
            all.add(file, &mut Vec::new())?;
        }
        Ok(all)
    }

    /// Add one file, with the ones it includes before and after it.
    fn add(&mut self, file: &Path, parents: &mut Vec<PathBuf>) -> Result<(), String> {
        let raw = fs::read(file).map_err(|e| format!("can't read {}: {e}", file.display()))?;
        let one = parse(&String::from_utf8_lossy(&raw));
        let includes = one.sections.get("INCLUDES");
        let listed = |when: &str| -> Vec<PathBuf> {
            let dir = file.parent().unwrap_or(Path::new("/"));
            let names = includes.and_then(|i| i.get(when));
            names
                .into_iter()
                .flat_map(|names| names.lines())
                .filter(|name| !name.is_empty())
                .flat_map(|name| [dir.join(name), dir.join(name).with_extension("local")])
                .collect()
        };
        let (mut before, mut after) = (listed("before"), listed("after"));
        before.dedup();
        after.dedup();

        parents.push(file.to_path_buf());
        for include in before {
            self.include(&include, parents)?;
        }
        self.merge(one);
        for include in after {
            self.include(&include, parents)?;
        }
        parents.pop();
        Ok(())
    }

    fn include(&mut self, file: &Path, parents: &mut Vec<PathBuf>) -> Result<(), String> {
        if !file.exists() || parents.iter().any(|parent| parent == file) {
            return Ok(());
        }
        self.add(file, parents)
    }

    fn merge(&mut self, other: Ini) {
        self.files += 1;
        self.defaults.extend(other.defaults);
        for (name, settings) in other.sections {
            let section = self.sections.entry(name.clone()).or_default();
            for (key, value) in settings {
                if let Some(old) = section.insert(key.clone(), value) {
                    self.known.entry(name.clone()).or_default().insert(key, old);
                }
            }
        }
    }

    pub fn sections(&self) -> impl Iterator<Item = &String> {
        self.sections.keys()
    }

    /// A setting of a section, or else its default, with every `%(name)s`
    /// filled in. `None` if it isn't set, an error if it can't be worked out.
    pub fn get(&self, section: &str, key: &str) -> Result<Option<String>, String> {
        match self.raw(section, key) {
            Some(value) => self.fill_in(section, value, 0).map(Some),
            None => Ok(None),
        }
    }

    fn raw(&self, section: &str, key: &str) -> Option<&String> {
        let own = self.sections.get(section).and_then(|s| s.get(key));
        own.or_else(|| self.defaults.get(key))
    }

    /// What `%(name)s` stands for; `name` may be "section/name".
    fn lookup(&self, section: &str, name: &str) -> Option<String> {
        if name == "__name__" {
            return Some(section.to_string());
        }
        let name = match name.split_once('/') {
            None => return self.raw(section, &name.to_lowercase()).cloned(),
            Some((from, name)) => {
                let name = name.to_lowercase();
                let found = match from.to_lowercase().as_str() {
                    "default" => None,
                    "known" => self.known.get(section).and_then(|s| s.get(&name)),
                    _ => self.sections.get(from).and_then(|s| s.get(&name)),
                };
                if found.is_some() {
                    return found.cloned();
                }
                name
            }
        };
        self.defaults.get(&name).cloned()
    }

    fn fill_in(&self, section: &str, value: &str, depth: usize) -> Result<String, String> {
        if depth > MAX_DEPTH {
            return Err("it refers to itself".to_string());
        }
        let mut done = String::new();
        let mut rest = value;
        while let Some(at) = rest.find('%') {
            done.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            if let Some(after) = rest.strip_prefix('%') {
                done.push('%');
                rest = after;
            } else if let Some((name, after)) =
                rest.strip_prefix('(').and_then(|r| r.split_once(")s"))
            {
                let found = self
                    .lookup(section, name)
                    .ok_or_else(|| format!("there is no setting called {name}"))?;
                done.push_str(&self.fill_in(section, &found, depth + 1)?);
                // Values that refer to themselves twice would double in size
                // at every step.
                if done.len() > 64 * 1024 {
                    return Err("it is far too long".to_string());
                }
                rest = after;
            } else {
                return Err("it has a % that fail2ban doesn't allow".to_string());
            }
        }
        done.push_str(rest);
        Ok(done)
    }
}

fn files_in(dir: &Path, ending: &str) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let mut files: Vec<PathBuf> = entries
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|e| e == ending))
        .collect();
    files.sort();
    files
}

fn parse(text: &str) -> Ini {
    let mut ini = Ini::default();
    let mut section: Option<String> = None;
    let mut key: Option<(String, usize)> = None;
    for line in text.lines() {
        let content = line.trim();
        if content.starts_with(['#', ';']) {
            continue;
        }
        // A comment later in the line needs a space before its semicolon.
        let content = match content.find(" ;").or_else(|| content.find("\t;")) {
            Some(at) => content[..at].trim_end(),
            None => content,
        };
        if content.is_empty() {
            continue;
        }
        let name = section.clone();
        let into = match name.as_deref() {
            None | Some("DEFAULT") => &mut ini.defaults,
            Some(name) => ini.sections.entry(name.to_string()).or_default(),
        };
        let indent = line.len() - line.trim_start().len();
        // Further in than the setting above it: more of that setting.
        if let Some((key, _)) = key.as_ref().filter(|(_, above)| indent > *above) {
            if let Some(value) = into.get_mut(key) {
                value.push('\n');
                value.push_str(content);
            }
            continue;
        }
        if let Some(name) = content.strip_prefix('[').and_then(|c| c.split_once(']')) {
            section = Some(name.0.to_string());
            key = None;
        } else if let Some((name, value)) = content.split_once(['=', ':']) {
            let name = name.trim().to_lowercase();
            into.insert(name.clone(), value.trim().to_string());
            key = Some((name, indent));
        }
    }
    ini
}
