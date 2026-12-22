//! Deterministic YAML emission. Only what compose needs: nested maps with
//! sorted keys, string lists, scalars. No parser — generation only.
//! Byte-identical output for identical input is a hard requirement
//! (golden tests, clean diffs), so ordering comes from BTreeMap and
//! fixed struct field order, never HashMap iteration.

use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq)]
pub enum Yaml {
    Scalar(String),
    Int(i64),
    List(Vec<Yaml>),
    Map(BTreeMap<String, Yaml>),
}

impl From<&str> for Yaml {
    fn from(s: &str) -> Self {
        Yaml::Scalar(s.to_owned())
    }
}
impl From<String> for Yaml {
    fn from(s: String) -> Self {
        Yaml::Scalar(s)
    }
}
impl From<bool> for Yaml {
    fn from(b: bool) -> Self {
        Yaml::Scalar(if b { "true" } else { "false" }.into())
    }
}

/// Quote when YAML would reinterpret the scalar: ports (`127.0.0.1:8096:8096`
/// is fine plain, but `6881:6881/udp` too; leading digit + colon is the
/// sexagesimal trap in YAML 1.1 parsers), `${...}` interpolation, `*`,
/// `#`, leading special chars, empty, bool/null lookalikes, `key: value`.
fn needs_quote(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
    ) {
        return true;
    }
    // Pure number / port-range lookalikes stay quoted when they contain ':'
    // or could parse as int/float where a string is meant (e.g. "8080").
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if s.contains("${") || s.contains(": ") || s.contains(" #") {
        return true;
    }
    let first = s.chars().next().unwrap();
    if "!&*?|>%@`\"'#,[]{}:-".contains(first) {
        // '-' only dangerous when followed by space; be conservative.
        return true;
    }
    // host:container port specs and user:group — quote, compose examples do.
    if s.contains(':') && s.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return true;
    }
    s.chars().any(|c| c.is_control())
}

fn scalar(s: &str) -> String {
    if needs_quote(s) {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                c if c.is_control() => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    } else {
        s.to_owned()
    }
}

fn emit(node: &Yaml, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    match node {
        Yaml::Scalar(s) => {
            out.push_str(&scalar(s));
            out.push('\n');
        }
        Yaml::Int(n) => {
            let _ = writeln!(out, "{n}");
        }
        Yaml::List(items) => {
            if items.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in items {
                match item {
                    Yaml::Scalar(s) => {
                        let _ = writeln!(out, "{pad}- {}", scalar(s));
                    }
                    Yaml::Int(n) => {
                        let _ = writeln!(out, "{pad}- {n}");
                    }
                    Yaml::List(_) | Yaml::Map(_) => {
                        // Block sequence of maps: "- key: value" first line.
                        let mut inner = String::new();
                        emit(item, indent + 1, &mut inner);
                        let inner_pad = "  ".repeat(indent + 1);
                        let mut lines = inner.lines();
                        if let Some(first) = lines.next() {
                            let _ = writeln!(
                                out,
                                "{pad}- {}",
                                first.strip_prefix(&inner_pad).unwrap_or(first)
                            );
                            for line in lines {
                                out.push_str(line);
                                out.push('\n');
                            }
                        }
                    }
                }
            }
        }
        Yaml::Map(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for (key, value) in map {
                match value {
                    Yaml::Scalar(s) => {
                        let _ = writeln!(out, "{pad}{key}: {}", scalar(s));
                    }
                    Yaml::Int(n) => {
                        let _ = writeln!(out, "{pad}{key}: {n}");
                    }
                    Yaml::List(items) if items.is_empty() => {
                        let _ = writeln!(out, "{pad}{key}: []");
                    }
                    Yaml::Map(m) if m.is_empty() => {
                        let _ = writeln!(out, "{pad}{key}: {{}}");
                    }
                    _ => {
                        let _ = writeln!(out, "{pad}{key}:");
                        emit(value, indent + 1, out);
                    }
                }
            }
        }
    }
}

pub fn render(root: &Yaml) -> String {
    let mut out = String::with_capacity(8192);
    emit(root, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_traps() {
        assert_eq!(scalar("127.0.0.1:8096:8096"), "\"127.0.0.1:8096:8096\"");
        assert_eq!(scalar("8080"), "\"8080\"");
        assert_eq!(scalar("true"), "\"true\"");
        assert_eq!(scalar("unless-stopped"), "unless-stopped");
        assert_eq!(scalar("${PUID}"), "\"${PUID}\"");
        assert_eq!(scalar("lscr.io/linuxserver/sonarr"), "lscr.io/linuxserver/sonarr");
        assert_eq!(scalar(""), "\"\"");
    }

    #[test]
    fn sorted_and_stable() {
        let mut m = BTreeMap::new();
        m.insert("b".into(), Yaml::from("2"));
        m.insert("a".into(), Yaml::from("1"));
        let y = Yaml::Map(m);
        assert_eq!(render(&y), render(&y));
        assert!(render(&y).starts_with("a:"));
    }
}
