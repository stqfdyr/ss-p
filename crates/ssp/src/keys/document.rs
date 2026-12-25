//! Configuration text edited in place: comments and layout stay.

use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, Value};

use super::{Effective, Error, KeyPath, get, masked};
use crate::config::{self, TomlError, from_toml};

/// Configuration text: the values, defaults marked `# default`.
///
/// # Errors
/// The values do not make TOML; a bug.
pub fn render(effective: &Effective) -> Result<String, Error> {
    let mut doc = document(&toml::to_string(&effective.config)?)?;
    for key in &effective.defaults {
        if let Ok(key) = key.parse::<KeyPath>()
            && let Ok(Some(holder)) = find(doc.as_table_mut(), &key)
            && let Some(Item::Value(value)) = holder.table.get_mut(key.name())
        {
            value.decor_mut().set_suffix(" # default");
        }
    }
    Ok(doc.to_string())
}

/// A value given on the command line, trimmed: TOML when it reads as a
/// value, else the text as a string. A date is a string too: no key takes a
/// date. Text that starts like a TOML string, array or table must be one,
/// so that a stray quote or comment does not end up in a string; a
/// bracketed IPv6 address (`[::]:8388`) is the exception.
///
/// # Errors
/// The text starts as TOML does and is not TOML.
pub fn parse_value(text: &str) -> Result<Value, Error> {
    let text = text.trim();
    match text.parse::<Value>() {
        Ok(Value::Datetime(_)) => Ok(Value::from(text)),
        Ok(mut value) => {
            value.decor_mut().clear();
            Ok(value)
        }
        Err(e) if text.starts_with(['"', '\'', '[', '{']) && !bracketed_address(text) => {
            Err(Error::Value(e.message().trim_end().to_owned()))
        }
        Err(_) => Ok(Value::from(text)),
    }
}

/// `[::1]:53` or `[::1]`.
fn bracketed_address(text: &str) -> bool {
    text.parse::<std::net::SocketAddr>().is_ok()
        || text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
}

/// How a table is written. A multi-line inline table (TOML 1.1) is edited
/// without relaying it out: its comments sit in the decor that would be
/// reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `[name]`, or the document itself.
    Section,
    /// `{ ... }` on one line.
    Line,
    /// `{ ... }` over several lines.
    Lines,
}

/// A table in a document.
struct Holder<'a> {
    table: &'a mut dyn TableLike,
    form: Form,
}

impl<'a> Holder<'a> {
    /// The document itself.
    fn top(table: &'a mut Table) -> Self {
        Self {
            table,
            form: Form::Section,
        }
    }

    /// The table `item`, at `path`; an error if it is something else.
    fn new(item: &'a mut Item, path: &str) -> Result<Self, Error> {
        match item {
            Item::Table(table) => Ok(Self::top(table)),
            Item::Value(Value::InlineTable(table)) => {
                let form = if table.to_string().contains('\n') {
                    Form::Lines
                } else {
                    Form::Line
                };
                if form == Form::Line && table.is_empty() {
                    // The space in `{ }` would follow that of the first key.
                    table.set_trailing("");
                }
                Ok(Self { table, form })
            }
            _ => Err(Error::NotATable(path.to_owned())),
        }
    }

    /// An empty table to go in this one, written the same way.
    fn empty_table(&self) -> Item {
        if self.form == Form::Section {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        } else {
            Item::Value(Value::InlineTable(InlineTable::new()))
        }
    }
}

/// The table that holds `key`; `None` when the document lacks it.
fn find<'a>(root: &'a mut Table, key: &KeyPath) -> Result<Option<Holder<'a>>, Error> {
    let mut holder = Holder::top(root);
    for (name, path) in key.tables() {
        let Some(item) = holder.table.get_mut(name) else {
            return Ok(None);
        };
        holder = Holder::new(item, path)?;
    }
    Ok(Some(holder))
}

/// The table that holds `key`, made with those on the way to it where missing.
fn find_or_make<'a>(root: &'a mut Table, key: &KeyPath) -> Result<Holder<'a>, Error> {
    let mut holder = Holder::top(root);
    for (name, path) in key.tables() {
        let empty = holder.empty_table();
        holder = Holder::new(holder.table.entry(name).or_insert(empty), path)?;
    }
    Ok(holder)
}

/// The byte order mark some editors start a file with.
const BOM: char = '\u{feff}';

fn document(text: &str) -> Result<DocumentMut, Error> {
    text.parse()
        .map_err(|e: toml_edit::TomlError| TomlError::new(text, e.span(), e.message()).into())
}

/// `text` with `key` set to `value`, and the value as it reads back, masked
/// as by [`super::effective`]. Comments and layout are kept, the comment
/// trailing a replaced value included; those inside it go with it. Missing
/// tables are made. A table given inline is written as a section where the
/// file has sections.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn set(text: &str, key: &KeyPath, value: Value) -> Result<(String, toml::Value), Error> {
    let mut doc = document(text)?;
    let Holder { table, form } = find_or_make(doc.as_table_mut(), key)?;
    if let Some(old) = table.get_mut(key.name()) {
        replace(old, value);
    } else {
        table.insert(key.name(), fresh(value, form));
        if form == Form::Line {
            // One line holds no comments: laid out afresh, the space before
            // `}` stays at the end.
            table.fmt();
        }
    }
    let text = written(&doc, text);
    // The edit must read back where it was meant to land.
    let table = masked(from_toml(&text)?, Some(&config::defaults()?), "");
    let landed = get(&table, key)
        .map_err(|e| Error::NotLanded(Box::new(e)))?
        .clone();
    Ok((text, landed))
}

/// `value` in place of `old`, in `old`'s form: sections stay sections.
fn replace(old: &mut Item, value: Value) {
    match old {
        Item::Value(v) => {
            let decor = v.decor().clone();
            *v = value;
            *v.decor_mut() = decor;
        }
        Item::Table(t) => {
            let decor = t.decor().clone();
            *old = fresh(value, Form::Section);
            if let Item::Table(t) = old {
                *t.decor_mut() = decor;
            }
        }
        Item::ArrayOfTables(_) | Item::None => *old = fresh(value, Form::Section),
    }
}

/// An item for `value` in a table of `form`: an inline table given to a section
/// becomes a section.
fn fresh(value: Value, form: Form) -> Item {
    match value {
        Value::InlineTable(t) if form == Form::Section => {
            let mut table = t.into_table();
            table.fmt();
            Item::Table(table)
        }
        value => Item::Value(value),
    }
}

/// `text` without `key`; `None` when it does not set the key. Comments
/// above the key go with it.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn unset(text: &str, key: &KeyPath) -> Result<Option<String>, Error> {
    let mut doc = document(text)?;
    let Some(Holder { table, form }) = find(doc.as_table_mut(), key)? else {
        return Ok(None);
    };
    if table.remove(key.name()).is_none() {
        return Ok(None);
    }
    if form == Form::Line {
        table.fmt();
    }
    Ok(Some(written(&doc, text)))
}

/// `doc` with the byte order mark and the line ends of `text`, which the
/// parser drops: CR LF where every line of it ends so.
fn written(doc: &DocumentMut, text: &str) -> String {
    let mut new = doc.to_string();
    let crlf = text.matches("\r\n").count();
    if crlf > 0 && crlf == text.matches('\n').count() {
        new = new.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    if text.starts_with(BOM) && !new.starts_with(BOM) {
        new.insert(0, BOM);
    }
    new
}

#[cfg(test)]
mod tests {
    use super::{super::effective, *};
    use crate::mask;

    fn key(text: &str) -> KeyPath {
        text.parse().unwrap()
    }

    #[test]
    fn parse_value_takes_toml_or_else_a_string() {
        let value = |text: &str| parse_value(text).unwrap().to_string();
        assert_eq!(value("5"), "5");
        assert_eq!(value("-1"), "-1");
        assert_eq!(value("true"), "true");
        assert_eq!(value("10s"), "\"10s\"");
        assert_eq!(value("\"x\""), "\"x\"");
        assert_eq!(value("debug"), "\"debug\"");
        assert_eq!(value("1.1.1.1"), "\"1.1.1.1\"");
        assert_eq!(
            value("2022-blake3-aes-128-gcm"),
            "\"2022-blake3-aes-128-gcm\""
        );
        assert_eq!(value("2024-01-01"), "\"2024-01-01\"", "no key takes a date");
        assert_eq!(value(""), "\"\"");
        assert_eq!(value(" debug "), "\"debug\"", "trimmed as values are");
        assert_eq!(value(" [ 1, 2 ] "), "[ 1, 2 ]");
        assert!(parse_value("{ a = 1 }").unwrap().is_inline_table());
        assert_eq!(value("[::]:8388"), "\"[::]:8388\"");
        assert_eq!(value("[::1]"), "\"[::1]\"");
        let err = |text: &str| parse_value(text).unwrap_err().to_string();
        assert!(!err("\"secret").contains("secret"));
        // What starts as TOML must be TOML: no quotes or comments in strings.
        for bad in ["\"5m\" # moved", "\"x", "'x", "[1,", "{ a = }", "[::1"] {
            assert!(err(bad).starts_with("not a TOML value ("), "{bad}");
        }
    }

    #[test]
    fn edits_keep_line_ends_and_the_byte_order_mark() {
        let text = "\u{feff}# top\nlog = { level = \"info\" }\n[tcp]\nkeepalive = 5 # s\n";
        let crlf = text.replace('\n', "\r\n");
        let edited = |text: &str| {
            let (text, _) = set(text, &key("tcp.keepalive"), parse_value("7").unwrap()).unwrap();
            let (text, _) = set(&text, &key("udp.enabled"), parse_value("true").unwrap()).unwrap();
            unset(&text, &key("log")).unwrap().unwrap()
        };
        let plain = edited(text);
        assert!(plain.starts_with(BOM), "{plain:?}");
        assert!(plain.contains("keepalive = 7 # s\n"), "{plain:?}");
        assert_eq!(edited(&crlf), plain.replace('\n', "\r\n"));
        // Nothing to change: the text as it was.
        let (same, _) = set(&crlf, &key("tcp.keepalive"), parse_value("5").unwrap()).unwrap();
        assert_eq!(same, crlf);
    }

    #[test]
    fn set_keeps_comments_and_the_layout() {
        let text = "# top\nmethod = \"m\"\nlisten = [\"[::]:8388\"]\n\n[tcp] # timeouts\n# idle\nidle_timeout = \"5m\" # clients\n";
        let set_ = |text: &str, k: &str, v: &str| set(text, &key(k), parse_value(v).unwrap());
        // A replaced value keeps its comments.
        let (out, landed) = set_(text, "tcp.idle_timeout", "10m").unwrap();
        assert_eq!(out, text.replace("\"5m\"", "\"10m\""));
        assert_eq!(landed.as_str(), Some("10m"));
        let (out, landed) = set_("", "pks", "SECRET").unwrap();
        assert_eq!(out, "pks = \"SECRET\"\n");
        assert_eq!(landed.as_str(), Some(mask::psk("SECRET").as_str()));
        // A new key goes into its table; a new table at the end.
        let (out, _) = set_(text, "tcp.keepalive", "0").unwrap();
        assert!(
            out.contains("idle_timeout = \"5m\" # clients\nkeepalive = 0\n"),
            "{out}"
        );
        let (out, _) = set_(text, "log.level", "debug").unwrap();
        assert!(
            out.ends_with("# clients\n\n[log]\nlevel = \"debug\"\n"),
            "{out}"
        );
        // An array is set whole.
        let (out, landed) = set_(text, "listen", "[\"[::]:1\", \"[::]:2\"]").unwrap();
        assert!(out.contains("listen = [\"[::]:1\", \"[::]:2\"]\n"), "{out}");
        assert_eq!(landed.as_array().map(Vec::len), Some(2));
        // Within an inline table, one given inline is written as given.
        let (out, _) = set_("tcp = { a = 1 }\n", "tcp.b", "{x=1}").unwrap();
        assert_eq!(out, "tcp = { a = 1, b = {x=1} }\n");
        // A section given whole stays a section; created ones too.
        let (out, _) = set_(text, "dns", "{ servers = [\"1.1.1.1\"] }").unwrap();
        assert!(out.ends_with("\n[dns]\nservers = [\"1.1.1.1\"]\n"), "{out}");
        let (out, _) = set_(text, "tcp", "{ idle_timeout = \"1m\" }").unwrap();
        assert!(
            out.contains("[tcp] # timeouts\nidle_timeout = \"1m\"\n"),
            "{out}"
        );
        // Dotted keys and inline tables keep their form.
        let (out, _) = set_("tcp.idle_timeout = \"5m\"\n", "tcp.keepalive", "\"9s\"").unwrap();
        assert_eq!(out, "tcp.idle_timeout = \"5m\"\ntcp.keepalive = \"9s\"\n");
        let (out, _) = set_(
            "tcp = { idle_timeout = \"5m\" }\n",
            "tcp.keepalive",
            "\"9s\"",
        )
        .unwrap();
        assert_eq!(out, "tcp = { idle_timeout = \"5m\", keepalive = \"9s\" }\n");
        // Nothing goes under a value.
        assert_eq!(
            set_(text, "listen.x", "1").unwrap_err().to_string(),
            "listen is a value: nothing is under it"
        );
        assert!(set_("a = ", "a", "1").is_err());
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "a list of cases")]
    fn unset_removes_keys() {
        let text = "listen = [\"a\", \"b\"]\n[tcp]\n# idle\nidle_timeout = \"5m\"\nkeepalive = 0\n\
                    [dns]\nservers = [\"x\", \"y\"]\n";
        let unset_ = |k: &str| unset(text, &key(k));
        assert_eq!(
            unset_("tcp.idle_timeout").unwrap().unwrap(),
            text.replace("# idle\nidle_timeout = \"5m\"\n", "")
        );
        assert_eq!(
            unset_("dns.servers").unwrap().unwrap(),
            text.replace("servers = [\"x\", \"y\"]\n", "")
        );
        assert_eq!(
            unset_("tcp").unwrap().unwrap(),
            "listen = [\"a\", \"b\"]\n[dns]\nservers = [\"x\", \"y\"]\n"
        );
        // No setting is an array of tables: one left in a file goes whole.
        let tables = "[[a.b]]\nc = 1\n";
        assert!(unset(tables, &key("a.b.c")).is_err());
        assert_eq!(unset(tables, &key("a.b")).unwrap().unwrap(), "");
        for absent in ["tcp.fast_open", "log.level", "log"] {
            assert_eq!(unset_(absent).unwrap(), None, "{absent}");
        }
        assert_eq!(
            unset(
                "tcp = { idle_timeout = \"5m\", keepalive = 0 }\n",
                &key("tcp.keepalive")
            )
            .unwrap()
            .unwrap(),
            "tcp = { idle_timeout = \"5m\" }\n"
        );
        // A multi-line inline table keeps its other comments; the one after
        // the comma before the removed pair goes with it.
        let multi = "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n  keepalive = 0,\n}\n";
        assert_eq!(
            unset(multi, &key("tcp.keepalive")).unwrap().unwrap(),
            "tcp = { # timeouts\n  idle_timeout = \"5m\",\n}\n"
        );
        let (out, _) = set(multi, &key("tcp.fast_open"), parse_value("5").unwrap()).unwrap();
        assert_eq!(
            out,
            "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n  keepalive = 0, fast_open = 5 ,\n}\n"
        );
        // A comment stays with its own pair.
        let (out, _) = set(
            "tcp = {\n  a = 1 # one\n}\n",
            &key("tcp.b"),
            parse_value("2").unwrap(),
        )
        .unwrap();
        assert_eq!(out, "tcp = {\n  a = 1 # one\n, b = 2 }\n");
        assert_eq!(
            unset("tcp = {\n  a = 1,\n  z = 2 # two\n}\n", &key("tcp.z"))
                .unwrap()
                .unwrap(),
            "tcp = {\n  a = 1}\n"
        );
        // One line is laid out afresh. The space toml_edit keeps in a dotted
        // key's table stays: odd, but the values are right.
        let one = |text: &str, k: &str, v: Option<&str>| match v {
            Some(v) => set(text, &key(k), parse_value(v).unwrap()).unwrap().0,
            None => unset(text, &key(k)).unwrap().unwrap(),
        };
        assert_eq!(
            one("tcp = { x.y = 1 }\n", "tcp.z", Some("2")),
            "tcp = { x.y = 1 , z = 2 }\n"
        );
        for empty in ["{}", "{ }", "{   }"] {
            let text = format!("tcp = {empty} # kept\n");
            assert_eq!(one(&text, "tcp.z", Some("2")), "tcp = { z = 2 } # kept\n");
        }
        assert_eq!(
            one("tcp = { x.y = 1, z = 2 }\n", "tcp.z", None),
            "tcp = { x.y = 1}\n"
        );
        assert_eq!(
            one("tcp = { a = 1, b.c = 2 } # kept\n", "tcp.b", None),
            "tcp = { a = 1 } # kept\n"
        );
        // A section keeps the layout of what is left.
        assert_eq!(
            unset(
                "[tcp]\nidle_timeout=\"5m\"\nkeepalive = 0 # gone with it\n",
                &key("tcp.keepalive")
            )
            .unwrap()
            .unwrap(),
            "[tcp]\nidle_timeout=\"5m\"\n"
        );
        assert!(unset_("listen.x").is_err());
        assert!(unset_("dns.servers.x").is_err());
    }

    #[test]
    fn render_marks_defaults() {
        let values = effective("[tcp]\nidle_timeout = \"5m\"\n", false).unwrap();
        let text = render(&values).unwrap();
        assert!(
            text.contains("\n[tcp]\nconnect_timeout = \"5s\" # default\n"),
            "{text}"
        );
        assert!(text.contains("\nidle_timeout = \"5m\"\n"), "{text}");
        assert!(
            text.contains("\n[outbound]\nblock_private = true # default\n"),
            "{text}"
        );
        // What it prints reads back as the same values.
        let again: toml::Table = text.parse().unwrap();
        assert_eq!(again, values.config);
    }
}
