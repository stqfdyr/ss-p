//! `ssp format`: one layout for the configuration file, comments kept.
//!
//! Keys and headers lose their indentation, `key = value` gets single
//! spaces, a trailing comment gets one space before `#`, every table header
//! follows one blank line, and runs of blank lines collapse to one. Values,
//! arrays and inline tables keep their own layout.

use toml_edit::{Decor, DocumentMut, Item, RawString, Table};

/// The formatted text of a configuration file.
///
/// # Errors
/// The text is not TOML, or formatting would change a value (a multi-line
/// string with trailing spaces or consecutive blank lines).
pub fn format(text: &str) -> Result<String, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| e.to_string())?;
    table(doc.as_table_mut());
    let trailing = doc.trailing().as_str().map_or_else(String::new, comments);
    doc.set_trailing(trailing);
    let out = tidy(&doc.to_string());
    let values = |text: &str| text.parse::<toml::Table>().map_err(|e| e.to_string());
    if values(text)? != values(&out)? {
        return Err("formatting would change a value; left as it is".to_owned());
    }
    Ok(out)
}

fn table(t: &mut Table) {
    for (mut key, item) in t.iter_mut() {
        match item {
            Item::Value(value) => {
                let decor = key.leaf_decor_mut();
                let prefix = decor
                    .prefix()
                    .and_then(RawString::as_str)
                    .map_or_else(String::new, comments);
                decor.set_prefix(prefix);
                decor.set_suffix(" ");
                let decor = value.decor_mut();
                decor.set_prefix(" ");
                let suffix = decor
                    .suffix()
                    .and_then(RawString::as_str)
                    .map_or_else(String::new, trailing_comment);
                decor.set_suffix(suffix);
            }
            Item::Table(sub) => {
                header(sub.decor_mut());
                table(sub);
            }
            Item::ArrayOfTables(array) => {
                for sub in array.iter_mut() {
                    header(sub.decor_mut());
                    table(sub);
                }
            }
            Item::None => {}
        }
    }
}

/// A blank line, then the comments that sat above the header; the comment
/// after the header stays on its line.
fn header(decor: &mut Decor) {
    let above = decor
        .prefix()
        .and_then(RawString::as_str)
        .map_or_else(String::new, comments);
    decor.set_prefix(format!("\n{above}"));
    let after = decor
        .suffix()
        .and_then(RawString::as_str)
        .map_or_else(String::new, trailing_comment);
    decor.set_suffix(after);
}

/// Whole-line comments and blank lines from a prefix, unindented; the
/// indentation before the key or header (no newline after it) is dropped.
fn comments(prefix: &str) -> String {
    let mut out = String::new();
    for line in prefix.split_inclusive('\n') {
        let text = line.trim();
        if !text.is_empty() {
            out.push_str(text);
            out.push('\n');
        } else if line.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// ` # comment` from what follows a value or header on its line.
fn trailing_comment(suffix: &str) -> String {
    let comment = suffix.trim();
    if comment.is_empty() {
        String::new()
    } else {
        format!(" {comment}")
    }
}

/// No trailing spaces, no leading or doubled blank lines, one final newline.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = true;
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            if !blank {
                out.push('\n');
            }
            blank = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
        blank = false;
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_normalized_and_comments_kept() {
        let messy = "\n\n  # Server\n  listen=[\"0.0.0.0:8388\"]   # all\nmethod   =  \"x\"\n\n\n\n\
                     # DNS settings\n  [dns]  # resolver\n    servers = [\n  \"1.1.1.1\",\n]\n\
                     [tcp]\n  idle_timeout = \"5m\"\n[udp]\nenabled=true\n[[x]]\n  a = 1\n[[x]]\nb=2   \n# end\n\n";
        let want = "# Server\nlisten = [\"0.0.0.0:8388\"] # all\nmethod = \"x\"\n\n\
                    # DNS settings\n[dns] # resolver\nservers = [\n  \"1.1.1.1\",\n]\n\n\
                    [tcp]\nidle_timeout = \"5m\"\n\n[udp]\nenabled = true\n\n[[x]]\na = 1\n\n[[x]]\nb = 2\n# end\n";
        let got = format(messy).unwrap();
        assert_eq!(got, want);
        assert_eq!(format(&got).unwrap(), got);
        assert!(format("a = ").is_err());
        // Trimming would change the string.
        let err = format("a = \"\"\"x  \ny\"\"\"\n").unwrap_err();
        assert!(err.contains("change a value"), "{err}");
        // Dotted keys and inline tables keep their form.
        let text = "a.b = 1\nc = { d = 2 }\n";
        assert_eq!(format(text).unwrap(), text);
    }

    #[test]
    fn shipped_example_is_already_formatted() {
        let text = include_str!("../../../dist/config.toml");
        assert_eq!(format(text).unwrap(), text);
    }
}
