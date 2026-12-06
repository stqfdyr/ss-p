use std::fmt;

/// A rule, rule-set or option that cannot be compiled. The message names the
/// offending field, prefixed with where it sits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(String);

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Prefixes the location, as in `rules[3]: domain_regex[0]: ...`.
    #[must_use]
    pub(crate) fn at(self, location: impl fmt::Display) -> Self {
        Self(format!("{location}: {}", self.0))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// [`quoted`] for a JSON value; arrays and objects are named, not printed.
pub(crate) fn quoted_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => quoted(s),
        serde_json::Value::Array(_) => "an array".to_owned(),
        serde_json::Value::Object(_) => "an object".to_owned(),
        other => other.to_string(),
    }
}

/// `text` for an error message: escaped, and cut to its first 16
/// characters. Entries can come from a remote rule-set, and a message must
/// neither forge log lines nor carry megabytes into them.
pub(crate) fn quoted(text: &str) -> String {
    let head: String = text.chars().take(16).collect();
    let more = if head.len() < text.len() { "..." } else { "" };
    format!("{head:?}{more}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quoted("short"), "\"short\"");
        assert_eq!(quoted("exactly 16 chars"), "\"exactly 16 chars\"");
        assert_eq!(quoted("seventeen chars!!"), "\"seventeen chars!\"...");
        assert_eq!(quoted("a\nb\u{1b}"), "\"a\\nb\\u{1b}\"");
        // Cut by characters, not bytes.
        assert_eq!(quoted(&"é".repeat(17)), format!("{:?}...", "é".repeat(16)));
        assert_eq!(quoted_value(&serde_json::json!([1])), "an array");
        assert_eq!(quoted_value(&serde_json::json!({"a": 1})), "an object");
        assert_eq!(quoted_value(&serde_json::json!(7)), "7");
    }
}
