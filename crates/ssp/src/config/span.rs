//! Durations in the configuration.

use std::{fmt, str::FromStr, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::mask;

/// A span of time, in whole numbers of each unit: `300ms`, `10s`, `1h30m`; a
/// bare `0` is zero. At most `u64::MAX` nanoseconds (about 584 years), so
/// adding one to an `Instant` cannot overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span(pub(super) Duration);

/// Text that is no [`Span`], a PSK in it masked.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid duration {0:?}: write it as 300ms, 10s, 5m or 1h30m")]
pub struct InvalidSpan(String);

/// Every unit in nanoseconds, largest first.
const UNITS: [(&str, u64); 4] = [
    ("h", 3_600_000_000_000),
    ("m", 60_000_000_000),
    ("s", 1_000_000_000),
    ("ms", 1_000_000),
];

impl Span {
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }

    /// `None` for zero, which means "off" where the field allows it.
    #[must_use]
    pub(crate) const fn nonzero(self) -> Option<Duration> {
        if self.0.is_zero() { None } else { Some(self.0) }
    }
}

impl FromStr for Span {
    type Err = InvalidSpan;

    fn from_str(s: &str) -> Result<Self, InvalidSpan> {
        parse(s)
            .map(Self)
            .ok_or_else(|| InvalidSpan(mask::value(s)))
    }
}

/// `None` when `text` is not a duration, or one past the limit.
fn parse(text: &str) -> Option<Duration> {
    if text == "0" {
        return Some(Duration::ZERO);
    }
    let mut nanos: u64 = 0;
    let mut rest = text;
    loop {
        let (count, after) = rest.split_at(rest.find(|c: char| !c.is_ascii_digit())?);
        let end = after.find(|c: char| c.is_ascii_digit());
        let (unit, after) = after.split_at(end.unwrap_or(after.len()));
        let (_, scale) = UNITS.iter().find(|(name, _)| *name == unit)?;
        let part = count.parse::<u64>().ok()?.checked_mul(*scale)?;
        nanos = nanos.checked_add(part)?;
        if after.is_empty() {
            return Some(Duration::from_nanos(nanos));
        }
        rest = after;
    }
}

/// The form `FromStr` reads back, from the largest unit down: `0s`, `300ms`,
/// `1h30m`, `1s500ms`.
impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_zero() {
            return f.write_str("0s");
        }
        let mut rest = self.0.as_nanos();
        for (unit, scale) in UNITS {
            let scale = u128::from(scale);
            if rest >= scale {
                write!(f, "{}{unit}", rest / scale)?;
                rest %= scale;
            }
        }
        Ok(())
    }
}

impl Serialize for Span {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_print_as_they_parse() {
        for (span, text) in [
            (Duration::ZERO, "0s"),
            (Duration::from_millis(1), "1ms"),
            (Duration::from_millis(300), "300ms"),
            (Duration::from_millis(1500), "1s500ms"),
            (Duration::from_secs(60), "1m"),
            (Duration::from_mins(90), "1h30m"),
            (Duration::from_millis(90_061_001), "25h1m1s1ms"),
        ] {
            assert_eq!(Span(span).to_string(), text);
            assert_eq!(text.parse(), Ok(Span(span)), "{text}");
        }
        // Units in any order add up.
        assert_eq!("30m1h30m".parse(), Ok(Span(Duration::from_hours(2))));
        assert_eq!("0".parse(), Ok(Span(Duration::ZERO)));
    }

    #[test]
    fn anything_but_whole_units_is_rejected() {
        for bad in [
            "", "5", "00", "s", "ms", "5d", "5us", "5S", "-1s", "+1s", "1.5s", ".5s", "1h30",
            "1 s", " 1s", "1s ",
        ] {
            assert!(bad.parse::<Span>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_longest_span_fits_on_an_instant() {
        // Twice over: a deadline plus a stale window.
        let max = "5124095h".parse::<Span>().unwrap().get();
        let _ = std::time::Instant::now() + max + max;
        // The count, the product and the sum each overflow.
        for long in [
            "18446744073709551616ms",
            "5124096h",
            "5124095h2000s1000s",
            "18446744073709551615s",
        ] {
            assert!(long.parse::<Span>().is_err(), "{long}");
        }
    }
}
