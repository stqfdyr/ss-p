//! Durations in the configuration, in Go's syntax.

use std::{fmt, str::FromStr, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// A span of time in Go's duration syntax, as in sing-box: `300ms`, `1.5s`,
/// `1h30m`; a bare `0` is zero. At most `u64::MAX` nanoseconds (about 584
/// years), so adding one to an `Instant` cannot overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span(pub(super) Duration);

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
    pub const fn nonzero(self) -> Option<Duration> {
        if self.0.is_zero() { None } else { Some(self.0) }
    }
}

impl FromStr for Span {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        parse_duration(s)
            .map(Self)
            .map_err(|e| format!("{e}: write it as 300ms, 1.5s, 10s, 5m or 1h30m"))
    }
}

/// Parses Go `time.ParseDuration` syntax: `300ms`, `1.5s`, `1h30m`; `0`
/// alone is zero. Units: ns, us (or µs, μs), ms, s, m, h. A negative
/// duration is rejected; `-0` is zero, as in Go.
fn parse_duration(text: &str) -> Result<Duration, String> {
    let bad = || format!("invalid duration {text:?}");
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Ok(Duration::ZERO);
    }
    if rest.is_empty() {
        return Err(bad());
    }
    let mut total: u128 = 0;
    while !rest.is_empty() {
        let int_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (int_part, after) = rest.split_at(int_end);
        let (frac_part, after) = match after.strip_prefix('.') {
            Some(frac) => {
                let end = frac
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(frac.len());
                frac.split_at(end)
            }
            None => ("", after),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(bad());
        }
        let unit_end = after
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(after.len());
        let (unit, after) = after.split_at(unit_end);
        let scale: u128 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(bad()),
        };
        let int: u128 = if int_part.is_empty() {
            0
        } else {
            int_part.parse().map_err(|_| bad())?
        };
        let mut value = int.checked_mul(scale).ok_or_else(bad)?;
        // Fraction digits beyond nanosecond precision are dropped, as Go does.
        let mut unit_scale = scale;
        for digit in frac_part.bytes() {
            unit_scale /= 10;
            value = value
                .checked_add(u128::from(digit - b'0') * unit_scale)
                .ok_or_else(bad)?;
        }
        total = total.checked_add(value).ok_or_else(bad)?;
        rest = after;
    }
    if negative && total != 0 {
        return Err(format!("invalid duration {text:?}: negative"));
    }
    let nanos = u64::try_from(total).map_err(|_| bad())?;
    Ok(Duration::from_nanos(nanos))
}

/// A form `FromStr` reads back, whole units from the largest down: `0s`,
/// `300ms`, `1h30m`, `1s500ms`.
impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nanos = self.0.as_nanos();
        if nanos == 0 {
            return f.write_str("0s");
        }
        // Each unit takes what the larger ones leave; below a second the
        // largest unit that divides the rest exactly, so 1.5s is 1s500ms.
        let mut rest = nanos;
        for (unit, scale) in [
            ("h", 3_600_000_000_000),
            ("m", 60_000_000_000),
            ("s", 1_000_000_000),
        ] {
            if rest >= scale {
                write!(f, "{}{unit}", rest / scale)?;
                rest %= scale;
            }
        }
        if rest > 0 {
            let (unit, scale) = [("ms", 1_000_000), ("us", 1_000), ("ns", 1)]
                .into_iter()
                .find(|(_, scale)| rest.is_multiple_of(*scale))
                .unwrap_or(("ns", 1));
            write!(f, "{}{unit}", rest / scale)?;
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
            (Duration::from_nanos(1), "1ns"),
            (Duration::from_micros(1500), "1500us"),
            (Duration::from_millis(300), "300ms"),
            (Duration::from_millis(1500), "1s500ms"),
            (Duration::from_secs(60), "1m"),
            (Duration::from_mins(90), "1h30m"),
            (Duration::new(90_061, 1_000_000), "25h1m1s1ms"),
            (Duration::from_nanos(u64::MAX), "5124095h34m33s709551615ns"),
        ] {
            assert_eq!(Span(span).to_string(), text);
            assert_eq!(text.parse::<Span>().unwrap(), Span(span), "{text}");
        }
    }

    #[test]
    fn durations_use_go_syntax_and_are_bounded() {
        let span = |s: &str| s.parse::<Span>().map(Span::get);
        assert_eq!(span("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(span("1.5s"), Ok(Duration::from_millis(1500)));
        assert_eq!(span("1h30m"), Ok(Duration::from_mins(90)));
        assert_eq!("0".parse::<Span>().unwrap().nonzero(), None);
        for bad in [
            "5",
            "5d",
            "-1s",
            "18446744073709551615s",
            "307445734561825861m",
        ] {
            assert!(span(bad).is_err(), "{bad}");
        }
        // The largest span still fits on an Instant, twice over (a deadline
        // plus a stale window).
        let max = span("5124095h").unwrap();
        let _ = std::time::Instant::now() + max + max;
    }

    #[test]
    fn durations_parse_as_go_writes_them() {
        let ms = Duration::from_millis;
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("+0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("+2s").unwrap(), ms(2000));
        for zero in ["-0", "-0s", "-0.0h"] {
            assert_eq!(parse_duration(zero).unwrap(), Duration::ZERO, "{zero}");
        }
        assert_eq!(parse_duration(".5s").unwrap(), ms(500));
        assert_eq!(
            parse_duration("1h1m1s1ms1us1ns").unwrap(),
            Duration::new(3661, 1_001_001)
        );
        assert_eq!(
            parse_duration("10\u{b5}s").unwrap(),
            Duration::from_micros(10)
        );
        for bad in ["", "+", "s", "-", "-+1s", "+-0", "1.s.", "99999999999999h"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        // The largest whole hour count that fits u128 nanoseconds: its
        // fraction overflows the sum, which must fail rather than wrap.
        let hours = u128::MAX / 3_600_000_000_000;
        assert!(parse_duration(&format!("{hours}.9h")).is_err());
        assert!(parse_duration(&format!("{hours}h")).is_err());
    }
}
