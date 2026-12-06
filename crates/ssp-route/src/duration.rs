//! Go `time.ParseDuration` syntax, as sing-box writes durations.

use std::time::Duration;

use crate::{Error, Result};

/// Parses `300ms`, `1.5s`, `1h30m` and the like; `0` alone is zero.
/// Units: ns, us (or µs, μs), ms, s, m, h. A negative duration is rejected;
/// `-0` is zero, as in Go.
///
/// # Errors
/// Malformed text, an unknown unit, or a value beyond `u64` nanoseconds.
pub fn parse_duration(text: &str) -> Result<Duration> {
    let bad = || Error::new(format!("invalid duration {text:?}"));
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
        return Err(Error::new(format!("invalid duration {text:?}: negative")));
    }
    let nanos = u64::try_from(total).map_err(|_| bad())?;
    Ok(Duration::from_nanos(nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_durations() {
        let ms = Duration::from_millis;
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("+0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("+2s").unwrap(), ms(2000));
        for zero in ["-0", "-0s", "-0.0h"] {
            assert_eq!(parse_duration(zero).unwrap(), Duration::ZERO, "{zero}");
        }
        assert_eq!(parse_duration("300ms").unwrap(), ms(300));
        assert_eq!(parse_duration("1.5s").unwrap(), ms(1500));
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_mins(90));
        assert_eq!(parse_duration(".5s").unwrap(), ms(500));
        assert_eq!(
            parse_duration("1h1m1s1ms1us1ns").unwrap(),
            Duration::new(3661, 1_001_001)
        );
        assert_eq!(
            parse_duration("10\u{b5}s").unwrap(),
            Duration::from_micros(10)
        );
        for bad in [
            "",
            "+",
            "5",
            "s",
            "1d",
            "-1s",
            "-",
            "-+1s",
            "+-0",
            "1.s.",
            "99999999999999h",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        // The largest whole hour count that fits u128 nanoseconds: its
        // fraction overflows the sum, which must fail rather than wrap.
        let hours = u128::MAX / 3_600_000_000_000;
        assert!(parse_duration(&format!("{hours}.9h")).is_err());
        assert!(parse_duration(&format!("{hours}h")).is_err());
    }
}
