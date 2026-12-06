//! Port sets: `port` lists and `port_range` strings share one group.

use crate::{Error, Result, error::quoted};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PortSet(Box<[(u16, u16)]>);

impl PortSet {
    pub(crate) fn contains(&self, port: u16) -> bool {
        let after = self.0.partition_point(|&(start, _)| start <= port);
        after > 0 && self.0[after - 1].1 >= port
    }
}

#[derive(Debug, Default)]
pub(crate) struct PortSetBuilder(Vec<(u16, u16)>);

impl PortSetBuilder {
    pub(crate) fn add(&mut self, port: u16) {
        self.0.push((port, port));
    }

    /// `start:end`, `:end` or `start:`. An inverted range matches nothing, as in sing-box.
    pub(crate) fn add_range(&mut self, text: &str) -> Result<()> {
        let bad = || Error::new(format!("bad port range {}", quoted(text)));
        let (start, end) = text.split_once(':').ok_or_else(bad)?;
        let parse = |s: &str, empty: u16| -> Result<u16> {
            if s.is_empty() {
                Ok(empty)
            } else if s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse().map_err(|_| bad())
            } else {
                Err(bad())
            }
        };
        let start = parse(start, 0)?;
        let end = parse(end, u16::MAX)?;
        if start <= end {
            self.0.push((start, end));
        }
        Ok(())
    }

    pub(crate) fn build(mut self) -> PortSet {
        self.0.sort_unstable();
        let mut out: Vec<(u16, u16)> = Vec::with_capacity(self.0.len());
        for (start, end) in self.0 {
            if let Some(last) = out.last_mut()
                && last.1.checked_add(1).is_none_or(|after| start <= after)
            {
                last.1 = last.1.max(end);
                continue;
            }
            out.push((start, end));
        }
        PortSet(out.into_boxed_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_ranges() {
        let mut b = PortSetBuilder::default();
        b.add(53);
        b.add_range("1000:2000").unwrap();
        b.add_range(":10").unwrap();
        b.add_range("65000:").unwrap();
        b.add_range("9:5").unwrap();
        let s = b.build();
        for port in [0, 10, 53, 1000, 2000, 65535] {
            assert!(s.contains(port), "{port}");
        }
        for port in [11, 52, 999, 2001, 64999] {
            assert!(!s.contains(port), "{port}");
        }
        for bad in ["80", "a:b", "1:70000", "-1:5", "+1:5"] {
            assert!(PortSetBuilder::default().add_range(bad).is_err(), "{bad}");
        }
    }
}
