//! Query encoding and response parsing for one question (A or AAAA, class
//! IN, recursion desired, EDNS0 with a 1232-byte UDP payload, or without for
//! servers that refuse it).
//!
//! A response is accepted only if its ID, question and flags match the query,
//! an error also if it has no question; addresses count only along the CNAME chain from the queried name, so
//! records for unrelated names in the same message are ignored.

use std::net::IpAddr;

/// Longest encoded query: header, question with a maximal name, OPT record.
pub const MAX_QUERY_LEN: usize = HEADER_LEN + MAX_WIRE_NAME + 4 + OPT_LEN;
/// Addresses kept from one answer; more give no benefit when dialing.
pub const MAX_ADDRS: usize = 16;

const HEADER_LEN: usize = 12;
const MAX_WIRE_NAME: usize = 255;
const MAX_TEXT_NAME: usize = 253;
/// Dotted form with the trailing dot: the wire form less its root byte.
const MAX_DOTTED_NAME: usize = MAX_WIRE_NAME - 1;
const OPT_LEN: usize = 11;
const EDNS_UDP_SIZE: u16 = 1232;
const CLASS_IN: u16 = 1;
const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const NOERROR: u16 = 0;
const FORMERR: u16 = 1;
const NXDOMAIN: u16 = 3;
const NOTIMP: u16 = 4;
const MAX_CNAME_HOPS: usize = 16;
/// Pointers followed in one name: one before each label it has room for.
const MAX_POINTERS: usize = MAX_WIRE_NAME / 2;
/// Labels and pointers read in one message for the names compared. An answer
/// of 4000 addresses, as many as fit, behind eight aliases stays within it when
/// their name has up to five labels; long names read again for alias after
/// alias could take tens of milliseconds without it.
const MAX_NAME_STEPS: usize = 1 << 18;
const FLAG_TC: u16 = 0x0200;

/// Address family of a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    const fn qtype(self) -> u16 {
        match self {
            Self::V4 => TYPE_A,
            Self::V6 => TYPE_AAAA,
        }
    }
}

/// What a response says about the queried name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// At least one address; `ttl` is the smallest TTL along the chain.
    Addresses { addrs: Vec<IpAddr>, ttl: u32 },
    /// NXDOMAIN, or no address of the family (NODATA). `ttl` comes from the
    /// SOA in the authority section (RFC 2308), when there is one.
    Negative { ttl: Option<u32> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResponseError {
    /// Not an answer to this query (ID, question or QR flag differ). Over
    /// UDP this may be spoofed or stale: keep waiting.
    #[error("response does not match the query")]
    Mismatch,
    /// The answer did not fit; ask again over TCP.
    #[error("response truncated")]
    Truncated,
    /// The server failed (SERVFAIL, REFUSED, ...).
    #[error("server returned rcode {0}")]
    Rcode(u16),
    /// A referral instead of an answer (RFC 2308 2.2: no addresses, and NS
    /// without SOA in the authority section). Another server may answer.
    #[error("referral instead of an answer")]
    Referral,
    #[error("malformed response")]
    Malformed,
}

impl ResponseError {
    /// Whether this is how a server without EDNS answers (RFC 6891 section 7;
    /// NOTIMP is from RFC 2671 5.3), which may answer the query
    /// [`without_edns`]. So may one that knows EDNS and says so with an OPT
    /// record in its FORMERR. RFC 2671 has SERVFAIL too, but that is mostly a
    /// name whose own servers fail.
    #[must_use]
    pub fn refuses_edns(self) -> bool {
        matches!(self, Self::Rcode(FORMERR | NOTIMP))
    }
}

/// `query`, whose first `len` bytes [`encode_query`] wrote, without its OPT
/// record, and its length then.
#[must_use]
pub fn without_edns(mut query: [u8; MAX_QUERY_LEN], len: usize) -> ([u8; MAX_QUERY_LEN], usize) {
    // No additional records.
    query[10..HEADER_LEN].fill(0);
    (query, len - OPT_LEN)
}

/// Writes a query for `name` into `out` and returns its length. `None` if
/// `name` is not a valid host name (empty label, label over 63 bytes, name
/// over 253 bytes, or a byte outside printable ASCII).
#[must_use]
pub fn encode_query(
    id: u16,
    name: &str,
    family: Family,
    out: &mut [u8; MAX_QUERY_LEN],
) -> Option<usize> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > MAX_TEXT_NAME {
        return None;
    }
    // Recursion desired; one question and one additional record.
    out[..HEADER_LEN].copy_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    out[..2].copy_from_slice(&id.to_be_bytes());
    let mut at = HEADER_LEN;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let len = u8::try_from(label.len()).ok()?;
        out[at] = len;
        out[at + 1..at + 1 + label.len()].copy_from_slice(label.as_bytes());
        at += 1 + label.len();
    }
    out[at] = 0;
    at += 1;
    out[at..at + 2].copy_from_slice(&family.qtype().to_be_bytes());
    out[at + 2..at + 4].copy_from_slice(&CLASS_IN.to_be_bytes());
    at += 4;
    // OPT: root owner, type 41, class = UDP payload size, TTL 0, no options.
    let size = EDNS_UDP_SIZE.to_be_bytes();
    out[at..at + OPT_LEN].copy_from_slice(&[0, 0, 41, size[0], size[1], 0, 0, 0, 0, 0, 0]);
    Some(at + OPT_LEN)
}

/// Parses the response to the query `encode_query(id, name, family)` wrote.
///
/// # Errors
/// See [`ResponseError`].
pub fn parse_response(
    msg: &[u8],
    id: u16,
    name: &str,
    family: Family,
) -> Result<Answer, ResponseError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let header = msg.get(..HEADER_LEN).ok_or(ResponseError::Mismatch)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    // QR set, opcode QUERY.
    if u16::from_be_bytes([header[0], header[1]]) != id || flags & 0xF800 != 0x8000 {
        return Err(ResponseError::Mismatch);
    }
    let count = |i: usize| u16::from_be_bytes([header[i], header[i + 1]]);
    let (qd, an, ns, ar) = (count(4), count(6), count(8), count(10));
    // Some servers send an error without the question, as a header alone whose
    // counts may still be those of the query. NXDOMAIN is one of the errors
    // then: nothing says which name it is about.
    let rcode = flags & 0x000F;
    if rcode != NOERROR && (qd == 0 || msg.len() == HEADER_LEN) {
        return Err(ResponseError::Rcode(rcode));
    }
    if qd != 1 {
        return Err(ResponseError::Mismatch);
    }
    let mut r = Reader {
        msg,
        at: HEADER_LEN,
        name_steps: 0,
    };
    let name = r.question(name, family)?;
    if flags & FLAG_TC != 0 {
        return Err(ResponseError::Truncated);
    }
    if !matches!(rcode, NOERROR | NXDOMAIN) {
        // Nothing after the question matters, and what the counts of the query
        // announce may not be there.
        return Err(ResponseError::Rcode(rcode));
    }
    let (addrs, ttl) = r.answers(an, name, family)?;
    let (negative, delegated) = r.authority(ns)?;
    let extended = r.extended_rcode(ar)?;
    match u16::from(extended) << 4 | rcode {
        NOERROR if !addrs.is_empty() => Ok(Answer::Addresses { addrs, ttl }),
        NOERROR if delegated && negative.is_none() => Err(ResponseError::Referral),
        NOERROR | NXDOMAIN => Ok(Answer::Negative { ttl: negative }),
        rcode => Err(ResponseError::Rcode(rcode)),
    }
}

/// A TTL with the top bit set counts as zero (RFC 2181 section 8).
fn ttl_of(raw: [u8; 4]) -> u32 {
    i32::from_be_bytes(raw).try_into().unwrap_or(0)
}

/// A decompressed name in dotted form, lowercased.
struct NameBuf {
    buf: [u8; MAX_DOTTED_NAME],
    len: usize,
}

impl NameBuf {
    fn new() -> Self {
        Self {
            buf: [0; MAX_DOTTED_NAME],
            len: 0,
        }
    }

    fn eq(&self, other: &Self) -> bool {
        self.buf[..self.len] == other.buf[..other.len]
    }

    fn eq_ignore_case(&self, name: &str) -> bool {
        self.buf[..self.len].eq_ignore_ascii_case(name.as_bytes())
    }
}

/// What the answer section holds for one name: its addresses or, for want of
/// any, the name it is an alias of; and the smallest TTL among them.
struct Held {
    addrs: Vec<IpAddr>,
    alias: Option<NameBuf>,
    ttl: u32,
}

/// What follows a record's owner name, up to its RDATA.
struct RecordHeader {
    rtype: u16,
    class: u16,
    /// As sent: an OPT record keeps other things there.
    ttl: [u8; 4],
    rdata_len: usize,
}

impl RecordHeader {
    fn is(&self, rtype: u16) -> bool {
        self.rtype == rtype && self.class == CLASS_IN
    }
}

struct Reader<'a> {
    msg: &'a [u8],
    at: usize,
    /// Labels and pointers [`Reader::name`] has read.
    name_steps: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ResponseError> {
        let out = self
            .msg
            .get(self.at..self.at + n)
            .ok_or(ResponseError::Malformed)?;
        self.at += n;
        Ok(out)
    }

    fn skip(&mut self, n: usize) -> Result<(), ResponseError> {
        self.take(n).map(|_| ())
    }

    fn u16(&mut self) -> Result<u16, ResponseError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Every caller goes on to read exactly the RDATA length or fails, so one
    /// past the end of the message fails there.
    fn record_header(&mut self) -> Result<RecordHeader, ResponseError> {
        let b = self.take(10)?;
        Ok(RecordHeader {
            rtype: u16::from_be_bytes([b[0], b[1]]),
            class: u16::from_be_bytes([b[2], b[3]]),
            ttl: [b[4], b[5], b[6], b[7]],
            rdata_len: usize::from(u16::from_be_bytes([b[8], b[9]])),
        })
    }

    /// Reads the question, which must be the one asked, and returns its name.
    fn question(&mut self, name: &str, family: Family) -> Result<NameBuf, ResponseError> {
        let mut asked = NameBuf::new();
        self.name(&mut asked)?;
        let (qtype, qclass) = (self.u16()?, self.u16()?);
        if asked.eq_ignore_case(name) && qtype == family.qtype() && qclass == CLASS_IN {
            Ok(asked)
        } else {
            Err(ResponseError::Mismatch)
        }
    }

    /// Reads the answer section: the addresses the chain of CNAMEs from
    /// `name` leads to, and the smallest TTL on the way. The section is read
    /// again for each name on the chain, since RFC 1034 does not say in which
    /// order its records come.
    fn answers(
        &mut self,
        count: u16,
        mut name: NameBuf,
        family: Family,
    ) -> Result<(Vec<IpAddr>, u32), ResponseError> {
        let start = self.at;
        let mut ttl = u32::MAX;
        for _ in 0..=MAX_CNAME_HOPS {
            self.at = start;
            let held = self.held_by(&name, count, family)?;
            ttl = ttl.min(held.ttl);
            match held.alias {
                Some(alias) if held.addrs.is_empty() => name = alias,
                _ => return Ok((held.addrs, ttl)),
            }
        }
        // A loop, or as good as one (RFC 1034 3.6.2 makes it an error).
        Err(ResponseError::Malformed)
    }

    /// Reads `count` records for what they say about `name`.
    fn held_by(
        &mut self,
        name: &NameBuf,
        count: u16,
        family: Family,
    ) -> Result<Held, ResponseError> {
        let mut held = Held {
            addrs: Vec::new(),
            alias: None,
            ttl: u32::MAX,
        };
        let mut owner = NameBuf::new();
        for _ in 0..count {
            self.name(&mut owner)?;
            let header = self.record_header()?;
            let ours = owner.eq(name);
            if ours && header.is(family.qtype()) {
                let ip = self.address(header.rdata_len, family)?;
                if held.addrs.len() < MAX_ADDRS && !held.addrs.contains(&ip) {
                    held.addrs.push(ip);
                }
            } else if ours && header.is(TYPE_CNAME) && held.alias.is_none() {
                let end = self.at + header.rdata_len;
                let mut alias = NameBuf::new();
                self.name(&mut alias)?;
                if self.at != end {
                    return Err(ResponseError::Malformed);
                }
                held.alias = Some(alias);
            } else {
                self.skip(header.rdata_len)?;
                continue;
            }
            held.ttl = held.ttl.min(ttl_of(header.ttl));
        }
        Ok(held)
    }

    fn address(&mut self, rdata_len: usize, family: Family) -> Result<IpAddr, ResponseError> {
        let data = self.take(rdata_len)?;
        match family {
            Family::V4 => <[u8; 4]>::try_from(data).map(IpAddr::from),
            Family::V6 => <[u8; 16]>::try_from(data).map(IpAddr::from),
        }
        .map_err(|_| ResponseError::Malformed)
    }

    /// Reads the authority section: the negative TTL of the first SOA, and
    /// whether NS records were present. An SOA makes a negative answer; NS
    /// records without one, a referral (RFC 2308 2.2). The header flags
    /// cannot tell them apart: a forwarder may leave RA clear.
    fn authority(&mut self, count: u16) -> Result<(Option<u32>, bool), ResponseError> {
        let mut negative = None;
        let mut delegated = false;
        for _ in 0..count {
            self.skip_name()?;
            let header = self.record_header()?;
            if header.is(TYPE_SOA) && negative.is_none() {
                let minimum = self.soa_minimum(header.rdata_len)?;
                negative = Some(ttl_of(header.ttl).min(minimum));
            } else {
                delegated |= header.is(TYPE_NS);
                self.skip(header.rdata_len)?;
            }
        }
        Ok((negative, delegated))
    }

    /// Reads the RDATA of an SOA record for its MINIMUM: two names, then five
    /// 32-bit fields of which it is the last (RFC 1035 3.3.13).
    fn soa_minimum(&mut self, rdata_len: usize) -> Result<u32, ResponseError> {
        let end = self.at + rdata_len;
        self.skip_name()?;
        self.skip_name()?;
        self.skip(16)?;
        let b = self.take(4)?;
        if self.at != end {
            return Err(ResponseError::Malformed);
        }
        Ok(ttl_of([b[0], b[1], b[2], b[3]]))
    }

    /// Reads the additional section for the upper eight bits of the RCODE,
    /// which the OPT record holds (RFC 6891 6.1.3); 0 without one. A message
    /// with more than one OPT, or one not owned by the root, is malformed
    /// (6.1.1, 6.1.2).
    fn extended_rcode(&mut self, count: u16) -> Result<u8, ResponseError> {
        let mut extended = None;
        for _ in 0..count {
            let root = self.skip_name()?;
            let header = self.record_header()?;
            self.skip(header.rdata_len)?;
            // Its class is a payload size, not IN.
            if header.rtype == TYPE_OPT {
                if extended.is_some() || !root {
                    return Err(ResponseError::Malformed);
                }
                extended = Some(header.ttl[0]);
            }
        }
        Ok(extended.unwrap_or(0))
    }

    /// Passes over a name that is never compared, without following its
    /// pointer; returns whether it is the root.
    fn skip_name(&mut self) -> Result<bool, ResponseError> {
        let start = self.at;
        loop {
            let len = self.take(1)?[0];
            match len & 0xC0 {
                0x00 if len == 0 => return Ok(self.at == start + 1),
                0x00 => self.skip(usize::from(len))?,
                0xC0 => {
                    self.skip(1)?;
                    return Ok(false);
                }
                _ => return Err(ResponseError::Malformed),
            }
        }
    }

    /// Reads a possibly compressed name into `out` for comparison. Every
    /// pointer must point before the one that led to it (RFC 1035 4.1.4
    /// allows only prior names). At most [`MAX_POINTERS`] are followed in one
    /// name and [`MAX_NAME_STEPS`] taken in the whole message, so that none
    /// is slow to read. A name over 255 bytes in wire form is rejected (RFC
    /// 1035 3.1), and so is a label containing a dot: in dotted form it would
    /// alias another name.
    fn name(&mut self, out: &mut NameBuf) -> Result<(), ResponseError> {
        out.len = 0;
        let mut pos = self.at;
        let mut limit = self.at;
        let mut pointers = 0;
        loop {
            self.name_steps += 1;
            if self.name_steps > MAX_NAME_STEPS {
                return Err(ResponseError::Malformed);
            }
            let len = *self.msg.get(pos).ok_or(ResponseError::Malformed)?;
            match len & 0xC0 {
                0x00 if len == 0 => {
                    if pointers == 0 {
                        self.at = pos + 1;
                    }
                    if out.len > 0 {
                        out.len -= 1; // trailing dot
                    }
                    return Ok(());
                }
                0x00 => {
                    let label = self
                        .msg
                        .get(pos + 1..pos + 1 + usize::from(len))
                        .ok_or(ResponseError::Malformed)?;
                    if label.contains(&b'.') || out.len + label.len() + 1 > MAX_DOTTED_NAME {
                        return Err(ResponseError::Malformed);
                    }
                    let dst = &mut out.buf[out.len..out.len + label.len()];
                    dst.copy_from_slice(label);
                    dst.make_ascii_lowercase();
                    out.len += label.len();
                    out.buf[out.len] = b'.';
                    out.len += 1;
                    pos += 1 + usize::from(len);
                }
                0xC0 => {
                    let low = *self.msg.get(pos + 1).ok_or(ResponseError::Malformed)?;
                    let target = usize::from(u16::from_be_bytes([len & 0x3F, low]));
                    if target >= limit || pointers == MAX_POINTERS {
                        return Err(ResponseError::Malformed);
                    }
                    if pointers == 0 {
                        self.at = pos + 2;
                    }
                    pointers += 1;
                    limit = target;
                    pos = target;
                }
                _ => return Err(ResponseError::Malformed),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a response to `encode_query(id, name, family)` with the given
    /// flags and raw answer/authority sections.
    fn response(
        id: u16,
        name: &str,
        family: Family,
        flags: u16,
        an: &[&[u8]],
        ns: &[&[u8]],
    ) -> Vec<u8> {
        let mut q = [0u8; MAX_QUERY_LEN];
        let n = encode_query(id, name, family, &mut q).unwrap();
        let question_end = n - OPT_LEN;
        let mut msg = q[..question_end].to_vec();
        msg[2..4].copy_from_slice(&flags.to_be_bytes());
        msg[6..8].copy_from_slice(&u16::try_from(an.len()).unwrap().to_be_bytes());
        msg[8..10].copy_from_slice(&u16::try_from(ns.len()).unwrap().to_be_bytes());
        msg[10..12].copy_from_slice(&[0, 0]);
        for r in an.iter().chain(ns) {
            msg.extend_from_slice(r);
        }
        msg
    }

    fn rr(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn a_query_goes_without_its_opt_record() {
        let mut query = [0; MAX_QUERY_LEN];
        let len = encode_query(7, "example.com", Family::V6, &mut query).unwrap();
        let (plain, plain_len) = without_edns(query, len);
        assert_eq!(plain_len, len - OPT_LEN);
        // One question, no additional record; the rest as it was.
        assert_eq!(plain[4..HEADER_LEN], [0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(plain[..4], query[..4]);
        assert_eq!(plain[HEADER_LEN..plain_len], query[HEADER_LEN..plain_len]);
    }

    #[test]
    fn formerr_and_notimp_refuse_edns() {
        assert!(ResponseError::Rcode(1).refuses_edns());
        assert!(ResponseError::Rcode(4).refuses_edns());
        for other in [
            ResponseError::Rcode(2),
            ResponseError::Rcode(5),
            ResponseError::Malformed,
            ResponseError::Mismatch,
        ] {
            assert!(!other.refuses_edns(), "{other}");
        }
    }

    /// The header alone or with the question, its counts cleared or left as in
    /// the query, which announces an OPT record.
    #[test]
    fn an_error_needs_no_more_than_its_header() {
        for rcode in [1, 2, 4, 5] {
            let mut msg = response(7, "a.test", Family::V4, 0x8180 | rcode, &[], &[]);
            let refused = Err(ResponseError::Rcode(rcode));
            assert_eq!(parse_response(&msg, 7, "a.test", Family::V4), refused);
            msg[11] = 1;
            assert_eq!(parse_response(&msg, 7, "a.test", Family::V4), refused);
            msg[2] |= 0x02;
            assert_eq!(
                parse_response(&msg, 7, "a.test", Family::V4),
                Err(ResponseError::Truncated)
            );
            assert_eq!(
                parse_response(&msg, 7, "b.test", Family::V4),
                Err(ResponseError::Mismatch)
            );
            msg.truncate(HEADER_LEN);
            assert_eq!(parse_response(&msg, 7, "a.test", Family::V4), refused);
            msg[5] = 0;
            assert_eq!(parse_response(&msg, 7, "a.test", Family::V4), refused);
            assert_eq!(
                parse_response(&msg, 8, "a.test", Family::V4),
                Err(ResponseError::Mismatch)
            );
        }
        // Not an error: an answer keeps to its question.
        let mut msg = response(7, "a.test", Family::V4, 0x8180, &[], &[]);
        msg.truncate(HEADER_LEN);
        assert_eq!(
            parse_response(&msg, 7, "a.test", Family::V4),
            Err(ResponseError::Malformed)
        );
        msg[5] = 0;
        assert_eq!(
            parse_response(&msg, 7, "a.test", Family::V4),
            Err(ResponseError::Mismatch)
        );
    }

    /// Pointer to the question name.
    const QNAME: &[u8] = &[0xC0, 12];

    fn wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in name.split('.') {
            out.push(u8::try_from(l.len()).unwrap());
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn query_layout() {
        let mut out = [0u8; MAX_QUERY_LEN];
        let n = encode_query(0xBEEF, "Example.com.", Family::V6, &mut out).unwrap();
        assert_eq!(
            &out[..n],
            &[
                0xBE, 0xEF, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 7, b'E', b'x', b'a', b'm', b'p', b'l',
                b'e', 3, b'c', b'o', b'm', 0, 0, 28, 0, 1, 0, 0, 41, 4, 0xD0, 0, 0, 0, 0, 0, 0
            ][..]
        );
        let long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long.len(), 253);
        assert_eq!(
            encode_query(1, &long, Family::V4, &mut out),
            Some(MAX_QUERY_LEN)
        );
        for bad in [
            "",
            ".",
            "a..b",
            &"a".repeat(64),
            &format!("{long}x"),
            "a b",
            "\u{e9}.com",
        ] {
            assert_eq!(encode_query(1, bad, Family::V4, &mut out), None, "{bad:?}");
        }
    }

    #[test]
    fn follows_the_cname_chain() {
        let alias = wire("edge.cdn.test");
        let cname_to_alias = rr(QNAME, TYPE_CNAME, 300, &alias);
        let a_alias = rr(&alias, TYPE_A, 60, &[192, 0, 2, 1]);
        let a_other = rr(&wire("evil.test"), TYPE_A, 60, &[10, 0, 0, 1]);
        let msg = response(
            7,
            "www.Example.com",
            Family::V4,
            0x8180,
            &[&cname_to_alias, &a_other, &a_alias],
            &[],
        );
        assert_eq!(
            parse_response(&msg, 7, "www.example.com", Family::V4),
            Ok(Answer::Addresses {
                addrs: vec!["192.0.2.1".parse().unwrap()],
                ttl: 60
            })
        );
    }

    #[test]
    fn a_chain_may_come_in_any_order() {
        let (alias, host) = (wire("edge.cdn.test"), wire("host.cdn.test"));
        let records = [
            rr(QNAME, TYPE_CNAME, 300, &alias),
            rr(&alias, TYPE_CNAME, 20, &host),
            rr(&host, TYPE_A, 60, &[192, 0, 2, 1]),
            rr(&host, TYPE_A, 60, &[192, 0, 2, 2]),
        ];
        for order in 0..256usize {
            let order = [order & 3, order >> 2 & 3, order >> 4 & 3, order >> 6];
            if (0..4).any(|i| !order.contains(&i)) {
                continue;
            }
            let answer = order.map(|i| &records[i][..]);
            let msg = response(7, "www.example.com", Family::V4, 0x8180, &answer, &[]);
            let Ok(Answer::Addresses { mut addrs, ttl }) =
                parse_response(&msg, 7, "www.example.com", Family::V4)
            else {
                panic!("no addresses in order {order:?}");
            };
            addrs.sort();
            assert_eq!(addrs.len(), 2, "{order:?}");
            assert_eq!(addrs[0], "192.0.2.1".parse::<IpAddr>().unwrap());
            assert_eq!(ttl, 20);
        }
    }

    #[test]
    fn dots_inside_uncompared_labels_are_legal() {
        let mut soa = wire("ns.test");
        soa.extend_from_slice(b"\x08john.doe\x04test\x00");
        soa.extend_from_slice(&[0; 16]);
        soa.extend_from_slice(&120u32.to_be_bytes());
        let soa = rr(&wire("example.com"), TYPE_SOA, 900, &soa);
        let nx = response(1, "x.example.com", Family::V4, 0x8183, &[], &[&soa]);
        assert_eq!(
            parse_response(&nx, 1, "x.example.com", Family::V4),
            Ok(Answer::Negative { ttl: Some(120) })
        );
        let a = rr(QNAME, TYPE_A, 60, &[192, 0, 2, 1]);
        let glue = rr(b"\x03a.b\x04test\x00", TYPE_A, 60, &[192, 0, 2, 53]);
        let msg = response(1, "x.example.com", Family::V4, 0x8180, &[&a], &[&soa]);
        assert!(matches!(
            parse_response(
                &with_additional(msg, &[&glue]),
                1,
                "x.example.com",
                Family::V4
            ),
            Ok(Answer::Addresses { .. })
        ));
    }

    #[test]
    fn names_never_compared_are_only_passed_over() {
        // MNAME a pointer, RNAME labels then a pointer.
        let mut rdata = [QNAME, b"\x05admin", QNAME].concat();
        rdata.extend_from_slice(&[0; 16]);
        rdata.extend_from_slice(&120u32.to_be_bytes());
        let parse = |owner: &[u8], rdata: &[u8]| {
            let soa = rr(owner, TYPE_SOA, 900, rdata);
            let msg = response(1, "a.test", Family::V4, 0x8183, &[], &[&soa]);
            parse_response(&msg, 1, "a.test", Family::V4)
        };
        let negative = Ok(Answer::Negative { ttl: Some(120) });
        assert_eq!(parse(QNAME, &rdata), negative);
        assert_eq!(parse(b"\x04test\x00", &rdata), negative);
        // The label types 01 and 10 are not defined (RFC 1035 4.1.4).
        for owner in [&[0x40, 0][..], &[0x80, 0][..]] {
            assert_eq!(parse(owner, &rdata), Err(ResponseError::Malformed));
        }
        // RDATA longer than the SOA in it.
        rdata.push(0);
        assert_eq!(parse(QNAME, &rdata), Err(ResponseError::Malformed));
    }

    #[test]
    fn negative_answers_take_the_soa_minimum() {
        let mut soa = wire("ns.test");
        soa.extend_from_slice(&wire("admin.test"));
        soa.extend_from_slice(&[0; 16]);
        soa.extend_from_slice(&120u32.to_be_bytes());
        let soa = rr(&wire("example.com"), TYPE_SOA, 900, &soa);
        let nx = response(1, "x.example.com", Family::V4, 0x8183, &[], &[&soa]);
        assert_eq!(
            parse_response(&nx, 1, "x.example.com", Family::V4),
            Ok(Answer::Negative { ttl: Some(120) })
        );
        let a = rr(QNAME, TYPE_A, 60, &[192, 0, 2, 1]);
        let nodata = response(1, "x.example.com", Family::V6, 0x8180, &[&a], &[]);
        assert_eq!(
            parse_response(&nodata, 1, "x.example.com", Family::V6),
            Ok(Answer::Negative { ttl: None })
        );
    }

    /// `msg` with `records` as its additional section.
    fn with_additional(mut msg: Vec<u8>, records: &[&[u8]]) -> Vec<u8> {
        msg[10..12].copy_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
        for r in records {
            msg.extend_from_slice(r);
        }
        msg
    }

    /// An OPT record with the given owner and upper RCODE bits.
    fn opt(owner: &[u8], extended: u8) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend_from_slice(&[0, 41, 0x04, 0xD0, extended, 0, 0, 0, 0, 0]);
        out
    }

    #[test]
    fn the_rcode_takes_its_upper_bits_from_opt() {
        let a = rr(&wire("a.test"), TYPE_A, 60, &[192, 0, 2, 1]);
        let answer = |flags, extended| {
            let msg = response(5, "a.test", Family::V4, flags, &[&a], &[]);
            parse_response(
                &with_additional(msg, &[&opt(&[0], extended)]),
                5,
                "a.test",
                Family::V4,
            )
        };
        assert!(matches!(answer(0x8180, 0), Ok(Answer::Addresses { .. })));
        // BADVERS (16), whatever the records say.
        assert_eq!(answer(0x8180, 1), Err(ResponseError::Rcode(16)));
        assert_eq!(answer(0x8183, 1), Err(ResponseError::Rcode(19)));
        assert_eq!(answer(0x8183, 0xFF), Err(ResponseError::Rcode(0xFF3)));
        // Other additional records leave the RCODE alone.
        let glue = rr(&wire("ns.test"), TYPE_A, 60, &[192, 0, 2, 53]);
        let msg = response(5, "a.test", Family::V4, 0x8180, &[&a], &[]);
        assert!(matches!(
            parse_response(
                &with_additional(msg, &[&glue, &opt(&[0], 0)]),
                5,
                "a.test",
                Family::V4
            ),
            Ok(Answer::Addresses { .. })
        ));
    }

    #[test]
    fn a_second_or_misplaced_opt_is_malformed() {
        let a = rr(&wire("a.test"), TYPE_A, 60, &[192, 0, 2, 1]);
        let msg = response(5, "a.test", Family::V4, 0x8180, &[&a], &[]);
        let root = opt(&[0], 0);
        for extra in [
            vec![&root[..], &root[..]],
            vec![&opt(&wire("a.test"), 0)[..]],
        ] {
            assert_eq!(
                parse_response(
                    &with_additional(msg.clone(), &extra),
                    5,
                    "a.test",
                    Family::V4
                ),
                Err(ResponseError::Malformed)
            );
        }
        // A cut-off additional section is malformed too.
        let mut cut = with_additional(msg, &[&root]);
        cut.pop();
        assert_eq!(
            parse_response(&cut, 5, "a.test", Family::V4),
            Err(ResponseError::Malformed)
        );
    }

    #[test]
    fn mismatches_and_failures() {
        let ok = response(5, "a.test", Family::V4, 0x8180, &[], &[]);
        assert_eq!(
            parse_response(&ok, 6, "a.test", Family::V4),
            Err(ResponseError::Mismatch)
        );
        assert_eq!(
            parse_response(&ok, 5, "b.test", Family::V4),
            Err(ResponseError::Mismatch)
        );
        assert_eq!(
            parse_response(&ok, 5, "a.test", Family::V6),
            Err(ResponseError::Mismatch)
        );
        let query = response(5, "a.test", Family::V4, 0x0100, &[], &[]);
        assert_eq!(
            parse_response(&query, 5, "a.test", Family::V4),
            Err(ResponseError::Mismatch)
        );
        let tc = response(5, "a.test", Family::V4, 0x8380, &[], &[]);
        assert_eq!(
            parse_response(&tc, 5, "a.test", Family::V4),
            Err(ResponseError::Truncated)
        );
        let servfail = response(5, "a.test", Family::V4, 0x8182, &[], &[]);
        assert_eq!(
            parse_response(&servfail, 5, "a.test", Family::V4),
            Err(ResponseError::Rcode(2))
        );
        assert_eq!(
            parse_response(&ok[..11], 5, "a.test", Family::V4),
            Err(ResponseError::Mismatch)
        );
    }

    #[test]
    fn hostile_names_are_rejected() {
        // A pointer to itself, and a forward pointer.
        for owner in [&[0xC0, 30][..], &[0xC0, 200][..]] {
            let a = rr(owner, TYPE_A, 60, &[192, 0, 2, 1]);
            let msg = response(1, "a.test", Family::V4, 0x8180, &[&a], &[]);
            assert_eq!(
                parse_response(&msg, 1, "a.test", Family::V4),
                Err(ResponseError::Malformed)
            );
        }
        // A label with a dot must not alias "a.test".
        let a = rr(
            &[6, b'a', b'.', b't', b'e', b's', b't', 0],
            TYPE_A,
            60,
            &[192, 0, 2, 1],
        );
        let msg = response(1, "a.test", Family::V4, 0x8180, &[&a], &[]);
        assert_eq!(
            parse_response(&msg, 1, "a.test", Family::V4),
            Err(ResponseError::Malformed)
        );
        // RDATA longer than the message.
        let mut a = rr(QNAME, TYPE_A, 60, &[192, 0, 2, 1]);
        a.truncate(a.len() - 1);
        let msg = response(1, "a.test", Family::V4, 0x8180, &[&a], &[]);
        assert_eq!(
            parse_response(&msg, 1, "a.test", Family::V4),
            Err(ResponseError::Malformed)
        );
    }

    #[test]
    fn the_root_is_a_name_like_any_other() {
        let parse = |records: &[&[u8]]| {
            let msg = response(1, "a.test", Family::V4, 0x8180, records, &[]);
            parse_response(&msg, 1, "a.test", Family::V4)
        };
        let roots = rr(&[0], TYPE_A, 60, &[192, 0, 2, 9]);
        let own = rr(QNAME, TYPE_A, 60, &[192, 0, 2, 1]);
        let alias = rr(QNAME, TYPE_CNAME, 60, &[0]);
        for (records, last) in [([&*roots, &*own], 1), ([&*roots, &*alias], 9)] {
            let addrs = vec![IpAddr::from([192, 0, 2, last])];
            assert_eq!(parse(&records), Ok(Answer::Addresses { addrs, ttl: 60 }));
        }
        assert_eq!(parse(&[&alias]), Ok(Answer::Negative { ttl: None }));
    }

    #[test]
    fn addresses_are_capped_and_deduplicated() {
        let records: Vec<Vec<u8>> = (0..40u8)
            .map(|i| {
                rr(
                    QNAME,
                    TYPE_AAAA,
                    30 + u32::from(i),
                    &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i % 20],
                )
            })
            .collect();
        let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let msg = response(1, "a.test", Family::V6, 0x8180, &refs, &[]);
        let Ok(Answer::Addresses { addrs, ttl }) = parse_response(&msg, 1, "a.test", Family::V6)
        else {
            panic!("expected addresses");
        };
        assert_eq!(addrs.len(), MAX_ADDRS);
        assert_eq!(ttl, 30);
    }

    #[test]
    fn names_over_255_wire_bytes_are_rejected() {
        let chain = |target: &str| {
            let cname = rr(QNAME, TYPE_CNAME, 60, &wire(target));
            let a = rr(&wire(target), TYPE_A, 60, &[192, 0, 2, 1]);
            let msg = response(1, "a.test", Family::V4, 0x8180, &[&cname, &a], &[]);
            parse_response(&msg, 1, "a.test", Family::V4)
        };
        let labels = |last: usize| {
            format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(last)
            )
        };
        assert_eq!(wire(&labels(61)).len(), MAX_WIRE_NAME);
        assert!(matches!(chain(&labels(61)), Ok(Answer::Addresses { .. })));
        assert_eq!(chain(&labels(62)), Err(ResponseError::Malformed));
    }

    #[test]
    fn ttls_with_the_top_bit_set_count_as_zero() {
        let a = rr(QNAME, TYPE_A, 0x8000_0000, &[192, 0, 2, 1]);
        let msg = response(1, "a.test", Family::V4, 0x8180, &[&a], &[]);
        assert_eq!(
            parse_response(&msg, 1, "a.test", Family::V4),
            Ok(Answer::Addresses {
                addrs: vec!["192.0.2.1".parse().unwrap()],
                ttl: 0
            })
        );
        let longest = 0x7FFF_FFFF;
        let a = rr(QNAME, TYPE_A, longest, &[192, 0, 2, 1]);
        let msg = response(1, "a.test", Family::V4, 0x8180, &[&a], &[]);
        assert_eq!(
            parse_response(&msg, 1, "a.test", Family::V4),
            Ok(Answer::Addresses {
                addrs: vec!["192.0.2.1".parse().unwrap()],
                ttl: longest
            })
        );
        let mut soa = wire("ns.test");
        soa.extend_from_slice(&wire("admin.test"));
        soa.extend_from_slice(&[0; 16]);
        soa.extend_from_slice(&u32::MAX.to_be_bytes());
        let soa = rr(&wire("test"), TYPE_SOA, 900, &soa);
        let nx = response(1, "a.test", Family::V4, 0x8183, &[], &[&soa]);
        assert_eq!(
            parse_response(&nx, 1, "a.test", Family::V4),
            Ok(Answer::Negative { ttl: Some(0) })
        );
    }

    #[test]
    fn referrals_are_not_negative_answers() {
        // RFC 2308 2.2: NS and no SOA in the authority section, whatever the
        // flags and additional records (glue, an EDNS OPT).
        let ns = rr(&wire("test"), TYPE_NS, 172_800, &wire("ns.test"));
        let glue = rr(&wire("ns.test"), TYPE_A, 172_800, &[192, 0, 2, 53]);
        let opt = [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0];
        for flags in [0x8000, 0x8080] {
            let mut referral = response(1, "a.test", Family::V4, flags, &[], &[&ns]);
            referral[10..12].copy_from_slice(&2u16.to_be_bytes());
            referral.extend_from_slice(&glue);
            referral.extend_from_slice(&opt);
            assert_eq!(
                parse_response(&referral, 1, "a.test", Family::V4),
                Err(ResponseError::Referral),
                "{flags:#x}"
            );
        }
        // A CNAME into a zone the server only refers to.
        let cname = rr(QNAME, TYPE_CNAME, 60, &wire("b.example"));
        let delegation = rr(&wire("example"), TYPE_NS, 172_800, &wire("ns.example"));
        let msg = response(1, "a.test", Family::V4, 0x8400, &[&cname], &[&delegation]);
        assert_eq!(
            parse_response(&msg, 1, "a.test", Family::V4),
            Err(ResponseError::Referral)
        );
        // NODATA: the zone's SOA, with or after its NS; or no records at all,
        // from a server that leaves RA clear.
        let mut rdata = wire("ns.test");
        rdata.extend_from_slice(&wire("admin.test"));
        rdata.extend_from_slice(&[0; 16]);
        rdata.extend_from_slice(&30u32.to_be_bytes());
        let soa = rr(&wire("test"), TYPE_SOA, 60, &rdata);
        for authority in [[&soa[..], &ns[..]], [&ns[..], &soa[..]]] {
            let msg = response(1, "a.test", Family::V4, 0x8000, &[], &authority);
            assert_eq!(
                parse_response(&msg, 1, "a.test", Family::V4),
                Ok(Answer::Negative { ttl: Some(30) })
            );
        }
        let mut bare = response(1, "a.test", Family::V4, 0x8000, &[], &[]);
        bare[10..12].copy_from_slice(&1u16.to_be_bytes());
        bare.extend_from_slice(&opt);
        assert_eq!(
            parse_response(&bare, 1, "a.test", Family::V4),
            Ok(Answer::Negative { ttl: None })
        );
        // NS records of another class delegate nothing.
        let mut chaos = ns.clone();
        chaos[8..10].copy_from_slice(&3u16.to_be_bytes());
        let msg = response(1, "a.test", Family::V4, 0x8000, &[], &[&chaos]);
        assert_eq!(
            parse_response(&msg, 1, "a.test", Family::V4),
            Ok(Answer::Negative { ttl: None })
        );
        // NXDOMAIN is an answer, NS records or not (RFC 2308 type 4).
        let nx = response(1, "a.test", Family::V4, 0x8003, &[], &[&ns]);
        assert_eq!(
            parse_response(&nx, 1, "a.test", Family::V4),
            Ok(Answer::Negative { ttl: None })
        );
    }

    #[test]
    fn cname_chain_limits_and_order() {
        let chain = |hops: usize| {
            let names: Vec<String> = (0..hops).map(|i| format!("c{i}.test")).collect();
            let mut records = Vec::new();
            let mut owner = QNAME.to_vec();
            for name in &names {
                records.push(rr(&owner, TYPE_CNAME, 60, &wire(name)));
                owner = wire(name);
            }
            records.push(rr(&owner, TYPE_A, 60, &[192, 0, 2, 1]));
            let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
            let msg = response(1, "a.test", Family::V4, 0x8180, &refs, &[]);
            parse_response(&msg, 1, "a.test", Family::V4)
        };
        assert!(matches!(
            chain(MAX_CNAME_HOPS),
            Ok(Answer::Addresses { .. })
        ));
        assert_eq!(chain(MAX_CNAME_HOPS + 1), Err(ResponseError::Malformed));
        let to_b = rr(QNAME, TYPE_CNAME, 60, &wire("b.test"));
        let to_a = rr(&wire("b.test"), TYPE_CNAME, 60, &wire("a.test"));
        let looped = response(1, "a.test", Family::V4, 0x8180, &[&to_b, &to_a], &[]);
        assert_eq!(
            parse_response(&looped, 1, "a.test", Family::V4),
            Err(ResponseError::Malformed)
        );
        // A name with an address is not followed further, though it should not
        // have a CNAME as well (RFC 2181 10.1); nor does the other family count.
        let a = rr(QNAME, TYPE_A, 60, &[192, 0, 2, 1]);
        let aaaa = rr(
            QNAME,
            TYPE_AAAA,
            60,
            &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        let cname = rr(QNAME, TYPE_CNAME, 60, &wire("other.test"));
        let other = rr(&wire("other.test"), TYPE_A, 60, &[192, 0, 2, 2]);
        for answer in [[&aaaa, &a, &cname, &other], [&other, &cname, &a, &aaaa]] {
            let msg = response(
                1,
                "a.test",
                Family::V4,
                0x8180,
                &answer.map(|r| &r[..]),
                &[],
            );
            assert_eq!(
                parse_response(&msg, 1, "a.test", Family::V4),
                Ok(Answer::Addresses {
                    addrs: vec!["192.0.2.1".parse().unwrap()],
                    ttl: 60
                })
            );
        }
    }

    #[test]
    fn the_names_of_a_message_are_read_in_bounded_time() {
        // `count` addresses of the last of `aliases` names, each owner a
        // pointer; `label` leads every name.
        let answer = |label: &[u8], aliases: u8, count: u16| {
            let mut msg = vec![0, 7, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            msg.extend_from_slice(&wire("www.example.com"));
            msg.extend_from_slice(&[0, 1, 0, 1]);
            // Where the owner of the next record is, after the 0xC0 bits.
            let pointer = |at: usize| (0xC000 | u16::try_from(at).unwrap()).to_be_bytes();
            let mut owner = pointer(HEADER_LEN);
            for i in 0..aliases {
                let name = [label, &[1, b'a' + i], &wire("cdn.test")[..]].concat();
                msg.extend_from_slice(&rr(&owner, TYPE_CNAME, 60, &name));
                owner = pointer(msg.len() - name.len());
            }
            for i in 0..count {
                let ip = u32::from(i).to_be_bytes();
                msg.extend_from_slice(&rr(&owner, TYPE_A, 60, &ip));
            }
            let records = u16::from(aliases) + count;
            msg[6..8].copy_from_slice(&records.to_be_bytes());
            assert!(u16::try_from(msg.len()).is_ok());
            parse_response(&msg, 7, "www.example.com", Family::V4)
        };
        let Ok(Answer::Addresses { addrs, .. }) = answer(b"\x04edge", 8, 4000) else {
            panic!("an answer of 4000 addresses is refused");
        };
        assert_eq!(addrs.len(), MAX_ADDRS);
        // Names of over a hundred labels, all of them read for each alias.
        let long = b"\x01x".repeat(110);
        assert_eq!(answer(&long, 16, 3800), Err(ResponseError::Malformed));
    }

    #[test]
    fn only_so_many_pointers_are_followed() {
        // A TXT record holds a chain of pointers back to the question name;
        // the A record's owner is one more pointer, to the end of the chain.
        let parse = |pointers: usize| {
            let question_end = response(1, "a.test", Family::V4, 0x8180, &[], &[]).len();
            let chain_at = question_end + QNAME.len() + 10;
            let pointer = |to: usize| (0xC000 | u16::try_from(to).unwrap()).to_be_bytes();
            let mut chain = QNAME.to_vec();
            for i in 1..pointers - 1 {
                chain.extend_from_slice(&pointer(chain_at + 2 * (i - 1)));
            }
            let txt = rr(QNAME, 16, 60, &chain);
            let last = pointer(chain_at + chain.len() - 2);
            let a = rr(&last, TYPE_A, 60, &[192, 0, 2, 1]);
            let msg = response(1, "a.test", Family::V4, 0x8180, &[&txt, &a], &[]);
            parse_response(&msg, 1, "a.test", Family::V4)
        };
        assert!(matches!(parse(MAX_POINTERS), Ok(Answer::Addresses { .. })));
        assert_eq!(parse(MAX_POINTERS + 1), Err(ResponseError::Malformed));
    }

    #[test]
    fn negative_ttl_from_the_first_soa() {
        let soa = |minimum: u32| {
            let mut rdata = wire("ns.test");
            rdata.extend_from_slice(&wire("admin.test"));
            rdata.extend_from_slice(&[0; 16]);
            rdata.extend_from_slice(&minimum.to_be_bytes());
            rdata
        };
        // The root zone's SOA answers names under a missing TLD; an NS record
        // and a non-IN SOA before it are skipped.
        let ns = rr(&wire("test"), 2, 60, &wire("ns.test"));
        let mut chaos = rr(&[0], TYPE_SOA, 5, &soa(5));
        chaos[3..5].copy_from_slice(&3u16.to_be_bytes());
        let root = rr(&[0], TYPE_SOA, 86_400, &soa(900));
        let second = rr(&[0], TYPE_SOA, 1, &soa(1));
        let nx = response(
            1,
            "a.invalid",
            Family::V4,
            0x8183,
            &[],
            &[&ns, &chaos, &root, &second],
        );
        assert_eq!(
            parse_response(&nx, 1, "a.invalid", Family::V4),
            Ok(Answer::Negative { ttl: Some(900) })
        );
    }
}
