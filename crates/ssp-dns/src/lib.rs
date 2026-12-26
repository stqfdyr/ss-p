//! The DNS a proxy server needs: A and AAAA queries, their answers, and a
//! cache with TTL bounds and stale serving. Sans-IO: callers send and receive
//! the bytes and pass the current time in.

#![forbid(unsafe_code)]

mod cache;
mod resolv_conf;
mod wire;

pub use cache::{Cache, CacheConfig, Lookup};
pub use resolv_conf::{Nameserver, Nameservers, Unusable, nameservers};
pub use wire::{
    Answer, Family, MAX_ADDRS, MAX_QUERY_LEN, ResponseError, encode_query, parse_response,
    without_edns,
};
