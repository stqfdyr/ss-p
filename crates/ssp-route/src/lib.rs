//! Routing engine with sing-box rule semantics.
//!
//! Rules are compiled once into matcher structures; matching allocates nothing.
#![forbid(unsafe_code)]
