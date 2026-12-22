//! HTTP tracker announces (`http://` only; TLS is out of scope for std).
//!
//! The implementation is split by concern: [`query`] builds announce and
//! scrape requests, [`fetch`] talks HTTP(S), and [`parse`] decodes tracker
//! responses.

mod fetch;
mod parse;
mod query;

pub use query::{announce, announce_obfuscated, scrape};

#[cfg(test)]
mod tests;
