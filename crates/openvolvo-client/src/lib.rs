//! Async client for the official Volvo Cars APIs: Volvo ID sign-in, Connected Vehicle v2,
//! Energy v2, and Location v1.
//!
//! Built on `rustls` (no OpenSSL), without any credentials in code. Reads are plain `GET`s;
//! commands are sent exactly once and never repeated.

#![forbid(unsafe_code)]

mod client;
mod config;
#[cfg(feature = "testing")]
pub mod testing;

pub use client::{Timeouts, VolvoClient};
pub use config::VolvoClientConfig;
pub use openvolvo_protocol as protocol;
