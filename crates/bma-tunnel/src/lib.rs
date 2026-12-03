//! The helper's device socket to the control plane.
//!
//! Ultimate ships a device socket (`deviceSocket()` on the node) and only a Bun client for it.
//! This crate is the Rust client, built from the framework's wire file: it dials out, beats,
//! answers `request` frames, sends paced `frame`s and redials on a jittered schedule. It moves
//! JSON frames and knows nothing about helper messages: that is `bma-proto`.
//!
//! - [`Tunnel::connect`] starts the dial loop; [`TunnelHandle`] sends frames and reads [`State`].
//! - [`Handlers`] answers requests and frames; [`Tokens`] hands out the bearer token per dial.
//! - [`wire`]: the frames, strict decode. [`backoff`]: the reconnect table. [`pace`]: the bucket.

pub mod backoff;
mod client;
mod dial;
pub mod pace;
mod session;
pub mod wire;

pub use client::{
    Cancel, Config, Handlers, MAX_IN_FLIGHT, Refusal, State, Stats, Tokens, Tunnel, TunnelHandle,
};
pub use dial::{LINK_PATH, LinkUrl, default_tls};
