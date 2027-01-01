//! `klavidor-agentd` — AGPL-3.0-only privilege-separated runner daemon for Klavidor Agent Access.

pub mod broker;
pub mod browser;
pub mod cgroup;
pub mod class_a;
pub mod profile_exec;
pub mod proxy;
pub mod remote;
pub mod scrubber;
mod second_key;
pub mod server;
pub mod slab;

/// Makes aws-lc-rs the process's TLS provider, so that X25519MLKEM768, the post-quantum hybrid, is
/// the first key exchange offered. `reqwest` is built without a provider of its own and panics
/// when none is installed. Does nothing when one is installed already, so a program calls it first
/// in `main` and whatever builds an HTTP client calls it again.
pub fn install_crypto_provider() {
    // An error only says that a provider is there already.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
