//! `zecstats_core` — Open-source Zcash on-chain metrics engine, SQLite indexer,
//! `zecstats.com` verifier, and HTTP / JSON-RPC 2.0 server.
//!
//! Designed both as a standalone CLI/server anyone with a Zcash full node
//! (Zebra or zcashd) can run, and as a clean Rust library that `zecstats`
//! and third-party analytics tools can build directly on top of.

pub mod cli;
pub mod consensus;
pub mod extract;
pub mod indexer;
pub mod metrics;
pub mod model;
pub mod rpc;
pub mod server;
pub mod store;
pub mod verify;
