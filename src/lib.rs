//! `zecstats_core` — Open-source Zcash on-chain metrics engine, SQLite indexer,
//! `zecstats.com` verifier, and HTTP / JSON-RPC 2.0 server.
//!
//! Designed both as a standalone CLI/server anyone with a Zcash full node
//! (Zebra or zcashd) can run, and as a clean Rust library that `zecstats`
//! and third-party analytics tools can build directly on top of.
//!
//! Supports 100% of metrics derivable from a Zcash full node alone, plus
//! explicitly disclosed hybrid metrics that require only a user-configurable
//! ZEC/USD price feed (`prices`).

pub mod cli;
pub mod consensus;
pub mod extract;
pub mod indexer;
pub mod metrics;
pub mod model;
pub mod p2p;
pub mod prices;
pub mod privacy;
pub mod rpc;
pub mod server;
pub mod store;
pub mod valuation;
pub mod verify;
