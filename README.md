# `zecstats_core`

**Don't trust — verify.**

`zecstats_core` is a 100% open-source, MIT-licensed Zcash on-chain metrics engine, resumable SQLite indexer, self-auditor, `zecstats.com` cross-verifier, and HTTP REST / JSON-RPC 2.0 server backed directly by your own Zcash full node (`zebrad` or `zcashd`).

No third-party APIs, no proprietary indexers, and no trust in `zecstats.com` required: point `zecstats_core` at your local node and independently recompute and verify every pure on-chain metric in exact integer zatoshis (`i64`, `1 ZEC = 100_000_000 zat`).

---

## Why `zecstats_core` Exists

1. **Independent Verification of `zecstats.com`**: Any Zcash full-node operator can cross-check `https://zecstats.com` (or any self-hosted instance) against their own node — from an instant 5-second chain-tip & pool-balance spot-check (`verify`) to full multi-day zatoshi-exact rollups (`verify --mode days --days 7` or `--mode full`).
2. **Exact Zcash Consensus Accounting**: Implements full mainnet consensus math from genesis through Blossom (`653,600`), Canopy (`1,046,400`), NU5 / Orchard (`1,687,104`), NU6 / Dev-Fund Lockbox (`2,726,400`), Ironwood (`3,428,143`), NU7 / NSM (`3,543,405`), and NU8 / V7 (`3,685,000`) — including `valuePoolDeltas` authoritativeness, post-quantum transparent I/O (`pqvin`/`pqvout`), FDLDF lockbox, ZIP 213 shielded coinbases, and ZIP 237 NSM conservation.
3. **Reusable Rust Library + Standalone Server**: Embed the pure consensus, extraction, indexing, analytics, and verification modules in your own Rust tools, or run `zecstats_core serve` as a lightweight local REST + JSON-RPC 2.0 metrics API.

---

## Quick Start

### Install / Build

```bash
# Build from source (requires Rust 1.85+ / Edition 2024)
git clone https://github.com/JeremiahR/zecstats_core.git
cd zecstats_core
cargo build --release

# Or install directly onto your PATH
cargo install --path .
```

The binary is built at `target/release/zecstats_core`.

### Common Workflows

```bash
# 1. Inspect live chain tip, supply conservation, and all 7 value pools
zecstats_core tip

# 2. Instant verification of zecstats.com against your local node (~seconds)
zecstats_core verify

# 3. Sync the trailing 7 complete UTC days into a local SQLite cache
zecstats_core sync --days 7

# 4. Cross-verify zecstats.com across the trailing 7 UTC days (auto-syncs if needed)
zecstats_core verify --mode days --days 7

# 5. Run the 15-check local consensus & SQLite invariant self-audit
zecstats_core audit

# 6. Serve HTTP REST (/v1/*) + JSON-RPC 2.0 (POST /rpc) with background indexing
zecstats_core serve --bind 127.0.0.1:8080 --all
```

Every subcommand supports `--json` for machine-readable output on `stdout` (logs go strictly to `stderr` so piped JSON and CSV stay clean).

```bash
# Inspect a single block (with optional exact per-tx fee resolution)
zecstats_core block 3685000 --fees --json

# Query local SQLite metrics
zecstats_core metrics summary
zecstats_core metrics daily --limit 14
zecstats_core metrics nsm
zecstats_core metrics ironwood
zecstats_core metrics tx-by-pool-csv > tx_by_pool.csv
zecstats_core metrics status --json

# Audit an existing SQLite database without a live node
zecstats_core audit --offline --db ./zecstats-core.db --json
```

---

## What Is Verified Purely From a Full Node vs. External Data

### Purely On-Chain (100% Verifiable From Your Own Full Node)

| Subsystem | What `zecstats_core` Computes & Verifies | Remote Endpoint Verified |
| --- | --- | --- |
| **Instant Chain Tip** | Height, best block hash, timestamp, difficulty, hashrate, exact 0-zatoshi `chainSupply == SUM(valuePools)`, 21M hard cap, non-negativity across all 7 pools | `/api/latest-block`, `/api/pool-balances` |
| **Per-Block & Daily Rollups** | UTC-date rollups (`block_count`, `tx_count`, 5-way tx classification partition, shielded actions, transparent volume, coinbase subsidy, signed pool flows, EOD balances, `tx-by-pool.csv`) | `/api/daily-stats`, `/api/tx-by-pool.csv` |
| **Directed Pool Transfers** | Exact `i128` maximum-entropy cross-pool value attribution (`transparent`, `sprout`, `sapling`, `orchard`, `ironwood`), excluding coinbases | `/api/pool-transfers` |
| **Ironwood Turnstile (NU6.3+)** | Cumulative source-pool attribution, daily Orchard-to-Ironwood and total inflows, per-tx migration size percentiles & CDF | `/api/ironwood-sources`, `/api/ironwood-daily`, `/api/ironwood-tx-sizes` |
| **NSM, NU7, NU8, V7, PQ & FDLDF** | Exact ZIP 237 NSM balance (`cumulative_scheduled_issuance_zat - chainSupply`), Zebra 8+ `nsmValueBalance` match, V7 `valuePoolDeltas` (authoritative even when empty), `pqvin`/`pqvout`, dev-fund `lockbox`, and NU8 `fdldf` lockbox | `/api/nsm`, `/api/dev-fund` |
| **Orchard Turnstile Soundness** | Cumulative Orchard inflows vs. outflows, balance reconciliation, and zero-breach non-negativity audit | Local audit + `/v1/orchard-turnstile` |
| **Exact Transaction Fees** | Direct V7 `bundleType == 5` fees and exact prevout-resolved v1–v6 fees (`t_in - t_out + sapling + orchard + ironwood + sprout_net`), daily mean & nearest-rank percentiles (`min, p10..p99, max`) | `/api/fee-stats` |
| **New Transparent Addresses** | Forward-only first-seen P2PKH, P2SH, and coinbase transparent addresses across both `vout` and `pqvout` | `/api/new-addresses` |
| **UTXO Set & Age Cohorts** | Forward-only transparent UTXO replay (legacy + PQ), exact transparent supply reconciliation, and age-band cohort snapshots | `/api/utxo-cohorts` |
| **Pool Coin Age & Shield Hops** | FIFO pool residency time (coin age) and 6-cut shield-bound fast-hop dwell/size distributions (`all`, `single`, `sweep`, `*_norepeat`) | `/api/shield-hops` |
| **Founders' Reward** | Exact consensus schedule (`2,100,000 ZEC` across blocks `1..=1,046,399`) and live 48-address balance/received sweep (requires node address index) | `/api/founders-reward` |

### External Off-Chain Data (Not Present on the Zcash Blockchain)

The following market and cross-chain datasets shown on `zecstats.com` originate from external feeds and **cannot** be derived from a Zcash full node:

- Spot USD/BTC prices and market capitalization
- Centralized exchange (CEX) trading volume and orderbook liquidity
- NEAR Intents cross-chain bridge volume
- Hyperliquid perpetual futures volume, open interest, and funding rates
- ETF / institutional trust AUM and flows

---

## HTTP REST & JSON-RPC 2.0 Server

Start the server with `zecstats_core serve`:

```bash
zecstats_core serve \
  --bind 127.0.0.1:8080 \
  --db ./zecstats-core.db \
  --sync-interval 60 \
  --all
```

Pass `--no-sync` to serve an existing SQLite database read-only without running the background indexer.

### REST Endpoints (`/v1/*`)

| Method & Path | Description |
| --- | --- |
| `GET /health` | Liveness & version check |
| `GET /v1/status` | SQLite cache row counts, height span, and indexer cursors |
| `GET /v1/tip` | Live chain-tip snapshot from the local node |
| `GET /v1/block/{height}` | Block stats & pool transfers (cache hit or live RPC fallback) |
| `GET /v1/daily-stats?from=&to=` | Daily rolled-up on-chain stats (`YYYY-MM-DD`) |
| `GET /v1/tx-by-pool.csv?from=&to=` | Daily 5-way tx partition as `text/csv` |
| `GET /v1/nsm` | Network Sustainability Mechanism balance & daily fee burns |
| `GET /v1/dev-fund` | Deferred dev-fund lockbox accrual & disbursements |
| `GET /v1/ironwood` | Ironwood migration totals, source breakdown, daily inflows & tx CDF |
| `GET /v1/pool-transfers?from=&to=&days=` | Daily directed cross-pool transfers |
| `GET /v1/fees?from=&to=` | Daily exact transaction fee percentile distributions |
| `GET /v1/new-addresses?from=&to=` | Daily newly-seen transparent addresses |
| `GET /v1/shield-hops?class=&from=&to=` | Shielding fast-hop size & dwell distributions |
| `GET /v1/coin-age?from=&to=` | Daily pool coin-age (residency time) estimates |
| `GET /v1/utxo-cohorts?from=&to=` | Transparent UTXO age-band cohort snapshots |
| `GET /v1/founders` | Founders' Reward schedule & 48-address unmoved balances |
| `GET /v1/orchard-turnstile` | Orchard turnstile conservation audit |
| `GET /v1/metrics` | 23–25 headline EOD and trailing 7-day average on-chain metrics |
| `GET /v1/audit` | Run live local invariant self-audit |
| `POST /v1/verify` | Cross-verify a remote `zecstats` server against your local node |

```bash
# Live tip snapshot
curl -s http://127.0.0.1:8080/v1/tip | jq .

# Daily stats over a date window
curl -s "http://127.0.0.1:8080/v1/daily-stats?from=2026-12-01&to=2026-12-07" | jq .

# Cross-verify zecstats.com via HTTP POST
curl -s -X POST http://127.0.0.1:8080/v1/verify \
  -H 'Content-Type: application/json' \
  -d '{"base_url":"https://zecstats.com","mode":"quick","sample_pool_blocks":10}' | jq .
```

### JSON-RPC 2.0 (`POST /rpc`)

Every JSON endpoint is also exposed on `POST /rpc` with single and batch requests (up to 64 calls per batch):

- `zecmetrics.status`, `zecmetrics.tip`, `zecmetrics.block` (`{"height": 3685000}` or `[3685000]`)
- `zecmetrics.dailyStats`, `zecmetrics.nsm`, `zecmetrics.devFund`, `zecmetrics.ironwood`
- `zecmetrics.poolTransfers`, `zecmetrics.fees`, `zecmetrics.newAddresses`
- `zecmetrics.shieldHops`, `zecmetrics.coinAge`, `zecmetrics.utxoCohorts`
- `zecmetrics.founders`, `zecmetrics.orchardTurnstile`, `zecmetrics.metrics`
- `zecmetrics.audit`, `zecmetrics.verify`

```bash
# Single JSON-RPC 2.0 call
curl -s -X POST http://127.0.0.1:8080/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"zecmetrics.nsm"}' | jq .

# Batch JSON-RPC 2.0 call
curl -s -X POST http://127.0.0.1:8080/rpc \
  -H 'Content-Type: application/json' \
  -d '[
    {"jsonrpc":"2.0","id":1,"method":"zecmetrics.status"},
    {"jsonrpc":"2.0","id":2,"method":"zecmetrics.block","params":{"height":3685000}},
    {"jsonrpc":"2.0","id":3,"method":"zecmetrics.audit"}
  ]' | jq .
```

---

## Embedding as a Rust Library

Add `zecstats_core` to your `Cargo.toml` and import any of its layered modules:

- `zecstats_core::consensus` — Pure consensus heights, subsidy/halving schedules, NSM & Founders' Reward math, nearest-rank percentiles.
- `zecstats_core::model` — Typed RPC wire payloads (`BlockV2`, `TxInBlock`, V7 `ValuePoolDelta`, PQ I/O) and domain models.
- `zecstats_core::extract` — Pure zero-I/O extractors (`extract_block_stats`, `decompose_block_pool_transfers`, `extract_ironwood_attribution`, `compute_tx_fee_zat`, `extract_tip_snapshot`).
- `zecstats_core::rpc` — Async `ZcashRpc` trait, rate-limited & concurrency-capped `RpcClient`, and in-memory `MockRpc` for tests.
- `zecstats_core::store` — WAL-mode SQLite persistence with connection pooling, atomic batch commits, and reorg-safe overwrites.
- `zecstats_core::indexer` — Resumable, contiguous-prefix sync pipelines (`sync_all`, `sync_blocks`, `sync_fees`, `sync_addresses`, `sync_utxo`, `sync_activity`, `sync_founders`).
- `zecstats_core::metrics` — Daily rollup aggregation, NSM, Dev-Fund, Ironwood, Founders' Reward, Orchard turnstile, coin-age, CSV, and summary builders.
- `zecstats_core::verify` — Local 15-check `audit_local` suite and 15-endpoint `verify_remote` cross-verifier.
- `zecstats_core::server` — Embeddable Axum `router(AppState)` and `serve(rpc, store, ServerConfig)`.

```rust
use zecstats_core::indexer::{self, SyncOptions};
use zecstats_core::rpc::{RpcClient, RpcConfig};
use zecstats_core::store::Store;
use zecstats_core::verify::{self, VerifyOptions};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let rpc = RpcClient::new(RpcConfig::default())?;
    let store = Store::open("./zecstats-core.db")?;

    // Sync the trailing 3 complete UTC days
    let tip = indexer::fetch_tip_snapshot(&rpc).await?;
    let start = indexer::height_for_days_ago(&rpc, tip.height as i64, 3).await?;
    indexer::sync_all(
        &rpc,
        &store,
        &SyncOptions {
            from_height: Some(start),
            ..SyncOptions::default()
        },
    )
    .await?;

    // Self-audit local node + SQLite cache and cross-verify zecstats.com
    let report = verify::verify_remote(&rpc, &store, &VerifyOptions::default()).await?;
    assert!(report.ok, "verification found discrepancies: {report:#?}");
    Ok(())
}
```

---

## Node Configuration

### Zebra (Default)

Zebra's JSON-RPC server listens on `http://127.0.0.1:8232` with no authentication by default. Ensure `zebrad.toml` includes:

```toml
[rpc]
listen_addr = "127.0.0.1:8232"
```

No extra flags are needed for `zecstats_core` against a local Zebra node. Note that Zebra automatically handles stringified-height `getblock` calls; `zecstats_core` detects and falls back to `getblockhash` + `getblock(hash, verbosity)` transparently on nodes that require block hashes.

### `zcashd`

Point `zecstats_core` at `zcashd` with either a `.cookie` file (recommended; takes precedence over user/pass) or Basic Auth credentials:

```bash
# Cookie authentication
zecstats_core --rpc-url http://127.0.0.1:8232 \
  --rpc-cookie ~/.zcash/.cookie \
  tip

# Username / password authentication (flags or environment variables)
ZCASH_RPC_URL=http://127.0.0.1:8232 \
ZCASH_RPC_USER=zcashrpc \
ZCASH_RPC_PASS=secret \
zecstats_core verify
```

### Rate Limiting & Concurrency

Every outgoing node request passes through a single serialized inter-request spacing gate and concurrency semaphore so `zecstats_core` will never overwhelm a production full node:

| Flag | Env Var | Default | Purpose |
| --- | --- | --- | --- |
| `--rpc-url` | `ZCASH_RPC_URL` | `http://127.0.0.1:8232` | Full-node JSON-RPC endpoint |
| `--rpc-cookie` | `ZCASH_RPC_COOKIE` | *(none)* | Path to `zcashd` `.cookie` file |
| `--rpc-user` / `--rpc-pass` | `ZCASH_RPC_USER` / `ZCASH_RPC_PASS` | *(none)* | HTTP Basic Auth credentials |
| `--rpc-max-rps` | `ZCASH_RPC_MAX_RPS` | `50.0` | Max RPC requests/sec (`<= 0` disables) |
| `--rpc-max-inflight` | `ZCASH_RPC_MAX_INFLIGHT` | `8` | Max concurrent in-flight RPC calls |
| `--db` | `ZECSTATS_CORE_DB` | `./zecstats-core.db` | Local SQLite cache path |

---

## License

Dual-purpose open-source software released under the **MIT License**. See [LICENSE](LICENSE) for full text.
