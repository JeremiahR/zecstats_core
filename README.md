# `zecstats_core`

**Don't trust — verify.**

`zecstats_core` is an open-source, MIT-licensed Zcash on-chain metrics engine, resumable SQLite indexer, consensus self-auditor, `zecstats.com` cross-verifier, P2P peer crawler, and HTTP REST / JSON-RPC 2.0 server backed directly by your own Zcash full node (`zebrad` or `zcashd`).

Every consensus quantity is accounted for in exact signed 64-bit integer zatoshis (`i64`, `1 ZEC = 100_000_000 zat`, with `i128` intermediates for proportional cross-pool attribution), covering full Zcash mainnet history from genesis through Blossom (`653,600`), Canopy (`1,046,400`), NU5 / Orchard (`1,687,104`), NU6 / Dev-Fund Lockbox (`2,726,400`), Ironwood (`3,428,143`), NU7 / NSM (`3,543,405`), and NU8 / V7 (`3,685,000`).

---

## Scope & Data-Source Disclosure

`zecstats_core` enforces a strict, transparent two-tier data-source boundary. It **ONLY** computes metrics derivable from:

1. **Your own Zcash full node (`zebrad` or `zcashd`) + optional Zcash P2P network discovery** — 100% consensus-verified, zero third-party APIs. All 40 pure on-chain metrics work out of the box with `--price-source none` (the default).
2. **An optional, user-configurable ZEC/USD price feed** — unlocks 16 hybrid valuation, cost-basis, profitability (P&L), adoption, and DCA metrics. Every hybrid output carries an explicit disclosure banner in CLI tables, an explicit `disclosure` object in HTTP/JSON-RPC JSON payloads, and `requires_price: true` in the metric catalog:

```json
"disclosure": {
  "requires_external_price": true,
  "price_source": "coinmetrics",
  "note": "USD figures combine consensus-verified Zcash node data with external ZEC/USD price data from 'coinmetrics'. Pure on-chain ZEC amounts remain independently verifiable from the Zcash node alone."
}
```

### Default Pure-Node Mode & Configurable ZEC/USD Price Sources

By default, `--price-source none` keeps `zecstats_core` in strict pure-node mode: no external market HTTP calls are ever made, and hybrid USD endpoints cleanly return HTTP `404` / JSON-RPC `-32004` (or a clear CLI error) until you opt in and cache prices with `sync --prices`.

All **8** supported `--price-source` backends:

| `--price-source` | History Horizon | Description | Required / Optional Flags |
| --- | --- | --- | --- |
| `none` *(default)* | N/A | Disabled. Pure Zcash full-node mode; zero external HTTP requests. | *(none)* |
| `coinmetrics` | Full 2016+ | Coin Metrics Community API (free, full historical ZEC/USD daily closes back to 2016; optional `--price-spot-url` override). | Optional `--price-spot-url` |
| `kraken` | ~720 days | Kraken public `ZECUSD` Ticker (spot) and 1440-minute daily OHLC candles (~720-day public cap). | *(none)* |
| `coinbase` | Full 2016+ | Coinbase v2 `ZEC-USD` spot endpoint and Coinbase Exchange 86400s daily candles. | *(none)* |
| `coingecko` | 365 days | CoinGecko `simple/price` (spot) and 365-day daily `market_chart` on the public endpoint. | Optional `--price-api-key` (`x-cg-demo-api-key`) |
| `zecstats` | Full 2016+ | Public `/api/daily-prices` and `/api/prices` from `https://zecstats.com` (or a self-hosted instance via `--price-url`). | Optional `--price-url` |
| `custom` | Provider-dependent | Any user-supplied HTTP(S) JSON endpoint(s) returning daily closes and/or spot quotes. | `--price-url`, optional `--price-spot-url` |
| `csv` | Full 2016+ | Local `date,zec_usd` CSV file — 100% offline, deterministic, and reproducible. | `--price-csv <PATH>` |

> **Note on History Horizon:** Genesis-cumulative valuation, cost-basis, and pool profitability metrics (`pool_cost_basis`, `realized_cap_and_price`, `mvrv_and_zscore`, `nupl`, `puell_multiple`, `thermocap`, `pool_pnl`, and `verify --mode full` hybrid cross-checks) require full 2016+ historical daily prices (`coinmetrics`, `coinbase`, `zecstats`, or `csv`). Shorter-horizon feeds (`kraken`, `coingecko`) still support spot/recent quotes, `tx_value_usd_distribution`, and recent DCA backtests.

Price configuration flags and environment variables:

| CLI Flag | Environment Variable | Default | Purpose |
| --- | --- | --- | --- |
| `--price-source` | `ZECSTATS_PRICE_SOURCE` | `none` | Price feed backend (`none`, `coinmetrics`, `kraken`, `coinbase`, `coingecko`, `zecstats`, `custom`, `csv`) |
| `--price-api-key` | `ZECSTATS_PRICE_API_KEY` | *(none)* | Optional API key (e.g., CoinGecko demo key) |
| `--price-url` | `ZECSTATS_PRICE_URL` | *(none)* | Daily history JSON URL (`custom`) or base URL (`zecstats`) |
| `--price-spot-url` | `ZECSTATS_PRICE_SPOT_URL` | *(none)* | Optional spot price JSON URL (`custom` or `coinmetrics`) |
| `--price-csv` | `ZECSTATS_PRICE_CSV` | *(none)* | Path to local `date,zec_usd` CSV file (`csv`) |

Examples:

```bash
# 1. Pure on-chain mode (default: --price-source none)
zecstats_core sync --days 7 --all

# 2. Free full historical daily ZEC/USD closes from Coin Metrics
zecstats_core --price-source coinmetrics sync --prices

# 3. Spot & candles from Kraken or Coinbase
zecstats_core --price-source kraken sync --prices
zecstats_core --price-source coinbase sync --prices

# 4. CoinGecko with an optional demo API key
ZECSTATS_PRICE_SOURCE=coingecko ZECSTATS_PRICE_API_KEY=CG-xxx zecstats_core sync --prices

# 5. Pull prices from a zecstats instance or your own custom JSON endpoints
zecstats_core --price-source zecstats --price-url https://zecstats.com sync --prices
zecstats_core --price-source custom --price-url https://example.org/zec-daily.json --price-spot-url https://example.org/zec-spot.json sync --prices

# 6. 100% offline local CSV file (`date,zec_usd` with YYYY-MM-DD rows)
zecstats_core --price-source csv --price-csv ./zec_usd.csv sync --prices
```

### Explicitly Out of Scope

`zecstats_core` deliberately **does NOT** ingest, compute, or verify datasets that cannot be derived from a Zcash full node (plus optional ZEC/USD price alone):

- **NEAR Intents** cross-chain bridge volume, swaps, and routing flows
- **Hyperliquid** perpetual futures volume, open interest, liquidations, and funding rates
- **SEC EDGAR** ETF / institutional trust filings, AUM, and share flows
- **Bitcoin (or other asset) comparators** (e.g., ZEC/BTC pairs, BTC correlation benchmarks)
- **Centralized exchange (CEX) trading volume** and orderbook liquidity
- **Third-party entity / wallet attribution labels** (e.g., exchange cluster tags on largest wallets)

---

## Complete Metric Catalog (56 Metrics)

Every metric implemented in `zecstats_core` is registered in `metrics::METRIC_CATALOG` (40 pure **On-chain** metrics + 16 **On-chain + ZEC/USD price** hybrid metrics) and inspectable at runtime via `zecstats_core metrics catalog`, `GET /v1/catalog`, or JSON-RPC `zecmetrics.catalog`.

### 1. Supply & Pools

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `total_supply` | Total Supply | On-chain | Consensus-monitored circulating + lockbox ZEC supply in exact zatoshis reported by the node's `chainSupply`, audited against the 21,000,000 ZEC hard cap and `SUM(valuePools)`. |
| `pool_balances` | Value Pool Balances | On-chain | End-of-block and end-of-day zatoshi balances across all 7 consensus value pools: Transparent, Sprout, Sapling, Orchard, Ironwood (NU6.3+), Dev-Fund Lockbox (NU6+), and FDLDF Lockbox (NU8+). |
| `shielded_supply` | Shielded Supply | On-chain | Combined ZEC balance held inside all four shielded value pools (`Sprout + Sapling + Orchard + Ironwood`) at end of block or end of UTC day. |
| `shielding_rate` | Shielding Rate (%) | On-chain | Percentage of total ZEC supply currently held in shielded pools (`shielded_supply / total_supply * 100`). |
| `dev_fund_lockbox` | Deferred Dev Fund Lockbox | On-chain | Tracks the NU6 deferred development fund lockbox over time by summing positive daily balance changes as cumulative inflows, negative changes as cumulative disbursements, current balance, and percent paid out. |

### 2. Monetary Schedule & NSM

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `halving_schedule` | Block Subsidy & Halving Schedule | On-chain | Exact consensus block subsidy at any height, next halving height, and estimated time remaining across slow-start (`1..20,000`), Blossom (`653,600`), Canopy (`1,046,400`), NU6 (`2,726,400`), NU7 (`3,543,405`), NU8 (`3,685,000`), and the 3rd halving (`6,132,390`). |
| `nsm_balance` | Network Sustainability Mechanism (NSM) Balance | On-chain | Computes the exact ZIP 237 NSM pool balance (`cumulative_scheduled_issuance_zat - chainSupply`, seeded at `36,858,445,520 zat` at NU7), daily fees permanently removed from circulation, cumulative fees burned since NU7, and trailing 24-hour burn rate (cross-checked against Zebra 8+ `nsmValueBalance`). |
| `emission_and_inflation` | Daily Emission & Annualised Inflation | On-chain | Trailing 7-day average daily newly mined coinbase ZEC and the corresponding annualised supply inflation percentage (`avg_daily_emission * 365 / total_supply * 100`). |

### 3. Transactions & Activity

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `tx_counts_by_type` | Transactions by Privacy Type | On-chain | Exact 5-way daily partition of all transactions into `transparent_only`, `shielding`, `deshielding`, `fully_shielded`, and `mixed`, guaranteeing their sum equals `tx_count` on every block and UTC day. |
| `shielded_tx_share` | Shielded Share of Transactions | On-chain | Percentage of non-coinbase transactions (`tx_count - block_count`) that touch at least one shielded pool (Sprout, Sapling, Orchard, or Ironwood). |
| `shielded_actions` | Shielded Actions & Descriptions | On-chain | Daily counts of Sprout JoinSplits, Sapling spends and outputs, Orchard actions (both total and strictly fully-shielded), and Ironwood actions, plus their combined shielded-action total. |
| `transparent_volume` | Transparent Output Volume | On-chain | Daily total ZEC value paid out to both legacy (`vout`) and post-quantum (`pqvout`) transparent outputs across non-coinbase transactions. |
| `tx_value_distribution` | Transparent Transaction Value Distribution | On-chain | Daily nearest-rank percentiles (`min`, `p10`, `p25`, `p50`, `p75`, `p90`, `p95`, `p99`, `p99.9`, `max`), modal value, and 20-bins-per-decade log10 histograms of transparent transaction values across `transparent`, `deshield`, and `all` cuts. |
| `transparent_activity_taxonomy` | Transparent Activity 4-Leaf Taxonomy | On-chain | Mutually-exclusive, collectively-exhaustive (MECE) daily behavioral classification of spent transparent UTXOs into `exchanges` (sweep-shaped consolidation/fan-out), `shielded_savings` (shield-bound hops), `transient_transparent` (short-lived transparent churn), and `long_term` dormant storage, with Ironwood-adjusted 7-day trend direction. |
| `shield_hop_sizes` | Shield-Bound Hop Sizes | On-chain | Six daily cuts of transparent-to-shielded fast-hop transactions (`all`, `single`, `sweep`, plus modal-value-excluded `*_norepeat` twins), reporting counts, total ZEC, exact size percentiles (`min..max`), top repeated value, and median UTXO dwell time in seconds. |

### 4. Shielded Flows & Turnstile

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `pool_flows` | Pool Inflows & Outflows | On-chain | Daily gross value entering (`inflow_zat`) and leaving (`outflow_zat`) each shielded pool (Sprout, Sapling, Orchard, and Ironwood), derived authoritatively from V7 `valuePoolDeltas` on NU8+ and signed `valueBalance` / JoinSplit fields on v1–v6 transactions. |
| `pool_transfers` | Directed Cross-Pool Transfers | On-chain | Exact `i128` maximum-entropy proportional attribution of every non-coinbase transaction's cross-pool value movement between all directed pairs of `transparent`, `sprout`, `sapling`, `orchard`, and `ironwood`. |
| `shielding_histogram` | Shielding Size Histogram | On-chain | Cumulative count of individual shield and deshield flow events bucketed into 14 canonical ZEC size intervals (from sub-0.1 ZEC up to 10,000+ ZEC). |
| `ironwood_migration_sources` | Ironwood Migration Source Attribution | On-chain | Attributes every Ironwood inflow transaction to its exact source pool(s) (Orchard, Sapling, Sprout, or Transparent), distinguishing existing shielded migrations from freshly shielded transparent funds. |
| `ironwood_orchard_migration_pct` | Orchard-to-Ironwood Migration Progress (%) | On-chain | Cumulative Orchard-sourced Ironwood inflows expressed as a percentage of Orchard's balance at the Ironwood activation block (`3,428,143`), clamped to `[0%, 100%]`. |
| `ironwood_tx_sizes` | Ironwood Migration Transaction Sizes | On-chain | Exact nearest-rank percentiles (`min`, `p10`, `p25`, `median`, `p75`, `p90`, `p99`, `max`) and a ~200-point sampled empirical cumulative distribution function (CDF) of per-transaction Ironwood inflow amounts. |

### 5. Mining & Network

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `difficulty_and_hashrate` | Difficulty & Network Hashrate | On-chain | Daily average Equihash mining difficulty and implied network hashrate in Sol/s, automatically adjusted for consensus block-spacing transitions at Blossom (150s -> 75s) and NU7 (75s -> 25s). |
| `block_size_and_count` | Blocks per Day & Average Block Size | On-chain | Daily count of mined blocks per UTC calendar day and the average serialized block size in kilobytes (`total_block_bytes / block_count / 1024`). |
| `block_pace_24h` | 24-Hour Post-NU7 Block Pace | On-chain | Trailing 24-hour count of post-NU7 blocks (`height >= 3,543,405`) and the median inter-block arrival interval in seconds compared to the 25-second consensus target. |
| `p2p_peer_discovery` | P2P Network Peer Discovery | On-chain | Pure Zcash mainnet P2P crawler performing DNS seed resolution, `version`/`verack` handshakes, user-agent/protocol inspection, and BIP 155 `addrv2` peer discovery with zero external APIs. |

### 6. Fees & Addresses

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `tx_fees` | Transaction Fees (Exact Per-Tx) | On-chain | Exact per-transaction fees computed directly from V7 `bundleType == 5` on NU8+ or prevout-resolved `t_in - t_out + sapling + orchard + ironwood + sprout_net` on v1–v6, aggregated daily into total fees, mean fee, and nearest-rank percentiles (`min`, `p10..p99`, `max`). |
| `new_transparent_addresses` | New Transparent Addresses per Day | On-chain | Forward-only count of never-before-seen transparent addresses observed each UTC day across both legacy `vout` and post-quantum `pqvout`, broken down into P2PKH, P2SH, and coinbase first-seen counts. |
| `largest_transparent_wallets` | Largest Transparent Wallets | On-chain | Resolves the top 2,000 live transparent UTXOs from the local UTXO set via `getrawtransaction` and aggregates per-address balances, UTXO counts, and top-20 concentration — purely by on-chain address with zero third-party entity labels. |
| `address_balance_history` | Arbitrary Address Balance History | On-chain | Replays full daily transparent balance histories for any user-specified address(es) via `getaddresstxids` + `getrawtransaction` and verifies exact end-balance parity against `getaddressbalance`. |

### 7. UTXO Analytics

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `utxo_set_and_age_cohorts` | Transparent UTXO Set & Age Cohorts | On-chain | Forward-only replay of the live transparent UTXO set (legacy + PQ), reconciled against the node's `transparent` value pool and bucketed into 5 age bands (`<30d`, `30d-180d`, `180d-1y`, `1y-3y`, `3y+`). |
| `utxo_cohort_survival` | UTXO Weekly Cohort Survival Triangle | On-chain | Weekly (4,032-block) snapshots tracking the original vs. still-unspent UTXO count and ZEC value of every creation-week cohort over time, forming a full HODL survival triangle. |
| `utxo_spend_cohorts` | Transparent Spend-Cohort Matrix | On-chain | Daily `(spend_date, creation_date)` matrix recording how many UTXOs and zatoshis created on a given UTC day were spent on each subsequent day, including the subset spent into shielded pools. |
| `utxo_depth_from_coinbase` | UTXO Depth from Coinbase | On-chain | Tracks each live transparent UTXO's transaction hop distance from coinbase (`0` = coinbase, `1 hop`, `2-3 hops`, `4+ hops`, computed as `max(input_depths) + 1`) in periodic cohort snapshots. |
| `pool_coin_age` | Pool Residency Time (Coin Age) | On-chain | Daily average coin residency time in days across Transparent, Sprout, Sapling, Orchard, and Ironwood pools, using flow-based FIFO aging for Sprout/Sapling/Orchard and balance-delta aging for Transparent/Ironwood. |

### 8. Privacy & Forensics

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `orchard_turnstile_forensics` | Orchard Turnstile Forensics & Inflation Suspicion Index | On-chain | Full Orchard soundness suite combining cumulative inflow/outflow turnstile conservation checks, a 15-lag (`-7..=+7` day) shield/deshield cross-correlation profile, first-digit Benford's Law MAD, post-disclosure extraction metrics, and a composite 0–100 Inflation Suspicion Index (ISI). |
| `amount_usage_and_suggest` | 4-Sig-Fig Amount Usage & Blend-In Suggestions | On-chain | Tallies 4-significant-figure rounded shield and deshield amounts over the trailing 365 days and recommends the nearest actively-used amounts to maximize transaction-amount blend-in anonymity. |
| `privacy_round_suggestions` | Round-Amount Anonymity Set Leaders | On-chain | Ranks observed anonymity-set counts across the 21 canonical round ZEC amounts grouped into 5 order-of-magnitude buckets for both shielding and deshielding flows. |
| `wall_of_shame` | Wall of Shame Round-Trip Detector | On-chain | Identifies distinctive shield-to-deshield amount pairs occurring within a 7-day window that risk linking transparent inputs and outputs; runs in pure-ZEC mode by default and optionally adds USD valuation filters when daily prices are cached. |
| `onchain_news_anomalies` | On-Chain News & Anomaly Detection | On-chain | Scans daily on-chain history for trailing 30-day z-score anomalies, 7-day movers, large cross-pool migrations, all-time highs, and 5% shielding milestones (optionally adding ZEC/USD price move alerts when prices are cached). |

### 9. Founders' Reward

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `founders_reward_onchain` | Founders' Reward Schedule & Unmoved Balances | On-chain | Exact consensus block-level attribution of the 2,100,000 ZEC Founders' Reward across blocks `1..=1,046,399` combined with a live balance and total-received sweep of all 48 consensus Founders' Reward addresses. |
| `founders_reward_usd` | Founders' Reward Historical USD Valuation | On-chain + ZEC/USD price | Multiplies each Founders' Reward era day's consensus-issued ZEC by that UTC day's configured ZEC/USD close, explicitly reporting priced vs. unpriced early days and cumulative historical USD value. |

### 10. On-Chain + ZEC/USD Valuation & P&L

All metrics in sections 10 and 11 combine consensus-verified full-node data with your configured ZEC/USD price feed and embed `PriceDisclosure` (`requires_external_price: true`).

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `zec_usd_prices` | ZEC/USD Spot & Daily Price History | On-chain + ZEC/USD price | Stores and serves the user-configured ZEC/USD daily close series and latest spot quote from CoinMetrics, Kraken, Coinbase, CoinGecko, Zecstats, Custom URL, or local CSV. |
| `market_cap_and_fdv` | Market Cap & Fully Diluted Valuation (USD) | On-chain + ZEC/USD price | Values the node-verified circulating ZEC supply (`market_cap`) and the 21,000,000 ZEC hard cap (`fdv`) at the configured ZEC/USD spot or daily close price. Exposed via `valuation::market_cap_and_fdv` library helper and the `market_cap` field on `/v1/realized` & `/v1/valuation`. |
| `pool_cost_basis` | Per-Pool Average Acquisition Price | On-chain + ZEC/USD price | Runs a shared 5-pool daily cost-basis walk tracking the running average USD acquisition price of coins held inside Transparent, Sprout, Sapling, Orchard, and Ironwood pools. |
| `realized_cap_and_price` | Realized Capitalization & Realized Price | On-chain + ZEC/USD price | Aggregates the 5-pool cost-basis walk into chain-wide Realized Cap (total USD cost basis of all coins) and Realized Price (`realized_cap / supply`), alongside daily market cap and MVRV. |
| `mvrv_and_zscore` | MVRV Ratio & Expanding-Sigma MVRV Z-Score | On-chain + ZEC/USD price | Computes Market Value to Realized Value (`market_cap / realized_cap`), an expanding-window standard-deviation MVRV Z-Score, and ZEC-native 5th/95th percentile valuation bands. |
| `nupl` | Net Unrealized Profit/Loss (NUPL) | On-chain + ZEC/USD price | Measures network-wide paper profit/loss as `(market_cap - realized_cap) / market_cap` (`= 1 - 1 / MVRV`) together with ZEC-native 5th/95th percentile bands. |
| `puell_multiple` | Puell Multiple | On-chain + ZEC/USD price | Ratio of daily newly issued ZEC value in USD (`delta_supply * zec_usd`) to its trailing 365-day moving average, paired with ZEC-native 5th/95th percentile bands. |
| `thermocap` | Thermocap & Market-Cap-to-Thermocap | On-chain + ZEC/USD price | Cumulative historical USD value of all newly mined ZEC since launch (`SUM(delta_supply * zec_usd)`) and the ratio of current market cap to Thermocap. |
| `transparent_utxo_pnl` | Transparent UTXO Profitability (P&L) | On-chain + ZEC/USD price | Joins live transparent UTXO creation-date cohorts against daily ZEC/USD closes and spot price to compute percent of transparent ZEC and UTXO count in profit, unrealized USD P&L, transparent realized price, MVRV, and a log-price cost-basis histogram. |
| `pool_pnl` | 5-Pool Profitability Distribution | On-chain + ZEC/USD price | Per-pool percent in profit, realized price, MVRV, and 50-buckets-per-decade log-price cost-basis histograms across all five pools (Transparent, Sprout, Sapling, Orchard, and Ironwood). |
| `tx_value_usd_distribution` | USD-Rebinned Transaction Value Distribution | On-chain + ZEC/USD price | Rebins daily transparent transaction-value log10 histograms by each day's ZEC/USD close into a quarter-decade USD histogram, 20-per-decade sampled CDF, and pooled nearest-rank USD percentiles. |
| `daily_fees_usd` | Daily Transaction Fees (USD) | On-chain + ZEC/USD price | Multiplies exact daily on-chain transaction fee totals (in ZEC) by each UTC day's configured ZEC/USD closing price. Exposed via the `valuation::daily_fees_usd` library helper. |
| `ironwood_usd_rate` | Daily Ironwood Migration Rate (USD) | On-chain + ZEC/USD price | Values daily Ironwood migration inflows (in ZEC) in USD using each UTC day's configured ZEC/USD closing price. Exposed via the `valuation::ironwood_usd_rate` library helper. |

### 11. Adoption & DCA

| Metric ID | Name | Source | Plain-English Explanation |
| --- | --- | --- | --- |
| `adoption_beta_index` | Price-Adjusted Adoption Beta Indexes | On-chain + ZEC/USD price | Fits trailing 48-month ordinary-least-squares (OLS) log-change price-elasticity regressions across core on-chain usage indicators and removes price-driven beta to produce both spot-anchored and realized-price-anchored adoption indexes. |
| `zec_dca_simulator` | ZEC/USD Dollar-Cost Averaging (DCA) Simulator | On-chain + ZEC/USD price | Simulates recurring `daily`, `weekly`, `monthly`, or `quarterly` USD purchases of ZEC from any start date (`>= 2016-10-29`) using cached daily closes, returning total invested, ZEC accumulated, current value, XIRR, Sharpe, Sortino, annualized volatility, and downside deviation. |

---

## Quick Start & CLI Reference

### Install / Build

```bash
# Build from source (requires Rust 1.85+ / Edition 2024)
git clone https://github.com/JeremiahR/zecstats_core.git
cd zecstats_core
cargo build --release

# Or install directly onto your PATH
cargo install --path .
```

The binary is built at `target/release/zecstats_core`. Every subcommand supports `--json` for clean machine-readable JSON on `stdout` (logs always go strictly to `stderr` so piped JSON and CSV stay uncorrupted).

### Core Subcommands

| Subcommand | Description |
| --- | --- |
| `tip` | Fetch and display live chain tip, supply conservation, NSM balance, and all 7 value pools |
| `block <HEIGHT> [--fees]` | Inspect a single block's stats, pool flows, directed pool transfers, Ironwood attribution, and optional exact per-tx fees |
| `sync [OPTIONS]` | Resumable, reorg-safe SQLite indexer with granular pipeline flags: `--from`, `--to`, `--days N`, `--batch-size`, `--fees`, `--addresses`, `--utxo`, `--activity`, `--founders`, `--prices`, `--survival`, `--depth`, `--tx-values`, `--largest-wallets`, `--derived`, `--all`, `--continuous`, `--interval` |
| `verify [OPTIONS]` | Cross-verify a remote `zecstats` server (`--url`, default `https://zecstats.com`) against your local node in `--mode quick`, `--mode days --days 7`, or `--mode full` (`--from-date`, `--to-date`, `--sample-blocks`, `--no-auto-sync`) |
| `audit [--offline]` | Run the 16-check local node + SQLite consensus and accounting invariant self-audit (12 SQLite/consensus checks run offline with `--offline`) |
| `crawl [OPTIONS]` | Pure Zcash mainnet P2P peer crawler (`--seed HOST:PORT`, `--max-peers`, `--concurrency`, `--timeout-secs`) |
| `address-history <ADDR...> [--sync] [--to H]` | Replay and verify full daily balance history for one or more transparent addresses |
| `metrics <SUBCOMMAND>` | Query any computed pure-node or disclosed hybrid ZEC/USD metric from local SQLite |
| `serve [OPTIONS]` | Serve HTTP REST (`/v1/*`) + JSON-RPC 2.0 (`POST /rpc`) with optional background indexing (`--bind`, `--sync-interval`, `--no-sync`, pipeline flags / `--all`, `--allow-any-verify-target`) |

### `metrics` Subcommands

- **Catalog & Status**: `catalog`, `summary`, `status`
- **Pure On-Chain**: `daily`, `tx-by-pool-csv`, `nsm`, `dev-fund`, `ironwood`, `pool-transfers`, `fees`, `addresses`, `shield-hops`, `coin-age`, `utxo`, `founders`, `orchard-turnstile`, `block-pace`, `activity`, `tx-values`, `utxo-survival`, `utxo-depth`, `largest-wallets`, `orchard-forensics`, `amount-suggest`, `privacy-suggestions`, `shame`, `news`
- **Disclosed Hybrid (On-Chain + ZEC/USD Price)**: `prices`, `pool-cost-basis`, `realized`, `valuation`, `pnl`, `pool-pnl`, `founders-valuation`, `adoption`, `dca`

### Example CLI Workflows

```bash
# 1. Inspect live chain tip, supply conservation, and all 7 pools
zecstats_core tip

# 2. Print all 56 cataloged metrics with ON-CHAIN vs ON-CHAIN + ZEC PRICE tags
zecstats_core metrics catalog
zecstats_core metrics catalog --json

# 3. Sync trailing 7 UTC days with all pure-node pipelines + derived analytics
zecstats_core sync --days 7 --all

# 4. Sync with a user-selected ZEC/USD price feed
zecstats_core --price-source coinmetrics sync --days 7 --all --prices

# 5. Cross-verify zecstats.com (quick, trailing days, or full extended mode)
zecstats_core verify
zecstats_core verify --mode days --days 7
zecstats_core --price-source coinmetrics verify --mode full

# 6. Run local 16-check consensus & SQLite invariant self-audit
zecstats_core audit
zecstats_core audit --offline --db ./zecstats-core.db --json

# 7. Crawl live Zcash mainnet P2P peers
zecstats_core crawl --max-peers 32 --json

# 8. Replay & verify daily balance history for specific transparent addresses
zecstats_core address-history t1ExampleAddress... --sync

# 9. Query pure-node & hybrid metrics from SQLite
zecstats_core metrics summary
zecstats_core metrics block-pace
zecstats_core metrics activity --window daily
zecstats_core metrics tx-values --class all --limit 14
zecstats_core metrics utxo-survival --latest
zecstats_core metrics utxo-depth --limit 10
zecstats_core metrics largest-wallets --limit 25
zecstats_core metrics orchard-forensics
zecstats_core metrics amount-suggest --amount 12.34 --dir shield
zecstats_core metrics privacy-suggestions
zecstats_core metrics shame --limit 20
zecstats_core metrics news --theme flows --limit 20
zecstats_core metrics valuation --limit 30
zecstats_core metrics realized --limit 30
zecstats_core metrics pnl
zecstats_core metrics pool-pnl
zecstats_core metrics adoption
zecstats_core metrics dca --start 2020-01-01 --amount 100 --freq monthly
zecstats_core metrics tx-by-pool-csv > tx_by_pool.csv
```

---

## HTTP REST (`/v1/*`) & JSON-RPC 2.0 (`POST /rpc`) Server

Start the server with `zecstats_core serve`:

```bash
# Pure on-chain server (default --price-source none)
zecstats_core serve --bind 127.0.0.1:8080 --db ./zecstats-core.db --sync-interval 60 --all

# With optional CoinMetrics ZEC/USD prices enabled in background sync
zecstats_core --price-source coinmetrics serve --bind 127.0.0.1:8080 --all
```

Pass `--no-sync` to serve an existing SQLite cache read-only.

### REST Endpoints (`/v1/*`)

| Method & Path | Source | Description |
| --- | --- | --- |
| `GET /health` | Local | Liveness & crate version check |
| `GET /v1/status` | On-chain | SQLite cache row counts, height span, and indexer cursors |
| `GET /v1/catalog` | Local | Complete 56-entry `METRIC_CATALOG` with `requires_price` flags |
| `GET /v1/tip` | On-chain | Live chain-tip snapshot from the local node |
| `GET /v1/block/{height}` | On-chain | Block stats & directed pool transfers (cache hit or live RPC fallback) |
| `GET /v1/daily-stats?from=&to=` | On-chain | Daily rolled-up on-chain stats (`YYYY-MM-DD`) |
| `GET /v1/tx-by-pool.csv?from=&to=` | On-chain | Daily 5-way tx partition as `text/csv` |
| `GET /v1/nsm?from=&to=` | On-chain | ZIP 237 NSM balance & daily fee burns |
| `GET /v1/dev-fund` | On-chain | Deferred dev-fund lockbox accrual & disbursements |
| `GET /v1/pool-transfers?from=&to=&days=` | On-chain | Daily directed cross-pool value transfers |
| `GET /v1/ironwood` | On-chain | Ironwood migration totals, source breakdown, daily inflows & tx size CDF |
| `GET /v1/fees?from=&to=` | On-chain | Daily exact transaction fee percentile distributions |
| `GET /v1/new-addresses?from=&to=` | On-chain | Daily newly-seen transparent addresses |
| `GET /v1/shield-hops?class=&from=&to=` | On-chain | Shielding fast-hop size & dwell distributions |
| `GET /v1/coin-age?from=&to=` | On-chain | Daily pool coin-age (residency time) estimates |
| `GET /v1/utxo-cohorts?from=&to=` | On-chain | Transparent UTXO age-band cohort snapshots |
| `GET /v1/utxo-survival?latest=` | On-chain | Weekly UTXO creation-cohort survival triangle |
| `GET /v1/utxo-depth?from=&to=` | On-chain | Transparent UTXO depth-from-coinbase snapshots |
| `GET /v1/largest-wallets?limit=` | On-chain | Largest live transparent wallets (pure addresses, no labels) |
| `GET /v1/founders` | On-chain | Founders' Reward schedule & 48-address unmoved balances |
| `GET /v1/orchard-turnstile` | On-chain | Orchard turnstile conservation audit |
| `GET /v1/orchard-forensics` | On-chain | Orchard forensics (ISI, Benford MAD, lag profile, post-disclosure) |
| `GET /v1/metrics` | On-chain | Headline EOD and trailing 7-day average on-chain metric summary |
| `GET /v1/block-pace` | On-chain | 24-hour post-NU7 block count & median arrival interval |
| `GET /v1/activity?window=` | On-chain | Transparent activity 4-leaf taxonomy (`daily`, `weekly`, `monthly`) |
| `GET /v1/tx-values?class=&from=&to=` | On-chain (+ optional USD) | Daily ZEC tx-value percentiles + optional USD distribution when prices cached |
| `GET /v1/amount-suggest?amount=&dir=` | On-chain | Nearest 4-sig-fig shield/deshield blend-in amounts |
| `GET /v1/privacy-suggestions` | On-chain | Ranked round-amount anonymity-set leaders |
| `GET /v1/wall-of-shame?limit=` | On-chain (+ optional USD) | Distinctive shield-to-deshield round-trip incidents |
| `GET /v1/news?theme=&limit=` | On-chain (+ optional USD) | On-chain anomalies, movers, migrations & milestones |
| `GET /v1/address-history/{address}` | On-chain | Cached daily balance history for a synced transparent address |
| `GET /v1/prices?from=&to=` | ZEC/USD price | Cached ZEC/USD spot quote and daily close history |
| `GET /v1/pool-cost-basis` | On-chain + ZEC/USD | Per-pool average USD acquisition cost basis (`disclosure` embedded) |
| `GET /v1/realized` | On-chain + ZEC/USD | Chain-wide realized cap, realized price, market cap & MVRV (`disclosure` embedded) |
| `GET /v1/valuation` | On-chain + ZEC/USD | MVRV Z-Score, NUPL, Puell Multiple, Thermocap & native bands (`disclosure` embedded) |
| `GET /v1/pnl` | On-chain + ZEC/USD | Transparent UTXO profitability & unrealized P&L (`disclosure` embedded) |
| `GET /v1/pool-pnl` | On-chain + ZEC/USD | 5-pool profitability & log-price histograms (`disclosure` embedded) |
| `GET /v1/founders-valuation` | On-chain + ZEC/USD | Founders' Reward historical USD valuation (`disclosure` embedded) |
| `GET /v1/adoption` | On-chain + ZEC/USD | Price-adjusted adoption beta indexes (`disclosure` embedded) |
| `GET /v1/dca?start=&amount=&freq=` | On-chain + ZEC/USD | ZEC/USD DCA backtest with XIRR & risk metrics (`disclosure` embedded) |
| `GET /v1/audit` | On-chain | Run live 16-check local invariant self-audit |
| `POST /v1/verify` | On-chain (+ optional USD) | Cross-verify a remote `zecstats` server against your local node |

### JSON-RPC 2.0 (`POST /rpc`)

Every JSON REST endpoint is mirrored on `POST /rpc` with single and batch requests (up to 64 calls per batch):

- **Core & Pure On-Chain**: `zecmetrics.status`, `zecmetrics.catalog`, `zecmetrics.tip`, `zecmetrics.block`, `zecmetrics.dailyStats`, `zecmetrics.nsm`, `zecmetrics.devFund`, `zecmetrics.poolTransfers`, `zecmetrics.ironwood`, `zecmetrics.fees`, `zecmetrics.newAddresses`, `zecmetrics.shieldHops`, `zecmetrics.coinAge`, `zecmetrics.utxoCohorts`, `zecmetrics.utxoSurvival`, `zecmetrics.utxoDepth`, `zecmetrics.largestWallets`, `zecmetrics.founders`, `zecmetrics.orchardTurnstile`, `zecmetrics.orchardForensics`, `zecmetrics.metrics`, `zecmetrics.blockPace`, `zecmetrics.activity`, `zecmetrics.txValues`, `zecmetrics.amountSuggest`, `zecmetrics.privacySuggestions`, `zecmetrics.wallOfShame`, `zecmetrics.news`, `zecmetrics.addressHistory`, `zecmetrics.audit`, `zecmetrics.verify`
- **Hybrid On-Chain + ZEC/USD Price**: `zecmetrics.prices`, `zecmetrics.poolCostBasis`, `zecmetrics.realized`, `zecmetrics.valuation`, `zecmetrics.pnl`, `zecmetrics.poolPnl`, `zecmetrics.foundersValuation`, `zecmetrics.adoption`, `zecmetrics.dca`

### `curl` Examples

```bash
# Live chain-tip snapshot
curl -s http://127.0.0.1:8080/v1/tip | jq .

# Inspect all 56 cataloged metrics
curl -s http://127.0.0.1:8080/v1/catalog | jq 'length'

# Pure-node Orchard forensics & privacy amount suggestion
curl -s http://127.0.0.1:8080/v1/orchard-forensics | jq '.index'
curl -s "http://127.0.0.1:8080/v1/amount-suggest?amount=10&dir=shield" | jq .

# Disclosed hybrid valuation (requires cached ZEC/USD prices)
curl -s http://127.0.0.1:8080/v1/valuation | jq '{disclosure, latest: .days[-1]}'

# Cross-verify zecstats.com via HTTP POST
curl -s -X POST http://127.0.0.1:8080/v1/verify \
  -H 'Content-Type: application/json' \
  -d '{"base_url":"https://zecstats.com","mode":"quick","sample_pool_blocks":10}' | jq .

# Batch JSON-RPC 2.0 call
curl -s -X POST http://127.0.0.1:8080/rpc \
  -H 'Content-Type: application/json' \
  -d '[
    {"jsonrpc":"2.0","id":1,"method":"zecmetrics.catalog"},
    {"jsonrpc":"2.0","id":2,"method":"zecmetrics.block","params":{"height":3685000}},
    {"jsonrpc":"2.0","id":3,"method":"zecmetrics.valuation"},
    {"jsonrpc":"2.0","id":4,"method":"zecmetrics.audit"}
  ]' | jq .
```

---

## Embedding as a Rust Library

Add `zecstats_core` to your `Cargo.toml` and import any of its layered modules:

- `zecstats_core::consensus` — Pure consensus heights, subsidy/halving schedules, NSM & Founders' Reward math, nearest-rank percentiles.
- `zecstats_core::model` — Typed RPC wire payloads (`BlockV2`, `TxInBlock`, V7 `ValuePoolDelta`, PQ I/O) and domain models.
- `zecstats_core::extract` — Pure zero-I/O extractors (`extract_block_stats`, `decompose_block_pool_transfers`, `extract_ironwood_attribution`, `compute_tx_fee_zat`, `extract_tip_snapshot`).
- `zecstats_core::rpc` — Async `ZcashRpc` trait, rate-limited & concurrency-capped `RpcClient`, and in-memory `MockRpc`.
- `zecstats_core::p2p` — Pure Zcash mainnet P2P handshake & BIP 155 `addrv2` peer crawler.
- `zecstats_core::prices` — `PriceProvider` trait, `ConfigurablePriceClient` (all 8 backends), `PriceDisclosure`, and `MockPriceProvider`.
- `zecstats_core::store` — WAL-mode SQLite persistence with atomic batch commits and reorg-safe overwrites.
- `zecstats_core::indexer` — Resumable, contiguous-prefix sync pipelines (`sync_all`, `sync_blocks`, `sync_fees`, `sync_addresses`, `sync_utxo`, `sync_activity`, `sync_founders`, `sync_prices`, `sync_utxo_survival`, `sync_utxo_depth`, `sync_tx_values`, `sync_largest_wallets`, `sync_derived_analytics`, `sync_address_history`).
- `zecstats_core::metrics` — Daily rollup aggregation, NSM, Dev-Fund, Ironwood, Founders' Reward, Orchard turnstile, coin-age, CSV, summary builders, and `METRIC_CATALOG`.
- `zecstats_core::privacy` — Orchard turnstile forensics (ISI, Benford MAD, lag profile), 4-sig-fig amount usage & blend-in suggestions, round-amount leaders, Wall of Shame, block pace, and on-chain news anomaly detection.
- `zecstats_core::valuation` — Shared 5-pool cost-basis walk, Realized Cap, MVRV / Z-Score, NUPL, Puell Multiple, Thermocap, transparent & 5-pool P&L, Founders' Reward USD valuation, USD tx-value rebinning, adoption beta indexes, and ZEC DCA simulator.
- `zecstats_core::verify` — Local 16-check `audit_local` suite and 26-endpoint `verify_remote` cross-verifier.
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

    // Sync the trailing 3 complete UTC days (pure on-chain, zero third-party APIs)
    let tip = indexer::fetch_tip_snapshot(&rpc).await?;
    let start = indexer::height_for_days_ago(&rpc, tip.height as i64, 3).await?;
    indexer::sync_all(
        &rpc,
        &store,
        &SyncOptions {
            from_height: Some(start),
            include_fees: true,
            include_derived: true,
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

Zebra's JSON-RPC server listens on `http://127.0.0.1:8232` with no authentication by default:

```toml
[rpc]
listen_addr = "127.0.0.1:8232"
```

### `zcashd`

Point `zecstats_core` at `zcashd` with a `.cookie` file (recommended; takes precedence over user/pass) or Basic Auth credentials:

```bash
zecstats_core --rpc-url http://127.0.0.1:8232 --rpc-cookie ~/.zcash/.cookie tip
```

| Flag | Env Var | Default | Purpose |
| --- | --- | --- | --- |
| `--rpc-url` | `ZCASH_RPC_URL` | `http://127.0.0.1:8232` | Full-node JSON-RPC endpoint |
| `--rpc-cookie` | `ZCASH_RPC_COOKIE` | *(none)* | Path to `zcashd` `.cookie` file |
| `--rpc-user` / `--rpc-pass` | `ZCASH_RPC_USER` / `ZCASH_RPC_PASS` | *(none)* | HTTP Basic Auth credentials |
| `--rpc-max-rps` | `ZCASH_RPC_MAX_RPS` | `50.0` | Max RPC requests/sec (`<= 0` disables) |
| `--rpc-max-inflight` | `ZCASH_RPC_MAX_INFLIGHT` | `8` | Max concurrent in-flight RPC calls |
| `--db` | `ZECSTATS_CORE_DB` | `./zecstats-core.db` | Local SQLite cache path |

---

## Release Documentation Policy

`zecstats_core` treats plain-English documentation as a **release invariant**, not an afterthought. The integration test `readme_documents_every_metric_in_catalog` in `tests/integration.rs` runs on every `cargo test` invocation and verifies that:

1. Every `MetricDoc` entry in `zecstats_core::metrics::METRIC_CATALOG` has both its exact `` `id` `` and exact `name` documented in this `README.md`.
2. External ZEC/USD price disclosure and all configurable `--price-source` options (`coinmetrics`, `kraken`, `coinbase`, `coingecko`, `zecstats`, `custom`, `csv`) are explicitly documented.

Any PR or release that adds a metric without updating both `METRIC_CATALOG` and `README.md` will fail `cargo test`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contributor and release checklist.

---

## License

Open-source software released under the **MIT License**. See [LICENSE](LICENSE) for full text.
