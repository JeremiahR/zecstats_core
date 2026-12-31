//! Command-line interface, command dispatcher, and plain-English terminal
//! formatters for `zecstats_core`.
//!
//! Every subcommand supports `--json` for machine-readable output on `stdout`,
//! while diagnostic logs are directed exclusively to `stderr` so piped JSON
//! and CSV (`metrics tx-by-pool-csv`) remain uncorrupted.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, NaiveDate};
use clap::{Parser, Subcommand, ValueEnum};
use futures::future::join_all;
use serde::{Deserialize, Serialize};

use crate::consensus::{FoundersDayInput, LAST_FR_HEIGHT, nearest_rank_percentiles, zat_to_zec};
use crate::extract;
use crate::indexer::{self, DEFAULT_BATCH_SIZE, RESOLVE_CHUNK, SyncOptions, SyncReport};
use crate::metrics::{
    self, DevFundReport, FoundersReport, IronwoodReport, METRIC_CATALOG, MetricDoc, MetricSnapshot,
    MetricWindowKind, NsmReport, OrchardTurnstileReport,
};
use crate::model::{
    BlockStats, DailyFeeStats, DailyNewAddresses, DailyPoolCoinAge, DailyShieldHopStats,
    DailyStats, FlowDirection, IronwoodSourceFlow, IronwoodTxFlow, PoolTransfer, TipSnapshot,
    UtxoCohortRow,
};
use crate::p2p::{self, CrawlSummary, DEFAULT_PORT};
use crate::prices::{
    ConfigurablePriceClient, DailyPrice, PriceConfig, PriceDisclosure, PriceSourceKind, SpotPrice,
};
use crate::privacy::{
    self, AmountSuggestReport, BlockPace, IndexWeight, NewsEvent, OrchardForensicsReport,
    PrivacySuggestionsReport, ShameIncident,
};
use crate::rpc::{RpcClient, RpcConfig, ZcashRpc};
use crate::store::{
    ActivityReport, AddrWatchSummary, CURSOR_UTXO, DailyPoolTransfer, LargestWalletsReport, Store,
    StoreStatus, TxValueDailyRow, UtxoDepthRow, UtxoSurvivalRow,
};
use crate::valuation::{
    self, AdoptionReport, AdoptionVerdict, CostBasisInput, DcaFrequency, FoundersValuationSummary,
    PoolCostBasisReport, PoolPnlReport, RealizedReport, TransparentPnlReport, TxValueHistInput,
    TxValueUsdDistribution, ValuationResponse, ZecDcaReport,
};
use crate::verify::{
    self, CheckStatus, SelfAuditReport, VerificationReport, VerifyMode, VerifyOptions,
};

// ---------------------------------------------------------------------------
// Top-Level CLI & Subcommand Definitions
// ---------------------------------------------------------------------------

/// Open-source Zcash on-chain metrics engine, SQLite indexer, `zecstats.com`
/// verifier, and HTTP/JSON-RPC server.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "zecstats_core",
    version,
    about = "Open-source Zcash on-chain metrics engine, SQLite indexer, zecstats.com verifier, and HTTP/JSON-RPC server"
)]
pub struct Cli {
    /// Zcash full-node JSON-RPC endpoint URL
    #[arg(
        long,
        global = true,
        env = "ZCASH_RPC_URL",
        default_value = "http://127.0.0.1:8232"
    )]
    pub rpc_url: String,

    /// HTTP Basic Auth username for Zcash JSON-RPC
    #[arg(long, global = true, env = "ZCASH_RPC_USER")]
    pub rpc_user: Option<String>,

    /// HTTP Basic Auth password for Zcash JSON-RPC
    #[arg(long, global = true, env = "ZCASH_RPC_PASS")]
    pub rpc_pass: Option<String>,

    /// Path to a zcashd-style .cookie file (takes precedence over --rpc-user/--rpc-pass)
    #[arg(long, global = true, env = "ZCASH_RPC_COOKIE")]
    pub rpc_cookie: Option<PathBuf>,

    /// Maximum RPC requests per second (<= 0 disables rate limiting)
    #[arg(long, global = true, env = "ZCASH_RPC_MAX_RPS", default_value_t = 50.0)]
    pub rpc_max_rps: f64,

    /// Maximum concurrent in-flight RPC calls
    #[arg(long, global = true, env = "ZCASH_RPC_MAX_INFLIGHT", default_value_t = 8)]
    pub rpc_max_inflight: usize,

    /// Path to the local SQLite metrics cache database
    #[arg(
        long,
        global = true,
        env = "ZECSTATS_CORE_DB",
        default_value = "./zecstats-core.db"
    )]
    pub db: PathBuf,

    /// External (or local CSV) ZEC/USD price source for optional hybrid USD analytics
    /// (none, coinmetrics, kraken, coinbase, coingecko, zecstats, custom, csv)
    #[arg(
        long,
        global = true,
        env = "ZECSTATS_PRICE_SOURCE",
        default_value = "none"
    )]
    pub price_source: String,

    /// Optional API key for the configured ZEC/USD price source (e.g. CoinGecko demo key)
    #[arg(long, global = true, env = "ZECSTATS_PRICE_API_KEY")]
    pub price_api_key: Option<String>,

    /// Custom daily ZEC/USD price history URL (for --price-source custom or zecstats base URL)
    #[arg(long, global = true, env = "ZECSTATS_PRICE_URL")]
    pub price_url: Option<String>,

    /// Custom ZEC/USD spot price URL (optional override for --price-source custom or coinmetrics)
    #[arg(long, global = true, env = "ZECSTATS_PRICE_SPOT_URL")]
    pub price_spot_url: Option<String>,

    /// Path to a local `date,zec_usd` CSV file (for --price-source csv)
    #[arg(long, global = true, env = "ZECSTATS_PRICE_CSV")]
    pub price_csv: Option<PathBuf>,

    /// Emit machine-readable JSON output to stdout
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

impl Cli {
    /// Construct an [`RpcConfig`] from the parsed global CLI flags.
    pub fn rpc_config(&self) -> RpcConfig {
        let defaults = RpcConfig::default();
        let max_inflight = self.rpc_max_inflight.max(1);
        RpcConfig {
            url: self.rpc_url.clone(),
            user: self.rpc_user.clone(),
            pass: self.rpc_pass.clone(),
            cookie_path: self.rpc_cookie.clone(),
            max_rps: self.rpc_max_rps,
            max_inflight,
            backfill_max_inflight: defaults.backfill_max_inflight.min(max_inflight),
            timeout_secs: defaults.timeout_secs,
        }
    }

    /// Construct a [`PriceConfig`] from the parsed global price flags.
    pub fn price_config(&self) -> Result<PriceConfig> {
        let source: PriceSourceKind = self.price_source.parse()?;
        Ok(PriceConfig {
            source,
            api_key: self.price_api_key.clone(),
            custom_url: self.price_url.clone(),
            spot_url: self.price_spot_url.clone(),
            csv_path: self.price_csv.clone(),
            ..PriceConfig::default()
        })
    }
}

/// Top-level CLI subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum Commands {
    /// Fetch and display a live chain-tip snapshot from the Zcash node
    Tip,

    /// Inspect a single block's extracted metrics, pool flows, transfers, and optional per-tx fees
    Block {
        /// Block height to inspect
        height: u64,
        /// Resolve prevouts via getrawtransaction and compute exact per-transaction fees
        #[arg(long)]
        fees: bool,
    },

    /// Index blocks and optional backfills from the Zcash node into the local SQLite cache
    Sync {
        /// Inclusive starting block height (defaults to persisted cursor + 1 or 1)
        #[arg(long)]
        from: Option<i64>,
        /// Inclusive ending block height (defaults to tip - TIP_BUFFER)
        #[arg(long)]
        to: Option<i64>,
        /// Automatically resolve starting height covering the trailing N complete UTC days
        #[arg(long, conflicts_with = "from")]
        days: Option<u32>,
        /// Number of blocks fetched concurrently per RPC batch
        #[arg(long, default_value_t = DEFAULT_BATCH_SIZE)]
        batch_size: usize,
        /// Enable exact per-transaction fee backfill
        #[arg(long)]
        fees: bool,
        /// Enable forward-only first-seen transparent address backfill
        #[arg(long)]
        addresses: bool,
        /// Enable forward-only transparent UTXO set replay and cohort snapshots
        #[arg(long)]
        utxo: bool,
        /// Enable spent-UTXO behavioral activity and 6-cut shield-hop backfill
        #[arg(long)]
        activity: bool,
        /// Enable 48-address Founders' Reward balance sweep
        #[arg(long)]
        founders: bool,
        /// Sync daily and spot ZEC/USD prices from the configured --price-source
        #[arg(long)]
        prices: bool,
        /// Enable forward-only weekly UTXO cohort survival and spend-cohort matrix replay
        #[arg(long)]
        survival: bool,
        /// Enable forward-only UTXO depth-from-coinbase replay
        #[arg(long)]
        depth: bool,
        /// Enable per-transaction transparent value distribution and histogram backfill
        #[arg(long)]
        tx_values: bool,
        /// Resolve top live transparent UTXOs into the largest-wallets table
        #[arg(long)]
        largest_wallets: bool,
        /// Rebuild local derived analytics (UTXO P&L cohorts, amount usage, Wall of Shame, news)
        #[arg(long)]
        derived: bool,
        /// Enable all node pipelines + --derived (+ --prices when --price-source != none)
        #[arg(long)]
        all: bool,
        /// Loop continuously, sleeping --interval seconds between sync passes
        #[arg(long)]
        continuous: bool,
        /// Seconds to sleep between passes when --continuous is enabled
        #[arg(long, default_value_t = 60)]
        interval: u64,
    },

    /// Query computed on-chain (and explicitly disclosed ZEC/USD hybrid) metrics from SQLite
    Metrics {
        #[command(subcommand)]
        kind: MetricsKind,
    },

    /// Audit the local Zcash node and/or SQLite cache against consensus and accounting invariants
    Audit {
        /// Skip live node RPC checks and audit only the local SQLite cache
        #[arg(long)]
        offline: bool,
    },

    /// Cross-verify public endpoints on zecstats.com (or another instance) against your local node
    Verify {
        /// Base URL of the remote zecstats server to verify
        #[arg(long, default_value = "https://zecstats.com")]
        url: String,
        /// Verification depth (quick, days, or full)
        #[arg(long, value_enum, default_value_t = VerifyModeArg::Quick)]
        mode: VerifyModeArg,
        /// Trailing UTC days to auto-sync from local node when --mode days is selected
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Inclusive lower UTC date bound (YYYY-MM-DD) for daily comparisons
        #[arg(long)]
        from_date: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD) for daily comparisons
        #[arg(long)]
        to_date: Option<String>,
        /// Number of historical blocks to spot-check for /api/pool-balances
        #[arg(long, default_value_t = 10)]
        sample_blocks: usize,
        /// Skip automatic trailing-days sync when running in --mode days
        #[arg(long)]
        no_auto_sync: bool,
    },

    /// Run the HTTP REST and JSON-RPC 2.0 server with optional background indexing
    Serve {
        /// Socket address to bind the HTTP server
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Seconds between background sync passes
        #[arg(long, default_value_t = 60)]
        sync_interval: u64,
        /// Disable the background sync loop (read-only serving)
        #[arg(long)]
        no_sync: bool,
        /// Enable fee backfill in the background sync loop
        #[arg(long)]
        fees: bool,
        /// Enable transparent address backfill in the background sync loop
        #[arg(long)]
        addresses: bool,
        /// Enable UTXO set replay in the background sync loop
        #[arg(long)]
        utxo: bool,
        /// Enable transparent activity & shield-hop backfill in the background sync loop
        #[arg(long)]
        activity: bool,
        /// Enable Founders' Reward address sweep in the background sync loop
        #[arg(long)]
        founders: bool,
        /// Enable UTXO survival & spend-cohort matrix replay in the background sync loop
        #[arg(long)]
        survival: bool,
        /// Enable UTXO depth-from-coinbase replay in the background sync loop
        #[arg(long)]
        depth: bool,
        /// Enable transparent tx-value distribution backfill in the background sync loop
        #[arg(long)]
        tx_values: bool,
        /// Enable largest transparent wallets resolution in the background sync loop
        #[arg(long)]
        largest_wallets: bool,
        /// Enable local derived analytics rebuild in the background sync loop
        #[arg(long)]
        derived: bool,
        /// Enable all node backfills and derived analytics in the background sync loop
        #[arg(long)]
        all: bool,
        /// Allow /v1/verify and zecmetrics.verify to target arbitrary hosts (disables SSRF/origin allowlist)
        #[arg(long)]
        allow_any_verify_target: bool,
    },

    /// Probe and crawl reachable Zcash mainnet P2P peers (version/verack/getaddr)
    Crawl {
        /// Seed peer address(es) as HOST:PORT (repeatable; resolves mainnet DNS seeds if omitted)
        #[arg(long = "seed")]
        seeds: Vec<String>,
        /// Maximum number of peers to probe
        #[arg(long, default_value_t = 32)]
        max_peers: usize,
        /// Maximum concurrent P2P handshakes
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
        /// Per-peer TCP connect and handshake timeout in seconds
        #[arg(long, default_value_t = 6)]
        timeout_secs: u64,
    },

    /// Replay (with --sync) or display cached daily balance history for arbitrary transparent addresses
    AddressHistory {
        /// One or more transparent Zcash addresses to inspect
        #[arg(required = true)]
        addresses: Vec<String>,
        /// Sync address history from the local Zcash node before displaying
        #[arg(long)]
        sync: bool,
        /// Optional inclusive upper block height bound when syncing
        #[arg(long)]
        to: Option<i64>,
    },
}

/// Metrics query subcommands backed by the local SQLite cache.
#[derive(Debug, Clone, Subcommand)]
pub enum MetricsKind {
    /// Print the complete metric catalog tagged ON-CHAIN vs ON-CHAIN + ZEC PRICE
    Catalog,

    /// Headline 7-day average and end-of-day on-chain metric summary table
    Summary,

    /// Daily rolled-up on-chain statistics
    Daily {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Daily 5-way transaction-by-pool partition exported as raw CSV to stdout
    TxByPoolCsv {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
    },

    /// Network Sustainability Mechanism (ZIP 237) balance and daily fee burns
    Nsm {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
    },

    /// Deferred development fund lockbox accrual and disbursement history
    DevFund,

    /// Ironwood turnstile migration totals, source attribution, daily inflows, and tx size CDF
    Ironwood,

    /// Daily directed value transfers between pools
    PoolTransfers {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
    },

    /// Daily transaction fee percentile distributions
    Fees {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Daily newly-seen transparent address counts
    Addresses {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Daily shielding fast-hop size and dwell-time distributions
    ShieldHops {
        /// Filter to a specific cut (all, single, sweep, all_norepeat, single_norepeat, sweep_norepeat)
        #[arg(long)]
        class: Option<String>,
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Daily FIFO pool coin-age (residency time) estimates
    CoinAge {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Live transparent UTXO summary and historical age-band cohorts
    Utxo {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N distinct snapshot dates
        #[arg(long)]
        limit: Option<usize>,
    },

    /// On-chain Founders' Reward issuance schedule and 48-address unmoved balances
    Founders,

    /// Orchard turnstile conservation audit report
    OrchardTurnstile,

    /// 24-hour post-NU7 block count and median inter-block arrival gap
    BlockPace,

    /// Transparent activity 4-leaf behavioral taxonomy and Ironwood-adjusted 7d direction
    Activity {
        /// Aggregation window for the time series (daily, weekly, or monthly)
        #[arg(long, default_value = "daily")]
        window: String,
    },

    /// Daily transparent transaction value percentiles (plus USD pooled percentiles when prices cached)
    TxValues {
        /// Transaction cut (transparent, deshield, or all)
        #[arg(long, default_value = "all")]
        class: String,
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N daily rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Weekly UTXO creation-cohort survival triangle
    UtxoSurvival {
        /// Show only the newest snapshot week
        #[arg(long)]
        latest: bool,
    },

    /// Transparent UTXO depth-from-coinbase cohort snapshots
    UtxoDepth {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N distinct snapshot dates
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Largest live transparent addresses resolved from top UTXOs
    LargestWallets {
        /// Maximum number of wallets to display
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },

    /// Orchard turnstile forensic audit (ISI, Benford MAD, lag profile, post-disclosure drain)
    OrchardForensics,

    /// Nearest actively-used 4-sig-fig shield/deshield blend-in amounts
    AmountSuggest {
        /// Target ZEC amount (0 < amount <= 1,000,000,000)
        #[arg(long)]
        amount: f64,
        /// Flow direction (shield or deshield)
        #[arg(long, default_value = "shield")]
        dir: String,
    },

    /// Ranked round-amount anonymity-set leaders across orders of magnitude
    PrivacySuggestions,

    /// Wall of Shame distinctive shield-to-deshield round-trip incidents
    Shame {
        /// Maximum number of incidents to display
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },

    /// Detected on-chain anomalies, movers, cross-pool migrations, and milestones
    News {
        /// Optional theme filter (e.g. tx, flows, hashrate, supply, price, migration)
        #[arg(long)]
        theme: Option<String>,
        /// Maximum number of events to display
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },

    /// Cached ZEC/USD spot quote and daily close history
    Prices {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N daily rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// [HYBRID ZEC/USD] Per-pool average acquisition cost basis across all 5 pools
    PoolCostBasis {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N distinct UTC dates
        #[arg(long)]
        limit: Option<usize>,
    },

    /// [HYBRID ZEC/USD] Chain-wide realized cap, realized price, market cap, and MVRV
    Realized {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N daily rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// [HYBRID ZEC/USD] Valuation suite: MVRV Z-Score, NUPL, Puell Multiple, Thermocap & native bands
    Valuation {
        /// Inclusive lower UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper UTC date bound (YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Return only the most recent N daily rows
        #[arg(long)]
        limit: Option<usize>,
    },

    /// [HYBRID ZEC/USD] Transparent UTXO profitability & unrealized P&L
    Pnl,

    /// [HYBRID ZEC/USD] Per-pool profitability across Transparent, Sprout, Sapling, Orchard & Ironwood
    PoolPnl,

    /// [HYBRID ZEC/USD] Founders' Reward historical USD valuation at issuance-day closes
    FoundersValuation {
        /// Return only the most recent N daily rows in the detail table
        #[arg(long)]
        limit: Option<usize>,
    },

    /// [HYBRID ZEC/USD] Price-adjusted adoption beta indexes (spot & realized anchors)
    Adoption,

    /// [HYBRID ZEC/USD] ZEC/USD dollar-cost averaging simulator with XIRR & risk stats
    Dca {
        /// Starting UTC date (YYYY-MM-DD, clamped to >= 2016-10-29)
        #[arg(long, default_value = "2016-10-29")]
        start: String,
        /// USD amount invested per scheduled purchase
        #[arg(long, default_value_t = 100.0)]
        amount: f64,
        /// Purchase cadence (daily, weekly, monthly, or quarterly)
        #[arg(long, default_value = "monthly")]
        freq: String,
    },

    /// Local SQLite cache row counts, height coverage, and indexer cursors
    Status,
}

/// CLI verification mode selector for `verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerifyModeArg {
    /// Instant live RPC spot-checks plus comparisons against locally cached dates
    Quick,
    /// Auto-sync trailing `--days` from your local node, then verify against remote
    Days,
    /// Deeper pool-balance sampling and full cross-checks across all cached subsystems
    Full,
}

// ---------------------------------------------------------------------------
// CLI-Specific Serializable Inspection Views
// ---------------------------------------------------------------------------

/// Per-transaction fee computation result for `block --fees`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxFeeDetail {
    pub tx_idx: usize,
    pub txid: String,
    pub fee_zat: Option<i64>,
}

/// Aggregate fee breakdown for a single inspected block (`block --fees`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockFeeSummary {
    pub non_coinbase_txs: usize,
    pub resolved_txs: usize,
    pub total_fee_zat: i64,
    pub mean_fee_zat: Option<i64>,
    pub min_fee_zat: Option<i64>,
    pub median_fee_zat: Option<i64>,
    pub max_fee_zat: Option<i64>,
    pub txs: Vec<TxFeeDetail>,
}

/// Full inspection payload emitted by the `block` subcommand.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockInspection {
    /// Data source: `"rpc"` or `"cache"`.
    pub source: String,
    pub stats: BlockStats,
    pub pool_transfers: Vec<PoolTransfer>,
    pub ironwood_sources: Vec<IronwoodSourceFlow>,
    pub ironwood_txs: Vec<IronwoodTxFlow>,
    pub fees: Option<BlockFeeSummary>,
}

/// Combined live UTXO summary and cohort snapshots emitted by `metrics utxo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UtxoMetricsView {
    pub utxo_cursor: Option<i64>,
    pub live_total_zat: i64,
    pub live_utxo_count: i64,
    pub cohorts: Vec<UtxoCohortRow>,
}

/// Combined daily ZEC transparent transaction-value percentiles and optional
/// cached-price USD distribution emitted by `metrics tx-values`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TxValuesMetricsView {
    pub class: String,
    pub daily: Vec<TxValueDailyRow>,
    pub usd_distribution: Option<TxValueUsdDistribution>,
}

/// Cached ZEC/USD spot quote and daily close history emitted by `metrics prices`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PricesMetricsView {
    pub disclosure: PriceDisclosure,
    pub spot: Option<SpotPrice>,
    pub daily: Vec<DailyPrice>,
}

// ---------------------------------------------------------------------------
// Top-Level Command Dispatcher
// ---------------------------------------------------------------------------

/// Execute a parsed [`Cli`] command and return the process [`ExitCode`].
///
/// `audit` and `verify` return [`ExitCode::FAILURE`] when `!report.ok` after
/// rendering their full report (human-readable or JSON).
pub async fn run(cli: Cli) -> Result<ExitCode> {
    let json_mode = cli.json;
    let rpc_cfg = cli.rpc_config();
    let db_path = cli.db.clone();
    let price_cfg_result = cli.price_config();

    match cli.command {
        Commands::Tip => {
            let rpc = RpcClient::new(rpc_cfg)?;
            let snap = indexer::fetch_tip_snapshot(&rpc).await?;
            emit(&snap, json_mode, format_tip)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Block { height, fees } => {
            let rpc = RpcClient::new(rpc_cfg)?;
            let cached_store = open_existing_store(&db_path)?;
            let inspection = inspect_block(&rpc, cached_store.as_ref(), height, fees).await?;
            emit(&inspection, json_mode, format_block)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Sync {
            from,
            to,
            days,
            batch_size,
            fees,
            addresses,
            utxo,
            activity,
            founders,
            prices,
            survival,
            depth,
            tx_values,
            largest_wallets,
            derived,
            all,
            continuous,
            interval,
        } => {
            let price_cfg = price_cfg_result?;
            let sync_prices_enabled = prices || (all && price_cfg.source != PriceSourceKind::None);
            let price_client = if sync_prices_enabled {
                Some(ConfigurablePriceClient::new(price_cfg)?)
            } else {
                None
            };

            let rpc = RpcClient::new(rpc_cfg)?;
            let store = Store::open(&db_path)?;

            let initial_from = match (from, days) {
                (Some(h), _) => Some(h),
                (None, Some(d)) => {
                    let info = rpc
                        .get_blockchain_info()
                        .await
                        .context("fetching chain tip for --days sync")?;
                    let h = indexer::height_for_days_ago(&rpc, info.blocks as i64, d).await?;
                    tracing::info!(
                        days = d,
                        tip = info.blocks,
                        start_height = h,
                        "resolved trailing-days sync start height"
                    );
                    Some(h)
                }
                (None, None) => None,
            };

            let mut opts = SyncOptions {
                from_height: initial_from,
                to_height: to,
                batch_size: batch_size.max(1),
                include_fees: all || fees,
                include_addresses: all || addresses,
                include_utxo: all || utxo,
                include_activity: all || activity,
                include_founders: all || founders,
                include_survival: all || survival,
                include_depth: all || depth,
                include_tx_values: all || tx_values,
                include_largest_wallets: all || largest_wallets,
                include_derived: all || derived,
            };

            if !continuous {
                let report = run_sync_pass(&rpc, &store, &opts, price_client.as_ref()).await?;
                emit(&report, json_mode, format_sync_report)?;
                return Ok(ExitCode::SUCCESS);
            }

            let sleep_dur = Duration::from_secs(interval.max(1));
            let mut first_pass = true;
            loop {
                if !first_pass {
                    // Resume from persisted cursors on subsequent passes.
                    opts.from_height = None;
                }
                first_pass = false;

                match run_sync_pass(&rpc, &store, &opts, price_client.as_ref()).await {
                    Ok(report) => {
                        if json_mode {
                            // Compact single-line NDJSON for continuous mode.
                            println!("{}", serde_json::to_string(&report)?);
                        } else {
                            print!("{}", format_sync_report(&report));
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "continuous sync pass failed; will retry");
                    }
                }

                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = tokio::signal::ctrl_c() => {
                        tracing::info!("received Ctrl-C; stopping continuous sync");
                        break;
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Metrics { kind } => {
            if matches!(kind, MetricsKind::Catalog) {
                emit(METRIC_CATALOG, json_mode, format_metric_catalog)?;
                return Ok(ExitCode::SUCCESS);
            }
            let store = Store::open(&db_path)?;
            run_metrics(&store, kind, json_mode)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Audit { offline } => {
            let report = if offline {
                let store = Store::open(&db_path)?;
                verify::audit_local(None, Some(&store)).await?
            } else {
                let rpc = RpcClient::new(rpc_cfg)?;
                let store = open_existing_store(&db_path)?;
                verify::audit_local(Some(&rpc), store.as_ref()).await?
            };
            emit(&report, json_mode, format_audit)?;
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Commands::Verify {
            url,
            mode,
            days,
            from_date,
            to_date,
            sample_blocks,
            no_auto_sync,
        } => {
            validate_cli_date_range(
                "--from-date",
                from_date.as_deref(),
                "--to-date",
                to_date.as_deref(),
            )?;
            verify::validate_remote_base_url(&url)?;

            let rpc = RpcClient::new(rpc_cfg)?;
            let store = Store::open(&db_path)?;

            if mode == VerifyModeArg::Days && !no_auto_sync {
                let info = rpc
                    .get_blockchain_info()
                    .await
                    .context("fetching chain tip for trailing-days verification sync")?;
                let start_h = indexer::height_for_days_ago(&rpc, info.blocks as i64, days).await?;
                tracing::info!(
                    days,
                    tip = info.blocks,
                    start_height = start_h,
                    "auto-syncing trailing days before remote verification"
                );
                let sync_opts = SyncOptions {
                    from_height: Some(start_h),
                    ..SyncOptions::default()
                };
                let sync_rep = indexer::sync_all(&rpc, &store, &sync_opts).await?;
                tracing::info!(
                    blocks_synced = sync_rep.blocks_synced,
                    days_aggregated = sync_rep.days_aggregated,
                    "trailing-days auto-sync complete"
                );
            }

            let verify_opts = VerifyOptions {
                base_url: url,
                mode: match mode {
                    VerifyModeArg::Quick | VerifyModeArg::Days => VerifyMode::Quick,
                    VerifyModeArg::Full => VerifyMode::Full,
                },
                sample_pool_blocks: sample_blocks,
                from_date,
                to_date,
                ..VerifyOptions::default()
            };

            let report = verify::verify_remote(&rpc, &store, &verify_opts).await?;
            emit(&report, json_mode, format_verify_report)?;
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Commands::Serve {
            bind,
            sync_interval,
            no_sync,
            fees,
            addresses,
            utxo,
            activity,
            founders,
            survival,
            depth,
            tx_values,
            largest_wallets,
            derived,
            all,
            allow_any_verify_target,
        } => {
            let price_config = price_cfg_result?;
            let rpc: Arc<dyn ZcashRpc> = Arc::new(RpcClient::new(rpc_cfg)?);
            let store = Store::open(&db_path)?;
            let config = crate::server::ServerConfig {
                bind,
                sync_interval_secs: sync_interval,
                enable_sync: !no_sync,
                sync_options: SyncOptions {
                    include_fees: all || fees,
                    include_addresses: all || addresses,
                    include_utxo: all || utxo,
                    include_activity: all || activity,
                    include_founders: all || founders,
                    include_survival: all || survival,
                    include_depth: all || depth,
                    include_tx_values: all || tx_values,
                    include_largest_wallets: all || largest_wallets,
                    include_derived: all || derived,
                    ..SyncOptions::default()
                },
                price_config,
                allow_any_verify_target,
                ..crate::server::ServerConfig::default()
            };
            crate::server::serve(rpc, store, config).await?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Crawl {
            seeds,
            max_peers,
            concurrency,
            timeout_secs,
        } => {
            let seed_addrs = resolve_crawl_seeds(&seeds).await?;
            let summary = p2p::crawl_peers(
                seed_addrs,
                max_peers,
                concurrency,
                Duration::from_secs(timeout_secs.max(1)),
            )
            .await;
            emit(&summary, json_mode, format_crawl_summary)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::AddressHistory {
            addresses,
            sync,
            to,
        } => {
            let mut trimmed_addrs = Vec::with_capacity(addresses.len());
            for raw in &addresses {
                let t = raw.trim();
                if t.is_empty() {
                    bail!("address must not be empty");
                }
                trimmed_addrs.push(t.to_string());
            }

            let store = Store::open(&db_path)?;
            let summaries = if sync {
                let rpc = RpcClient::new(rpc_cfg)?;
                indexer::sync_address_history(&rpc, &store, &trimmed_addrs, to).await?
            } else {
                let mut out = Vec::with_capacity(trimmed_addrs.len());
                for addr in &trimmed_addrs {
                    if store.get_addr_watch_progress(addr)?.is_none() {
                        bail!(
                            "address '{addr}' is not cached locally; pass --sync to replay from your Zcash node"
                        );
                    }
                    out.push(store.load_addr_watch_history(addr)?);
                }
                out
            };
            emit(summaries.as_slice(), json_mode, format_address_history)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_sync_pass(
    rpc: &RpcClient,
    store: &Store,
    opts: &SyncOptions,
    price_client: Option<&ConfigurablePriceClient>,
) -> Result<SyncReport> {
    let prices_synced = if let Some(provider) = price_client {
        indexer::sync_prices(provider, store, None, None).await?
    } else {
        0
    };
    let mut report = indexer::sync_all(rpc, store, opts).await?;
    report.prices_synced = prices_synced;
    Ok(report)
}

async fn resolve_crawl_seeds(seeds: &[String]) -> Result<Vec<SocketAddr>> {
    if seeds.is_empty() {
        return Ok(p2p::resolve_dns_seeds().await);
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in seeds {
        let s = raw.trim();
        if s.is_empty() {
            bail!("--seed value must not be empty");
        }
        if let Ok(addr) = s.parse::<SocketAddr>() {
            if seen.insert(addr) {
                out.push(addr);
            }
            continue;
        }
        let resolved: Vec<SocketAddr> = match tokio::net::lookup_host(s).await {
            Ok(iter) => iter.collect(),
            Err(_) if !s.contains(':') => tokio::net::lookup_host((s, DEFAULT_PORT))
                .await
                .with_context(|| format!("failed to resolve --seed '{s}' (expected HOST:PORT)"))?
                .collect(),
            Err(err) => {
                return Err(anyhow!(
                    "failed to resolve --seed '{s}' (expected HOST:PORT): {err}"
                ));
            }
        };
        if resolved.is_empty() {
            bail!("--seed '{s}' resolved to no socket addresses");
        }
        for addr in resolved {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Subcommand Implementations
// ---------------------------------------------------------------------------

fn open_existing_store(path: &Path) -> Result<Option<Store>> {
    if path.exists() {
        Ok(Some(Store::open(path)?))
    } else {
        Ok(None)
    }
}

fn emit<T: Serialize + ?Sized, F>(value: &T, json_mode: bool, formatter: F) -> Result<()>
where
    F: FnOnce(&T) -> String,
{
    if json_mode {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        print!("{}", formatter(value));
    }
    Ok(())
}

/// Inspect a single block from `rpc` (falling back to `store` cache when
/// `compute_fees` is `false` and the RPC call fails).
pub async fn inspect_block(
    rpc: &dyn ZcashRpc,
    store: Option<&Store>,
    height: u64,
    compute_fees: bool,
) -> Result<BlockInspection> {
    match rpc.get_block_v2(height).await {
        Ok(block) => {
            let (stats, _flows) = extract::extract_block_stats(&block);
            let pool_transfers = extract::decompose_block_pool_transfers(&block);
            let (ironwood_sources, ironwood_txs) = extract::extract_ironwood_attribution(&block);

            let fees = if compute_fees {
                Some(compute_block_fees(rpc, store, &block).await?)
            } else {
                None
            };

            Ok(BlockInspection {
                source: "rpc".to_string(),
                stats,
                pool_transfers,
                ironwood_sources,
                ironwood_txs,
                fees,
            })
        }
        Err(rpc_err) => {
            if compute_fees {
                return Err(rpc_err.context(format!(
                    "fetching block {height} via RPC (required for --fees)"
                )));
            }
            let Some(store) = store else {
                return Err(rpc_err.context(format!("fetching block {height} via RPC")));
            };
            let h_i64 = i64::try_from(height)
                .map_err(|_| anyhow!("block height {height} exceeds i64 range"))?;
            let Some(stats) = store.get_block_stats(h_i64)? else {
                return Err(rpc_err.context(format!(
                    "fetching block {height} via RPC (and not found in local SQLite cache)"
                )));
            };
            let pool_transfers = store.get_pool_transfers_for_block(h_i64)?;
            let (ironwood_sources, ironwood_txs) = query_block_ironwood(store, h_i64)?;
            Ok(BlockInspection {
                source: "cache".to_string(),
                stats,
                pool_transfers,
                ironwood_sources,
                ironwood_txs,
                fees: None,
            })
        }
    }
}

async fn compute_block_fees(
    rpc: &dyn ZcashRpc,
    store: Option<&Store>,
    block: &crate::model::BlockV2,
) -> Result<BlockFeeSummary> {
    let mut prevout_values: HashMap<String, Vec<(u32, i64)>> = HashMap::new();
    for tx in &block.tx {
        if !tx.txid.is_empty() {
            prevout_values.insert(tx.txid.clone(), tx.transparent_outputs());
        }
    }

    let mut missing_txids: HashSet<String> = HashSet::new();
    for tx in &block.tx {
        if tx.is_coinbase() || tx.value_pool_deltas.is_some() {
            continue;
        }
        for (prev_txid, _) in tx.transparent_inputs() {
            if prevout_values.contains_key(&prev_txid) {
                continue;
            }
            if let Some(st) = store
                && let Ok(Some(cached)) = st.get_cached_tx(&prev_txid)
            {
                prevout_values.insert(prev_txid, cached.vout_values);
                continue;
            }
            missing_txids.insert(prev_txid);
        }
    }

    let mut missing_vec: Vec<String> = missing_txids.into_iter().collect();
    missing_vec.sort_unstable();
    for chunk in missing_vec.chunks(RESOLVE_CHUNK) {
        let fetched = join_all(chunk.iter().map(|id| rpc.get_raw_transaction(id))).await;
        for (txid, res) in chunk.iter().zip(fetched) {
            match res {
                Ok(raw) => {
                    prevout_values.insert(txid.clone(), raw.tx.transparent_outputs());
                }
                Err(err) => {
                    tracing::warn!(
                        txid = %txid,
                        error = %err,
                        "failed to resolve prevout via getrawtransaction"
                    );
                }
            }
        }
    }

    let mut txs = Vec::new();
    let mut valid_fees = Vec::new();

    for (tx_idx, tx) in block.tx.iter().enumerate() {
        if tx.is_coinbase() {
            continue;
        }
        let fee_zat = extract::compute_tx_fee_zat(tx, |prev_txid, prev_vout| {
            prevout_values.get(prev_txid).and_then(|outs| {
                outs.iter()
                    .find(|&&(idx, _)| idx == prev_vout)
                    .map(|&(_, val)| val)
            })
        })
        .filter(|&f| f >= 0);

        if let Some(fee) = fee_zat {
            valid_fees.push(fee);
        }
        txs.push(TxFeeDetail {
            tx_idx,
            txid: tx.txid.clone(),
            fee_zat,
        });
    }

    valid_fees.sort_unstable();
    let pct = nearest_rank_percentiles(&valid_fees);

    Ok(BlockFeeSummary {
        non_coinbase_txs: txs.len(),
        resolved_txs: valid_fees.len(),
        total_fee_zat: pct.as_ref().map_or(0, |p| p.total),
        mean_fee_zat: pct.as_ref().map(|p| p.mean),
        min_fee_zat: pct.as_ref().map(|p| p.min),
        median_fee_zat: pct.as_ref().map(|p| p.p50),
        max_fee_zat: pct.as_ref().map(|p| p.max),
        txs,
    })
}

fn query_block_ironwood(
    store: &Store,
    height: i64,
) -> Result<(Vec<IronwoodSourceFlow>, Vec<IronwoodTxFlow>)> {
    let conn = store.readers().lock_recover();

    let mut src_stmt = conn.prepare(
        "SELECT height, pool, inflow_zat
         FROM ironwood_source_flows
         WHERE height = ?1
         ORDER BY pool ASC",
    )?;
    let mut sources = Vec::new();
    let mut src_rows = src_stmt.query(rusqlite::params![height])?;
    while let Some(r) = src_rows.next()? {
        let pool_str: String = r.get(1)?;
        if let Some(pool) = crate::consensus::Pool::from_rpc_id(&pool_str) {
            sources.push(IronwoodSourceFlow {
                height: r.get(0)?,
                pool,
                inflow_zat: r.get(2)?,
            });
        }
    }

    let mut tx_stmt = conn.prepare(
        "SELECT height, txid, inflow_zat
         FROM ironwood_tx_flows
         WHERE height = ?1
         ORDER BY inflow_zat DESC, txid ASC",
    )?;
    let txs = tx_stmt
        .query_map(rusqlite::params![height], |r| {
            Ok(IronwoodTxFlow {
                height: r.get(0)?,
                txid: r.get(1)?,
                inflow_zat: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok((sources, txs))
}

/// Strictly validate a CLI date flag (`YYYY-MM-DD`) and return the parsed
/// [`NaiveDate`].
pub fn validate_cli_date(flag: &str, value: &str) -> Result<NaiveDate> {
    if value.len() != 10 {
        bail!("invalid {flag} date '{value}' (expected YYYY-MM-DD)");
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|_| anyhow!("invalid {flag} date '{value}' (expected YYYY-MM-DD)"))
}

fn validate_opt_cli_date(flag: &str, value: Option<&str>) -> Result<Option<NaiveDate>> {
    value.map(|v| validate_cli_date(flag, v)).transpose()
}

fn validate_cli_date_range(
    from_flag: &str,
    from: Option<&str>,
    to_flag: &str,
    to: Option<&str>,
) -> Result<()> {
    let f = validate_opt_cli_date(from_flag, from)?;
    let t = validate_opt_cli_date(to_flag, to)?;
    if let (Some(fd), Some(td)) = (f, t)
        && fd > td
    {
        bail!(
            "invalid date range: {from_flag} ({}) is after {to_flag} ({})",
            from.unwrap_or_default(),
            to.unwrap_or_default()
        );
    }
    Ok(())
}

fn require_cached_prices(store: &Store) -> Result<(BTreeMap<String, f64>, String)> {
    let (prices, source) = store.get_daily_price_map()?;
    if prices.is_empty() {
        bail!(
            "this hybrid ZEC/USD metric requires cached daily ZEC/USD prices, but none are stored.\n\
             Configure a price source with --price-source <coinmetrics|kraken|coinbase|coingecko|zecstats|custom|csv> \
             (or env ZECSTATS_PRICE_SOURCE) and run `zecstats_core --price-source <SOURCE> sync --prices`."
        );
    }
    Ok((prices, source))
}

fn parse_dca_freq(raw: &str) -> Result<DcaFrequency> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "daily" => Ok(DcaFrequency::Daily),
        "weekly" => Ok(DcaFrequency::Weekly),
        "monthly" => Ok(DcaFrequency::Monthly),
        "quarterly" => Ok(DcaFrequency::Quarterly),
        other => bail!("invalid --freq '{other}' (expected daily, weekly, monthly, or quarterly)"),
    }
}

fn take_tail<T>(mut rows: Vec<T>, limit: Option<usize>) -> Vec<T> {
    if let Some(n) = limit
        && rows.len() > n
    {
        rows.drain(0..(rows.len() - n));
    }
    rows
}

/// Keep all rows belonging to the newest `limit` distinct UTC dates (preserving
/// all cuts, pools, or cohorts within each retained date).
fn take_tail_dates<T, F>(rows: Vec<T>, limit: Option<usize>, date_fn: F) -> Vec<T>
where
    F: Fn(&T) -> &str,
{
    let Some(n) = limit else {
        return rows;
    };
    if n == 0 {
        return Vec::new();
    }
    let mut dates: Vec<String> = Vec::new();
    for r in &rows {
        let d = date_fn(r);
        if dates.last().map(String::as_str) != Some(d) {
            dates.push(d.to_string());
        }
    }
    if dates.len() <= n {
        return rows;
    }
    let cutoff = dates[dates.len() - n].as_str();
    rows.into_iter().filter(|r| date_fn(r) >= cutoff).collect()
}

fn run_metrics(store: &Store, kind: MetricsKind, json_mode: bool) -> Result<()> {
    match kind {
        MetricsKind::Catalog => emit(METRIC_CATALOG, json_mode, format_metric_catalog),

        MetricsKind::Summary => {
            let daily = store.get_daily_stats(None, None)?;
            let fees = store.get_daily_fee_stats(None, None)?;
            let addresses = store.get_daily_new_addresses(None, None)?;
            let summary = metrics::build_metric_summary(&daily, &fees, &addresses);
            emit(summary.as_slice(), json_mode, format_metric_summary)
        }

        MetricsKind::Daily { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = take_tail(
                store.get_daily_stats(from.as_deref(), to.as_deref())?,
                limit,
            );
            emit(rows.as_slice(), json_mode, format_daily_stats)
        }

        MetricsKind::TxByPoolCsv { from, to } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let daily = store.get_daily_stats(from.as_deref(), to.as_deref())?;
            let csv = metrics::build_tx_by_pool_csv(&daily);
            if json_mode {
                let payload = serde_json::json!({
                    "rows": daily.len(),
                    "csv": csv,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                print!("{csv}");
            }
            Ok(())
        }

        MetricsKind::Nsm { from, to } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let daily = store.get_daily_stats(None, None)?;
            let latest = store.latest_block()?;
            let prev_24h = match &latest {
                Some(b) => store.block_at_or_before_time(b.time - 86_400)?,
                None => None,
            };
            let mut report =
                metrics::build_nsm_report(&daily, latest.as_ref(), prev_24h.as_ref());
            if from.is_some() || to.is_some() {
                report.days.retain(|d| {
                    from.as_deref().is_none_or(|f| d.date.as_str() >= f)
                        && to.as_deref().is_none_or(|t| d.date.as_str() <= t)
                });
            }
            emit(&report, json_mode, format_nsm_report)
        }

        MetricsKind::DevFund => {
            let daily = store.get_daily_stats(None, None)?;
            let report = metrics::build_dev_fund_report(&daily);
            emit(&report, json_mode, format_dev_fund_report)
        }

        MetricsKind::Ironwood => {
            let report = store.load_ironwood_report()?;
            emit(&report, json_mode, format_ironwood_report)
        }

        MetricsKind::PoolTransfers { from, to } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = store.get_daily_pool_transfers(from.as_deref(), to.as_deref())?;
            emit(rows.as_slice(), json_mode, format_pool_transfers)
        }

        MetricsKind::Fees { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = take_tail(
                store.get_daily_fee_stats(from.as_deref(), to.as_deref())?,
                limit,
            );
            emit(rows.as_slice(), json_mode, format_daily_fees)
        }

        MetricsKind::Addresses { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = take_tail(
                store.get_daily_new_addresses(from.as_deref(), to.as_deref())?,
                limit,
            );
            emit(rows.as_slice(), json_mode, format_daily_addresses)
        }

        MetricsKind::ShieldHops {
            class,
            from,
            to,
            limit,
        } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = take_tail_dates(
                store.get_shield_hop_daily(class.as_deref(), from.as_deref(), to.as_deref())?,
                limit,
                |r| r.date.as_str(),
            );
            emit(rows.as_slice(), json_mode, format_shield_hops)
        }

        MetricsKind::CoinAge { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = take_tail_dates(
                store.get_pool_coin_ages(from.as_deref(), to.as_deref())?,
                limit,
                |r| r.date.as_str(),
            );
            emit(rows.as_slice(), json_mode, format_coin_ages)
        }

        MetricsKind::Utxo { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let (live_total_zat, live_utxo_count) = store.utxo_summary()?;
            let utxo_cursor = store.get_cursor(CURSOR_UTXO)?;
            let cohorts = take_tail_dates(
                store.get_utxo_cohorts(from.as_deref(), to.as_deref())?,
                limit,
                |r| r.date.as_str(),
            );
            let view = UtxoMetricsView {
                utxo_cursor,
                live_total_zat,
                live_utxo_count,
                cohorts,
            };
            emit(&view, json_mode, format_utxo_view)
        }

        MetricsKind::Founders => {
            let daily = store.get_daily_stats(None, None)?;
            let addrs = store.get_founders_addresses()?;
            let tip_supply_zat = store
                .latest_block()?
                .and_then(|b| b.end_pools)
                .map(|p| p.total_supply_zat)
                .filter(|&s| s > 0)
                .or_else(|| {
                    daily
                        .last()
                        .map(|d| d.end_pools.total_supply_zat)
                        .filter(|&s| s > 0)
                });
            let report = metrics::build_founders_report(&daily, &addrs, tip_supply_zat);
            emit(&report, json_mode, format_founders_report)
        }

        MetricsKind::OrchardTurnstile => {
            let daily = store.get_daily_stats(None, None)?;
            let report = metrics::build_orchard_turnstile_report(&daily);
            emit(&report, json_mode, format_orchard_turnstile)
        }

        MetricsKind::BlockPace => {
            let pace = store.get_block_pace_24h()?;
            emit(&pace, json_mode, format_block_pace)
        }

        MetricsKind::Activity { window } => {
            let normalized = window.trim().to_ascii_lowercase();
            if !matches!(normalized.as_str(), "daily" | "weekly" | "monthly") {
                bail!(
                    "invalid --window '{window}' (expected daily, weekly, or monthly)"
                );
            }
            let report = store.load_activity_report(&normalized)?;
            emit(&report, json_mode, format_activity_report)
        }

        MetricsKind::TxValues {
            class,
            from,
            to,
            limit,
        } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let normalized = class.trim().to_ascii_lowercase();
            if !matches!(normalized.as_str(), "transparent" | "deshield" | "all") {
                bail!(
                    "invalid --class '{class}' (expected transparent, deshield, or all)"
                );
            }
            let daily = take_tail(
                store.get_tx_value_daily(Some(&normalized), from.as_deref(), to.as_deref())?,
                limit,
            );
            let (price_map, price_source) = store.get_daily_price_map()?;
            let usd_distribution = if !price_map.is_empty() {
                let hist_rows =
                    store.get_tx_value_hist(Some(&normalized), from.as_deref(), to.as_deref())?;
                if hist_rows.is_empty() {
                    None
                } else {
                    let inputs: Vec<TxValueHistInput> =
                        hist_rows.iter().map(TxValueHistInput::from).collect();
                    Some(valuation::rebin_tx_values_usd(
                        &inputs,
                        &price_map,
                        &price_source,
                    ))
                }
            } else {
                None
            };
            let view = TxValuesMetricsView {
                class: normalized,
                daily,
                usd_distribution,
            };
            emit(&view, json_mode, format_tx_values)
        }

        MetricsKind::UtxoSurvival { latest } => {
            let rows = store.get_utxo_survival(latest)?;
            emit(rows.as_slice(), json_mode, format_utxo_survival)
        }

        MetricsKind::UtxoDepth { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let rows = take_tail_dates(
                store.get_utxo_depth(from.as_deref(), to.as_deref())?,
                limit,
                |r| r.date.as_str(),
            );
            emit(rows.as_slice(), json_mode, format_utxo_depth)
        }

        MetricsKind::LargestWallets { limit } => {
            let report = store.load_largest_wallets(limit)?;
            emit(&report, json_mode, format_largest_wallets)
        }

        MetricsKind::OrchardForensics => {
            let report = store.load_orchard_forensics()?;
            emit(&report, json_mode, format_orchard_forensics)
        }

        MetricsKind::AmountSuggest { amount, dir } => {
            let dir_norm = dir.trim().to_ascii_lowercase();
            let direction = FlowDirection::parse(&dir_norm)
                .ok_or_else(|| anyhow!("invalid --dir '{dir}' (expected shield or deshield)"))?;
            let usage = store.get_amount_usage()?;
            let report = privacy::suggest_amounts(&usage, amount, direction)?;
            emit(&report, json_mode, format_amount_suggest)
        }

        MetricsKind::PrivacySuggestions => {
            let report = store.load_privacy_suggestions(100)?;
            emit(&report, json_mode, format_privacy_suggestions)
        }

        MetricsKind::Shame { limit } => {
            let incidents = store.get_wall_of_shame(limit)?;
            let disclosure = if incidents.iter().any(|i| i.shield_usd.is_some()) {
                let (_, src) = store.get_daily_price_map()?;
                let source = if src.is_empty() {
                    "external".to_string()
                } else {
                    src
                };
                Some(PriceDisclosure::new(source))
            } else {
                None
            };
            emit(incidents.as_slice(), json_mode, |rows| {
                let mut out = String::new();
                if let Some(ref d) = disclosure {
                    out.push_str(&format_price_disclosure(d));
                    let _ = writeln!(out);
                }
                out.push_str(&format_wall_of_shame(rows));
                out
            })
        }

        MetricsKind::News { theme, limit } => {
            let events = store.get_news_events(theme.as_deref(), limit)?;
            let disclosure = if events.iter().any(|e| e.theme == "price") {
                let (_, src) = store.get_daily_price_map()?;
                let source = if src.is_empty() {
                    "external".to_string()
                } else {
                    src
                };
                Some(PriceDisclosure::new(source))
            } else {
                None
            };
            emit(events.as_slice(), json_mode, |rows| {
                let mut out = String::new();
                if let Some(ref d) = disclosure {
                    out.push_str(&format_price_disclosure(d));
                    let _ = writeln!(out);
                }
                out.push_str(&format_news_events(rows));
                out
            })
        }

        MetricsKind::Prices { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let spot = store.get_spot_price()?;
            let (all_prices, daily_source) = store.get_daily_price_map()?;
            if spot.is_none() && all_prices.is_empty() {
                bail!(
                    "no ZEC/USD prices cached locally.\n\
                     Configure a price source with --price-source <coinmetrics|kraken|coinbase|coingecko|zecstats|custom|csv> \
                     (or env ZECSTATS_PRICE_SOURCE) and run `zecstats_core --price-source <SOURCE> sync --prices`."
                );
            }
            let daily = take_tail(
                store.get_daily_prices(from.as_deref(), to.as_deref())?,
                limit,
            );
            let source = if !daily_source.is_empty() {
                daily_source
            } else {
                spot.as_ref()
                    .map(|s| s.source.clone())
                    .unwrap_or_else(|| "external".to_string())
            };
            let view = PricesMetricsView {
                disclosure: PriceDisclosure::new(source),
                spot,
                daily,
            };
            emit(&view, json_mode, format_prices_view)
        }

        MetricsKind::PoolCostBasis { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let (prices, price_source) = require_cached_prices(store)?;
            let daily = store.get_daily_stats(None, None)?;
            let inputs: Vec<CostBasisInput> = daily.iter().map(CostBasisInput::from).collect();
            let series = valuation::cost_basis_series(&inputs, &prices);
            let mut report = valuation::build_pool_cost_basis(&series, &price_source);
            if from.is_some() || to.is_some() {
                report.rows.retain(|r| {
                    from.as_deref().is_none_or(|f| r.date.as_str() >= f)
                        && to.as_deref().is_none_or(|t| r.date.as_str() <= t)
                });
            }
            report.rows = take_tail_dates(report.rows, limit, |r| r.date.as_str());
            emit(&report, json_mode, format_pool_cost_basis)
        }

        MetricsKind::Realized { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let (prices, price_source) = require_cached_prices(store)?;
            let daily = store.get_daily_stats(None, None)?;
            let inputs: Vec<CostBasisInput> = daily.iter().map(CostBasisInput::from).collect();
            let series = valuation::cost_basis_series(&inputs, &prices);
            let mut report = valuation::build_realized_report(&series, &price_source);
            if from.is_some() || to.is_some() {
                report.days.retain(|d| {
                    from.as_deref().is_none_or(|f| d.date.as_str() >= f)
                        && to.as_deref().is_none_or(|t| d.date.as_str() <= t)
                });
            }
            report.days = take_tail(report.days, limit);
            emit(&report, json_mode, format_realized_report)
        }

        MetricsKind::Valuation { from, to, limit } => {
            validate_cli_date_range("--from", from.as_deref(), "--to", to.as_deref())?;
            let (prices, price_source) = require_cached_prices(store)?;
            let daily = store.get_daily_stats(None, None)?;
            let inputs: Vec<CostBasisInput> = daily.iter().map(CostBasisInput::from).collect();
            let series = valuation::cost_basis_series(&inputs, &prices);
            let mut report = valuation::build_valuation_report(&series, &price_source);
            if from.is_some() || to.is_some() {
                report.days.retain(|d| {
                    from.as_deref().is_none_or(|f| d.date.as_str() >= f)
                        && to.as_deref().is_none_or(|t| d.date.as_str() <= t)
                });
            }
            report.days = take_tail(report.days, limit);
            emit(&report, json_mode, format_valuation_report)
        }

        MetricsKind::Pnl => {
            let (prices, daily_source) = require_cached_prices(store)?;
            let (price_now, price_source) =
                crate::server::resolve_spot_or_latest_close(store, &prices, &daily_source)?
                    .ok_or_else(|| anyhow!("no positive ZEC/USD price available in cache"))?;
            let cohorts = store.get_utxo_pnl_cohorts()?;
            let report =
                valuation::build_transparent_pnl(&cohorts, &prices, price_now, &price_source)
                    .ok_or_else(|| {
                        anyhow!(
                            "no priced transparent UTXO P&L cohorts found; run `zecstats_core sync --utxo --derived` first"
                        )
                    })?;
            emit(&report, json_mode, format_transparent_pnl)
        }

        MetricsKind::PoolPnl => {
            let (prices, daily_source) = require_cached_prices(store)?;
            let (price_now, price_source) =
                crate::server::resolve_spot_or_latest_close(store, &prices, &daily_source)?
                    .ok_or_else(|| anyhow!("no positive ZEC/USD price available in cache"))?;
            let daily = store.get_daily_stats(None, None)?;
            let cohorts = store.get_utxo_pnl_cohorts()?;
            let report =
                valuation::build_pool_pnl(&daily, &cohorts, &prices, price_now, &price_source)
                    .ok_or_else(|| {
                        anyhow!("unable to compute pool P&L (missing positive ZEC/USD price)")
                    })?;
            emit(&report, json_mode, format_pool_pnl)
        }

        MetricsKind::FoundersValuation { limit } => {
            let (prices, price_source) = require_cached_prices(store)?;
            let daily = store.get_daily_stats(None, None)?;
            let inputs: Vec<FoundersDayInput> = daily
                .iter()
                .filter(|d| d.block_start <= LAST_FR_HEIGHT)
                .map(|d| FoundersDayInput {
                    date: d.date.clone(),
                    block_start: d.block_start,
                    block_end: d.block_end,
                })
                .collect();
            let mut report = valuation::value_founders_reward(&inputs, &prices, &price_source);
            report.days = take_tail(report.days, limit);
            emit(&report, json_mode, format_founders_valuation)
        }

        MetricsKind::Adoption => {
            let (prices, price_source) = require_cached_prices(store)?;
            let daily = store.get_daily_stats(None, None)?;
            let addresses = store.get_daily_new_addresses(None, None)?;
            let inputs = valuation::build_adoption_inputs(&daily, &addresses, &prices);
            let report =
                valuation::build_adoption_report(&inputs, !addresses.is_empty(), &price_source);
            emit(&report, json_mode, format_adoption_report)
        }

        MetricsKind::Dca {
            start,
            amount,
            freq,
        } => {
            let start_date = validate_cli_date("--start", &start)?;
            if !amount.is_finite() || amount <= 0.0 || amount > 1e12 {
                bail!("--amount must be a finite USD value > 0 and <= 1e12 (got {amount})");
            }
            let cadence = parse_dca_freq(&freq)?;
            let (prices, price_source) = require_cached_prices(store)?;
            let end_str = prices
                .keys()
                .next_back()
                .ok_or_else(|| anyhow!("no cached daily prices available"))?;
            let end_date = validate_cli_date("latest cached price", end_str)?;
            let report = valuation::build_zec_dca_report(
                &prices,
                start_date,
                end_date,
                amount,
                cadence,
                &price_source,
            );
            emit(&report, json_mode, format_dca_report)
        }

        MetricsKind::Status => {
            let status = store.status()?;
            emit(&status, json_mode, format_store_status)
        }
    }
}

// ---------------------------------------------------------------------------
// Plain-English Formatting Helpers
// ---------------------------------------------------------------------------

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_i64_commas(n: i64) -> String {
    if n < 0 {
        format!("-{}", format_u64_commas(n.unsigned_abs()))
    } else {
        format_u64_commas(n as u64)
    }
}

fn format_zec8(zat: i64) -> String {
    let sign = if zat < 0 { "-" } else { "" };
    let abs = zat.unsigned_abs();
    let whole = abs / 100_000_000;
    let frac = abs % 100_000_000;
    format!("{sign}{}.{frac:08}", format_u64_commas(whole))
}

fn format_f64_commas(val: f64, decimals: usize) -> String {
    if !val.is_finite() {
        return format!("{val}");
    }
    let sign = if val.is_sign_negative() && val != 0.0 {
        "-"
    } else {
        ""
    };
    let abs = val.abs();
    let formatted = format!("{abs:.decimals$}");
    if let Some((int_part, frac_part)) = formatted.split_once('.') {
        let with_commas = int_part
            .parse::<u64>()
            .map(format_u64_commas)
            .unwrap_or_else(|_| int_part.to_string());
        format!("{sign}{with_commas}.{frac_part}")
    } else {
        let with_commas = formatted
            .parse::<u64>()
            .map(format_u64_commas)
            .unwrap_or(formatted);
        format!("{sign}{with_commas}")
    }
}

fn format_zec2(zat: i64) -> String {
    format_f64_commas(zat_to_zec(zat), 2)
}

fn format_usd(val: f64) -> String {
    if !val.is_finite() {
        return "n/a".to_string();
    }
    let sign = if val.is_sign_negative() && val != 0.0 {
        "-"
    } else {
        ""
    };
    format!("{sign}${}", format_f64_commas(val.abs(), 2))
}

fn format_usd_compact(val: f64) -> String {
    if !val.is_finite() {
        return "n/a".to_string();
    }
    let sign = if val.is_sign_negative() && val != 0.0 {
        "-"
    } else {
        ""
    };
    let abs = val.abs();
    if abs >= 1e9 {
        format!("{sign}${:.2}B", abs / 1e9)
    } else if abs >= 1e6 {
        format!("{sign}${:.2}M", abs / 1e6)
    } else if abs >= 1e3 {
        format!("{sign}${:.2}K", abs / 1e3)
    } else {
        format!("{sign}${abs:.2}")
    }
}

/// Render an explicit provenance disclosure banner for any report that mixes
/// consensus-verified Zcash node data with external ZEC/USD price data.
pub fn format_price_disclosure(disclosure: &PriceDisclosure) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[EXTERNAL PRICE DISCLOSURE] Source: {}",
        disclosure.price_source
    );
    let _ = writeln!(out, "  {}", disclosure.note);
    out
}

fn format_timestamp_utc(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn format_duration_secs(secs: i64) -> String {
    if secs <= 0 {
        return "0s".to_string();
    }
    let mut rem = secs as u64;
    let years = rem / (365 * 86_400);
    rem %= 365 * 86_400;
    let days = rem / 86_400;
    rem %= 86_400;
    let hours = rem / 3_600;
    rem %= 3_600;
    let mins = rem / 60;
    let s = rem % 60;

    if years > 0 {
        format!("{years}y {days}d {hours:02}h")
    } else if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else if mins > 0 {
        format!("{mins}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

fn format_hashrate(sol_s: f64) -> String {
    if !sol_s.is_finite() || sol_s < 0.0 {
        return "n/a".to_string();
    }
    if sol_s >= 1e9 {
        format!("{:.2} GSol/s", sol_s / 1e9)
    } else if sol_s >= 1e6 {
        format!("{:.2} MSol/s", sol_s / 1e6)
    } else if sol_s >= 1e3 {
        format!("{:.2} KSol/s", sol_s / 1e3)
    } else {
        format!("{sol_s:.2} Sol/s")
    }
}

fn pct_of(part: i64, total: i64) -> f64 {
    if total > 0 {
        (part as f64 / total as f64) * 100.0
    } else {
        0.0
    }
}

// ---------------------------------------------------------------------------
// Public Human-Readable Formatters
// ---------------------------------------------------------------------------

/// Render a live [`TipSnapshot`] as an aligned plain-English summary table.
pub fn format_tip(snap: &TipSnapshot) -> String {
    let mut out = String::new();
    let p = &snap.pools;

    let _ = writeln!(out, "Zcash Chain Tip");
    let _ = writeln!(out, "===============");
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Height:",
        format_u64_commas(snap.height)
    );
    if let Some(hash) = &snap.best_block_hash {
        let _ = writeln!(out, "{:<24} {hash}", "Best Block Hash:");
    }
    if let Some(ts) = snap.block_time {
        let _ = writeln!(out, "{:<24} {}", "Block Time:", format_timestamp_utc(ts));
    }
    let sync_str = match (snap.verification_progress, snap.estimated_height) {
        (Some(vp), Some(est)) => format!("{:.4}% (est. height {})", vp * 100.0, format_u64_commas(est)),
        (Some(vp), None) => format!("{:.4}%", vp * 100.0),
        (None, Some(est)) => format!("est. height {}", format_u64_commas(est)),
        (None, None) => "n/a".to_string(),
    };
    let _ = writeln!(out, "{:<24} {sync_str}", "Sync Progress:");
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Node Version:",
        snap.node_version.as_deref().unwrap_or("n/a")
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Network Hashrate:",
        snap.network_hashps
            .map(format_hashrate)
            .unwrap_or_else(|| "n/a".to_string())
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "Supply & Value Pools");
    let _ = writeln!(out, "--------------------");
    let _ = writeln!(
        out,
        "{:<18} {:>22}   {:>8}",
        "Pool", "Balance (ZEC)", "Share"
    );
    let _ = writeln!(out, "{}", "-".repeat(52));
    let _ = writeln!(
        out,
        "{:<18} {:>22}   {:>7.2}%",
        "Total Supply",
        format_zec8(p.total_supply_zat),
        100.0
    );
    let pool_rows = [
        ("Transparent", p.transparent_zat),
        ("Sprout", p.sprout_zat),
        ("Sapling", p.sapling_zat),
        ("Orchard", p.orchard_zat),
        ("Ironwood", p.ironwood_zat),
        ("Lockbox (Dev)", p.lockbox_zat),
        ("FDLDF Lockbox", p.fdldf_zat),
    ];
    for (name, zat) in pool_rows {
        let _ = writeln!(
            out,
            "  {:<16} {:>22}   {:>7.2}%",
            name,
            format_zec8(zat),
            pct_of(zat, p.total_supply_zat)
        );
    }
    let _ = writeln!(out, "{}", "-".repeat(52));
    let _ = writeln!(
        out,
        "{:<18} {:>22}   {:>7.2}%",
        "Shielded Supply",
        format_zec8(snap.shielded_supply_zat),
        snap.shielded_pct
    );

    let conservation = if p.is_conserved() {
        format!(
            "PASS (SUM(pools) == chainSupply = {} zat)",
            format_i64_commas(p.total_supply_zat)
        )
    } else {
        let diff = p.total_supply_zat - p.sum_of_pools_zat();
        format!(
            "FAIL (chainSupply {} zat != SUM(pools) {} zat, diff {:+} zat)",
            format_i64_commas(p.total_supply_zat),
            format_i64_commas(p.sum_of_pools_zat()),
            diff
        )
    };
    let _ = writeln!(out, "{:<24} {conservation}", "Supply Conservation:");
    if !snap.unknown_pools.is_empty() {
        let _ = writeln!(
            out,
            "{:<24} WARN ({})",
            "Unknown Pools:",
            snap.unknown_pools.join(", ")
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "NSM & Monetary Schedule");
    let _ = writeln!(out, "-----------------------");
    match (snap.nsm_balance_zat, snap.rpc_nsm_balance_zat) {
        (Some(derived), Some(rpc_nsm)) => {
            let cmp = if derived == rpc_nsm {
                "PASS (exact match with RPC nsmValueBalance)".to_string()
            } else {
                format!(
                    "FAIL (RPC {} ZEC, diff {:+} zat)",
                    format_zec8(rpc_nsm),
                    derived - rpc_nsm
                )
            };
            let _ = writeln!(
                out,
                "{:<24} {} ZEC  [{cmp}]",
                "NSM Balance:",
                format_zec8(derived)
            );
        }
        (Some(derived), None) => {
            let _ = writeln!(
                out,
                "{:<24} {} ZEC  (RPC nsmValueBalance not reported)",
                "NSM Balance:",
                format_zec8(derived)
            );
        }
        (None, Some(rpc_nsm)) => {
            let _ = writeln!(
                out,
                "{:<24} pre-NU7 (RPC reported {} ZEC)",
                "NSM Balance:",
                format_zec8(rpc_nsm)
            );
        }
        (None, None) => {
            let _ = writeln!(out, "{:<24} n/a (pre-NU7)", "NSM Balance:");
        }
    }

    let reward_str = match snap.block_reward_zat {
        Some(obs) => format!(
            "{} ZEC (scheduled subsidy {} ZEC)",
            format_zec8(obs),
            format_zec8(snap.scheduled_subsidy_zat)
        ),
        None => format!("{} ZEC (scheduled subsidy)", format_zec8(snap.scheduled_subsidy_zat)),
    };
    let _ = writeln!(out, "{:<24} {reward_str}", "Block Reward:");

    let blocks_left = snap.next_halving_height - snap.height as i64;
    let eta = snap
        .secs_until_next_halving
        .map(format_duration_secs)
        .unwrap_or_else(|| "n/a".to_string());
    let _ = writeln!(
        out,
        "{:<24} Halving #{} at height {} ({} blocks, ~{})",
        "Next Halving:",
        snap.halving_index + 1,
        format_i64_commas(snap.next_halving_height),
        format_i64_commas(blocks_left.max(0)),
        eta
    );

    out
}

/// Render a [`BlockInspection`] summary as plain-English terminal output.
pub fn format_block(info: &BlockInspection) -> String {
    let mut out = String::new();
    let s = &info.stats;

    let _ = writeln!(
        out,
        "Block {} (source: {})",
        format_i64_commas(s.height),
        info.source
    );
    let _ = writeln!(out, "{}", "=".repeat(40));
    let _ = writeln!(out, "{:<24} {}", "Hash:", s.hash);
    let _ = writeln!(out, "{:<24} {}", "Time:", format_timestamp_utc(s.time));
    let _ = writeln!(
        out,
        "{:<24} {} bytes",
        "Size:",
        format_i64_commas(s.size)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Difficulty:",
        format_f64_commas(s.difficulty, 2)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "Coinbase Payout:",
        format_zec8(s.coinbase_zat)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC ({} in / {} out)",
        "Transparent Volume:",
        format_zec8(s.transparent_volume_zat),
        format_i64_commas(s.transparent_inputs),
        format_i64_commas(s.transparent_outputs)
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "5-Way Transaction Breakdown (total: {})", s.tx_count);
    let _ = writeln!(out, "--------------------------------------");
    let _ = writeln!(out, "  {:<22} {:>8}", "Transparent-only", s.tx_transparent_only);
    let _ = writeln!(out, "  {:<22} {:>8}", "Shielding", s.tx_shielding);
    let _ = writeln!(out, "  {:<22} {:>8}", "Deshielding", s.tx_deshielding);
    let _ = writeln!(out, "  {:<22} {:>8}", "Fully shielded", s.tx_fully_shielded);
    let _ = writeln!(out, "  {:<22} {:>8}", "Mixed", s.tx_mixed);
    let _ = writeln!(
        out,
        "  {:<22} {:>8}",
        "Any shielded tx", s.shielded_tx_count
    );

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Shielded Actions (total: {})",
        format_i64_commas(s.total_shielded_actions)
    );
    let _ = writeln!(out, "----------------------------");
    let _ = writeln!(out, "  {:<22} {:>8}", "Sprout JoinSplits", s.joinsplit_count);
    let _ = writeln!(
        out,
        "  {:<22} {:>8} spends / {} outputs",
        "Sapling", s.sapling_spends, s.sapling_outputs
    );
    let _ = writeln!(
        out,
        "  {:<22} {:>8} ({} fully-shielded)",
        "Orchard actions", s.orchard_actions, s.orchard_actions_shielded
    );
    let _ = writeln!(out, "  {:<22} {:>8}", "Ironwood actions", s.ironwood_actions);

    let _ = writeln!(out);
    let _ = writeln!(out, "Shielded Pool Flows (ZEC)");
    let _ = writeln!(out, "-------------------------");
    let _ = writeln!(
        out,
        "{:<12} {:>18} {:>18} {:>18}",
        "Pool", "Inflow", "Outflow", "Net"
    );
    for (name, inflow, outflow) in [
        ("Sprout", s.sprout_inflow_zat, s.sprout_outflow_zat),
        ("Sapling", s.sapling_inflow_zat, s.sapling_outflow_zat),
        ("Orchard", s.orchard_inflow_zat, s.orchard_outflow_zat),
        ("Ironwood", s.ironwood_inflow_zat, s.ironwood_outflow_zat),
    ] {
        let _ = writeln!(
            out,
            "{:<12} {:>18} {:>18} {:>18}",
            name,
            format_zec8(inflow),
            format_zec8(outflow),
            format_zec8(inflow - outflow)
        );
    }

    if !info.pool_transfers.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Cross-Pool Transfers");
        let _ = writeln!(out, "--------------------");
        for pt in &info.pool_transfers {
            let _ = writeln!(
                out,
                "  {:<12} -> {:<12} {:>18} ZEC",
                pt.from_pool.as_str(),
                pt.to_pool.as_str(),
                format_zec8(pt.amount_zat)
            );
        }
    }

    if !info.ironwood_sources.is_empty() || !info.ironwood_txs.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Ironwood Attribution");
        let _ = writeln!(out, "--------------------");
        for src in &info.ironwood_sources {
            let _ = writeln!(
                out,
                "  Source {:<12} {:>18} ZEC",
                src.pool.as_str(),
                format_zec8(src.inflow_zat)
            );
        }
        for txf in &info.ironwood_txs {
            let _ = writeln!(
                out,
                "  Tx {}  {:>18} ZEC",
                txf.txid,
                format_zec8(txf.inflow_zat)
            );
        }
    }

    if let Some(fees) = &info.fees {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Transaction Fees ({}/{} non-coinbase txs resolved)",
            fees.resolved_txs, fees.non_coinbase_txs
        );
        let _ = writeln!(out, "---------------------------------------------");
        let _ = writeln!(
            out,
            "  Total: {} ZEC ({} zat)",
            format_zec8(fees.total_fee_zat),
            format_i64_commas(fees.total_fee_zat)
        );
        if let (Some(min), Some(med), Some(mean), Some(max)) = (
            fees.min_fee_zat,
            fees.median_fee_zat,
            fees.mean_fee_zat,
            fees.max_fee_zat,
        ) {
            let _ = writeln!(
                out,
                "  Min / Median / Mean / Max: {} / {} / {} / {} zat",
                format_i64_commas(min),
                format_i64_commas(med),
                format_i64_commas(mean),
                format_i64_commas(max)
            );
        }
        for tx in &fees.txs {
            let fee_str = match tx.fee_zat {
                Some(z) => format!("{} zat ({} ZEC)", format_i64_commas(z), format_zec8(z)),
                None => "unresolved".to_string(),
            };
            let _ = writeln!(out, "  [{:>3}] {}  {fee_str}", tx.tx_idx, tx.txid);
        }
    }

    out
}

/// Render a [`SyncReport`] summary.
pub fn format_sync_report(report: &SyncReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Sync Complete");
    let _ = writeln!(out, "=============");
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Chain Tip:",
        format_i64_commas(report.chain_tip)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Block Cursor:",
        report
            .block_cursor
            .map(format_i64_commas)
            .unwrap_or_else(|| "none".to_string())
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Blocks Synced:",
        format_u64_commas(report.blocks_synced as u64)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Reorg Blocks Repaired:",
        format_u64_commas(report.reorg_repaired as u64)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Days Aggregated:",
        format_u64_commas(report.days_aggregated as u64)
    );
    if report.fees_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "Fee Backfill:",
            format_u64_commas(report.fees_synced_blocks as u64)
        );
    }
    if report.addresses_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "Address Backfill:",
            format_u64_commas(report.addresses_synced_blocks as u64)
        );
    }
    if report.utxo_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "UTXO Replay:",
            format_u64_commas(report.utxo_synced_blocks as u64)
        );
    }
    if report.activity_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "Activity Backfill:",
            format_u64_commas(report.activity_synced_blocks as u64)
        );
    }
    if report.founders_updated > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} addresses",
            "Founders Updated:", report.founders_updated
        );
    }
    if report.prices_synced > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} days",
            "Prices Synced:",
            format_u64_commas(report.prices_synced as u64)
        );
    }
    if report.survival_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "Survival Blocks:",
            format_u64_commas(report.survival_synced_blocks as u64)
        );
    }
    if report.depth_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "Depth Blocks:",
            format_u64_commas(report.depth_synced_blocks as u64)
        );
    }
    if report.tx_values_synced_blocks > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} blocks",
            "Tx-Value Blocks:",
            format_u64_commas(report.tx_values_synced_blocks as u64)
        );
    }
    if report.largest_wallets_updated > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} wallets",
            "Largest Wallets:",
            format_u64_commas(report.largest_wallets_updated as u64)
        );
    }
    if report.pnl_cohorts_updated > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} cohorts",
            "P&L Cohorts:",
            format_u64_commas(report.pnl_cohorts_updated as u64)
        );
    }
    if report.news_events_updated > 0 {
        let _ = writeln!(
            out,
            "{:<24} {} events",
            "News Events:",
            format_u64_commas(report.news_events_updated as u64)
        );
    }
    if !report.warnings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Warnings:");
        for w in &report.warnings {
            let _ = writeln!(out, "  WARN  {w}");
        }
    }
    out
}

/// Render a [`SelfAuditReport`] as a `PASS` / `WARN` / `FAIL` / `SKIP` table.
pub fn format_audit(report: &SelfAuditReport) -> String {
    let mut out = String::new();
    let verdict = if report.ok { "PASS" } else { "FAIL" };

    let _ = writeln!(out, "Local Invariant Self-Audit: {verdict}");
    let _ = writeln!(out, "====================================");
    let _ = writeln!(
        out,
        "Summary: {} PASS | {} FAIL | {} WARN | {} SKIP",
        report.passed, report.failed, report.warned, report.skipped
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "{:<6} {:<34} DETAIL", "STATUS", "CHECK");
    let _ = writeln!(out, "{}", "-".repeat(88));
    for check in &report.checks {
        let _ = writeln!(
            out,
            "{:<6} {:<34} {}",
            check.status.to_string(),
            check.id,
            check.detail
        );
    }
    out
}

/// Render a [`VerificationReport`] as an aligned endpoint comparison table
/// including exact field mismatch diffs and the local self-audit summary.
pub fn format_verify_report(report: &VerificationReport) -> String {
    let mut out = String::new();
    let verdict = if report.ok { "PASS" } else { "FAIL" };

    let _ = writeln!(
        out,
        "Remote Verification ({}) — {verdict}",
        report.target_url
    );
    let _ = writeln!(out, "{}", "=".repeat(64));
    let _ = writeln!(
        out,
        "Local Node Tip: {}   |   Endpoints: {} PASS | {} FAIL | {} WARN | {} SKIP",
        format_u64_commas(report.node_tip_height),
        report.passed_endpoints,
        report.failed_endpoints,
        report.warned_endpoints,
        report.skipped_endpoints
    );
    let _ = writeln!(
        out,
        "Local Audit:    {} ({} PASS | {} FAIL | {} WARN | {} SKIP)",
        if report.local_audit.ok { "PASS" } else { "FAIL" },
        report.local_audit.passed,
        report.local_audit.failed,
        report.local_audit.warned,
        report.local_audit.skipped
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<6} {:<28} {:>11}  NOTE",
        "STATUS", "ENDPOINT", "MATCHED"
    );
    let _ = writeln!(out, "{}", "-".repeat(92));

    for ep in &report.endpoints {
        let ratio = if ep.checked_items > 0 {
            format!("{}/{}", ep.matched_items, ep.checked_items)
        } else {
            "-".to_string()
        };
        let _ = writeln!(
            out,
            "{:<6} {:<28} {:>11}  {}",
            ep.status.to_string(),
            ep.endpoint,
            ratio,
            ep.note
        );
        for diff in &ep.mismatches {
            let delta = diff
                .delta
                .as_deref()
                .map(|d| format!(" (delta {d})"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "       DIFF [{}] {}: local={} vs remote={}{delta}",
                diff.scope, diff.field, diff.expected_local, diff.actual_remote
            );
        }
    }

    if !report.local_audit.ok {
        let _ = writeln!(out);
        let _ = writeln!(out, "Local Audit Failures:");
        for c in &report.local_audit.checks {
            if c.status == CheckStatus::Fail {
                let _ = writeln!(out, "  FAIL  {:<32} {}", c.id, c.detail);
            }
        }
    }

    out
}

/// Render a [`MetricSnapshot`] summary slice (MetricSpec EOD & 7-day average table).
pub fn format_metric_summary(snapshots: &[MetricSnapshot]) -> String {
    let mut out = String::new();
    if snapshots.is_empty() {
        let _ = writeln!(
            out,
            "No daily metrics cached yet. Run `zecstats_core sync` first."
        );
        return out;
    }

    let as_of = &snapshots[0].as_of;
    let _ = writeln!(out, "Zcash On-Chain Metric Summary (as of {as_of})");
    let _ = writeln!(out, "{}", "=".repeat(64));
    let _ = writeln!(
        out,
        "{:<10} {:<34} {:>18}  {:>7}",
        "CATEGORY", "METRIC", "VALUE", "WINDOW"
    );
    let _ = writeln!(out, "{}", "-".repeat(75));

    for m in snapshots {
        let win = match m.window {
            MetricWindowKind::LevelEod => "EOD",
            MetricWindowKind::Trailing7dAvg => "7d avg",
        };
        let formatted_val = match m.unit.as_str() {
            "ZEC" => format!("{} ZEC", format_f64_commas(m.value, 2)),
            "%" => format!("{:.2}%", m.value),
            "KB" => format!("{:.1} KB", m.value),
            "Sol/s" => format_hashrate(m.value),
            "count" => format_f64_commas(m.value, 1),
            "difficulty" => format_f64_commas(m.value, 2),
            other => format!("{} {other}", format_f64_commas(m.value, 2)),
        };
        let _ = writeln!(
            out,
            "{:<10} {:<34} {:>18}  {:>7}",
            m.category, m.name, formatted_val, win
        );
    }

    out
}

/// Render daily statistics rows as a compact aligned table.
pub fn format_daily_stats(rows: &[DailyStats]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(out, "No daily_stats rows found.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:>7} {:>9} {:>9} {:>16} {:>15} {:>8}",
        "DATE", "BLOCKS", "TXS", "SHIELDED", "SUPPLY (ZEC)", "SHIELDED (ZEC)", "SHLD %"
    );
    let _ = writeln!(out, "{}", "-".repeat(82));
    for d in rows {
        let _ = writeln!(
            out,
            "{:<12} {:>7} {:>9} {:>9} {:>16} {:>15} {:>7.2}%",
            d.date,
            format_i64_commas(d.block_count),
            format_i64_commas(d.tx_count),
            format_i64_commas(d.shielded_tx_count),
            format_zec2(d.end_pools.total_supply_zat),
            format_zec2(d.end_pools.shielded_zat()),
            d.end_pools.shielded_pct()
        );
    }
    out
}

/// Render an [`NsmReport`].
pub fn format_nsm_report(report: &NsmReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Network Sustainability Mechanism (ZIP 237)");
    let _ = writeln!(out, "==========================================");
    let _ = writeln!(
        out,
        "{:<24} {} ZEC ({} zat)",
        "Seed Balance:",
        format_zec8(report.seed_zat),
        format_i64_commas(report.seed_zat)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Reissuance Height:",
        format_i64_commas(report.reissuance_height)
    );
    if let Some(now) = &report.now {
        let _ = writeln!(
            out,
            "{:<24} {} ZEC (height {}, {})",
            "Current NSM Balance:",
            format_zec8(now.balance_zat),
            format_i64_commas(now.height),
            format_timestamp_utc(now.time)
        );
        let _ = writeln!(
            out,
            "{:<24} {:.8} ZEC",
            "Burned Since NU7:", now.burned_since_nu7_zec
        );
        if let Some(b24) = now.burned_24h_zec {
            let _ = writeln!(out, "{:<24} {:.8} ZEC", "Burned (24h):", b24);
        }
    }
    if !report.days.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<12} {:>18} {:>16} {:>18}",
            "DATE", "BALANCE (ZEC)", "BURNED (ZEC)", "CUM. BURNED (ZEC)"
        );
        let _ = writeln!(out, "{}", "-".repeat(68));
        for d in &report.days {
            let _ = writeln!(
                out,
                "{:<12} {:>18} {:>16} {:>18}",
                d.date,
                format_zec8(d.balance_zat),
                format_zec8(d.burned_zat),
                format_zec8(d.cumulative_burned_zat)
            );
        }
    }
    out
}

/// Render a [`DevFundReport`].
pub fn format_dev_fund_report(report: &DevFundReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Deferred Dev Fund Lockbox");
    let _ = writeln!(out, "=========================");
    let _ = writeln!(
        out,
        "{:<20} {} ZEC",
        "Total Accrued:",
        format_f64_commas(report.total_in_zec, 4)
    );
    let _ = writeln!(
        out,
        "{:<20} {} ZEC",
        "Total Disbursed:",
        format_f64_commas(report.total_out_zec, 4)
    );
    let _ = writeln!(
        out,
        "{:<20} {} ZEC",
        "Current Balance:",
        format_f64_commas(report.balance_zec, 4)
    );
    let _ = writeln!(out, "{:<20} {:.2}%", "Paid Out:", report.pct_paid_now);
    if !report.days.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<12} {:>16} {:>16} {:>16} {:>9}",
            "DATE", "CUM. IN (ZEC)", "CUM. OUT (ZEC)", "BALANCE (ZEC)", "PAID %"
        );
        let _ = writeln!(out, "{}", "-".repeat(74));
        for d in &report.days {
            let _ = writeln!(
                out,
                "{:<12} {:>16} {:>16} {:>16} {:>8.2}%",
                d.date,
                format_f64_commas(d.cumulative_in_zec, 2),
                format_f64_commas(d.cumulative_out_zec, 2),
                format_f64_commas(d.balance_zec, 2),
                d.pct_paid
            );
        }
    }
    out
}

/// Render an [`IronwoodReport`].
pub fn format_ironwood_report(report: &IronwoodReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Ironwood Turnstile & Migration Report");
    let _ = writeln!(out, "=====================================");
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Scanned Height:",
        format_i64_commas(report.scanned_height)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "Total Migrated Inflow:",
        format_zec8(report.total_zat)
    );
    if let Some(base) = report.orchard_base_zat {
        let _ = writeln!(
            out,
            "{:<24} {} ZEC",
            "Orchard Activation Base:",
            format_zec8(base)
        );
    }
    if let Some(pct) = report.orchard_migration_pct {
        let _ = writeln!(out, "{:<24} {:.2}%", "Orchard Migrated %:", pct);
    }
    if !report.sources.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Inflow by Source Pool:");
        for (pool, zat) in &report.sources {
            let _ = writeln!(
                out,
                "  {:<14} {:>20} ZEC  ({:>6.2}%)",
                pool.as_str(),
                format_zec8(*zat),
                pct_of(*zat, report.total_zat)
            );
        }
    }
    if report.tx_sizes.count > 0 {
        let s = &report.tx_sizes;
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Migration Tx Size Distribution ({} txs):",
            format_u64_commas(s.count as u64)
        );
        let _ = writeln!(
            out,
            "  min={} | p25={} | median={} | p75={} | p90={} | p99={} | max={} ZEC",
            format_zec2(s.min_zat),
            format_zec2(s.p25_zat),
            format_zec2(s.median_zat),
            format_zec2(s.p75_zat),
            format_zec2(s.p90_zat),
            format_zec2(s.p99_zat),
            format_zec2(s.max_zat)
        );
    }
    if !report.days.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<12} {:>18} {:>18}",
            "DATE", "ORCHARD (ZEC)", "TOTAL (ZEC)"
        );
        let _ = writeln!(out, "{}", "-".repeat(52));
        for d in &report.days {
            let _ = writeln!(
                out,
                "{:<12} {:>18} {:>18}",
                d.date,
                format_zec2(d.orchard_zat),
                format_zec2(d.total_zat)
            );
        }
    }
    out
}

/// Render daily cross-pool transfer rows.
pub fn format_pool_transfers(rows: &[DailyPoolTransfer]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(out, "No daily pool transfers found.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:<12} {:<12} {:>20}",
        "DATE", "FROM", "TO", "AMOUNT (ZEC)"
    );
    let _ = writeln!(out, "{}", "-".repeat(60));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:<12} {:<12} {:>20}",
            r.date,
            r.from_pool.as_str(),
            r.to_pool.as_str(),
            format_zec8(r.amount_zat)
        );
    }
    out
}

/// Render daily fee percentile rows.
pub fn format_daily_fees(rows: &[DailyFeeStats]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No daily_fee_stats rows found. Run `zecstats_core sync --fees` first."
        );
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:>8} {:>14} {:>10} {:>10} {:>10} {:>12}",
        "DATE", "TXS", "TOTAL (ZEC)", "MED (zat)", "MEAN (zat)", "P90 (zat)", "MAX (zat)"
    );
    let _ = writeln!(out, "{}", "-".repeat(82));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:>8} {:>14} {:>10} {:>10} {:>10} {:>12}",
            r.date,
            format_i64_commas(r.tx_count),
            format_zec8(r.total_fee_zat),
            format_i64_commas(r.median_fee_zat),
            format_f64_commas(r.mean_fee_zat, 0),
            format_i64_commas(r.p90_fee_zat),
            format_i64_commas(r.max_fee_zat)
        );
    }
    out
}

/// Render daily newly-seen transparent address rows.
pub fn format_daily_addresses(rows: &[DailyNewAddresses]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No t_addr_daily rows found. Run `zecstats_core sync --addresses` first."
        );
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:>12} {:>12} {:>12} {:>12}",
        "DATE", "NEW TOTAL", "P2PKH", "P2SH", "COINBASE"
    );
    let _ = writeln!(out, "{}", "-".repeat(64));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:>12} {:>12} {:>12} {:>12}",
            r.date,
            format_i64_commas(r.new_total),
            format_i64_commas(r.new_p2pkh),
            format_i64_commas(r.new_p2sh),
            format_i64_commas(r.new_coinbase)
        );
    }
    out
}

/// Render daily shield-hop distribution rows.
pub fn format_shield_hops(rows: &[DailyShieldHopStats]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No shield_hop_daily rows found. Run `zecstats_core sync --activity` first."
        );
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:<16} {:>7} {:>14} {:>12} {:>12} {:>10}",
        "DATE", "CLASS", "HOPS", "TOTAL (ZEC)", "P50 (ZEC)", "P90 (ZEC)", "DWELL P50"
    );
    let _ = writeln!(out, "{}", "-".repeat(89));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:<16} {:>7} {:>14} {:>12} {:>12} {:>10}",
            r.date,
            r.class,
            format_i64_commas(r.hop_count),
            format_zec2(r.total_zat),
            format_zec2(r.p50_zat),
            format_zec2(r.p90_zat),
            format_duration_secs(r.dwell_p50_secs)
        );
    }
    out
}

/// Render daily pool coin-age rows.
pub fn format_coin_ages(rows: &[DailyPoolCoinAge]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(out, "No pool_coin_age rows found.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:<12} {:>18} {:>14}",
        "DATE", "POOL", "POOL SIZE (ZEC)", "AVG AGE (DAYS)"
    );
    let _ = writeln!(out, "{}", "-".repeat(60));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:<12} {:>18} {:>14.2}",
            r.date,
            r.pool.as_str(),
            format_zec2(r.pool_size_zat),
            r.avg_age_days
        );
    }
    out
}

/// Render a [`UtxoMetricsView`] summary and cohort table.
pub fn format_utxo_view(view: &UtxoMetricsView) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Transparent UTXO Set & Age Cohorts");
    let _ = writeln!(out, "==================================");
    let _ = writeln!(
        out,
        "{:<20} {}",
        "UTXO Cursor:",
        view.utxo_cursor
            .map(format_i64_commas)
            .unwrap_or_else(|| "none".to_string())
    );
    let _ = writeln!(
        out,
        "{:<20} {} ZEC ({} UTXOs)",
        "Live UTXO Total:",
        format_zec8(view.live_total_zat),
        format_i64_commas(view.live_utxo_count)
    );
    if !view.cohorts.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<12} {:<10} {:>18} {:>12}",
            "DATE", "COHORT", "VALUE (ZEC)", "UTXOS"
        );
        let _ = writeln!(out, "{}", "-".repeat(56));
        for c in &view.cohorts {
            let _ = writeln!(
                out,
                "{:<12} {:<10} {:>18} {:>12}",
                c.date,
                c.cohort,
                format_zec2(c.total_zat),
                format_i64_commas(c.utxo_count)
            );
        }
    }
    out
}

/// Render a [`FoundersReport`].
pub fn format_founders_report(report: &FoundersReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Founders' Reward Report");
    let _ = writeln!(out, "=======================");
    let _ = writeln!(
        out,
        "{:<24} {}..={}",
        "Era Heights:",
        format_i64_commas(report.era.first_height),
        format_i64_commas(report.era.last_height)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "Scheduled Issuance:",
        format_zec8(report.schedule_zat)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC ({} days indexed)",
        "Locally Covered:",
        format_zec8(report.covered_zat),
        report.days.len()
    );
    if let Some(pct) = report.pct_of_supply {
        let _ = writeln!(out, "{:<24} {:.2}%", "Share of Supply:", pct);
    }
    let _ = writeln!(
        out,
        "{:<24} {}/{} addresses",
        "Address Sweep Coverage:",
        report.unmoved.addresses_covered,
        report.unmoved.addresses_total
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "Unmoved Balance:",
        format_zec8(report.unmoved.balance_zat)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "Cumulative Received:",
        format_zec8(report.unmoved.received_zat)
    );
    if !report.unmoved.still_holding.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Addresses Still Holding:");
        for h in &report.unmoved.still_holding {
            let _ = writeln!(
                out,
                "  {:<38} {:>18} ZEC (received {} ZEC)",
                h.address,
                format_zec8(h.balance_zat),
                format_zec8(h.received_zat)
            );
        }
    }
    out
}

/// Render an [`OrchardTurnstileReport`].
pub fn format_orchard_turnstile(report: &OrchardTurnstileReport) -> String {
    let mut out = String::new();
    let status = if report.days == 0 {
        "SKIP (no Orchard days indexed)"
    } else if report.ever_negative {
        "FAIL (negative balance detected)"
    } else {
        "PASS"
    };
    let _ = writeln!(out, "Orchard Turnstile Conservation: {status}");
    let _ = writeln!(out, "======================================");
    let _ = writeln!(out, "{:<26} {}", "Orchard Days:", report.days);
    let _ = writeln!(
        out,
        "{:<26} {} ZEC",
        "Cumulative Shielded In:",
        format_zec8(report.total_shield_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {} ZEC",
        "Cumulative Deshielded:",
        format_zec8(report.total_deshield_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {} ZEC",
        "Net Flow (In - Out):",
        format_zec8(report.net_flow_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {} ZEC",
        "Latest EOD Balance:",
        format_zec8(report.latest_balance_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {} ZEC ({} zat)",
        "Reconciliation Gap:",
        format_zec8(report.reconcile_gap_zat),
        format_i64_commas(report.reconcile_gap_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {} ZEC",
        "Min Observed Balance:",
        format_zec8(report.min_balance_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {} ZEC",
        "Min Reconstructed:",
        format_zec8(report.min_reconstructed_zat)
    );
    let _ = writeln!(
        out,
        "{:<26} {}",
        "Days Outflow > Inflow:", report.days_deshield_gt_shield
    );
    out
}

/// Render a [`StoreStatus`] summary.
pub fn format_store_status(status: &StoreStatus) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Local SQLite Cache Status");
    let _ = writeln!(out, "=========================");
    let _ = writeln!(
        out,
        "{:<22} {}",
        "Indexed Blocks:",
        format_i64_commas(status.block_count)
    );
    let span = match (status.min_height, status.max_height) {
        (Some(lo), Some(hi)) => format!("{}..={}", format_i64_commas(lo), format_i64_commas(hi)),
        _ => "empty".to_string(),
    };
    let _ = writeln!(out, "{:<22} {span}", "Block Height Span:");
    let _ = writeln!(
        out,
        "{:<22} {}",
        "Daily Rollups:",
        format_i64_commas(status.daily_count)
    );
    let _ = writeln!(
        out,
        "{:<22} {}",
        "Dirty Dates Pending:",
        format_i64_commas(status.dirty_dates)
    );
    let _ = writeln!(
        out,
        "{:<22} {}",
        "Daily Prices Cached:",
        format_i64_commas(status.daily_prices_count)
    );
    let _ = writeln!(
        out,
        "{:<22} {}/48",
        "Founders Addresses:", status.founders_covered
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Indexer Cursors:");
    let fmt_cur = |c: Option<i64>| c.map(format_i64_commas).unwrap_or_else(|| "none".to_string());
    let _ = writeln!(out, "  {:<18} {}", "block_cursor:", fmt_cur(status.block_cursor));
    let _ = writeln!(out, "  {:<18} {}", "fee_cursor:", fmt_cur(status.fee_cursor));
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "address_cursor:",
        fmt_cur(status.address_cursor)
    );
    let _ = writeln!(out, "  {:<18} {}", "utxo_cursor:", fmt_cur(status.utxo_cursor));
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "activity_cursor:",
        fmt_cur(status.activity_cursor)
    );
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "survival_cursor:",
        fmt_cur(status.survival_cursor)
    );
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "depth_cursor:",
        fmt_cur(status.depth_cursor)
    );
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "tx_values_cursor:",
        fmt_cur(status.tx_values_cursor)
    );
    out
}

/// Render a [`CrawlSummary`] of reachable Zcash mainnet P2P peers.
pub fn format_crawl_summary(summary: &CrawlSummary) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Zcash Mainnet P2P Peer Crawl");
    let _ = writeln!(out, "============================");
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Peers Probed:",
        format_u64_commas(summary.probed as u64)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Reachable Mainnet:",
        format_u64_commas(summary.reachable as u64)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Discovered Addresses:",
        format_u64_commas(summary.discovered_addrs.len() as u64)
    );
    if !summary.mainnet_peers.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<24} {:>8} {:>10} {:>8} {:>7}  USER AGENT",
            "PEER", "PROTO", "HEIGHT", "LATENCY", "GOSSIP"
        );
        let _ = writeln!(out, "{}", "-".repeat(86));
        for peer in &summary.mainnet_peers {
            let _ = writeln!(
                out,
                "{:<24} {:>8} {:>10} {:>6}ms {:>7}  {}",
                peer.addr,
                peer.version.protocol_version,
                format_i64_commas(i64::from(peer.version.start_height)),
                peer.latency_ms,
                peer.discovered.len(),
                peer.version.user_agent
            );
        }
    }
    out
}

/// Render one or more [`AddrWatchSummary`] replayed transparent address histories.
pub fn format_address_history(summaries: &[AddrWatchSummary]) -> String {
    let mut out = String::new();
    if summaries.is_empty() {
        let _ = writeln!(out, "No addresses provided.");
        return out;
    }
    for (idx, s) in summaries.iter().enumerate() {
        if idx > 0 {
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "Address Balance History: {}", s.address);
        let _ = writeln!(out, "{}", "=".repeat(56));
        let _ = writeln!(
            out,
            "{:<22} {} ZEC ({} zat)",
            "Current Balance:",
            format_zec8(s.current_balance_zat),
            format_i64_commas(s.current_balance_zat)
        );
        let _ = writeln!(
            out,
            "{:<22} {}",
            "Scanned Height:",
            format_i64_commas(s.scanned_to)
        );
        let match_str = match s.matches_node {
            Some(true) => "PASS (matches getaddressbalance)",
            Some(false) => "FAIL (differs from getaddressbalance)",
            None => "n/a (not verified or recent activity in reorg margin)",
        };
        let _ = writeln!(out, "{:<22} {match_str}", "Matches Node:");
        if s.series.is_empty() {
            let _ = writeln!(
                out,
                "No cached balance history yet. Run `zecstats_core address-history --sync {}`.",
                s.address
            );
            continue;
        }
        let total_pts = s.series.len();
        let display_start = total_pts.saturating_sub(30);
        let _ = writeln!(out);
        if display_start > 0 {
            let _ = writeln!(
                out,
                "Recent Daily Balances (latest 30 of {} days; use --json for full series):",
                format_u64_commas(total_pts as u64)
            );
        } else {
            let _ = writeln!(out, "Daily Balances:");
        }
        let _ = writeln!(out, "{:<12} {:>22}", "DATE", "BALANCE (ZEC)");
        let _ = writeln!(out, "{}", "-".repeat(36));
        for pt in &s.series[display_start..] {
            let _ = writeln!(out, "{:<12} {:>22}", pt.date, format_zec8(pt.balance_zat));
        }
    }
    out
}

/// Render [`METRIC_CATALOG`] grouped by pure node vs hybrid ZEC/USD provenance.
pub fn format_metric_catalog(docs: &[MetricDoc]) -> String {
    let mut out = String::new();
    let pure_count = docs.iter().filter(|d| !d.requires_price).count();
    let hybrid_count = docs.iter().filter(|d| d.requires_price).count();

    let _ = writeln!(
        out,
        "zecstats_core Metric Catalog ({} total: {} ON-CHAIN, {} ON-CHAIN + ZEC PRICE)",
        docs.len(),
        pure_count,
        hybrid_count
    );
    let _ = writeln!(out, "{}", "=".repeat(84));

    for (heading, requires_price, tag) in [
        ("Pure On-Chain Metrics (Zcash Full Node Only)", false, "ON-CHAIN"),
        (
            "Hybrid On-Chain + ZEC/USD Price Metrics (Explicitly Disclosed)",
            true,
            "ON-CHAIN + ZEC PRICE",
        ),
    ] {
        let _ = writeln!(out);
        let _ = writeln!(out, "{heading}");
        let _ = writeln!(out, "{}", "-".repeat(heading.len()));
        for doc in docs.iter().filter(|d| d.requires_price == requires_price) {
            let _ = writeln!(
                out,
                "  [{tag}] {:<30} ({}) — {}",
                doc.id, doc.category, doc.name
            );
            let _ = writeln!(out, "      {}", doc.summary);
        }
    }

    out
}

/// Render 24-hour post-NU7 [`BlockPace`].
pub fn format_block_pace(pace: &Option<BlockPace>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "24-Hour Post-NU7 Block Pace");
    let _ = writeln!(out, "===========================");
    match pace {
        Some(p) => {
            let _ = writeln!(
                out,
                "{:<24} {}",
                "Blocks (24h):",
                format_u64_commas(p.blocks_24h as u64)
            );
            let _ = writeln!(
                out,
                "{:<24} {}s",
                "Median Inter-Block Gap:",
                format_i64_commas(p.median_gap_secs)
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Insufficient post-NU7 blocks indexed in the trailing 24h window."
            );
        }
    }
    out
}

/// Render a transparent [`ActivityReport`].
pub fn format_activity_report(report: &ActivityReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Transparent Activity Taxonomy (as of {}, window: {})",
        report.as_of, report.window
    );
    let _ = writeln!(out, "{}", "=".repeat(68));
    let _ = writeln!(
        out,
        "Backfill: cursor={} / tip={} ({:.1}%) | classified {}..={}",
        report
            .backfill
            .activity_cursor
            .map(format_i64_commas)
            .unwrap_or_else(|| "none".to_string()),
        report
            .backfill
            .chain_height
            .map(format_i64_commas)
            .unwrap_or_else(|| "none".to_string()),
        report.backfill.activity_backfill_pct,
        report
            .backfill
            .earliest_classified_date
            .as_deref()
            .unwrap_or("n/a"),
        report
            .backfill
            .latest_classified_date
            .as_deref()
            .unwrap_or("n/a"),
    );

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<24} {:>16} {:>16} {:>16} {:>9}",
        "BUCKET", "LAST 7D (ZEC)", "PRIOR 7D (ZEC)", "LAST 30D (ZEC)", "7D TREND"
    );
    let _ = writeln!(out, "{}", "-".repeat(86));
    for (name, b) in [
        ("Exchanges (sweep)", &report.buckets.exchanges),
        ("Shielded Savings", &report.buckets.shielded_savings),
        ("Transient Transparent", &report.buckets.transient_transparent),
    ] {
        let trend = b
            .trend_pct_7d
            .map(|t| format!("{t:+.1}%"))
            .unwrap_or_else(|| "n/a".to_string());
        let _ = writeln!(
            out,
            "{:<24} {:>16} {:>16} {:>16} {:>9}",
            name,
            format_zec2(b.last_7d.value_zat),
            format_zec2(b.prior_7d.value_zat),
            format_zec2(b.last_30d.value_zat),
            trend
        );
    }

    let d = &report.direction;
    let _ = writeln!(out);
    let _ = writeln!(out, "Shielding Direction (Ironwood-Adjusted)");
    let _ = writeln!(out, "---------------------------------------");
    let _ = writeln!(
        out,
        "  Last 7d:  shield {} | deshield {} | net {} ZEC",
        format_zec2(d.shield_zat_7d),
        format_zec2(d.deshield_zat_7d),
        format_zec2(d.net_shield_zat_7d),
    );
    let _ = writeln!(
        out,
        "  Prior 7d: shield {} | deshield {} | net {} ZEC",
        format_zec2(d.shield_zat_prior_7d),
        format_zec2(d.deshield_zat_prior_7d),
        format_zec2(d.net_shield_zat_prior_7d),
    );

    if !report.storage.buckets.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Transparent UTXO Storage (as of {}, long-term 1y+: {} ZEC)",
            report.storage.date.as_deref().unwrap_or("n/a"),
            format_zec2(report.storage.long_term_zat)
        );
        for c in &report.storage.buckets {
            let _ = writeln!(
                out,
                "  {:<10} {:>16} ZEC ({} UTXOs)",
                c.cohort,
                format_zec2(c.total_zat),
                format_i64_commas(c.utxo_count)
            );
        }
    }

    if !report.daily_series.is_empty() {
        let n = report.daily_series.len();
        let start = n.saturating_sub(30);
        let _ = writeln!(out);
        if start > 0 {
            let _ = writeln!(
                out,
                "Series (latest 30 of {n} periods; use --json for all):"
            );
        }
        let _ = writeln!(
            out,
            "{:<12} {:>16} {:>16} {:>18}",
            "PERIOD", "EXCHANGES (ZEC)", "SAVINGS (ZEC)", "TRANSIENT (ZEC)"
        );
        let _ = writeln!(out, "{}", "-".repeat(66));
        for pt in &report.daily_series[start..] {
            let _ = writeln!(
                out,
                "{:<12} {:>16} {:>16} {:>18}",
                pt.date,
                format_zec2(pt.exchanges_zat),
                format_zec2(pt.shielded_savings_zat),
                format_zec2(pt.transient_transparent_zat),
            );
        }
    }
    out
}

/// Render [`TxValuesMetricsView`] (daily ZEC percentiles + optional disclosed USD distribution).
pub fn format_tx_values(view: &TxValuesMetricsView) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Transparent Transaction Value Distribution (class: {})",
        view.class
    );
    let _ = writeln!(out, "{}", "=".repeat(58));
    if view.daily.is_empty() {
        let _ = writeln!(
            out,
            "No tx_value_daily rows found. Run `zecstats_core sync --tx-values` first."
        );
    } else {
        let _ = writeln!(
            out,
            "{:<12} {:>8} {:>14} {:>11} {:>11} {:>12} {:>12}",
            "DATE", "TXS", "TOTAL (ZEC)", "P50 (ZEC)", "P90 (ZEC)", "P99 (ZEC)", "MAX (ZEC)"
        );
        let _ = writeln!(out, "{}", "-".repeat(86));
        for r in &view.daily {
            let _ = writeln!(
                out,
                "{:<12} {:>8} {:>14} {:>11} {:>11} {:>12} {:>12}",
                r.date,
                format_i64_commas(r.tx_count),
                format_zec2(r.total_zat),
                format_zec2(r.p50_zat),
                format_zec2(r.p90_zat),
                format_zec2(r.p99_zat),
                format_zec2(r.max_zat),
            );
        }
    }

    if let Some(dist) = &view.usd_distribution {
        let _ = writeln!(out);
        out.push_str(&format_price_disclosure(&dist.disclosure));
        if let Some(p) = dist.pooled {
            let _ = writeln!(
                out,
                "Pooled USD Transaction-Value Percentiles ({} txs, total {}):",
                format_i64_commas(dist.total_tx),
                format_usd_compact(dist.total_usd)
            );
            let _ = writeln!(
                out,
                "  p10={} | p25={} | p50={} | p75={} | p90={} | p95={} | p99={} | p99.9={}",
                format_usd(p.p10),
                format_usd(p.p25),
                format_usd(p.p50),
                format_usd(p.p75),
                format_usd(p.p90),
                format_usd(p.p95),
                format_usd(p.p99),
                format_usd(p.p999),
            );
        }
    }

    out
}

/// Render weekly UTXO cohort survival rows.
pub fn format_utxo_survival(rows: &[UtxoSurvivalRow]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No utxo_cohort_survival rows found. Run `zecstats_core sync --survival` first."
        );
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:<12} {:>10} {:>10} {:>16} {:>16} {:>8}",
        "SNAPSHOT", "CREATED", "ORIG CNT", "SURV CNT", "ORIG (ZEC)", "SURV (ZEC)", "SURV %"
    );
    let _ = writeln!(out, "{}", "-".repeat(90));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:<12} {:>10} {:>10} {:>16} {:>16} {:>7.2}%",
            r.snapshot_week,
            r.creation_week,
            format_i64_commas(r.original_count),
            format_i64_commas(r.surviving_count),
            format_zec2(r.original_zat),
            format_zec2(r.surviving_zat),
            pct_of(r.surviving_zat, r.original_zat),
        );
    }
    out
}

/// Render UTXO depth-from-coinbase cohort snapshot rows.
pub fn format_utxo_depth(rows: &[UtxoDepthRow]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No utxo_depth_cohorts rows found. Run `zecstats_core sync --depth` first."
        );
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:<12} {:>18} {:>12}",
        "DATE", "DEPTH", "VALUE (ZEC)", "UTXOS"
    );
    let _ = writeln!(out, "{}", "-".repeat(58));
    for r in rows {
        let _ = writeln!(
            out,
            "{:<12} {:<12} {:>18} {:>12}",
            r.date,
            r.depth_bucket,
            format_zec2(r.total_zat),
            format_i64_commas(r.utxo_count),
        );
    }
    out
}

/// Render a [`LargestWalletsReport`].
pub fn format_largest_wallets(report: &LargestWalletsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Largest Transparent Wallets");
    let _ = writeln!(out, "===========================");
    if report.wallets.is_empty() {
        let _ = writeln!(
            out,
            "No largest_wallets rows found. Run `zecstats_core sync --utxo --largest-wallets` first."
        );
        return out;
    }
    let _ = writeln!(
        out,
        "Wallets: {} | Total Tracked: {} ZEC | Updated: {}",
        report.wallet_count,
        format_zec2(report.total_tracked_zat),
        report.updated_at.as_deref().unwrap_or("n/a")
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:>4} {:<38} {:<8} {:>20} {:>8}",
        "#", "ADDRESS", "TYPE", "BALANCE (ZEC)", "UTXOS"
    );
    let _ = writeln!(out, "{}", "-".repeat(82));
    for (idx, w) in report.wallets.iter().enumerate() {
        let _ = writeln!(
            out,
            "{:>4} {:<38} {:<8} {:>20} {:>8}",
            idx + 1,
            w.address,
            w.script_type,
            format_zec8(w.balance_zat),
            format_i64_commas(w.utxo_count),
        );
    }
    out
}

/// Render a full [`OrchardForensicsReport`] (ISI, turnstile check, Benford MAD,
/// lag profile, and post-disclosure extraction metrics).
pub fn format_orchard_forensics(report: &OrchardForensicsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Orchard Turnstile Forensics");
    let _ = writeln!(out, "===========================");
    let _ = writeln!(
        out,
        "Inflation Suspicion Index (ISI): {:.1} / 100",
        report.index.isi
    );
    for c in &report.index.components {
        let w = match &c.weight {
            IndexWeight::Numeric(v) => format!("{:.0}%", v * 100.0),
            IndexWeight::Label(s) => s.clone(),
        };
        let _ = writeln!(
            out,
            "  {:<32} score={:.3}  weight={}",
            c.label, c.score, w
        );
    }

    let t = &report.turnstile;
    let status = if t.ever_negative { "BREACH" } else { "PASS" };
    let _ = writeln!(out);
    let _ = writeln!(out, "Turnstile Balance Check ({status})");
    let _ = writeln!(out, "----------------------------------");
    let _ = writeln!(
        out,
        "  Min Observed Balance:  {} ZEC | Min Reconstructed: {} ZEC",
        format_f64_commas(t.min_balance_zec, 4),
        format_f64_commas(t.min_reconstructed_zec, 4)
    );
    let _ = writeln!(
        out,
        "  Reconcile Gap:         {} ZEC | Days: {} (deshield > shield: {})",
        format_f64_commas(t.reconcile_gap_zec, 4),
        t.days,
        t.days_deshield_gt_shield
    );
    let _ = writeln!(
        out,
        "  Total Shield / Deshield: {} / {} ZEC (ratio {:.3})",
        format_f64_commas(t.total_shield_zec, 2),
        format_f64_commas(t.total_deshield_zec, 2),
        t.deshield_shield_ratio
    );

    let d = &report.disclosure;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Post-Disclosure Extraction (found {}, patched {}, disclosed {})",
        d.found_date, d.patch_date, d.date
    );
    let _ = writeln!(out, "------------------------------------------------------------------");
    let _ = writeln!(
        out,
        "  Balance at Disclosure: {} ZEC -> Current: {} ZEC",
        format_f64_commas(d.balance_at_disclosure_zec, 2),
        format_f64_commas(d.current_balance_zec, 2)
    );
    let _ = writeln!(
        out,
        "  Deshielded Since:      {} ZEC | Migrated to Ironwood: {} ZEC",
        format_f64_commas(d.deshielded_since_zec, 2),
        format_f64_commas(d.migrated_since_zec, 2)
    );
    let _ = writeln!(
        out,
        "  Extraction / Net Drain / Retained: {:.1}% / {:.1}% / {:.1}%",
        d.extraction_fraction * 100.0,
        d.net_drain_fraction * 100.0,
        d.retained_fraction * 100.0
    );
    let _ = writeln!(
        out,
        "  Deshield Rate: pre {:.2}/d -> post {:.2}/d ({:.2}x) | Peak day: {} ZEC",
        d.pre_deshield_rate_zec_day,
        d.post_deshield_rate_zec_day,
        d.deshield_acceleration,
        format_f64_commas(d.max_daily_deshield_zec, 2)
    );

    let m = &report.masking;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Masked-Deshield Lag Profile (same-day r={}, peak lag={:+}d)",
        m.same_day_r
            .map(|r| format!("{r:+.3}"))
            .unwrap_or_else(|| "n/a".to_string()),
        m.peak_lag
    );
    let lag_items: Vec<String> = m
        .lag_profile
        .iter()
        .map(|p| {
            let r_str = p
                .r
                .map(|r| format!("{r:+.2}"))
                .unwrap_or_else(|| "n/a".to_string());
            format!("{:+}d:{r_str}", p.lag)
        })
        .collect();
    let _ = writeln!(out, "  {}", lag_items.join("  "));

    let b = &report.benford;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Benford First-Digit Conformity (n={}, MAD={:.4})",
        format_u64_commas(b.n),
        b.mad
    );
    for dg in &b.digits {
        let _ = writeln!(
            out,
            "  Digit {}: observed {:5.2}%  expected {:5.2}%",
            dg.digit,
            dg.observed * 100.0,
            dg.expected * 100.0
        );
    }

    out
}

/// Render an [`AmountSuggestReport`].
pub fn format_amount_suggest(report: &AmountSuggestReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Blend-In Amount Suggestions ({} {} ZEC -> rounded {})",
        report.direction,
        format_f64_commas(report.query_amount, 4),
        format_f64_commas(report.rounded_to, 4)
    );
    let _ = writeln!(out, "{}", "=".repeat(64));
    match &report.yours {
        Some(y) => {
            let _ = writeln!(
                out,
                "Exact bucket match: {} ZEC seen {} times (both dirs: {})",
                format_f64_commas(y.amount, 4),
                format_i64_commas(y.count),
                if y.matched { "yes" } else { "no" }
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Exact bucket match: 0 recent occurrences (distinctive amount)"
            );
        }
    }
    if report.options.is_empty() {
        let _ = writeln!(
            out,
            "No amount_usage buckets cached yet. Run `zecstats_core sync --derived` first."
        );
        return out;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:>16} {:>10} {:>10} {:>10}",
        "AMOUNT (ZEC)", "COUNT", "DELTA %", "MATCHED"
    );
    let _ = writeln!(out, "{}", "-".repeat(50));
    for opt in report.options.iter().take(20) {
        let _ = writeln!(
            out,
            "{:>16} {:>10} {:>+9.2}% {:>10}",
            format_f64_commas(opt.amount, 4),
            format_i64_commas(opt.count),
            opt.delta_pct,
            if opt.matched { "yes" } else { "no" }
        );
    }
    out
}

/// Render a [`PrivacySuggestionsReport`].
pub fn format_privacy_suggestions(report: &PrivacySuggestionsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Round-Amount Anonymity-Set Leaders");
    let _ = writeln!(out, "==================================");
    let _ = writeln!(
        out,
        "In-Range Flows: {} shields | {} deshields",
        format_i64_commas(report.shield_total),
        format_i64_commas(report.deshield_total)
    );
    for bucket in &report.buckets {
        let _ = writeln!(out);
        let _ = writeln!(out, "Range: {}", bucket.label);
        let fmt_top = |items: &[privacy::PrivacySuggestionItem]| -> String {
            if items.is_empty() {
                return "none".to_string();
            }
            items
                .iter()
                .take(4)
                .map(|it| {
                    format!(
                        "{} ZEC ({}, {:.2}%)",
                        format_f64_commas(it.amount, 2),
                        format_i64_commas(it.count),
                        it.share_pct
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ")
        };
        let _ = writeln!(out, "  Shield:   {}", fmt_top(&bucket.shield));
        let _ = writeln!(out, "  Deshield: {}", fmt_top(&bucket.deshield));
    }
    out
}

/// Render Wall of Shame round-trip incidents.
pub fn format_wall_of_shame(incidents: &[ShameIncident]) -> String {
    let mut out = String::new();
    if incidents.is_empty() {
        let _ = writeln!(
            out,
            "No wall_of_shame incidents found. Run `zecstats_core sync --derived` first."
        );
        return out;
    }
    let _ = writeln!(out, "Wall of Shame — Distinctive Shield -> Deshield Round-Trips");
    let _ = writeln!(out, "==========================================================");
    let _ = writeln!(
        out,
        "{:>10} {:<10} {:>10} {:<10} {:>14} {:>12} {:>6} {:>7} {:>10}",
        "SHLD HT", "POOL", "DESHLD HT", "POOL", "AMOUNT (ZEC)", "USD", "MODE", "DIFF%", "GAP"
    );
    let _ = writeln!(out, "{}", "-".repeat(98));
    for inc in incidents {
        let usd = inc
            .shield_usd
            .map(format_usd)
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "{:>10} {:<10} {:>10} {:<10} {:>14} {:>12} {:>6} {:>6.3}% {:>10}",
            format_i64_commas(inc.shield_height),
            inc.shield_pool.as_str(),
            format_i64_commas(inc.deshield_height),
            inc.deshield_pool.as_str(),
            format_zec2(inc.amount_zat),
            usd,
            inc.mode,
            inc.match_pct,
            format_duration_secs(inc.gap_seconds),
        );
    }
    out
}

/// Render detected on-chain [`NewsEvent`] anomalies and milestones.
pub fn format_news_events(events: &[NewsEvent]) -> String {
    let mut out = String::new();
    if events.is_empty() {
        let _ = writeln!(
            out,
            "No news_events found. Run `zecstats_core sync --derived` first."
        );
        return out;
    }
    let _ = writeln!(out, "On-Chain News & Anomaly Feed ({} events)", events.len());
    let _ = writeln!(out, "========================================");
    for ev in events {
        let _ = writeln!(
            out,
            "[{}] ({:<7} | {:<9}) {}",
            ev.date,
            ev.severity.to_uppercase(),
            ev.theme,
            ev.headline
        );
        let _ = writeln!(out, "    {}", ev.body);
    }
    out
}

/// Render cached [`PricesMetricsView`] (spot quote + daily ZEC/USD closes).
pub fn format_prices_view(view: &PricesMetricsView) -> String {
    let mut out = format_price_disclosure(&view.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "Cached ZEC/USD Prices");
    let _ = writeln!(out, "=====================");
    if let Some(spot) = &view.spot {
        let _ = writeln!(
            out,
            "Spot Quote: {} ({}, source: {})",
            format_usd(spot.zec_usd),
            spot.timestamp,
            spot.source
        );
    } else {
        let _ = writeln!(out, "Spot Quote: none cached");
    }
    if view.daily.is_empty() {
        let _ = writeln!(
            out,
            "No daily_prices rows cached. Run `zecstats_core --price-source <SOURCE> sync --prices`."
        );
        return out;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{:<12} {:>14}  SOURCE", "DATE", "ZEC/USD");
    let _ = writeln!(out, "{}", "-".repeat(42));
    for r in &view.daily {
        let _ = writeln!(out, "{:<12} {:>14}  {}", r.date, format_usd(r.zec_usd), r.source);
    }
    out
}

/// Render a hybrid [`PoolCostBasisReport`] with explicit [`PriceDisclosure`].
pub fn format_pool_cost_basis(report: &PoolCostBasisReport) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "Per-Pool Average Acquisition Cost Basis");
    let _ = writeln!(out, "=======================================");
    if report.rows.is_empty() {
        let _ = writeln!(out, "No priced pool cost-basis rows available.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:<12} {:>16} {:>18}",
        "DATE", "POOL", "AVG COST (USD)", "BALANCE (ZEC)"
    );
    let _ = writeln!(out, "{}", "-".repeat(62));
    for r in &report.rows {
        let _ = writeln!(
            out,
            "{:<12} {:<12} {:>16} {:>18}",
            r.date,
            r.pool,
            format_usd(r.avg_acquisition_price),
            format_f64_commas(r.pool_balance_zec, 2),
        );
    }
    out
}

/// Render a hybrid [`RealizedReport`] with explicit [`PriceDisclosure`].
pub fn format_realized_report(report: &RealizedReport) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "Chain-Wide Realized Cap, Realized Price & MVRV");
    let _ = writeln!(out, "==============================================");
    if report.days.is_empty() {
        let _ = writeln!(out, "No priced realized-cap days available.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<12} {:>11} {:>11} {:>7} {:>12} {:>12}",
        "DATE", "SPOT", "REALIZED", "MVRV", "MCAP", "REALIZED CAP"
    );
    let _ = writeln!(out, "{}", "-".repeat(70));
    for d in &report.days {
        let _ = writeln!(
            out,
            "{:<12} {:>11} {:>11} {:>7.2} {:>12} {:>12}",
            d.date,
            format_usd(d.spot_price),
            format_usd(d.realized_price),
            d.mvrv,
            format_usd_compact(d.market_cap),
            format_usd_compact(d.realized_cap),
        );
    }
    out
}

/// Render a hybrid [`ValuationResponse`] with explicit [`PriceDisclosure`].
pub fn format_valuation_report(report: &ValuationResponse) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "Zcash Valuation Suite (MVRV-Z, NUPL, Puell, Thermocap)");
    let _ = writeln!(out, "======================================================");
    let fmt_band = |lo: Option<f64>, hi: Option<f64>| -> String {
        match (lo, hi) {
            (Some(a), Some(b)) => format!("p05={a:.2} .. p95={b:.2}"),
            _ => "warm-up (<365 obs)".to_string(),
        }
    };
    let _ = writeln!(
        out,
        "Native 5th/95th Bands ({} post-warmup days): MVRV-Z [{}] | NUPL [{}] | Puell [{}]",
        report.sample_days,
        fmt_band(report.mvrv_z_p05, report.mvrv_z_p95),
        fmt_band(report.nupl_p05, report.nupl_p95),
        fmt_band(report.puell_p05, report.puell_p95),
    );
    if report.days.is_empty() {
        let _ = writeln!(out, "No valuation days available.");
        return out;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<12} {:>10} {:>7} {:>8} {:>8} {:>7} {:>10}",
        "DATE", "PRICE", "MVRV", "MVRV-Z", "NUPL", "PUELL", "MCAP/TCAP"
    );
    let _ = writeln!(out, "{}", "-".repeat(68));
    let opt2 = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_else(|| "-".to_string());
    for d in &report.days {
        let _ = writeln!(
            out,
            "{:<12} {:>10} {:>7.2} {:>8} {:>8} {:>7} {:>10}",
            d.date,
            format_usd(d.price),
            d.mvrv,
            opt2(d.mvrv_z),
            opt2(d.nupl),
            opt2(d.puell),
            opt2(d.mcap_thermocap),
        );
    }
    out
}

/// Render a hybrid [`TransparentPnlReport`] with explicit [`PriceDisclosure`].
pub fn format_transparent_pnl(report: &TransparentPnlReport) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "Transparent UTXO Profitability & Unrealized P&L");
    let _ = writeln!(out, "===============================================");
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Reference Spot Price:",
        format_usd(report.price_now)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC ({} UTXOs)",
        "Transparent Supply:",
        format_f64_commas(report.transparent_zec, 2),
        format_i64_commas(report.utxo_count)
    );
    let _ = writeln!(
        out,
        "{:<24} {:.2}% of value | {:.2}% of UTXOs",
        "In Profit:", report.pct_value_in_profit, report.pct_count_in_profit
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Cost Basis:",
        format_usd(report.cost_basis_usd)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Market Value:",
        format_usd(report.market_value_usd)
    );
    let _ = writeln!(
        out,
        "{:<24} {} (avg {}/UTXO)",
        "Unrealized P&L:",
        format_usd(report.unrealized_pnl_usd),
        format_usd(report.avg_pnl_per_utxo)
    );
    let _ = writeln!(
        out,
        "{:<24} {} (MVRV {:.2})",
        "Realized Price:",
        format_usd(report.realized_price),
        report.mvrv
    );
    out
}

/// Render a hybrid [`PoolPnlReport`] with explicit [`PriceDisclosure`].
pub fn format_pool_pnl(report: &PoolPnlReport) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Per-Pool Profitability (reference spot: {})",
        format_usd(report.price_now)
    );
    let _ = writeln!(out, "===========================================");
    let _ = writeln!(
        out,
        "{:<14} {:<7} {:>16} {:>11} {:>14} {:>7}",
        "POOL", "BASIS", "ZEC", "IN PROFIT", "REALIZED", "MVRV"
    );
    let _ = writeln!(out, "{}", "-".repeat(74));
    for p in &report.pools {
        let _ = writeln!(
            out,
            "{:<14} {:<7} {:>16} {:>10.2}% {:>14} {:>7.2}",
            p.pool,
            if p.exact { "exact" } else { "flow" },
            format_f64_commas(p.zec, 2),
            p.pct_in_profit,
            format_usd(p.realized_price),
            p.mvrv,
        );
    }
    out
}

/// Render a hybrid [`FoundersValuationSummary`] with explicit [`PriceDisclosure`].
pub fn format_founders_valuation(report: &FoundersValuationSummary) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "Founders' Reward Historical USD Valuation");
    let _ = writeln!(out, "=========================================");
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "Total Indexed FR:",
        format_zec8(report.total_zat)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC ({})",
        "Priced Issuance:",
        format_zec8(report.priced_zat),
        format_usd(report.total_usd)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC (never valued at $0)",
        "Unpriced Issuance:",
        format_zec8(report.unpriced_zat)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Weighted Avg Price:",
        report
            .avg_price_usd
            .map(format_usd)
            .unwrap_or_else(|| "n/a".to_string())
    );
    if !report.days.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<12} {:>12} {:>12} {:>14} {:>14}",
            "DATE", "ISSUED ZEC", "ZEC/USD", "DAY USD", "CUM USD"
        );
        let _ = writeln!(out, "{}", "-".repeat(68));
        for d in &report.days {
            let _ = writeln!(
                out,
                "{:<12} {:>12} {:>12} {:>14} {:>14}",
                d.date,
                format_f64_commas(d.zec, 2),
                d.zec_usd
                    .map(format_usd)
                    .unwrap_or_else(|| "unpriced".to_string()),
                d.usd.map(format_usd).unwrap_or_else(|| "-".to_string()),
                format_usd_compact(d.cum_usd),
            );
        }
    }
    out
}

/// Render a hybrid [`AdoptionReport`] with explicit [`PriceDisclosure`].
pub fn format_adoption_report(report: &AdoptionReport) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Price-Adjusted Adoption Beta Indexes (through {})",
        report.through.as_deref().unwrap_or("n/a")
    );
    let _ = writeln!(out, "=================================================");
    if report.metrics.is_empty() {
        let _ = writeln!(out, "Insufficient daily history to compute adoption indexes.");
        return out;
    }
    let fmt_verdict = |v: Option<AdoptionVerdict>| -> &'static str {
        match v {
            Some(AdoptionVerdict::Strong) => "STRONG",
            Some(AdoptionVerdict::InLine) => "IN-LINE",
            Some(AdoptionVerdict::Weak) => "WEAK",
            None => "n/a",
        }
    };
    let _ = writeln!(
        out,
        "{:<24} {:>9} {:>9} {:<8} {:>9} {:>9} {:<8}",
        "METRIC", "SPOT B", "SPOT IDX", "VERDICT", "REAL B", "REAL IDX", "VERDICT"
    );
    let _ = writeln!(out, "{}", "-".repeat(82));
    for m in &report.metrics {
        let sb = m
            .spot_fit
            .map(|f| format!("{:+.2}", f.beta))
            .unwrap_or_else(|| "-".to_string());
        let si = m
            .spot_index_latest
            .map(|x| format!("{x:.1}"))
            .unwrap_or_else(|| "-".to_string());
        let rb = m
            .realized_fit
            .map(|f| format!("{:+.2}", f.beta))
            .unwrap_or_else(|| "-".to_string());
        let ri = m
            .realized_index_latest
            .map(|x| format!("{x:.1}"))
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "{:<24} {:>9} {:>9} {:<8} {:>9} {:>9} {:<8}",
            m.name,
            sb,
            si,
            fmt_verdict(m.spot_verdict),
            rb,
            ri,
            fmt_verdict(m.realized_verdict),
        );
    }
    out
}

/// Render a hybrid [`ZecDcaReport`] with explicit [`PriceDisclosure`].
pub fn format_dca_report(report: &ZecDcaReport) -> String {
    let mut out = format_price_disclosure(&report.disclosure);
    let _ = writeln!(out);
    let _ = writeln!(out, "ZEC/USD Dollar-Cost Averaging (DCA) Simulation");
    let _ = writeln!(out, "==============================================");
    let _ = writeln!(
        out,
        "{:<24} {} ..= {} ({}, {}/buy)",
        "Schedule:",
        report.start,
        report.end,
        report.freq.as_str(),
        format_usd(report.amount_usd)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Purchases Executed:",
        format_u64_commas(report.result.purchases.len() as u64)
    );
    let _ = writeln!(
        out,
        "{:<24} {}",
        "Total Invested:",
        format_usd(report.result.invested_usd)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ZEC",
        "ZEC Accumulated:",
        format_f64_commas(report.result.final_coins, 6)
    );
    let _ = writeln!(
        out,
        "{:<24} {} ({})",
        "Final Value:",
        format_usd(report.result.final_value_usd),
        report
            .multiple
            .map(|m| format!("{m:.2}x"))
            .unwrap_or_else(|| "n/a".to_string())
    );

    let fmt_pct_opt = |v: Option<f64>| -> String {
        v.map(|x| format!("{:+.2}%", x * 100.0))
            .unwrap_or_else(|| "n/a".to_string())
    };
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "XIRR (Annualized): selected={} | 1Y={} | 5Y={} | inception={}",
        fmt_pct_opt(report.cagr_selected),
        fmt_pct_opt(report.cagr_one_year),
        fmt_pct_opt(report.cagr_five_year),
        fmt_pct_opt(report.cagr_inception),
    );
    let r = &report.risk_selected;
    let fmt_num = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_else(|| "n/a".to_string());
    let _ = writeln!(
        out,
        "Risk (Selected):   Sharpe={} | Sortino={} | Vol={} | Downside={} | AnnRet={}",
        fmt_num(r.sharpe),
        fmt_num(r.sortino),
        fmt_pct_opt(r.volatility),
        fmt_pct_opt(r.downside_deviation),
        fmt_pct_opt(r.ann_return),
    );
    out
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{INITIAL_NSM_BALANCE_ZAT, Pool, ZATOSHIS_PER_ZEC};
    use crate::model::{
        BlockV2, PoolBalances, RawTransaction, TxInBlock, TxVin, TxVout, ValuePoolDelta,
    };
    use crate::rpc::MockRpc;
    use crate::verify::{AuditCheck, EndpointVerification, FieldDiff};

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("CLI args should parse")
    }

    #[test]
    fn parses_global_flags_and_tip() {
        let cli = parse(&[
            "zecstats_core",
            "--rpc-url",
            "http://10.0.0.5:8232",
            "--rpc-user",
            "alice",
            "--rpc-pass",
            "secret",
            "--rpc-cookie",
            "/tmp/zcash.cookie",
            "--rpc-max-rps",
            "25.5",
            "--rpc-max-inflight",
            "4",
            "--db",
            "/tmp/custom.db",
            "--json",
            "tip",
        ]);
        assert_eq!(cli.rpc_url, "http://10.0.0.5:8232");
        assert_eq!(cli.rpc_user.as_deref(), Some("alice"));
        assert_eq!(cli.rpc_pass.as_deref(), Some("secret"));
        assert_eq!(cli.rpc_cookie, Some(PathBuf::from("/tmp/zcash.cookie")));
        assert!((cli.rpc_max_rps - 25.5).abs() < 1e-12);
        assert_eq!(cli.rpc_max_inflight, 4);
        assert_eq!(cli.db, PathBuf::from("/tmp/custom.db"));
        assert!(cli.json);
        assert!(matches!(cli.command, Commands::Tip));

        let cfg = cli.rpc_config();
        assert_eq!(cfg.url, "http://10.0.0.5:8232");
        assert_eq!(cfg.max_inflight, 4);
        assert_eq!(cfg.backfill_max_inflight, 4);
    }

    #[test]
    fn parses_block_subcommand() {
        let cli = parse(&["zecstats_core", "block", "3685000", "--fees", "--json"]);
        assert!(cli.json);
        match cli.command {
            Commands::Block { height, fees } => {
                assert_eq!(height, 3_685_000);
                assert!(fees);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_no_fees = parse(&["zecstats_core", "block", "100"]);
        match cli_no_fees.command {
            Commands::Block { height, fees } => {
                assert_eq!(height, 100);
                assert!(!fees);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_sync_subcommand_variants() {
        let cli = parse(&[
            "zecstats_core",
            "sync",
            "--days",
            "14",
            "--batch-size",
            "16",
            "--all",
            "--continuous",
            "--interval",
            "30",
        ]);
        match cli.command {
            Commands::Sync {
                from,
                to,
                days,
                batch_size,
                all,
                continuous,
                interval,
                ..
            } => {
                assert_eq!(from, None);
                assert_eq!(to, None);
                assert_eq!(days, Some(14));
                assert_eq!(batch_size, 16);
                assert!(all);
                assert!(continuous);
                assert_eq!(interval, 30);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_range = parse(&[
            "zecstats_core",
            "sync",
            "--from",
            "3543405",
            "--to",
            "3543500",
            "--fees",
            "--addresses",
            "--utxo",
            "--activity",
            "--founders",
        ]);
        match cli_range.command {
            Commands::Sync {
                from,
                to,
                fees,
                addresses,
                utxo,
                activity,
                founders,
                all,
                ..
            } => {
                assert_eq!(from, Some(3_543_405));
                assert_eq!(to, Some(3_543_500));
                assert!(fees && addresses && utxo && activity && founders);
                assert!(!all);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // --from and --days conflict cleanly
        assert!(Cli::try_parse_from(["zecstats_core", "sync", "--from", "1", "--days", "7"]).is_err());
    }

    #[test]
    fn parses_all_metrics_subcommands() {
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "summary"]).command,
            Commands::Metrics {
                kind: MetricsKind::Summary
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "daily",
                "--from",
                "2026-11-01",
                "--to",
                "2026-11-30",
                "--limit",
                "10"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::Daily {
                    from: Some(_),
                    to: Some(_),
                    limit: Some(10)
                }
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "tx-by-pool-csv",
                "--from",
                "2026-01-01",
                "--to",
                "2026-12-31"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::TxByPoolCsv {
                    from: Some(_),
                    to: Some(_)
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "nsm"]).command,
            Commands::Metrics {
                kind: MetricsKind::Nsm {
                    from: None,
                    to: None
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "dev-fund"]).command,
            Commands::Metrics {
                kind: MetricsKind::DevFund
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "ironwood"]).command,
            Commands::Metrics {
                kind: MetricsKind::Ironwood
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "pool-transfers",
                "--from",
                "2026-11-01",
                "--to",
                "2026-11-07"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::PoolTransfers {
                    from: Some(_),
                    to: Some(_)
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "fees", "--limit", "5"]).command,
            Commands::Metrics {
                kind: MetricsKind::Fees {
                    limit: Some(5),
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "addresses", "--limit", "5"]).command,
            Commands::Metrics {
                kind: MetricsKind::Addresses {
                    limit: Some(5),
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "shield-hops",
                "--class",
                "single_norepeat",
                "--from",
                "2026-11-01",
                "--to",
                "2026-11-10",
                "--limit",
                "7"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::ShieldHops {
                    class: Some(_),
                    from: Some(_),
                    to: Some(_),
                    limit: Some(7)
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "coin-age", "--limit", "15"]).command,
            Commands::Metrics {
                kind: MetricsKind::CoinAge {
                    limit: Some(15),
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "utxo",
                "--from",
                "2026-11-01",
                "--to",
                "2026-11-10",
                "--limit",
                "3"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::Utxo {
                    from: Some(_),
                    to: Some(_),
                    limit: Some(3)
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "founders"]).command,
            Commands::Metrics {
                kind: MetricsKind::Founders
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "orchard-turnstile"]).command,
            Commands::Metrics {
                kind: MetricsKind::OrchardTurnstile
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "status"]).command,
            Commands::Metrics {
                kind: MetricsKind::Status
            }
        ));
    }

    #[test]
    fn parses_audit_verify_and_serve_subcommands() {
        assert!(matches!(
            parse(&["zecstats_core", "audit", "--offline"]).command,
            Commands::Audit { offline: true }
        ));

        let v = parse(&[
            "zecstats_core",
            "verify",
            "--url",
            "https://staging.zecstats.com",
            "--mode",
            "days",
            "--days",
            "14",
            "--from-date",
            "2026-12-01",
            "--to-date",
            "2026-12-14",
            "--sample-blocks",
            "25",
            "--no-auto-sync",
        ]);
        match v.command {
            Commands::Verify {
                url,
                mode,
                days,
                from_date,
                to_date,
                sample_blocks,
                no_auto_sync,
            } => {
                assert_eq!(url, "https://staging.zecstats.com");
                assert_eq!(mode, VerifyModeArg::Days);
                assert_eq!(days, 14);
                assert_eq!(from_date.as_deref(), Some("2026-12-01"));
                assert_eq!(to_date.as_deref(), Some("2026-12-14"));
                assert_eq!(sample_blocks, 25);
                assert!(no_auto_sync);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let s = parse(&[
            "zecstats_core",
            "serve",
            "--bind",
            "0.0.0.0:9090",
            "--sync-interval",
            "120",
            "--no-sync",
            "--all",
            "--allow-any-verify-target",
        ]);
        match s.command {
            Commands::Serve {
                bind,
                sync_interval,
                no_sync,
                all,
                allow_any_verify_target,
                ..
            } => {
                assert_eq!(bind, "0.0.0.0:9090");
                assert_eq!(sync_interval, 120);
                assert!(no_sync);
                assert!(all);
                assert!(allow_any_verify_target);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn format_tip_renders_pools_nsm_halving_and_conservation() {
        let zat = ZATOSHIS_PER_ZEC;
        let pools = PoolBalances {
            transparent_zat: 12_000_000 * zat,
            sprout_zat: 20_000 * zat,
            sapling_zat: 1_000_000 * zat,
            orchard_zat: 3_500_000 * zat,
            ironwood_zat: 400_000 * zat,
            lockbox_zat: 75_000 * zat,
            fdldf_zat: 5_000 * zat,
            total_supply_zat: 17_000_000 * zat,
        };
        let snap = TipSnapshot {
            height: 3_685_000,
            best_block_hash: Some("0000abcd".to_string()),
            block_time: Some(1_797_465_600),
            estimated_height: Some(3_685_000),
            verification_progress: Some(0.99999),
            shielded_supply_zat: pools.shielded_zat(),
            shielded_pct: pools.shielded_pct(),
            pools,
            nsm_balance_zat: Some(INITIAL_NSM_BALANCE_ZAT + 50_000),
            rpc_nsm_balance_zat: Some(INITIAL_NSM_BALANCE_ZAT + 50_000),
            scheduled_subsidy_zat: 52_083_333,
            halving_index: 2,
            next_halving_height: 6_132_390,
            secs_until_next_halving: Some(61_184_750),
            block_reward_zat: Some(52_083_333),
            network_hashps: Some(12_500_000.0),
            node_version: Some("Zebra v8.0.0".to_string()),
            unknown_pools: vec![],
        };

        let text = format_tip(&snap);
        assert!(text.contains("3,685,000"));
        assert!(text.contains("17,000,000.00000000"));
        assert!(text.contains("FDLDF Lockbox"));
        assert!(text.contains("Ironwood"));
        assert!(text.contains("PASS (SUM(pools) == chainSupply"));
        assert!(text.contains("exact match with RPC nsmValueBalance"));
        assert!(text.contains("12.50 MSol/s"));
        assert!(text.contains("Zebra v8.0.0"));
        assert!(text.contains("Halving #3 at height 6,132,390"));
    }

    #[test]
    fn format_audit_renders_all_statuses() {
        let report = SelfAuditReport {
            passed: 1,
            failed: 1,
            warned: 1,
            skipped: 1,
            ok: false,
            checks: vec![
                AuditCheck {
                    id: "tip_supply_conservation".into(),
                    title: "Tip conservation".into(),
                    status: CheckStatus::Pass,
                    detail: "exact match".into(),
                },
                AuditCheck {
                    id: "tip_unknown_pools".into(),
                    title: "Unknown pools".into(),
                    status: CheckStatus::Warn,
                    detail: "future_pool".into(),
                },
                AuditCheck {
                    id: "block_tx_5way_partition".into(),
                    title: "5-way partition".into(),
                    status: CheckStatus::Fail,
                    detail: "2 violations".into(),
                },
                AuditCheck {
                    id: "utxo_transparent_reconciliation".into(),
                    title: "UTXO".into(),
                    status: CheckStatus::Skip,
                    detail: "utxo_cursor is not set".into(),
                },
            ],
        };

        let text = format_audit(&report);
        assert!(text.contains("Local Invariant Self-Audit: FAIL"));
        assert!(text.contains("1 PASS | 1 FAIL | 1 WARN | 1 SKIP"));
        assert!(text.contains("PASS   tip_supply_conservation"));
        assert!(text.contains("WARN   tip_unknown_pools"));
        assert!(text.contains("FAIL   block_tx_5way_partition"));
        assert!(text.contains("SKIP   utxo_transparent_reconciliation"));
    }

    #[test]
    fn format_verify_report_renders_mismatches_and_local_audit() {
        let report = VerificationReport {
            target_url: "https://zecstats.com".into(),
            node_tip_height: 3_685_000,
            passed_endpoints: 1,
            failed_endpoints: 1,
            skipped_endpoints: 1,
            warned_endpoints: 0,
            ok: false,
            endpoints: vec![
                EndpointVerification {
                    endpoint: "/api/latest-block".into(),
                    status: CheckStatus::Pass,
                    checked_items: 1,
                    matched_items: 1,
                    mismatches: vec![],
                    note: "Exact match".into(),
                },
                EndpointVerification {
                    endpoint: "/api/daily-stats".into(),
                    status: CheckStatus::Fail,
                    checked_items: 7,
                    matched_items: 6,
                    mismatches: vec![FieldDiff {
                        scope: "2026-12-20".into(),
                        field: "tx_count".into(),
                        expected_local: "1000".into(),
                        actual_remote: "999".into(),
                        delta: Some("-1".into()),
                    }],
                    note: "1 mismatch".into(),
                },
                EndpointVerification {
                    endpoint: "/api/utxo-cohorts".into(),
                    status: CheckStatus::Skip,
                    checked_items: 0,
                    matched_items: 0,
                    mismatches: vec![],
                    note: "No local cache".into(),
                },
            ],
            local_audit: SelfAuditReport {
                passed: 4,
                failed: 0,
                warned: 0,
                skipped: 0,
                ok: true,
                checks: vec![],
            },
        };

        let text = format_verify_report(&report);
        assert!(text.contains("Remote Verification (https://zecstats.com) — FAIL"));
        assert!(text.contains("3,685,000"));
        assert!(text.contains("PASS   /api/latest-block"));
        assert!(text.contains("FAIL   /api/daily-stats"));
        assert!(text.contains("DIFF [2026-12-20] tx_count: local=1000 vs remote=999 (delta -1)"));
        assert!(text.contains("SKIP   /api/utxo-cohorts"));
    }

    #[test]
    fn format_metric_summary_handles_populated_and_empty_slices() {
        assert!(format_metric_summary(&[]).contains("No daily metrics cached yet"));

        let snaps = vec![
            MetricSnapshot {
                name: "Total Supply".into(),
                category: "Supply".into(),
                unit: "ZEC".into(),
                window: MetricWindowKind::LevelEod,
                value: 17_000_000.25,
                as_of: "2026-12-20".into(),
            },
            MetricSnapshot {
                name: "Shielded % of Supply".into(),
                category: "Shielded".into(),
                unit: "%".into(),
                window: MetricWindowKind::LevelEod,
                value: 28.94,
                as_of: "2026-12-20".into(),
            },
            MetricSnapshot {
                name: "Network Hashrate (Sol/s)".into(),
                category: "Mining".into(),
                unit: "Sol/s".into(),
                window: MetricWindowKind::Trailing7dAvg,
                value: 15_200_000.0,
                as_of: "2026-12-20".into(),
            },
        ];

        let text = format_metric_summary(&snaps);
        assert!(text.contains("as of 2026-12-20"));
        assert!(text.contains("17,000,000.25 ZEC"));
        assert!(text.contains("28.94%"));
        assert!(text.contains("15.20 MSol/s"));
        assert!(text.contains("EOD"));
        assert!(text.contains("7d avg"));
    }

    #[tokio::test]
    async fn inspect_block_computes_legacy_and_v7_fees() {
        let rpc = MockRpc::new();

        // Prevout tx for legacy spend
        rpc.insert_raw_tx(RawTransaction {
            tx: TxInBlock {
                txid: "prev_tx".into(),
                vout: vec![TxVout {
                    value_zat: Some(1_000_000),
                    n: Some(0),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        });

        let block = BlockV2 {
            hash: "block_hash_1".into(),
            height: 3_685_001,
            time: 1_797_465_625,
            size: 2048,
            difficulty: 500.0,
            tx: vec![
                // Coinbase
                TxInBlock {
                    txid: "cb_tx".into(),
                    vin: vec![TxVin {
                        coinbase: Some("00".into()),
                        ..Default::default()
                    }],
                    vout: vec![TxVout {
                        value_zat: Some(52_083_333),
                        n: Some(0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Legacy tx paying 10,000 zat fee
                TxInBlock {
                    txid: "legacy_tx".into(),
                    vin: vec![TxVin {
                        txid: Some("prev_tx".into()),
                        vout: Some(0),
                        ..Default::default()
                    }],
                    vout: vec![TxVout {
                        value_zat: Some(990_000),
                        n: Some(0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // V7 tx with explicit valuePoolDeltas fee = 15,000 zat
                TxInBlock {
                    txid: "v7_tx".into(),
                    value_pool_deltas: Some(vec![ValuePoolDelta {
                        bundle_type: 5,
                        value_zat: -15_000,
                    }]),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        rpc.insert_block_v2(block);

        let insp = inspect_block(&rpc, None, 3_685_001, true)
            .await
            .expect("inspect_block should succeed");
        assert_eq!(insp.source, "rpc");
        let fees = insp.fees.as_ref().expect("fees should be computed");
        assert_eq!(fees.non_coinbase_txs, 2);
        assert_eq!(fees.resolved_txs, 2);
        assert_eq!(fees.total_fee_zat, 25_000);
        assert_eq!(fees.min_fee_zat, Some(10_000));
        assert_eq!(fees.max_fee_zat, Some(15_000));
        assert_eq!(fees.txs[0].fee_zat, Some(10_000));
        assert_eq!(fees.txs[1].fee_zat, Some(15_000));

        let rendered = format_block(&insp);
        assert!(rendered.contains("Transaction Fees (2/2 non-coinbase txs resolved)"));
        assert!(rendered.contains("25,000 zat"));
        assert!(rendered.contains("legacy_tx"));
        assert!(rendered.contains("v7_tx"));
    }

    #[test]
    fn numeric_formatters_handle_edge_cases() {
        assert_eq!(format_zec8(0), "0.00000000");
        assert_eq!(format_zec8(100_000_000), "1.00000000");
        assert_eq!(format_zec8(-123_456_789), "-1.23456789");
        assert_eq!(format_i64_commas(1_234_567), "1,234,567");
        assert_eq!(format_i64_commas(-1_000), "-1,000");
        assert_eq!(format_duration_secs(0), "0s");
        assert_eq!(format_duration_secs(45), "45s");
        assert_eq!(format_duration_secs(3_665), "1h 01m");
        assert_eq!(format_duration_secs(90_000), "1d 01h 00m");
        assert_eq!(format_hashrate(850.0), "850.00 Sol/s");
        assert_eq!(format_hashrate(2_500.0), "2.50 KSol/s");
        assert_eq!(format_hashrate(12_340_000.0), "12.34 MSol/s");
        assert_eq!(format_hashrate(3_400_000_000.0), "3.40 GSol/s");
        assert_eq!(Pool::Ironwood.as_str(), "ironwood");
    }

    #[test]
    fn date_validation_and_date_aware_limit_slicing() {
        assert_eq!(
            validate_cli_date("--from", "2026-12-01").unwrap(),
            NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()
        );
        assert!(validate_cli_date("--from", "2026-1-1").is_err());
        assert!(validate_cli_date("--from", "2026-99-99").is_err());
        assert!(validate_cli_date("--from", "not-a-date").is_err());

        let rows = vec![
            ("2026-12-01", "all"),
            ("2026-12-01", "single"),
            ("2026-12-02", "all"),
            ("2026-12-02", "single"),
            ("2026-12-03", "all"),
            ("2026-12-03", "single"),
        ];
        let sliced = take_tail_dates(rows.clone(), Some(2), |r| r.0);
        assert_eq!(sliced.len(), 4);
        assert_eq!(sliced[0], ("2026-12-02", "all"));
        assert_eq!(sliced[3], ("2026-12-03", "single"));

        assert!(take_tail_dates(rows, Some(0), |r| r.0).is_empty());
    }

    #[test]
    fn parses_global_price_flags_and_builds_price_config() {
        let cli = parse(&[
            "zecstats_core",
            "--price-source",
            "coingecko",
            "--price-api-key",
            "demo-key-123",
            "--price-url",
            "https://example.com/daily.json",
            "--price-spot-url",
            "https://example.com/spot.json",
            "--price-csv",
            "/tmp/zec-usd.csv",
            "tip",
        ]);
        let cfg = cli.price_config().expect("valid price config");
        assert_eq!(cfg.source, PriceSourceKind::CoinGecko);
        assert_eq!(cfg.api_key.as_deref(), Some("demo-key-123"));
        assert_eq!(
            cfg.custom_url.as_deref(),
            Some("https://example.com/daily.json")
        );
        assert_eq!(
            cfg.spot_url.as_deref(),
            Some("https://example.com/spot.json")
        );
        assert_eq!(cfg.csv_path, Some(PathBuf::from("/tmp/zec-usd.csv")));

        // Default is `none`.
        let default_cli = parse(&["zecstats_core", "tip"]);
        assert_eq!(
            default_cli.price_config().unwrap().source,
            PriceSourceKind::None
        );

        // Invalid source returns a clear parse error.
        let bad_cli = parse(&["zecstats_core", "--price-source", "bogus", "tip"]);
        assert!(bad_cli.price_config().is_err());
    }

    #[test]
    fn parses_extended_sync_flags_crawl_and_address_history() {
        let sync_cli = parse(&[
            "zecstats_core",
            "--price-source",
            "coinmetrics",
            "sync",
            "--prices",
            "--survival",
            "--depth",
            "--tx-values",
            "--largest-wallets",
            "--derived",
        ]);
        match sync_cli.command {
            Commands::Sync {
                prices,
                survival,
                depth,
                tx_values,
                largest_wallets,
                derived,
                all,
                ..
            } => {
                assert!(prices && survival && depth && tx_values && largest_wallets && derived);
                assert!(!all);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let crawl_cli = parse(&[
            "zecstats_core",
            "crawl",
            "--seed",
            "1.2.3.4:8233",
            "--seed",
            "5.6.7.8:8233",
            "--max-peers",
            "64",
            "--concurrency",
            "8",
            "--timeout-secs",
            "10",
        ]);
        match crawl_cli.command {
            Commands::Crawl {
                seeds,
                max_peers,
                concurrency,
                timeout_secs,
            } => {
                assert_eq!(seeds, vec!["1.2.3.4:8233", "5.6.7.8:8233"]);
                assert_eq!(max_peers, 64);
                assert_eq!(concurrency, 8);
                assert_eq!(timeout_secs, 10);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Crawl defaults when --seed is omitted
        let crawl_defaults = parse(&["zecstats_core", "crawl"]);
        match crawl_defaults.command {
            Commands::Crawl {
                seeds,
                max_peers,
                concurrency,
                timeout_secs,
            } => {
                assert!(seeds.is_empty());
                assert_eq!(max_peers, 32);
                assert_eq!(concurrency, 16);
                assert_eq!(timeout_secs, 6);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let ah_cli = parse(&[
            "zecstats_core",
            "address-history",
            "t1abc",
            "t3xyz",
            "--sync",
            "--to",
            "3685000",
        ]);
        match ah_cli.command {
            Commands::AddressHistory {
                addresses,
                sync,
                to,
            } => {
                assert_eq!(addresses, vec!["t1abc", "t3xyz"]);
                assert!(sync);
                assert_eq!(to, Some(3_685_000));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Requires at least one address
        assert!(Cli::try_parse_from(["zecstats_core", "address-history"]).is_err());
    }

    #[test]
    fn parses_all_new_metrics_subcommands() {
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "catalog"]).command,
            Commands::Metrics {
                kind: MetricsKind::Catalog
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "block-pace"]).command,
            Commands::Metrics {
                kind: MetricsKind::BlockPace
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "activity", "--window", "weekly"]).command,
            Commands::Metrics {
                kind: MetricsKind::Activity { ref window }
            } if window == "weekly"
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "tx-values",
                "--class",
                "deshield",
                "--from",
                "2026-11-01",
                "--to",
                "2026-11-30",
                "--limit",
                "14"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::TxValues {
                    ref class,
                    from: Some(_),
                    to: Some(_),
                    limit: Some(14)
                }
            } if class == "deshield"
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "utxo-survival", "--latest"]).command,
            Commands::Metrics {
                kind: MetricsKind::UtxoSurvival { latest: true }
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "utxo-depth",
                "--from",
                "2026-11-01",
                "--to",
                "2026-11-10",
                "--limit",
                "5"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::UtxoDepth {
                    from: Some(_),
                    to: Some(_),
                    limit: Some(5)
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "largest-wallets", "--limit", "25"]).command,
            Commands::Metrics {
                kind: MetricsKind::LargestWallets { limit: 25 }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "orchard-forensics"]).command,
            Commands::Metrics {
                kind: MetricsKind::OrchardForensics
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "amount-suggest",
                "--amount",
                "12.5",
                "--dir",
                "deshield"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::AmountSuggest { amount, ref dir }
            } if (amount - 12.5).abs() < 1e-12 && dir == "deshield"
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "privacy-suggestions"]).command,
            Commands::Metrics {
                kind: MetricsKind::PrivacySuggestions
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "shame", "--limit", "10"]).command,
            Commands::Metrics {
                kind: MetricsKind::Shame { limit: 10 }
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "news",
                "--theme",
                "flows",
                "--limit",
                "15"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::News {
                    theme: Some(ref t),
                    limit: 15
                }
            } if t == "flows"
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "prices",
                "--from",
                "2026-01-01",
                "--to",
                "2026-12-31",
                "--limit",
                "30"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::Prices {
                    from: Some(_),
                    to: Some(_),
                    limit: Some(30)
                }
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "pool-cost-basis",
                "--from",
                "2026-01-01",
                "--to",
                "2026-06-01",
                "--limit",
                "7"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::PoolCostBasis {
                    from: Some(_),
                    to: Some(_),
                    limit: Some(7)
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "realized", "--limit", "10"]).command,
            Commands::Metrics {
                kind: MetricsKind::Realized {
                    limit: Some(10),
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "valuation", "--limit", "10"]).command,
            Commands::Metrics {
                kind: MetricsKind::Valuation {
                    limit: Some(10),
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "pnl"]).command,
            Commands::Metrics {
                kind: MetricsKind::Pnl
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "pool-pnl"]).command,
            Commands::Metrics {
                kind: MetricsKind::PoolPnl
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "founders-valuation",
                "--limit",
                "20"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::FoundersValuation { limit: Some(20) }
            }
        ));
        assert!(matches!(
            parse(&["zecstats_core", "metrics", "adoption"]).command,
            Commands::Metrics {
                kind: MetricsKind::Adoption
            }
        ));
        assert!(matches!(
            parse(&[
                "zecstats_core",
                "metrics",
                "dca",
                "--start",
                "2021-01-01",
                "--amount",
                "250.0",
                "--freq",
                "weekly"
            ])
            .command,
            Commands::Metrics {
                kind: MetricsKind::Dca {
                    ref start,
                    amount,
                    ref freq
                }
            } if start == "2021-01-01" && (amount - 250.0).abs() < 1e-12 && freq == "weekly"
        ));
    }

    #[test]
    fn hybrid_commands_require_cached_prices_with_clear_error() {
        let store = Store::open_in_memory().unwrap();
        let hybrid_kinds = vec![
            MetricsKind::PoolCostBasis {
                from: None,
                to: None,
                limit: None,
            },
            MetricsKind::Realized {
                from: None,
                to: None,
                limit: None,
            },
            MetricsKind::Valuation {
                from: None,
                to: None,
                limit: None,
            },
            MetricsKind::Pnl,
            MetricsKind::PoolPnl,
            MetricsKind::FoundersValuation { limit: None },
            MetricsKind::Adoption,
            MetricsKind::Dca {
                start: "2021-01-01".to_string(),
                amount: 100.0,
                freq: "monthly".to_string(),
            },
        ];
        for kind in hybrid_kinds {
            let err = run_metrics(&store, kind, false)
                .expect_err("hybrid metric should fail when daily_prices is empty");
            let msg = format!("{err}");
            assert!(
                msg.contains("--price-source") && msg.contains("sync --prices"),
                "unexpected error message: {msg}"
            );
        }

        // Strict date validation rejects malformed --start on DCA before DB lookup
        let bad_date = run_metrics(
            &store,
            MetricsKind::Dca {
                start: "2021-1-1".to_string(),
                amount: 100.0,
                freq: "monthly".to_string(),
            },
            false,
        );
        assert!(bad_date.is_err());
    }

    #[test]
    fn format_sync_report_and_new_formatters_render_disclosure_and_tables() {
        // 1. SyncReport new counters
        let report = SyncReport {
            chain_tip: 3_685_000,
            blocks_synced: 100,
            block_cursor: Some(3_684_995),
            reorg_repaired: 0,
            days_aggregated: 2,
            prices_synced: 365,
            survival_synced_blocks: 50,
            depth_synced_blocks: 40,
            tx_values_synced_blocks: 30,
            largest_wallets_updated: 20,
            pnl_cohorts_updated: 15,
            news_events_updated: 7,
            ..SyncReport::default()
        };
        let sync_txt = format_sync_report(&report);
        assert!(sync_txt.contains("Prices Synced:"));
        assert!(sync_txt.contains("Survival Blocks:"));
        assert!(sync_txt.contains("Depth Blocks:"));
        assert!(sync_txt.contains("Tx-Value Blocks:"));
        assert!(sync_txt.contains("Largest Wallets:"));
        assert!(sync_txt.contains("P&L Cohorts:"));
        assert!(sync_txt.contains("News Events:"));

        // 2. PriceDisclosure banner
        let disc = PriceDisclosure::new("coinmetrics");
        let disc_txt = format_price_disclosure(&disc);
        assert!(disc_txt.contains("[EXTERNAL PRICE DISCLOSURE] Source: coinmetrics"));
        assert!(disc_txt.contains("consensus-verified Zcash node data"));

        // 3. Metric catalog tags ON-CHAIN vs ON-CHAIN + ZEC PRICE
        let cat_txt = format_metric_catalog(METRIC_CATALOG);
        assert!(cat_txt.contains("[ON-CHAIN]"));
        assert!(cat_txt.contains("[ON-CHAIN + ZEC PRICE]"));
        assert!(cat_txt.contains("total_supply"));
        assert!(cat_txt.contains("mvrv_z_nupl_puell_thermocap") || cat_txt.contains("zec_usd_prices"));

        // 4. Crawl summary
        let crawl_txt = format_crawl_summary(&CrawlSummary {
            probed: 10,
            reachable: 1,
            mainnet_peers: vec![p2p::PeerProbeResult {
                addr: "198.51.100.1:8233".into(),
                version: p2p::PeerVersion {
                    protocol_version: 170_160,
                    services: 1,
                    user_agent: "/Zebra:8.0.0/".into(),
                    start_height: 3_685_000,
                },
                discovered: vec![],
                latency_ms: 42,
            }],
            discovered_addrs: vec!["203.0.113.5:8233".into()],
        });
        assert!(crawl_txt.contains("198.51.100.1:8233"));
        assert!(crawl_txt.contains("/Zebra:8.0.0/"));
        assert!(crawl_txt.contains("42ms"));

        // 5. Address history
        let ah_txt = format_address_history(&[AddrWatchSummary {
            address: "t1TestAddr".into(),
            scanned_to: 3_684_980,
            matches_node: Some(true),
            current_balance_zat: 5 * ZATOSHIS_PER_ZEC,
            series: vec![crate::store::AddrBalanceSeriesPoint {
                date: "2026-12-20".into(),
                balance_zat: 5 * ZATOSHIS_PER_ZEC,
            }],
        }]);
        assert!(ah_txt.contains("t1TestAddr"));
        assert!(ah_txt.contains("PASS (matches getaddressbalance)"));
        assert!(ah_txt.contains("5.00000000"));

        // 6. Block pace
        let pace_txt = format_block_pace(&Some(BlockPace {
            blocks_24h: 3456,
            median_gap_secs: 25,
        }));
        assert!(pace_txt.contains("3,456"));
        assert!(pace_txt.contains("25s"));

        // 7. Hybrid reports always include PriceDisclosure
        let pcb = PoolCostBasisReport {
            disclosure: PriceDisclosure::new("kraken"),
            rows: vec![valuation::PoolCostBasisRow {
                date: "2026-12-20".into(),
                pool: "orchard".into(),
                avg_acquisition_price: 42.5,
                pool_balance_zec: 1_000.0,
            }],
        };
        assert!(format_pool_cost_basis(&pcb).contains("[EXTERNAL PRICE DISCLOSURE] Source: kraken"));

        let dca_prices: BTreeMap<String, f64> = [
            ("2025-01-01".to_string(), 50.0),
            ("2025-02-01".to_string(), 60.0),
            ("2025-03-01".to_string(), 75.0),
        ]
        .into_iter()
        .collect();
        let dca = valuation::build_zec_dca_report(
            &dca_prices,
            NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2025, 3, 1).unwrap(),
            100.0,
            DcaFrequency::Monthly,
            "csv",
        );
        let dca_txt = format_dca_report(&dca);
        assert!(dca_txt.contains("[EXTERNAL PRICE DISCLOSURE] Source: csv"));
        assert!(dca_txt.contains("$300.00"));

        // 8. TxValues with cached USD distribution displays disclosure & percentiles
        let txv_view = TxValuesMetricsView {
            class: "all".into(),
            daily: vec![],
            usd_distribution: Some(TxValueUsdDistribution {
                disclosure: PriceDisclosure::new("coinbase"),
                hist: vec![],
                cdf: vec![],
                pooled: Some(valuation::UsdPooledPercentiles {
                    p10: 1.0,
                    p25: 5.0,
                    p50: 25.0,
                    p75: 100.0,
                    p90: 500.0,
                    p95: 1000.0,
                    p99: 5000.0,
                    p999: 25000.0,
                }),
                total_tx: 100,
                total_usd: 123_456.0,
            }),
        };
        let txv_txt = format_tx_values(&txv_view);
        assert!(txv_txt.contains("[EXTERNAL PRICE DISCLOSURE] Source: coinbase"));
        assert!(txv_txt.contains("p50=$25.00"));

        // Even when `pooled` is None, `format_tx_values` MUST print price disclosure.
        let txv_no_pooled = TxValuesMetricsView {
            class: "all".into(),
            daily: vec![],
            usd_distribution: Some(TxValueUsdDistribution {
                disclosure: PriceDisclosure::new("coinmetrics"),
                hist: vec![],
                cdf: vec![],
                pooled: None,
                total_tx: 0,
                total_usd: 0.0,
            }),
        };
        let txv_np_txt = format_tx_values(&txv_no_pooled);
        assert!(txv_np_txt.contains("[EXTERNAL PRICE DISCLOSURE] Source: coinmetrics"));
    }

    #[test]
    fn cli_rejects_inverted_dates_excessive_dca_amount_and_empty_prices() {
        // Inverted date range
        assert!(
            validate_cli_date_range("--from", Some("2026-12-10"), "--to", Some("2026-12-01"))
                .is_err()
        );
        assert!(
            validate_cli_date_range("--from", Some("2026-12-01"), "--to", Some("2026-12-01"))
                .is_ok()
        );

        let store = Store::open_in_memory().unwrap();
        // `metrics prices` bails cleanly when no prices cached
        let prices_err = run_metrics(
            &store,
            MetricsKind::Prices {
                from: None,
                to: None,
                limit: None,
            },
            false,
        )
        .unwrap_err();
        assert!(prices_err.to_string().contains("--price-source"));

        // `metrics dca --amount` rejects > 1e12 and non-finite values
        let dca_err = run_metrics(
            &store,
            MetricsKind::Dca {
                start: "2020-01-01".into(),
                amount: 1e13,
                freq: "monthly".into(),
            },
            false,
        )
        .unwrap_err();
        assert!(dca_err.to_string().contains("<= 1e12"));

        // `metrics daily` rejects inverted --from / --to
        let daily_err = run_metrics(
            &store,
            MetricsKind::Daily {
                from: Some("2026-12-10".into()),
                to: Some("2026-12-01".into()),
                limit: None,
            },
            false,
        )
        .unwrap_err();
        assert!(daily_err.to_string().contains("invalid date range"));
    }
}
