//! Clean single-chain SQLite WAL storage layer (`Store` + `ReadPool`) for
//! `zec-metrics`.
//!
//! Architecture:
//! - One serialized writer connection (`Arc<Mutex<Connection>>`) configured
//!   with `WAL` journaling, `synchronous = NORMAL`, `busy_timeout = 10000`, and
//!   `foreign_keys = ON`.
//! - A [`ReadPool`] of [`READ_POOL_SIZE`] (`8`) independent
//!   `SQLITE_OPEN_READ_ONLY` connections for on-disk databases, rotating the
//!   starting slot on each borrow so concurrent readers do not serialize on a
//!   single mutex.
//! - For `:memory:` databases ([`Store::open_in_memory`]), the read pool
//!   transparently shares the writer connection handle so tests exercise the
//!   exact same code paths without hitting disk.
//!
//! All monetary amounts are stored as exact integer zatoshis (`i64`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, PoisonError, TryLockError};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, ToSql, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::consensus::{
    BLOSSOM_HEIGHT, FEE_THRESHOLD_ZAT, IRONWOOD_HEIGHT, NU7_HEIGHT, Pool, SAVINGS_MIN_SECS,
    nearest_rank_percentiles, zat_to_zec,
};
use crate::model::{
    AddressOutput, BlockFlow, BlockStats, DailyFeeStats, DailyNewAddresses, DailyPoolCoinAge,
    DailyShieldHopStats, DailyStats, FlowDirection, FoundersAddressRow, IronwoodDailySourceRow,
    IronwoodSourceFlow, IronwoodTxFlow, PoolBalances, PoolTransfer, ScriptKind,
    TransparentActivityRow, UtxoCohortRow,
};
use crate::prices::{DailyPrice, SpotPrice};
use crate::privacy::{
    AmountUsageRow, BlockPace, NewsEvent, ORCHARD_DISCLOSURE_DATE, OrchardDayFlowInput,
    OrchardForensicsParams, OrchardForensicsReport, PrivacySuggestionsReport, RecentPrivacyFlow,
    SUGGEST_MAX_ZEC, SUGGEST_MIN_ZEC, ShameIncident, build_orchard_forensics, compute_block_pace,
    finalize_privacy_suggestions, nearest_candidate, privacy_candidates,
};
use crate::valuation::{TX_VALUE_BUCKETS_PER_DECADE, TxValueHistInput, UtxoPnlCohortInput};

/// Number of read-only SQLite connections opened in [`ReadPool`] for on-disk
/// databases.
pub const READ_POOL_SIZE: usize = 8;

/// Chunk size used for keyset-paginated loading of `utxo_survival_map` and
/// `utxo_depth_map` so reader locks are periodically released.
const MAP_LOAD_CHUNK_SIZE: i64 = 500_000;

/// Well-known `sync_state` cursor keys.
pub const CURSOR_BLOCKS: &str = "block_cursor";
pub const CURSOR_FEES: &str = "fee_cursor";
pub const CURSOR_ADDRESSES: &str = "address_cursor";
pub const CURSOR_UTXO: &str = "utxo_cursor";
pub const CURSOR_ACTIVITY: &str = "activity_cursor";
pub const CURSOR_SURVIVAL: &str = "survival_cursor";
pub const CURSOR_DEPTH: &str = "depth_cursor";
pub const CURSOR_TX_VALUES: &str = "tx_values_cursor";

/// Well-known `sync_state` metadata keys for UTXO reconciliation snapshots,
/// spot ZEC/USD prices, and unrecognized value-pool alerts.
pub const STATE_UTXO_RECONCILE_COUNT: &str = "utxo_reconcile_count";
pub const STATE_UTXO_RECONCILE_VALUE_ZAT: &str = "utxo_reconcile_value_zat";
pub const STATE_UTXO_RECONCILE_HEIGHT: &str = "utxo_reconcile_height";
pub const STATE_UNKNOWN_POOL_ID: &str = "unknown_pool_id";
pub const STATE_SPOT_PRICE_USD: &str = "spot_price_usd";
pub const STATE_SPOT_PRICE_TS: &str = "spot_price_ts";
pub const STATE_SPOT_PRICE_SOURCE: &str = "spot_price_source";

/// Canonical order of the 14 half-open shielding histogram buckets.
const BUCKET_ORDER: [&str; 14] = [
    "<0.01",
    "0.01-0.1",
    "0.1-0.5",
    "0.5-1",
    "1-2",
    "2-5",
    "5-10",
    "10-25",
    "25-50",
    "50-100",
    "100-500",
    "500-1K",
    "1K-10K",
    "10K+",
];

/// Canonical order of transparent UTXO age cohorts.
const COHORT_ORDER: [&str; 5] = ["<30d", "30-180d", "180d-1y", "1-3y", "3y+"];

/// Canonical order of UTXO depth-from-coinbase buckets.
const DEPTH_BUCKET_ORDER: [&str; 4] = ["coinbase", "1 hop", "2-3 hops", "4+ hops"];

/// Shield-hop sweep-shape cuts: `(class_prefix, is_sweep_shaped_filter)`.
const SHIELD_HOP_CUTS: [(&str, Option<i64>); 3] = [
    ("all", None),
    ("single", Some(0)),
    ("sweep", Some(1)),
];

/// Percentile points computed for `shield_hop_daily`.
const SHIELD_HOP_PCTS: [f64; 6] = [0.10, 0.25, 0.50, 0.75, 0.90, 0.99];

/// Fixed SQL cuts computed for `tx_value_daily` and `tx_value_hist`.
const TX_VALUE_CUTS: [(&str, &str); 3] = [
    ("transparent", "t_inputs > 0 AND shields = 0 AND deshields = 0"),
    ("deshield", "deshields = 1"),
    ("all", "1 = 1"),
];

/// Percentile points computed for `tx_value_daily`.
const TX_VALUE_PCTS: [f64; 8] = [0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 0.99, 0.999];

// ---------------------------------------------------------------------------
// Supporting Types
// ---------------------------------------------------------------------------

/// All per-block records committed atomically by [`Store::write_block_batch`].
#[derive(Debug, Clone)]
pub struct BlockBatchEntry {
    pub stats: BlockStats,
    pub flows: Vec<BlockFlow>,
    pub pool_transfers: Vec<PoolTransfer>,
    pub ironwood_sources: Vec<IronwoodSourceFlow>,
    pub ironwood_txs: Vec<IronwoodTxFlow>,
    pub date: String,
}

/// Daily aggregated directed transfer volume between two value pools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyPoolTransfer {
    pub date: String,
    pub from_pool: Pool,
    pub to_pool: Pool,
    pub amount_zat: i64,
}

/// Cached resolved transaction metadata used by fee and activity indexers to
/// avoid redundant `getrawtransaction` RPC lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedTx {
    pub txid: String,
    pub blockhash: Option<String>,
    pub block_time: Option<i64>,
    pub deshields: bool,
    pub vout_values: Vec<(u32, i64)>,
}

/// One cumulative bucket in the shielding / deshielding size histogram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldingHistogramRow {
    pub pool: Pool,
    pub bucket: String,
    pub direction: FlowDirection,
    pub cumulative_tx_count: i64,
}

/// High-level storage health, cursor, and coverage summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStatus {
    pub block_count: i64,
    pub min_height: Option<i64>,
    pub max_height: Option<i64>,
    pub daily_count: i64,
    pub block_cursor: Option<i64>,
    pub fee_cursor: Option<i64>,
    pub address_cursor: Option<i64>,
    pub utxo_cursor: Option<i64>,
    pub activity_cursor: Option<i64>,
    pub survival_cursor: Option<i64>,
    pub depth_cursor: Option<i64>,
    pub tx_values_cursor: Option<i64>,
    pub daily_prices_count: i64,
    pub dirty_dates: i64,
    pub founders_covered: i64,
}

/// Compact live transparent UTXO metadata stored in `utxo_survival_map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurvivalMapEntry {
    pub creation_day: u16,
    pub creation_week: u16,
    pub value_zat: i64,
}

/// Running creation-week cohort counters stored in `utxo_survival_cohorts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SurvivalCohortCounts {
    pub original_count: i64,
    pub original_zat: i64,
    pub surviving_count: i64,
    pub surviving_zat: i64,
}

/// In-memory live UTXO survival map keyed by `(txid_hash, vout)`.
pub type SurvivalStateMap = HashMap<(u64, u32), SurvivalMapEntry>;

/// In-memory creation-week cohort table keyed by week index.
pub type SurvivalCohortMap = HashMap<u16, SurvivalCohortCounts>;

/// One `(height, time, pool, direction, amount_zat)` flow row joined with block time.
pub type TimedFlowRow = (i64, i64, Pool, FlowDirection, i64);

/// One cell of the weekly UTXO cohort survival triangle (`utxo_cohort_survival`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoSurvivalRow {
    pub snapshot_week: String,
    pub creation_week: String,
    pub original_count: i64,
    pub original_zat: i64,
    pub surviving_count: i64,
    pub surviving_zat: i64,
}

/// One `(spend_date, creation_date)` cell of the spend-cohort matrix (`spend_cohorts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendCohortRow {
    pub spend_date: String,
    pub creation_date: String,
    pub value_zat: i64,
    pub spend_count: i64,
    pub shielding_value_zat: i64,
}

/// One depth-from-coinbase cohort snapshot row (`utxo_depth_cohorts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoDepthRow {
    pub date: String,
    pub depth_bucket: String,
    pub total_zat: i64,
    pub utxo_count: i64,
}

/// One non-coinbase transparent-output transaction fact (`tx_transparent_value`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxTransparentValueRow {
    pub height: i64,
    pub tx_idx: i64,
    pub date: String,
    pub value_zat: i64,
    pub t_inputs: i64,
    pub t_outputs: i64,
    pub shields: bool,
    pub deshields: bool,
}

/// One day/cut summary row from `tx_value_daily`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxValueDailyRow {
    pub date: String,
    pub class: String,
    pub tx_count: i64,
    pub total_zat: i64,
    pub min_zat: i64,
    pub p10_zat: i64,
    pub p25_zat: i64,
    pub p50_zat: i64,
    pub p75_zat: i64,
    pub p90_zat: i64,
    pub p95_zat: i64,
    pub p99_zat: i64,
    pub p999_zat: i64,
    pub max_zat: i64,
    pub top_value_zat: i64,
    pub top_value_count: i64,
}

/// One day/cut/log-bucket histogram row from `tx_value_hist`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxValueHistRow {
    pub date: String,
    pub class: String,
    pub bucket: i64,
    pub tx_count: i64,
    pub total_zat: i64,
}

impl From<&TxValueHistRow> for TxValueHistInput {
    fn from(r: &TxValueHistRow) -> Self {
        Self {
            date: r.date.clone(),
            bucket: r.bucket,
            tx_count: r.tx_count,
            total_zat: r.total_zat,
        }
    }
}

/// One UTC day's 4-leaf MECE transparent activity rollup (`activity_daily_rollup`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityRollupRow {
    pub date: String,
    pub shielded_savings_zat: i64,
    pub shielded_savings_count: i64,
    pub shielded_fast_hop_zat: i64,
    pub shielded_fast_hop_count: i64,
    pub exchange_shaped_zat: i64,
    pub exchange_shaped_count: i64,
    pub ordinary_transparent_zat: i64,
    pub ordinary_transparent_count: i64,
}

/// Windowed total `(value_zat, count)` inside an [`ActivityBucketSummary`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityWindowTotal {
    pub value_zat: i64,
    pub count: i64,
}

/// Summary for one headline transparent-activity bucket (`exchanges`,
/// `shielded_savings`, `transient_transparent`) matching `/api/activity`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ActivityBucketSummary {
    pub last_7d: ActivityWindowTotal,
    pub prior_7d: ActivityWindowTotal,
    pub last_30d: ActivityWindowTotal,
    pub trend_pct_7d: Option<f64>,
}

/// Three headline activity buckets matching `/api/activity`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ActivityBuckets {
    pub exchanges: ActivityBucketSummary,
    pub shielded_savings: ActivityBucketSummary,
    pub transient_transparent: ActivityBucketSummary,
}

/// One bucketed (`daily|weekly|monthly`) time-series row in [`ActivityReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySeriesPoint {
    pub date: String,
    pub exchanges_zat: i64,
    pub shielded_savings_zat: i64,
    pub transient_transparent_zat: i64,
}

/// Latest transparent UTXO storage-age snapshot embedded in [`ActivityReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityStorageSummary {
    pub date: Option<String>,
    pub buckets: Vec<UtxoCohortRow>,
    pub long_term_zat: i64,
}

/// Ironwood-adjusted 7d vs prior-7d shielding direction embedded in [`ActivityReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityDirectionSummary {
    pub shield_zat_7d: i64,
    pub deshield_zat_7d: i64,
    pub net_shield_zat_7d: i64,
    pub shield_zat_prior_7d: i64,
    pub deshield_zat_prior_7d: i64,
    pub net_shield_zat_prior_7d: i64,
}

/// Backfill coverage metadata embedded in [`ActivityReport`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ActivityBackfillInfo {
    pub activity_cursor: Option<i64>,
    pub chain_height: Option<i64>,
    pub activity_backfill_pct: f64,
    pub earliest_classified_date: Option<String>,
    pub latest_classified_date: Option<String>,
}

/// Full transparent activity report matching `/api/activity`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityReport {
    pub as_of: String,
    pub window: String,
    pub backfill: ActivityBackfillInfo,
    pub buckets: ActivityBuckets,
    pub daily_series: Vec<ActivitySeriesPoint>,
    pub storage: ActivityStorageSummary,
    pub direction: ActivityDirectionSummary,
}

/// One resolved top transparent address row (`largest_wallets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargestWalletRow {
    pub address: String,
    pub script_type: String,
    pub balance_zat: i64,
    pub utxo_count: i64,
    pub updated_at: String,
}

/// Summary of the largest transparent addresses resolved from the top UTXOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargestWalletsReport {
    pub total_tracked_zat: i64,
    pub wallet_count: usize,
    pub updated_at: Option<String>,
    pub wallets: Vec<LargestWalletRow>,
}

/// One UTC day's running balance point for a watched transparent address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrBalanceSeriesPoint {
    pub date: String,
    pub balance_zat: i64,
}

/// Per-transaction outputs and spends applied to `addr_watch_outputs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrWatchTxDelta {
    pub txid: String,
    pub height: i64,
    pub time: i64,
    pub outputs: Vec<(u32, i64)>,
    pub spends: Vec<(String, u32)>,
}

/// Stored replay progress for a watched transparent address (`addr_watch_progress`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrWatchProgress {
    pub address: String,
    pub scanned_to: i64,
    pub updated_at: String,
    pub matches_node: Option<bool>,
}

/// Complete replayed balance history and verification summary for one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrWatchSummary {
    pub address: String,
    pub scanned_to: i64,
    pub matches_node: Option<bool>,
    pub current_balance_zat: i64,
    pub series: Vec<AddrBalanceSeriesPoint>,
}

// ---------------------------------------------------------------------------
// ReadPool
// ---------------------------------------------------------------------------

/// Pool of SQLite read connections with rotating starting-slot selection to
/// minimize mutex contention under concurrent read workloads.
pub struct ReadPool {
    conns: Vec<Arc<Mutex<Connection>>>,
    next: AtomicUsize,
}

impl ReadPool {
    /// Construct a pool from owned SQLite connections.
    ///
    /// # Panics
    /// Panics if `conns` is empty.
    pub fn new(conns: Vec<Connection>) -> Self {
        Self::from_handles(conns.into_iter().map(|c| Arc::new(Mutex::new(c))).collect())
    }

    /// Construct a pool from already-shared connection handles (used for
    /// `:memory:` databases where reads share the writer handle).
    ///
    /// # Panics
    /// Panics if `conns` is empty.
    pub fn from_handles(conns: Vec<Arc<Mutex<Connection>>>) -> Self {
        assert!(!conns.is_empty(), "ReadPool requires at least one connection");
        Self {
            conns,
            next: AtomicUsize::new(0),
        }
    }

    /// Number of connections managed by this pool.
    pub fn size(&self) -> usize {
        self.conns.len()
    }

    /// Borrow a connection from the pool, preferring an immediately available
    /// unpoisoned slot starting from a rotating offset and falling back to a
    /// deterministic blocking lock only when every slot is busy or poisoned.
    pub fn lock(&self) -> LockResult<MutexGuard<'_, Connection>> {
        if let Some(guard) = self.try_sweep() {
            return Ok(guard);
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        self.conns[idx].lock()
    }

    /// Borrow a connection from the pool, cleanly recovering from a poisoned
    /// mutex and clearing its poison flag so future callers do not repeatedly
    /// hit poison errors.
    ///
    /// Safe for read-only connections because a panic in a reader cannot leave
    /// a read-only handle in a partially written state; recovering avoids
    /// permanently degrading a single slot in an 8-connection pool.
    pub fn lock_recover(&self) -> MutexGuard<'_, Connection> {
        if let Some(guard) = self.try_sweep() {
            return guard;
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        let slot = &self.conns[idx];
        match slot.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                slot.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    fn try_sweep(&self) -> Option<MutexGuard<'_, Connection>> {
        let n = self.conns.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        for i in 0..n {
            match self.conns[(start + i) % n].try_lock() {
                Ok(g) => return Some(g),
                Err(TryLockError::Poisoned(_)) | Err(TryLockError::WouldBlock) => continue,
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Thread-safe handle to the single-chain SQLite metrics store.
///
/// Cloning a `Store` is cheap (`Arc` clone) and shares the serialized writer
/// mutex and the rotating [`ReadPool`].
#[derive(Clone)]
pub struct Store {
    writer: Arc<Mutex<Connection>>,
    readers: Arc<ReadPool>,
    is_memory: bool,
}

impl Store {
    /// Open or create an on-disk SQLite WAL database at `path`, run idempotent
    /// schema initialization, and open [`READ_POOL_SIZE`] read-only reader
    /// connections.
    ///
    /// If `path` is literally `":memory:"`, delegates to
    /// [`Store::open_in_memory`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path == Path::new(":memory:") {
            return Self::open_in_memory();
        }

        let writer = Connection::open(path)
            .with_context(|| format!("opening SQLite database at {}", path.display()))?;
        writer.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 10000;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_size_limit = 268435456;",
        )?;
        init_schema(&writer)?;

        let read_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut read_conns = Vec::with_capacity(READ_POOL_SIZE);
        for _ in 0..READ_POOL_SIZE {
            let conn = Connection::open_with_flags(path, read_flags)
                .with_context(|| format!("opening read-only SQLite connection at {}", path.display()))?;
            conn.execute_batch(
                "PRAGMA busy_timeout = 10000;
                 PRAGMA query_only = ON;
                 PRAGMA cache_size = -16384;",
            )?;
            read_conns.push(conn);
        }

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            readers: Arc::new(ReadPool::new(read_conns)),
            is_memory: false,
        })
    }

    /// Open an isolated in-memory SQLite database initialized with the full
    /// schema. Readers transparently share the writer connection mutex.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("opening in-memory SQLite database")?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        init_schema(&conn)?;

        let writer = Arc::new(Mutex::new(conn));
        let readers = Arc::new(ReadPool::from_handles(vec![Arc::clone(&writer)]));
        Ok(Self {
            writer,
            readers,
            is_memory: true,
        })
    }

    /// Clone this `Store` handle (shares the underlying writer and read pool).
    pub fn clone_handle(&self) -> Self {
        self.clone()
    }

    /// Returns `true` if backed by an in-memory SQLite database.
    pub fn is_memory(&self) -> bool {
        self.is_memory
    }

    /// Borrow the underlying [`ReadPool`].
    pub fn readers(&self) -> &ReadPool {
        &self.readers
    }

    fn lock_writer(&self) -> MutexGuard<'_, Connection> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // -----------------------------------------------------------------------
    // Cursors & sync_state
    // -----------------------------------------------------------------------

    /// Read a raw string value from `sync_state`.
    pub fn get_state(&self, key: &str) -> Result<Option<String>> {
        let conn = self.readers.lock_recover();
        get_state_conn(&conn, key)
    }

    /// Write a raw string value to `sync_state`.
    pub fn set_state(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.lock_writer();
        set_state_conn(&conn, key, value)
    }

    /// Read a numeric height cursor from `sync_state`.
    pub fn get_cursor(&self, key: &str) -> Result<Option<i64>> {
        let conn = self.readers.lock_recover();
        get_cursor_conn(&conn, key)
    }

    /// Write a numeric height cursor to `sync_state`.
    pub fn set_cursor(&self, key: &str, value: i64) -> Result<()> {
        self.set_state(key, &value.to_string())
    }

    /// Collect a snapshot-consistent summary of stored row counts, height span,
    /// dirty dates, founders coverage, and all indexer cursors inside a single
    /// deferred read transaction.
    pub fn status(&self) -> Result<StoreStatus> {
        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;
        let (block_count, min_height, max_height): (i64, Option<i64>, Option<i64>) = tx
            .query_row(
                "SELECT COUNT(*), MIN(height), MAX(height) FROM block_stats",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        let daily_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM daily_stats", [], |r| r.get(0))?;
        let dirty_dates: i64 =
            tx.query_row("SELECT COUNT(*) FROM dirty_dates", [], |r| r.get(0))?;
        let founders_covered: i64 =
            tx.query_row("SELECT COUNT(*) FROM founders_addresses", [], |r| r.get(0))?;
        let daily_prices_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM daily_prices", [], |r| r.get(0))?;

        let status = StoreStatus {
            block_count,
            min_height,
            max_height,
            daily_count,
            block_cursor: get_cursor_conn(&tx, CURSOR_BLOCKS)?,
            fee_cursor: get_cursor_conn(&tx, CURSOR_FEES)?,
            address_cursor: get_cursor_conn(&tx, CURSOR_ADDRESSES)?,
            utxo_cursor: get_cursor_conn(&tx, CURSOR_UTXO)?,
            activity_cursor: get_cursor_conn(&tx, CURSOR_ACTIVITY)?,
            survival_cursor: get_cursor_conn(&tx, CURSOR_SURVIVAL)?,
            depth_cursor: get_cursor_conn(&tx, CURSOR_DEPTH)?,
            tx_values_cursor: get_cursor_conn(&tx, CURSOR_TX_VALUES)?,
            daily_prices_count,
            dirty_dates,
            founders_covered,
        };
        tx.commit()?;
        Ok(status)
    }

    // -----------------------------------------------------------------------
    // Blocks
    // -----------------------------------------------------------------------

    /// Atomically write a batch of extracted blocks and their per-height child
    /// records (`block_flows`, `pool_transfers`, `ironwood_source_flows`,
    /// `ironwood_tx_flows`).
    ///
    /// Reorg safety:
    /// - For every height in `entries`, existing child rows for that height
    ///   are deleted before inserting the new rows.
    /// - If a height already existed under a different UTC date (e.g. a reorg
    ///   crossing midnight UTC), BOTH the old UTC date and `entry.date` are
    ///   marked dirty in `dirty_dates`.
    /// - If `new_cursor` is `Some(h)`, updates `"block_cursor"` inside the
    ///   same transaction.
    pub fn write_block_batch(
        &self,
        entries: &[BlockBatchEntry],
        new_cursor: Option<i64>,
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let mut first_unknown_pool: Option<&str> = None;

        {
            let mut old_time_stmt =
                tx.prepare_cached("SELECT time FROM block_stats WHERE height = ?1")?;
            let mut del_flows = tx.prepare_cached("DELETE FROM block_flows WHERE height = ?1")?;
            let mut del_transfers =
                tx.prepare_cached("DELETE FROM pool_transfers WHERE height = ?1")?;
            let mut del_iw_sources =
                tx.prepare_cached("DELETE FROM ironwood_source_flows WHERE height = ?1")?;
            let mut del_iw_txs =
                tx.prepare_cached("DELETE FROM ironwood_tx_flows WHERE height = ?1")?;
            let mut ins_dirty = tx.prepare_cached(
                "INSERT INTO dirty_dates (date, max_height) VALUES (?1, ?2)
                 ON CONFLICT(date) DO UPDATE SET
                     max_height = MAX(dirty_dates.max_height, excluded.max_height)",
            )?;

            let mut ins_block = tx.prepare_cached(
                "INSERT OR REPLACE INTO block_stats (
                    height, hash, time, size, difficulty,
                    tx_count, tx_transparent_only, tx_shielding, tx_deshielding,
                    tx_fully_shielded, tx_mixed, shielded_tx_count,
                    transparent_inputs, transparent_outputs, transparent_volume_zat, coinbase_zat,
                    joinsplit_count, sapling_spends, sapling_outputs,
                    orchard_actions, orchard_actions_shielded, ironwood_actions, total_shielded_actions,
                    sprout_inflow_zat, sprout_outflow_zat,
                    sapling_inflow_zat, sapling_outflow_zat,
                    orchard_inflow_zat, orchard_outflow_zat,
                    ironwood_inflow_zat, ironwood_outflow_zat,
                    round_deshield_count, total_deshield_count,
                    end_supply_zat, end_transparent_zat, end_sprout_zat, end_sapling_zat,
                    end_orchard_zat, end_ironwood_zat, end_lockbox_zat, end_fdldf_zat
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9,
                    ?10, ?11, ?12,
                    ?13, ?14, ?15, ?16,
                    ?17, ?18, ?19,
                    ?20, ?21, ?22, ?23,
                    ?24, ?25,
                    ?26, ?27,
                    ?28, ?29,
                    ?30, ?31,
                    ?32, ?33,
                    ?34, ?35, ?36, ?37,
                    ?38, ?39, ?40, ?41
                )",
            )?;

            let mut ins_flow = tx.prepare_cached(
                "INSERT OR REPLACE INTO block_flows
                 (height, tx_idx, flow_idx, pool, direction, amount_zat)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            let mut ins_transfer = tx.prepare_cached(
                "INSERT OR REPLACE INTO pool_transfers (height, from_pool, to_pool, amount_zat)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            let mut ins_iw_source = tx.prepare_cached(
                "INSERT OR REPLACE INTO ironwood_source_flows (height, pool, inflow_zat)
                 VALUES (?1, ?2, ?3)",
            )?;
            let mut ins_iw_tx = tx.prepare_cached(
                "INSERT OR REPLACE INTO ironwood_tx_flows (height, txid, inflow_zat)
                 VALUES (?1, ?2, ?3)",
            )?;

            for entry in entries {
                let s = &entry.stats;
                if first_unknown_pool.is_none()
                    && let Some(id) = s.unknown_pools.first()
                {
                    first_unknown_pool = Some(id.as_str());
                }

                let old_time: Option<i64> = old_time_stmt
                    .query_row(params![s.height], |r| r.get(0))
                    .optional()?;
                if let Some(ts) = old_time {
                    let old_date = utc_date_from_timestamp(ts);
                    ins_dirty.execute(params![old_date, s.height])?;
                }
                ins_dirty.execute(params![&entry.date, s.height])?;

                del_flows.execute(params![s.height])?;
                del_transfers.execute(params![s.height])?;
                del_iw_sources.execute(params![s.height])?;
                del_iw_txs.execute(params![s.height])?;

                let (
                    end_supply,
                    end_transparent,
                    end_sprout,
                    end_sapling,
                    end_orchard,
                    end_ironwood,
                    end_lockbox,
                    end_fdldf,
                ) = match &s.end_pools {
                    Some(p) => (
                        Some(p.total_supply_zat),
                        Some(p.transparent_zat),
                        Some(p.sprout_zat),
                        Some(p.sapling_zat),
                        Some(p.orchard_zat),
                        Some(p.ironwood_zat),
                        Some(p.lockbox_zat),
                        Some(p.fdldf_zat),
                    ),
                    None => (None, None, None, None, None, None, None, None),
                };

                ins_block.execute(params![
                    s.height,
                    &s.hash,
                    s.time,
                    s.size,
                    s.difficulty,
                    s.tx_count,
                    s.tx_transparent_only,
                    s.tx_shielding,
                    s.tx_deshielding,
                    s.tx_fully_shielded,
                    s.tx_mixed,
                    s.shielded_tx_count,
                    s.transparent_inputs,
                    s.transparent_outputs,
                    s.transparent_volume_zat,
                    s.coinbase_zat,
                    s.joinsplit_count,
                    s.sapling_spends,
                    s.sapling_outputs,
                    s.orchard_actions,
                    s.orchard_actions_shielded,
                    s.ironwood_actions,
                    s.total_shielded_actions,
                    s.sprout_inflow_zat,
                    s.sprout_outflow_zat,
                    s.sapling_inflow_zat,
                    s.sapling_outflow_zat,
                    s.orchard_inflow_zat,
                    s.orchard_outflow_zat,
                    s.ironwood_inflow_zat,
                    s.ironwood_outflow_zat,
                    s.round_deshield_count,
                    s.total_deshield_count,
                    end_supply,
                    end_transparent,
                    end_sprout,
                    end_sapling,
                    end_orchard,
                    end_ironwood,
                    end_lockbox,
                    end_fdldf,
                ])?;

                for f in &entry.flows {
                    ins_flow.execute(params![
                        f.height,
                        f.tx_idx,
                        f.flow_idx,
                        f.pool.as_str(),
                        f.direction.as_str(),
                        f.amount_zat,
                    ])?;
                }
                for pt in &entry.pool_transfers {
                    ins_transfer.execute(params![
                        pt.height,
                        pt.from_pool.as_str(),
                        pt.to_pool.as_str(),
                        pt.amount_zat,
                    ])?;
                }
                for src in &entry.ironwood_sources {
                    ins_iw_source.execute(params![src.height, src.pool.as_str(), src.inflow_zat])?;
                }
                for txf in &entry.ironwood_txs {
                    ins_iw_tx.execute(params![txf.height, &txf.txid, txf.inflow_zat])?;
                }
            }
        }

        if let Some(pool_id) = first_unknown_pool {
            set_state_conn(&tx, STATE_UNKNOWN_POOL_ID, pool_id)?;
        }

        if let Some(cursor) = new_cursor {
            set_state_conn(&tx, CURSOR_BLOCKS, &cursor.to_string())?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Atomically purge all blocks, per-height child rows, and secondary
    /// per-height index rows (`block_fees`, `transparent_activity`,
    /// `tx_transparent_value`) strictly above `max_height` (e.g. when a reorg
    /// shortens the canonical chain below the highest stored height), mark
    /// every affected UTC date dirty, clamp `CURSOR_BLOCKS`, `CURSOR_FEES`,
    /// `CURSOR_ACTIVITY`, and `CURSOR_TX_VALUES` to `<= max_height`, and
    /// recompute/clean affected secondary daily rollups.
    ///
    /// Returns the number of deleted `block_stats` rows.
    pub fn purge_blocks_above(&self, max_height: i64) -> Result<usize> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;

        let affected_dates: Vec<(String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT date(time, 'unixepoch') AS d, MAX(height)
                 FROM block_stats
                 WHERE height > ?1
                 GROUP BY d",
            )?;
            stmt.query_map(params![max_height], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };

        {
            let mut ins_dirty = tx.prepare_cached(
                "INSERT INTO dirty_dates (date, max_height) VALUES (?1, ?2)
                 ON CONFLICT(date) DO UPDATE SET
                     max_height = MAX(dirty_dates.max_height, excluded.max_height)",
            )?;
            for (date, h) in &affected_dates {
                ins_dirty.execute(params![date, h])?;
            }
        }

        tx.execute("DELETE FROM block_flows WHERE height > ?1", params![max_height])?;
        tx.execute(
            "DELETE FROM pool_transfers WHERE height > ?1",
            params![max_height],
        )?;
        tx.execute(
            "DELETE FROM ironwood_source_flows WHERE height > ?1",
            params![max_height],
        )?;
        tx.execute(
            "DELETE FROM ironwood_tx_flows WHERE height > ?1",
            params![max_height],
        )?;
        let deleted = tx.execute("DELETE FROM block_stats WHERE height > ?1", params![max_height])?;

        if let Some(cur) = get_cursor_conn(&tx, CURSOR_BLOCKS)?
            && cur > max_height
        {
            set_state_conn(&tx, CURSOR_BLOCKS, &max_height.max(0).to_string())?;
        }

        purge_secondary_in_tx(&tx, max_height.saturating_add(1))?;

        tx.commit()?;
        Ok(deleted)
    }

    /// Atomically purge secondary reorg-affected per-height rows (`block_fees`,
    /// `transparent_activity`, `tx_transparent_value`) at `height >= min_height`,
    /// clamp `CURSOR_FEES`, `CURSOR_ACTIVITY`, and `CURSOR_TX_VALUES` to
    /// `<= (min_height - 1).max(0)`, and recompute `daily_fee_stats`,
    /// `activity_daily_rollup`, `shield_hop_daily`, `tx_value_daily`, and
    /// `tx_value_hist` for every affected date (deleting emptied dates cleanly).
    ///
    /// Returns the total number of deleted secondary per-height rows.
    pub fn purge_secondary_from(&self, min_height: i64) -> Result<usize> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let deleted = purge_secondary_in_tx(&tx, min_height)?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Fetch stored stats for a single block height.
    pub fn get_block_stats(&self, height: i64) -> Result<Option<BlockStats>> {
        let conn = self.readers.lock_recover();
        let sql = format!("SELECT {BLOCK_STATS_COLS} FROM block_stats WHERE height = ?1");
        conn.query_row(&sql, params![height], row_to_block_stats)
            .optional()
            .map_err(Into::into)
    }

    /// Fetch stored block stats for an inclusive height range `from_height..=to_height`,
    /// ordered by `height ASC`.
    pub fn get_block_range(&self, from_height: i64, to_height: i64) -> Result<Vec<BlockStats>> {
        let conn = self.readers.lock_recover();
        let sql = format!(
            "SELECT {BLOCK_STATS_COLS} FROM block_stats
             WHERE height >= ?1 AND height <= ?2
             ORDER BY height ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![from_height, to_height], row_to_block_stats)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Fetch all blocks whose timestamp falls within the UTC calendar day
    /// `date` (`YYYY-MM-DD`), ordered by `height ASC`.
    pub fn get_blocks_for_date(&self, date: &str) -> Result<Vec<BlockStats>> {
        let (start_ts, end_ts) = date_bounds_utc(date)?;
        let conn = self.readers.lock_recover();
        let sql = format!(
            "SELECT {BLOCK_STATS_COLS} FROM block_stats
             WHERE time >= ?1 AND time < ?2
             ORDER BY height ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![start_ts, end_ts], row_to_block_stats)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Fetch the highest indexed block.
    pub fn latest_block(&self) -> Result<Option<BlockStats>> {
        let conn = self.readers.lock_recover();
        let sql = format!("SELECT {BLOCK_STATS_COLS} FROM block_stats ORDER BY height DESC LIMIT 1");
        conn.query_row(&sql, [], row_to_block_stats)
            .optional()
            .map_err(Into::into)
    }

    /// Fetch the latest block whose timestamp is at or before `ts` (Unix
    /// seconds).
    pub fn block_at_or_before_time(&self, ts: i64) -> Result<Option<BlockStats>> {
        let conn = self.readers.lock_recover();
        let sql = format!(
            "SELECT {BLOCK_STATS_COLS} FROM block_stats
             WHERE time <= ?1
             ORDER BY time DESC, height DESC
             LIMIT 1"
        );
        conn.query_row(&sql, params![ts], row_to_block_stats)
            .optional()
            .map_err(Into::into)
    }

    /// Return `(min_height, max_height)` stored in `block_stats`, or `None` if
    /// no blocks have been indexed.
    pub fn min_max_block_height(&self) -> Result<Option<(i64, i64)>> {
        let conn = self.readers.lock_recover();
        let (min_h, max_h): (Option<i64>, Option<i64>) =
            conn.query_row("SELECT MIN(height), MAX(height) FROM block_stats", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        Ok(match (min_h, max_h) {
            (Some(lo), Some(hi)) => Some((lo, hi)),
            _ => None,
        })
    }

    // -----------------------------------------------------------------------
    // Dirty Dates & Daily Stats
    // -----------------------------------------------------------------------

    /// Return all dates currently marked dirty along with their monotonic
    /// `max_height` token, ordered by `date ASC`.
    pub fn get_dirty_dates_with_tokens(&self) -> Result<Vec<(String, i64)>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare("SELECT date, max_height FROM dirty_dates ORDER BY date ASC")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Return all dates currently marked dirty, ordered ascending.
    pub fn get_dirty_dates(&self) -> Result<Vec<String>> {
        Ok(self
            .get_dirty_dates_with_tokens()?
            .into_iter()
            .map(|(d, _)| d)
            .collect())
    }

    /// Mark a UTC date (`YYYY-MM-DD`) as needing daily aggregation.
    pub fn mark_date_dirty(&self, date: &str) -> Result<()> {
        let conn = self.lock_writer();
        conn.execute(
            "INSERT INTO dirty_dates (date, max_height) VALUES (?1, 0)
             ON CONFLICT(date) DO NOTHING",
            params![date],
        )?;
        Ok(())
    }

    /// Remove a UTC date from `dirty_dates` only if its stored `max_height` is
    /// `<= max_height`, preventing a concurrent write of a newer block from
    /// losing its dirty flag.
    pub fn clear_dirty_date_if_le(&self, date: &str, max_height: i64) -> Result<()> {
        let conn = self.lock_writer();
        conn.execute(
            "DELETE FROM dirty_dates WHERE date = ?1 AND max_height <= ?2",
            params![date, max_height],
        )?;
        Ok(())
    }

    /// Remove a UTC date from `dirty_dates` after recomputing its rollup.
    pub fn clear_dirty_date(&self, date: &str) -> Result<()> {
        let conn = self.lock_writer();
        conn.execute("DELETE FROM dirty_dates WHERE date = ?1", params![date])?;
        Ok(())
    }

    /// Delete stale `daily_stats` and `pool_coin_age` rows for `date` (e.g.
    /// after a midnight reorg or tip purge leaves zero blocks on that date).
    pub fn delete_daily_stats_for_date(&self, date: &str) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM daily_stats WHERE date = ?1", params![date])?;
        tx.execute("DELETE FROM pool_coin_age WHERE date = ?1", params![date])?;
        tx.commit()?;
        Ok(())
    }

    /// Insert or update a single day's rolled-up metrics in `daily_stats`,
    /// preserving existing non-zero `end_*_zat` columns whenever the new row
    /// carries `0` for that pool (and preserving non-null `end_nsm_zat` when
    /// the new row carries `NULL`).
    pub fn upsert_daily_stats(&self, stats: &DailyStats) -> Result<()> {
        let conn = self.lock_writer();
        let p = &stats.end_pools;
        conn.execute(
            "INSERT INTO daily_stats (
                date, block_start, block_end, block_count, total_block_bytes, avg_difficulty,
                tx_count, tx_transparent_only, tx_shielding, tx_deshielding,
                tx_fully_shielded, tx_mixed, shielded_tx_count,
                transparent_inputs, transparent_outputs, transparent_volume_zat, coinbase_zat,
                joinsplit_count, sapling_spends, sapling_outputs,
                orchard_actions, orchard_actions_shielded, ironwood_actions, total_shielded_actions,
                sprout_inflow_zat, sprout_outflow_zat,
                sapling_inflow_zat, sapling_outflow_zat,
                orchard_inflow_zat, orchard_outflow_zat,
                ironwood_inflow_zat, ironwood_outflow_zat, ironwood_inflow_shielded_zat,
                round_deshield_count, total_deshield_count,
                end_supply_zat, end_transparent_zat, end_sprout_zat, end_sapling_zat,
                end_orchard_zat, end_ironwood_zat, end_lockbox_zat, end_fdldf_zat,
                end_nsm_zat
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13,
                ?14, ?15, ?16, ?17,
                ?18, ?19, ?20,
                ?21, ?22, ?23, ?24,
                ?25, ?26,
                ?27, ?28,
                ?29, ?30,
                ?31, ?32, ?33,
                ?34, ?35,
                ?36, ?37, ?38, ?39,
                ?40, ?41, ?42, ?43,
                ?44
            ) ON CONFLICT(date) DO UPDATE SET
                block_start = excluded.block_start,
                block_end = excluded.block_end,
                block_count = excluded.block_count,
                total_block_bytes = excluded.total_block_bytes,
                avg_difficulty = excluded.avg_difficulty,
                tx_count = excluded.tx_count,
                tx_transparent_only = excluded.tx_transparent_only,
                tx_shielding = excluded.tx_shielding,
                tx_deshielding = excluded.tx_deshielding,
                tx_fully_shielded = excluded.tx_fully_shielded,
                tx_mixed = excluded.tx_mixed,
                shielded_tx_count = excluded.shielded_tx_count,
                transparent_inputs = excluded.transparent_inputs,
                transparent_outputs = excluded.transparent_outputs,
                transparent_volume_zat = excluded.transparent_volume_zat,
                coinbase_zat = excluded.coinbase_zat,
                joinsplit_count = excluded.joinsplit_count,
                sapling_spends = excluded.sapling_spends,
                sapling_outputs = excluded.sapling_outputs,
                orchard_actions = excluded.orchard_actions,
                orchard_actions_shielded = excluded.orchard_actions_shielded,
                ironwood_actions = excluded.ironwood_actions,
                total_shielded_actions = excluded.total_shielded_actions,
                sprout_inflow_zat = excluded.sprout_inflow_zat,
                sprout_outflow_zat = excluded.sprout_outflow_zat,
                sapling_inflow_zat = excluded.sapling_inflow_zat,
                sapling_outflow_zat = excluded.sapling_outflow_zat,
                orchard_inflow_zat = excluded.orchard_inflow_zat,
                orchard_outflow_zat = excluded.orchard_outflow_zat,
                ironwood_inflow_zat = excluded.ironwood_inflow_zat,
                ironwood_outflow_zat = excluded.ironwood_outflow_zat,
                ironwood_inflow_shielded_zat = excluded.ironwood_inflow_shielded_zat,
                round_deshield_count = excluded.round_deshield_count,
                total_deshield_count = excluded.total_deshield_count,
                end_supply_zat = CASE WHEN excluded.end_supply_zat != 0 THEN excluded.end_supply_zat ELSE daily_stats.end_supply_zat END,
                end_transparent_zat = CASE WHEN excluded.end_transparent_zat != 0 THEN excluded.end_transparent_zat ELSE daily_stats.end_transparent_zat END,
                end_sprout_zat = CASE WHEN excluded.end_sprout_zat != 0 THEN excluded.end_sprout_zat ELSE daily_stats.end_sprout_zat END,
                end_sapling_zat = CASE WHEN excluded.end_sapling_zat != 0 THEN excluded.end_sapling_zat ELSE daily_stats.end_sapling_zat END,
                end_orchard_zat = CASE WHEN excluded.end_orchard_zat != 0 THEN excluded.end_orchard_zat ELSE daily_stats.end_orchard_zat END,
                end_ironwood_zat = CASE WHEN excluded.end_ironwood_zat != 0 THEN excluded.end_ironwood_zat ELSE daily_stats.end_ironwood_zat END,
                end_lockbox_zat = CASE WHEN excluded.end_lockbox_zat != 0 THEN excluded.end_lockbox_zat ELSE daily_stats.end_lockbox_zat END,
                end_fdldf_zat = CASE WHEN excluded.end_fdldf_zat != 0 THEN excluded.end_fdldf_zat ELSE daily_stats.end_fdldf_zat END,
                end_nsm_zat = COALESCE(excluded.end_nsm_zat, daily_stats.end_nsm_zat)",
            params![
                &stats.date,
                stats.block_start,
                stats.block_end,
                stats.block_count,
                stats.total_block_bytes,
                stats.avg_difficulty,
                stats.tx_count,
                stats.tx_transparent_only,
                stats.tx_shielding,
                stats.tx_deshielding,
                stats.tx_fully_shielded,
                stats.tx_mixed,
                stats.shielded_tx_count,
                stats.transparent_inputs,
                stats.transparent_outputs,
                stats.transparent_volume_zat,
                stats.coinbase_zat,
                stats.joinsplit_count,
                stats.sapling_spends,
                stats.sapling_outputs,
                stats.orchard_actions,
                stats.orchard_actions_shielded,
                stats.ironwood_actions,
                stats.total_shielded_actions,
                stats.sprout_inflow_zat,
                stats.sprout_outflow_zat,
                stats.sapling_inflow_zat,
                stats.sapling_outflow_zat,
                stats.orchard_inflow_zat,
                stats.orchard_outflow_zat,
                stats.ironwood_inflow_zat,
                stats.ironwood_outflow_zat,
                stats.ironwood_inflow_shielded_zat,
                stats.round_deshield_count,
                stats.total_deshield_count,
                p.total_supply_zat,
                p.transparent_zat,
                p.sprout_zat,
                p.sapling_zat,
                p.orchard_zat,
                p.ironwood_zat,
                p.lockbox_zat,
                p.fdldf_zat,
                stats.end_nsm_zat,
            ],
        )?;
        Ok(())
    }

    /// Query daily rollups across an optional inclusive `[from, to]` date range,
    /// ordered by `date ASC`.
    pub fn get_daily_stats(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DailyStats>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!("SELECT {DAILY_STATS_COLS} FROM daily_stats{where_sql} ORDER BY date ASC");
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), row_to_daily_stats)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Fetch the daily rollup for a single UTC date.
    pub fn get_daily_stat(&self, date: &str) -> Result<Option<DailyStats>> {
        let conn = self.readers.lock_recover();
        let sql = format!("SELECT {DAILY_STATS_COLS} FROM daily_stats WHERE date = ?1");
        conn.query_row(&sql, params![date], row_to_daily_stats)
            .optional()
            .map_err(Into::into)
    }

    // -----------------------------------------------------------------------
    // Pool Transfers & Ironwood
    // -----------------------------------------------------------------------

    /// Fetch all directed pool transfers recorded for a single block height.
    pub fn get_pool_transfers_for_block(&self, height: i64) -> Result<Vec<PoolTransfer>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT height, from_pool, to_pool, amount_zat
             FROM pool_transfers
             WHERE height = ?1
             ORDER BY from_pool ASC, to_pool ASC",
        )?;
        let mut rows = stmt.query(params![height])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let from_str: String = r.get(1)?;
            let to_str: String = r.get(2)?;
            out.push(PoolTransfer {
                height: r.get(0)?,
                from_pool: parse_pool(&from_str)?,
                to_pool: parse_pool(&to_str)?,
                amount_zat: r.get(3)?,
            });
        }
        Ok(out)
    }

    /// Aggregate directed pool transfers per UTC day across an optional
    /// inclusive `[from_date, to_date]` range.
    pub fn get_daily_pool_transfers(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPoolTransfer>> {
        let conn = self.readers.lock_recover();
        let mut clauses = Vec::new();
        let mut bind_vals: Vec<i64> = Vec::new();

        if let Some(fd) = from_date {
            let (start_ts, _) = date_bounds_utc(fd)?;
            bind_vals.push(start_ts);
            clauses.push(format!("bs.time >= ?{}", bind_vals.len()));
        }
        if let Some(td) = to_date {
            let (_, end_ts) = date_bounds_utc(td)?;
            bind_vals.push(end_ts);
            clauses.push(format!("bs.time < ?{}", bind_vals.len()));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };

        let sql = format!(
            "SELECT date(bs.time, 'unixepoch') AS d, pt.from_pool, pt.to_pool, SUM(pt.amount_zat)
             FROM pool_transfers pt
             JOIN block_stats bs ON bs.height = pt.height
             {where_sql}
             GROUP BY d, pt.from_pool, pt.to_pool
             ORDER BY d ASC, pt.from_pool ASC, pt.to_pool ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|v| v as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_refs.as_slice())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let from_str: String = r.get(1)?;
            let to_str: String = r.get(2)?;
            out.push(DailyPoolTransfer {
                date: r.get(0)?,
                from_pool: parse_pool(&from_str)?,
                to_pool: parse_pool(&to_str)?,
                amount_zat: r.get(3)?,
            });
        }
        Ok(out)
    }

    /// Cumulative Ironwood inflow totals grouped by source pool.
    pub fn get_ironwood_source_totals(&self) -> Result<BTreeMap<Pool, i64>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT pool, COALESCE(SUM(inflow_zat), 0)
             FROM ironwood_source_flows
             GROUP BY pool",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = BTreeMap::new();
        while let Some(r) = rows.next()? {
            let pool_str: String = r.get(0)?;
            let total: i64 = r.get(1)?;
            out.insert(parse_pool(&pool_str)?, total);
        }
        Ok(out)
    }

    /// Cumulative Ironwood inflow totals grouped by source pool up to and
    /// including `max_height`.
    pub fn get_ironwood_source_totals_up_to(&self, max_height: i64) -> Result<BTreeMap<Pool, i64>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT pool, COALESCE(SUM(inflow_zat), 0)
             FROM ironwood_source_flows
             WHERE height <= ?1
             GROUP BY pool",
        )?;
        let mut rows = stmt.query(params![max_height])?;
        let mut out = BTreeMap::new();
        while let Some(r) = rows.next()? {
            let pool_str: String = r.get(0)?;
            let total: i64 = r.get(1)?;
            out.insert(parse_pool(&pool_str)?, total);
        }
        Ok(out)
    }

    /// Daily Ironwood inflows broken down by Orchard, all shielded pools, and
    /// total across all pools, ordered by `date ASC`.
    pub fn get_ironwood_daily(&self) -> Result<Vec<IronwoodDailySourceRow>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT date(bs.time, 'unixepoch') AS d,
                    COALESCE(SUM(CASE WHEN isf.pool = 'orchard' THEN isf.inflow_zat ELSE 0 END), 0) AS orchard_zat,
                    COALESCE(SUM(CASE
                        WHEN isf.pool IN ('sprout', 'sapling', 'orchard', 'ironwood')
                        THEN isf.inflow_zat ELSE 0 END), 0) AS shielded_zat,
                    COALESCE(SUM(isf.inflow_zat), 0) AS total_zat
             FROM ironwood_source_flows isf
             JOIN block_stats bs ON bs.height = isf.height
             GROUP BY d
             ORDER BY d ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(IronwoodDailySourceRow {
                    date: r.get(0)?,
                    orchard_zat: r.get(1)?,
                    shielded_zat: r.get(2)?,
                    total_zat: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// All recorded per-transaction Ironwood inflow amounts (in zatoshis),
    /// sorted ascending for percentile / distribution analysis.
    pub fn get_ironwood_tx_amounts(&self) -> Result<Vec<i64>> {
        let conn = self.readers.lock_recover();
        let mut stmt =
            conn.prepare("SELECT inflow_zat FROM ironwood_tx_flows ORDER BY inflow_zat ASC")?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(rows)
    }

    /// Recorded per-transaction Ironwood inflow amounts up to and including
    /// `max_height`, sorted ascending.
    pub fn get_ironwood_tx_amounts_up_to(&self, max_height: i64) -> Result<Vec<i64>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT inflow_zat FROM ironwood_tx_flows WHERE height <= ?1 ORDER BY inflow_zat ASC",
        )?;
        let rows = stmt
            .query_map(params![max_height], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(rows)
    }

    /// Load and assemble the combined [`crate::metrics::IronwoodReport`] using
    /// consistent `scanned_height` (`max(block_stats.height)`), `IRONWOOD_HEIGHT`
    /// Orchard baseline (falling back to `IRONWOOD_HEIGHT - 1` only when
    /// `IRONWOOD_HEIGHT` has `end_pools: None`), daily source breakdown, and
    /// per-transaction size distribution.
    pub fn load_ironwood_report(&self) -> Result<crate::metrics::IronwoodReport> {
        let scanned_height = self.min_max_block_height()?.map(|(_, max)| max).unwrap_or(0);
        let sources = self.get_ironwood_source_totals()?;
        let orchard_base_zat = match self.get_block_stats(IRONWOOD_HEIGHT)?.and_then(|b| b.end_pools)
        {
            Some(p) => Some(p.orchard_zat),
            None => self
                .get_block_stats(IRONWOOD_HEIGHT - 1)?
                .and_then(|b| b.end_pools)
                .map(|p| p.orchard_zat),
        };
        let daily = self.get_ironwood_daily()?;
        let tx_amounts = self.get_ironwood_tx_amounts()?;
        Ok(crate::metrics::build_ironwood_report(
            scanned_height,
            sources,
            orchard_base_zat,
            daily,
            &tx_amounts,
        ))
    }

    /// Total and shielded-source Ironwood inflow for a single UTC date,
    /// returning `(total_zat, shielded_source_zat)`.
    pub fn get_ironwood_inflow_for_date(&self, date: &str) -> Result<(i64, i64)> {
        let (start_ts, end_ts) = date_bounds_utc(date)?;
        let conn = self.readers.lock_recover();
        let row = conn.query_row(
            "SELECT COALESCE(SUM(isf.inflow_zat), 0),
                    COALESCE(SUM(CASE
                        WHEN isf.pool IN ('sprout', 'sapling', 'orchard', 'ironwood')
                        THEN isf.inflow_zat ELSE 0 END), 0)
             FROM ironwood_source_flows isf
             JOIN block_stats bs ON bs.height = isf.height
             WHERE bs.time >= ?1 AND bs.time < ?2",
            params![start_ts, end_ts],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(row)
    }

    /// Per-date Ironwood outflow split by destination pool:
    /// `(shielded_dest_zat, transparent_dest_zat)`, reconstructed from
    /// `pool_transfers WHERE from_pool = 'ironwood'`.
    pub fn get_ironwood_outflow_split(&self) -> Result<HashMap<String, (i64, i64)>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT date(bs.time, 'unixepoch') AS d,
                    COALESCE(SUM(CASE WHEN pt.to_pool = 'transparent' THEN 0 ELSE pt.amount_zat END), 0),
                    COALESCE(SUM(CASE WHEN pt.to_pool = 'transparent' THEN pt.amount_zat ELSE 0 END), 0)
             FROM pool_transfers pt
             JOIN block_stats bs ON bs.height = pt.height
             WHERE pt.from_pool = 'ironwood'
             GROUP BY d",
        )?;
        let mut out = HashMap::new();
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let date: String = r.get(0)?;
            let sh: i64 = r.get(1)?;
            let tr: i64 = r.get(2)?;
            out.insert(date, (sh, tr));
        }
        Ok(out)
    }

    /// Build [`crate::valuation::CostBasisInput`] rows from `daily`, enriched
    /// with per-date Ironwood outflow destination splits from `pool_transfers`.
    pub fn load_cost_basis_inputs(
        &self,
        daily: &[DailyStats],
    ) -> Result<Vec<crate::valuation::CostBasisInput>> {
        let iw_out_split = self.get_ironwood_outflow_split()?;
        Ok(crate::valuation::cost_basis_inputs_with_ironwood_outflows(
            daily,
            &iw_out_split,
        ))
    }

    // -----------------------------------------------------------------------
    // Fees & Caches
    // -----------------------------------------------------------------------

    /// Atomically persist a batch of per-transaction fees
    /// `(height, tx_idx, date, fee_zat)` and optionally advance `"fee_cursor"`.
    ///
    /// When `height_range` is `Some((lo, hi))`, collects all distinct prior
    /// dates present in `block_fees` across `lo..=hi`, deletes stale rows in
    /// that inclusive range before inserting `fees`, and returns those prior
    /// dates so callers recompute their `daily_fee_stats` as well.
    pub fn write_fee_batch(
        &self,
        fees: &[(i64, i64, String, i64)],
        height_range: Option<(i64, i64)>,
        new_cursor: Option<i64>,
    ) -> Result<Vec<String>> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let mut prior_dates = Vec::new();
        {
            if let Some((lo, hi)) = height_range {
                let mut sel_prior = tx.prepare_cached(
                    "SELECT DISTINCT date FROM block_fees
                     WHERE height BETWEEN ?1 AND ?2
                     ORDER BY date ASC",
                )?;
                prior_dates = sel_prior
                    .query_map(params![lo, hi], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                tx.execute(
                    "DELETE FROM block_fees WHERE height BETWEEN ?1 AND ?2",
                    params![lo, hi],
                )?;
            }

            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO block_fees (height, tx_idx, date, fee_zat)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (height, tx_idx, date, fee_zat) in fees {
                stmt.execute(params![height, tx_idx, date, fee_zat])?;
            }
        }
        if let Some(cursor) = new_cursor {
            set_state_conn(&tx, CURSOR_FEES, &cursor.to_string())?;
        }
        tx.commit()?;
        Ok(prior_dates)
    }

    /// Return the lowest block height stored in `block_fees`, or `None` if empty.
    pub fn min_fee_height(&self) -> Result<Option<i64>> {
        let conn = self.readers.lock_recover();
        let min_h: Option<i64> =
            conn.query_row("SELECT MIN(height) FROM block_fees", [], |r| r.get(0))?;
        Ok(min_h)
    }

    /// Recompute `daily_fee_stats` from `block_fees` for each specified UTC
    /// date using exact nearest-rank percentiles. Dates with no fee rows are
    /// removed from `daily_fee_stats`.
    pub fn recompute_daily_fee_stats(&self, dates: &[String]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        recompute_daily_fee_stats_in_tx(&tx, dates)?;
        tx.commit()?;
        Ok(())
    }

    /// Query `daily_fee_stats` across an optional inclusive `[from, to]` date
    /// range, ordered by `date ASC`.
    pub fn get_daily_fee_stats(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DailyFeeStats>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date, tx_count, total_fee_zat, mean_fee_zat,
                    min_fee_zat, p10_fee_zat, p25_fee_zat, median_fee_zat,
                    p75_fee_zat, p90_fee_zat, p99_fee_zat, max_fee_zat
             FROM daily_fee_stats{where_sql}
             ORDER BY date ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(DailyFeeStats {
                    date: r.get(0)?,
                    tx_count: r.get(1)?,
                    total_fee_zat: r.get(2)?,
                    mean_fee_zat: r.get::<_, i64>(3)? as f64,
                    min_fee_zat: r.get(4)?,
                    p10_fee_zat: r.get(5)?,
                    p25_fee_zat: r.get(6)?,
                    median_fee_zat: r.get(7)?,
                    p75_fee_zat: r.get(8)?,
                    p90_fee_zat: r.get(9)?,
                    p99_fee_zat: r.get(10)?,
                    max_fee_zat: r.get(11)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Look up a cached resolved transaction by `txid`.
    pub fn get_cached_tx(&self, txid: &str) -> Result<Option<CachedTx>> {
        struct RawCachedTx {
            txid: String,
            blockhash: Option<String>,
            block_time: Option<i64>,
            deshields: i64,
            vout_values_json: String,
        }

        let conn = self.readers.lock_recover();
        let row = conn
            .query_row(
                "SELECT txid, blockhash, block_time, deshields, vout_values_json
                 FROM resolved_tx_cache WHERE txid = ?1",
                params![txid],
                |r| {
                    Ok(RawCachedTx {
                        txid: r.get(0)?,
                        blockhash: r.get(1)?,
                        block_time: r.get(2)?,
                        deshields: r.get(3)?,
                        vout_values_json: r.get(4)?,
                    })
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(raw) => {
                let vout_values: Vec<(u32, i64)> = serde_json::from_str(&raw.vout_values_json)
                    .with_context(|| {
                        format!("deserializing vout_values_json for tx {}", raw.txid)
                    })?;
                Ok(Some(CachedTx {
                    txid: raw.txid,
                    blockhash: raw.blockhash,
                    block_time: raw.block_time,
                    deshields: raw.deshields != 0,
                    vout_values,
                }))
            }
        }
    }

    /// Batch-lookup cached resolved transactions by `txid` in chunks of 500
    /// (staying well within SQLite's bind-parameter limit).
    pub fn get_cached_txs(&self, txids: &[String]) -> Result<HashMap<String, CachedTx>> {
        let mut out = HashMap::new();
        if txids.is_empty() {
            return Ok(out);
        }

        struct RawCachedTx {
            txid: String,
            blockhash: Option<String>,
            block_time: Option<i64>,
            deshields: i64,
            vout_values_json: String,
        }

        let conn = self.readers.lock_recover();
        for chunk in txids.chunks(500) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT txid, blockhash, block_time, deshields, vout_values_json
                 FROM resolved_tx_cache
                 WHERE txid IN ({placeholders})"
            );
            let params_refs: Vec<&dyn ToSql> = chunk.iter().map(|s| s as &dyn ToSql).collect();
            let mut stmt = conn.prepare(&sql)?;
            let raw_rows = stmt
                .query_map(params_refs.as_slice(), |r| {
                    Ok(RawCachedTx {
                        txid: r.get(0)?,
                        blockhash: r.get(1)?,
                        block_time: r.get(2)?,
                        deshields: r.get(3)?,
                        vout_values_json: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            for raw in raw_rows {
                let vout_values: Vec<(u32, i64)> = serde_json::from_str(&raw.vout_values_json)
                    .with_context(|| {
                        format!("deserializing vout_values_json for tx {}", raw.txid)
                    })?;
                let txid = raw.txid.clone();
                out.insert(
                    txid,
                    CachedTx {
                        txid: raw.txid,
                        blockhash: raw.blockhash,
                        block_time: raw.block_time,
                        deshields: raw.deshields != 0,
                        vout_values,
                    },
                );
            }
        }
        Ok(out)
    }

    /// Batch-insert or replace resolved transaction cache entries.
    pub fn put_cached_txs(&self, txs: &[CachedTx]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO resolved_tx_cache
                 (txid, blockhash, block_time, deshields, vout_values_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for item in txs {
                let json = serde_json::to_string(&item.vout_values)?;
                stmt.execute(params![
                    &item.txid,
                    &item.blockhash,
                    item.block_time,
                    i64::from(item.deshields),
                    json,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Look up a cached block header `(height, time)` by `blockhash`.
    pub fn get_cached_header(&self, blockhash: &str) -> Result<Option<(i64, i64)>> {
        let conn = self.readers.lock_recover();
        conn.query_row(
            "SELECT height, time FROM resolved_header_cache WHERE blockhash = ?1",
            params![blockhash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Batch-lookup cached block headers `(height, time)` by `blockhash` in
    /// chunks of 500.
    pub fn get_cached_headers(&self, hashes: &[String]) -> Result<HashMap<String, (i64, i64)>> {
        let mut out = HashMap::new();
        if hashes.is_empty() {
            return Ok(out);
        }

        let conn = self.readers.lock_recover();
        for chunk in hashes.chunks(500) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT blockhash, height, time
                 FROM resolved_header_cache
                 WHERE blockhash IN ({placeholders})"
            );
            let params_refs: Vec<&dyn ToSql> = chunk.iter().map(|s| s as &dyn ToSql).collect();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params_refs.as_slice(), |r| {
                    Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (hash, ht) in rows {
                out.insert(hash, ht);
            }
        }
        Ok(out)
    }

    /// Batch-insert or replace cached block headers `(blockhash, height, time)`.
    pub fn put_cached_headers(&self, headers: &[(String, i64, i64)]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO resolved_header_cache (blockhash, height, time)
                 VALUES (?1, ?2, ?3)",
            )?;
            for (hash, height, time) in headers {
                stmt.execute(params![hash, height, time])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Transparent Addresses
    // -----------------------------------------------------------------------

    /// Atomically deduplicate first-seen transparent addresses across
    /// `t_addr_first_seen`, additively update `t_addr_daily`, and advance
    /// `"address_cursor"`.
    pub fn apply_address_batch(
        &self,
        entries: &[(i64, String, Vec<AddressOutput>)],
        new_cursor: i64,
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;

        let mut daily_deltas: BTreeMap<&str, (i64, i64, i64, i64)> = BTreeMap::new();
        {
            let mut ins_seen = tx.prepare_cached(
                "INSERT OR IGNORE INTO t_addr_first_seen (addr_hash, first_height)
                 VALUES (?1, ?2)",
            )?;

            for (height, date, outputs) in entries {
                for out in outputs {
                    let inserted = ins_seen.execute(params![out.addr_hash, height])?;
                    if inserted == 1 {
                        let d = daily_deltas.entry(date.as_str()).or_insert((0, 0, 0, 0));
                        d.0 += 1;
                        match out.script_type {
                            ScriptKind::P2pkh => d.1 += 1,
                            ScriptKind::P2sh => d.2 += 1,
                            ScriptKind::Other => {}
                        }
                        if out.is_coinbase {
                            d.3 += 1;
                        }
                    }
                }
            }

            let mut upsert_daily = tx.prepare_cached(
                "INSERT INTO t_addr_daily (date, new_total, new_p2pkh, new_p2sh, new_coinbase)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(date) DO UPDATE SET
                     new_total = new_total + excluded.new_total,
                     new_p2pkh = new_p2pkh + excluded.new_p2pkh,
                     new_p2sh = new_p2sh + excluded.new_p2sh,
                     new_coinbase = new_coinbase + excluded.new_coinbase",
            )?;

            for (date, (tot, p2pkh, p2sh, cb)) in daily_deltas {
                upsert_daily.execute(params![date, tot, p2pkh, p2sh, cb])?;
            }
        }

        set_state_conn(&tx, CURSOR_ADDRESSES, &new_cursor.to_string())?;
        tx.commit()?;
        Ok(())
    }

    /// Query daily newly-seen transparent address counts across an optional
    /// inclusive `[from, to]` date range, ordered by `date ASC`.
    pub fn get_daily_new_addresses(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DailyNewAddresses>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date, new_total, new_p2pkh, new_p2sh, new_coinbase
             FROM t_addr_daily{where_sql}
             ORDER BY date ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(DailyNewAddresses {
                    date: r.get(0)?,
                    new_total: r.get(1)?,
                    new_p2pkh: r.get(2)?,
                    new_p2sh: r.get(3)?,
                    new_coinbase: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // UTXO Set & Cohorts
    // -----------------------------------------------------------------------

    /// Atomically apply a batch of transparent UTXO creations and spends and
    /// advance `"utxo_cursor"`.
    ///
    /// Creations are applied before spends so outputs created and spent within
    /// the same batch do not leave phantom UTXOs behind.
    pub fn apply_utxo_batch(
        &self,
        spends: &[(String, u32)],
        creates: &[(String, u32, i64, i64)],
        new_cursor: i64,
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO utxo_set (txid, vout_idx, value_zat, height)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (txid, vout_idx, value_zat, height) in creates {
                ins.execute(params![txid, *vout_idx as i64, value_zat, height])?;
            }

            let mut del = tx.prepare_cached(
                "DELETE FROM utxo_set WHERE txid = ?1 AND vout_idx = ?2",
            )?;
            for (txid, vout_idx) in spends {
                del.execute(params![txid, *vout_idx as i64])?;
            }
        }
        set_state_conn(&tx, CURSOR_UTXO, &new_cursor.to_string())?;
        tx.commit()?;
        Ok(())
    }

    /// Return `(total_zat, utxo_count)` across the live `utxo_set`.
    pub fn utxo_summary(&self) -> Result<(i64, i64)> {
        let conn = self.readers.lock_recover();
        let row = conn.query_row(
            "SELECT COALESCE(SUM(value_zat), 0), COUNT(*) FROM utxo_set",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(row)
    }

    /// Compute the live `utxo_set` summary `(total_zat, count)` and persist
    /// `(height, count, total_zat)` atomically into `sync_state` for O(1)
    /// verification reads.
    pub fn save_utxo_reconcile_snapshot(&self, height: i64) -> Result<(i64, i64)> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let (total_zat, count): (i64, i64) = tx.query_row(
            "SELECT COALESCE(SUM(value_zat), 0), COUNT(*) FROM utxo_set",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        set_state_conn(&tx, STATE_UTXO_RECONCILE_HEIGHT, &height.to_string())?;
        set_state_conn(&tx, STATE_UTXO_RECONCILE_COUNT, &count.to_string())?;
        set_state_conn(&tx, STATE_UTXO_RECONCILE_VALUE_ZAT, &total_zat.to_string())?;
        tx.commit()?;
        Ok((total_zat, count))
    }

    /// Read the cached UTXO reconciliation snapshot `(height, count, total_zat)`
    /// from `sync_state` inside a single deferred read transaction, returning
    /// `None` if no snapshot has been saved yet.
    pub fn get_utxo_reconcile_snapshot(&self) -> Result<Option<(i64, i64, i64)>> {
        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;
        let h = get_cursor_conn(&tx, STATE_UTXO_RECONCILE_HEIGHT)?;
        let c = get_cursor_conn(&tx, STATE_UTXO_RECONCILE_COUNT)?;
        let v = get_cursor_conn(&tx, STATE_UTXO_RECONCILE_VALUE_ZAT)?;
        tx.commit()?;
        Ok(match (h, c, v) {
            (Some(height), Some(count), Some(total_zat)) => Some((height, count, total_zat)),
            _ => None,
        })
    }

    /// Snapshot `utxo_set` age bands as of `tip_height` into `utxo_cohorts` for
    /// `date`, accounting for both the Blossom (576 -> 1,152 blocks/day) and
    /// NU7 (1,152 -> 3,456 blocks/day) target spacing transitions.
    pub fn snapshot_utxo_cohorts(
        &self,
        date: &str,
        tip_height: i64,
    ) -> Result<Vec<UtxoCohortRow>> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;

        let mut rows: Vec<UtxoCohortRow> = {
            let mut stmt = tx.prepare(
                "SELECT
                    CASE
                        WHEN age_days < 30.0 THEN '<30d'
                        WHEN age_days < 180.0 THEN '30-180d'
                        WHEN age_days < 365.0 THEN '180d-1y'
                        WHEN age_days < 1095.0 THEN '1-3y'
                        ELSE '3y+'
                    END AS cohort,
                    COALESCE(SUM(value_zat), 0) AS total_zat,
                    COUNT(*) AS utxo_count
                 FROM (
                     SELECT value_zat,
                         (CASE
                             WHEN :h <= :blossom THEN :h / 576.0
                             WHEN :h < :nu7 THEN :blossom / 576.0 + (:h - :blossom) / 1152.0
                             ELSE :blossom / 576.0 + (:nu7 - :blossom) / 1152.0 + (:h - :nu7) / 3456.0
                          END)
                         -
                         (CASE
                             WHEN height <= :blossom THEN height / 576.0
                             WHEN height < :nu7 THEN :blossom / 576.0 + (height - :blossom) / 1152.0
                             ELSE :blossom / 576.0 + (:nu7 - :blossom) / 1152.0 + (height - :nu7) / 3456.0
                          END) AS age_days
                     FROM utxo_set
                     WHERE height <= :h
                 )
                 GROUP BY cohort",
            )?;
            let mapped = stmt.query_map(
                rusqlite::named_params! {
                    ":h": tip_height,
                    ":blossom": BLOSSOM_HEIGHT,
                    ":nu7": NU7_HEIGHT,
                },
                |r| {
                    Ok(UtxoCohortRow {
                        date: date.to_string(),
                        cohort: r.get(0)?,
                        total_zat: r.get(1)?,
                        utxo_count: r.get(2)?,
                    })
                },
            )?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };

        rows.sort_by_key(|r| cohort_rank(&r.cohort));

        tx.execute("DELETE FROM utxo_cohorts WHERE date = ?1", params![date])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO utxo_cohorts (date, cohort, total_zat, utxo_count)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for row in &rows {
                ins.execute(params![&row.date, &row.cohort, row.total_zat, row.utxo_count])?;
            }
        }

        tx.commit()?;
        Ok(rows)
    }

    /// Query `utxo_cohorts` across an optional inclusive `[from, to]` date
    /// range, ordered by `date ASC` and canonical age-band order.
    pub fn get_utxo_cohorts(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<UtxoCohortRow>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date, cohort, total_zat, utxo_count
             FROM utxo_cohorts{where_sql}
             ORDER BY date ASC, cohort ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(UtxoCohortRow {
                    date: r.get(0)?,
                    cohort: r.get(1)?,
                    total_zat: r.get(2)?,
                    utxo_count: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.sort_by(|a, b| {
            a.date
                .cmp(&b.date)
                .then_with(|| cohort_rank(&a.cohort).cmp(&cohort_rank(&b.cohort)))
        });
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Transparent Activity & Shield Hops
    // -----------------------------------------------------------------------

    /// Atomically persist spent-transparent-UTXO behavioral facts and
    /// optionally advance `"activity_cursor"`.
    ///
    /// When `height_range` is `Some((lo, hi))`, collects all distinct prior
    /// dates present in `transparent_activity` across `lo..=hi`, deletes stale
    /// rows in that inclusive range before inserting `rows`, and returns those
    /// prior dates so callers recompute their `shield_hop_daily` rows as well.
    pub fn write_activity_batch(
        &self,
        rows: &[TransparentActivityRow],
        height_range: Option<(i64, i64)>,
        new_cursor: Option<i64>,
    ) -> Result<Vec<String>> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let mut prior_dates = Vec::new();
        {
            if let Some((lo, hi)) = height_range {
                let mut sel_prior = tx.prepare_cached(
                    "SELECT DISTINCT date FROM transparent_activity
                     WHERE height BETWEEN ?1 AND ?2
                     ORDER BY date ASC",
                )?;
                prior_dates = sel_prior
                    .query_map(params![lo, hi], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                tx.execute(
                    "DELETE FROM transparent_activity WHERE height BETWEEN ?1 AND ?2",
                    params![lo, hi],
                )?;
            }

            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO transparent_activity (
                    height, tx_idx, vin_idx, date, value_zat, dwell_secs,
                    is_shield, origin_deshielded, is_sweep_shaped
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.height,
                    r.tx_idx,
                    r.vin_idx,
                    &r.date,
                    r.value_zat,
                    r.dwell_secs,
                    i64::from(r.is_shield),
                    i64::from(r.origin_deshielded),
                    i64::from(r.is_sweep_shaped),
                ])?;
            }
        }
        if let Some(cursor) = new_cursor {
            set_state_conn(&tx, CURSOR_ACTIVITY, &cursor.to_string())?;
        }
        tx.commit()?;
        Ok(prior_dates)
    }

    /// Return the lowest block height stored in `transparent_activity`, or
    /// `None` if empty.
    pub fn min_activity_height(&self) -> Result<Option<i64>> {
        let conn = self.readers.lock_recover();
        let min_h: Option<i64> =
            conn.query_row("SELECT MIN(height) FROM transparent_activity", [], |r| {
                r.get(0)
            })?;
        Ok(min_h)
    }

    /// Recompute all six `shield_hop_daily` cuts for `date`:
    /// `all`, `single`, `sweep`, `all_norepeat`, `single_norepeat`,
    /// `sweep_norepeat`.
    ///
    /// Uses streaming nearest-rank percentiles (no full-day `Vec` allocation),
    /// modal `(top_value_zat, top_value_count)` exclusion for each `_norepeat`
    /// twin, and nearest-rank median dwell (`dwell_p50_secs`). Cuts with zero
    /// matching rows are stored as explicit zero rows.
    pub fn recompute_shield_hops_for_date(&self, date: &str) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        recompute_shield_hops_for_date_in_tx(&tx, date, false)?;
        tx.commit()?;
        Ok(())
    }

    /// Query `shield_hop_daily` with optional `class`, `from`, and `to` filters,
    /// ordered by `date ASC, class ASC`.
    pub fn get_shield_hop_daily(
        &self,
        class: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DailyShieldHopStats>> {
        let conn = self.readers.lock_recover();
        let mut clauses = Vec::new();
        let mut bind_vals: Vec<String> = Vec::new();

        if let Some(c) = class {
            bind_vals.push(c.to_string());
            clauses.push(format!("class = ?{}", bind_vals.len()));
        }
        if let Some(f) = from {
            bind_vals.push(f.to_string());
            clauses.push(format!("date >= ?{}", bind_vals.len()));
        }
        if let Some(t) = to {
            bind_vals.push(t.to_string());
            clauses.push(format!("date <= ?{}", bind_vals.len()));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };

        let sql = format!(
            "SELECT date, class, hop_count, total_zat, min_zat,
                    p10_zat, p25_zat, p50_zat, p75_zat, p90_zat, p99_zat, max_zat,
                    top_value_zat, top_value_count, dwell_p50_secs
             FROM shield_hop_daily{where_sql}
             ORDER BY date ASC, class ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                let hop_count: i64 = r.get(2)?;
                let total_zat: i64 = r.get(3)?;
                let mean_zat = if hop_count > 0 {
                    total_zat as f64 / hop_count as f64
                } else {
                    0.0
                };
                Ok(DailyShieldHopStats {
                    date: r.get(0)?,
                    class: r.get(1)?,
                    hop_count,
                    total_zat,
                    mean_zat,
                    min_zat: r.get(4)?,
                    p10_zat: r.get(5)?,
                    p25_zat: r.get(6)?,
                    p50_zat: r.get(7)?,
                    p75_zat: r.get(8)?,
                    p90_zat: r.get(9)?,
                    p99_zat: r.get(10)?,
                    max_zat: r.get(11)?,
                    top_value_zat: r.get(12)?,
                    top_value_count: r.get(13)?,
                    dwell_p50_secs: r.get(14)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Pool Coin Age
    // -----------------------------------------------------------------------

    /// Atomically insert or replace daily FIFO coin-age estimates.
    pub fn upsert_pool_coin_ages(&self, rows: &[DailyPoolCoinAge]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO pool_coin_age
                 (date, pool, pool_size_zat, coin_days, avg_age_days)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for r in rows {
                stmt.execute(params![
                    &r.date,
                    r.pool.as_str(),
                    r.pool_size_zat,
                    r.coin_days,
                    r.avg_age_days,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Query daily FIFO coin-age estimates across an optional inclusive
    /// `[from, to]` date range, ordered by `date ASC, pool ASC`.
    pub fn get_pool_coin_ages(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DailyPoolCoinAge>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date, pool, pool_size_zat, coin_days, avg_age_days
             FROM pool_coin_age{where_sql}
             ORDER BY date ASC, pool ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_refs.as_slice())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let pool_str: String = r.get(1)?;
            out.push(DailyPoolCoinAge {
                date: r.get(0)?,
                pool: parse_pool(&pool_str)?,
                pool_size_zat: r.get(2)?,
                coin_days: r.get(3)?,
                avg_age_days: r.get(4)?,
            });
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Founders' Reward Addresses
    // -----------------------------------------------------------------------

    /// Insert or replace a tracked Founders' Reward address balance snapshot.
    pub fn upsert_founders_address(&self, row: &FoundersAddressRow) -> Result<()> {
        let conn = self.lock_writer();
        conn.execute(
            "INSERT OR REPLACE INTO founders_addresses
             (address, balance_zat, received_zat, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![&row.address, row.balance_zat, row.received_zat, row.updated_at],
        )?;
        Ok(())
    }

    /// Return all tracked Founders' Reward address balance rows, ordered by
    /// `address ASC`.
    pub fn get_founders_addresses(&self) -> Result<Vec<FoundersAddressRow>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT address, balance_zat, received_zat, updated_at
             FROM founders_addresses
             ORDER BY address ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(FoundersAddressRow {
                    address: r.get(0)?,
                    balance_zat: r.get(1)?,
                    received_zat: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Shielding Histogram
    // -----------------------------------------------------------------------

    /// Compute the cumulative shielding / deshielding transaction count
    /// histogram across the 14 consensus amount buckets from `block_flows`
    /// unioned with Ironwood shield migrations from `ironwood_tx_flows`.
    pub fn get_shielding_histogram(&self) -> Result<Vec<ShieldingHistogramRow>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT pool, direction,
                    CASE
                        WHEN amount_zat < 1000000 THEN '<0.01'
                        WHEN amount_zat < 10000000 THEN '0.01-0.1'
                        WHEN amount_zat < 50000000 THEN '0.1-0.5'
                        WHEN amount_zat < 100000000 THEN '0.5-1'
                        WHEN amount_zat < 200000000 THEN '1-2'
                        WHEN amount_zat < 500000000 THEN '2-5'
                        WHEN amount_zat < 1000000000 THEN '5-10'
                        WHEN amount_zat < 2500000000 THEN '10-25'
                        WHEN amount_zat < 5000000000 THEN '25-50'
                        WHEN amount_zat < 10000000000 THEN '50-100'
                        WHEN amount_zat < 50000000000 THEN '100-500'
                        WHEN amount_zat < 100000000000 THEN '500-1K'
                        WHEN amount_zat < 1000000000000 THEN '1K-10K'
                        ELSE '10K+'
                    END AS bucket,
                    COUNT(*) AS cnt
             FROM (
                 SELECT pool, direction, amount_zat FROM block_flows
                 UNION ALL
                 SELECT 'ironwood' AS pool, 'shield' AS direction, inflow_zat AS amount_zat
                 FROM ironwood_tx_flows
                 WHERE inflow_zat > 0
             )
             GROUP BY pool, direction, bucket",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let pool_str: String = r.get(0)?;
            let dir_str: String = r.get(1)?;
            let bucket: String = r.get(2)?;
            let count: i64 = r.get(3)?;
            let direction = FlowDirection::parse(&dir_str)
                .ok_or_else(|| anyhow!("unknown flow direction in block_flows: {dir_str}"))?;
            out.push(ShieldingHistogramRow {
                pool: parse_pool(&pool_str)?,
                bucket,
                direction,
                cumulative_tx_count: count,
            });
        }
        out.sort_by(|a, b| {
            a.pool
                .cmp(&b.pool)
                .then_with(|| a.direction.as_str().cmp(b.direction.as_str()))
                .then_with(|| bucket_rank(&a.bucket).cmp(&bucket_rank(&b.bucket)))
        });
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Audit Helpers
    // -----------------------------------------------------------------------

    /// Count indexed blocks with `end_supply_zat IS NOT NULL` where the sum of
    /// all seven tracked pools does not equal `end_supply_zat`.
    pub fn count_block_pool_conservation_violations(&self) -> Result<i64> {
        let conn = self.readers.lock_recover();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM block_stats
             WHERE end_supply_zat IS NOT NULL
               AND (
                   COALESCE(end_transparent_zat, 0)
                 + COALESCE(end_sprout_zat, 0)
                 + COALESCE(end_sapling_zat, 0)
                 + COALESCE(end_orchard_zat, 0)
                 + COALESCE(end_ironwood_zat, 0)
                 + COALESCE(end_lockbox_zat, 0)
                 + COALESCE(end_fdldf_zat, 0)
               ) <> end_supply_zat",
            [],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    /// Count indexed blocks violating the 5-way transaction partition invariant:
    /// `tx_transparent_only + tx_shielding + tx_deshielding + tx_fully_shielded + tx_mixed == tx_count`.
    pub fn count_block_tx_partition_violations(&self) -> Result<i64> {
        let conn = self.readers.lock_recover();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM block_stats
             WHERE (
                 tx_transparent_only
               + tx_shielding
               + tx_deshielding
               + tx_fully_shielded
               + tx_mixed
             ) <> tx_count",
            [],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    /// Return every distinct UTC date (`YYYY-MM-DD`) that has at least one
    /// indexed block in `block_stats`, ordered ascending.
    pub fn get_dates_with_blocks(&self) -> Result<Vec<String>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT date(time, 'unixepoch') AS d
             FROM block_stats
             ORDER BY d ASC",
        )?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // ZEC/USD Prices (Explicitly Disclosed External Feed Storage)
    // -----------------------------------------------------------------------

    /// Atomically insert or replace daily ZEC/USD price points.
    ///
    /// Ignores non-finite or non-positive prices and returns the number of
    /// rows written.
    pub fn upsert_daily_prices(&self, rows: &[DailyPrice]) -> Result<usize> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let mut written = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO daily_prices (date, zec_usd, source)
                 VALUES (?1, ?2, ?3)",
            )?;
            for row in rows {
                if !row.zec_usd.is_finite() || row.zec_usd <= 0.0 {
                    continue;
                }
                stmt.execute(params![&row.date, row.zec_usd, &row.source])?;
                written += 1;
            }
        }
        tx.commit()?;
        Ok(written)
    }

    /// Query stored daily ZEC/USD prices across an optional inclusive
    /// `[from, to]` date range, ordered by `date ASC`.
    pub fn get_daily_prices(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date, zec_usd, source
             FROM daily_prices{where_sql}
             ORDER BY date ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(DailyPrice {
                    date: r.get(0)?,
                    zec_usd: r.get(1)?,
                    source: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Load all positive stored daily ZEC/USD prices into a sorted
    /// `BTreeMap<date, zec_usd>` paired with the latest row's source name
    /// (or `"none"` when empty).
    pub fn get_daily_price_map(&self) -> Result<(BTreeMap<String, f64>, String)> {
        let rows = self.get_daily_prices(None, None)?;
        let mut map = BTreeMap::new();
        let mut source = "none".to_string();
        for row in rows {
            if row.zec_usd.is_finite() && row.zec_usd > 0.0 {
                map.insert(row.date, row.zec_usd);
                source = row.source;
            }
        }
        Ok((map, source))
    }

    /// Atomically persist the latest ZEC/USD spot price quote in `sync_state`.
    pub fn save_spot_price(&self, spot: &SpotPrice) -> Result<()> {
        if !spot.zec_usd.is_finite() || spot.zec_usd <= 0.0 {
            anyhow::bail!("refusing to save non-positive spot price: {}", spot.zec_usd);
        }
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        set_state_conn(&tx, STATE_SPOT_PRICE_USD, &spot.zec_usd.to_string())?;
        set_state_conn(&tx, STATE_SPOT_PRICE_TS, &spot.timestamp)?;
        set_state_conn(&tx, STATE_SPOT_PRICE_SOURCE, &spot.source)?;
        tx.commit()?;
        Ok(())
    }

    /// Read the cached ZEC/USD spot price quote from `sync_state` inside a
    /// single deferred read transaction.
    pub fn get_spot_price(&self) -> Result<Option<SpotPrice>> {
        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;
        let usd = get_state_conn(&tx, STATE_SPOT_PRICE_USD)?;
        let ts = get_state_conn(&tx, STATE_SPOT_PRICE_TS)?;
        let src = get_state_conn(&tx, STATE_SPOT_PRICE_SOURCE)?;
        tx.commit()?;
        Ok(match (usd, ts, src) {
            (Some(u), Some(timestamp), Some(source)) => {
                let zec_usd: f64 = u
                    .parse()
                    .with_context(|| format!("parsing stored spot_price_usd '{u}'"))?;
                if zec_usd.is_finite() && zec_usd > 0.0 {
                    Some(SpotPrice {
                        timestamp,
                        zec_usd,
                        source,
                    })
                } else {
                    None
                }
            }
            _ => None,
        })
    }

    // -----------------------------------------------------------------------
    // UTXO Survival, Spend Cohorts & Depth
    // -----------------------------------------------------------------------

    /// Reload persisted `utxo_survival_map` and `utxo_survival_cohorts` state
    /// for resumable survival replay, reading `utxo_survival_map` in keyset-
    /// paginated 500,000-row chunks and releasing the reader mutex between chunks.
    pub fn load_survival_state(&self) -> Result<(SurvivalStateMap, SurvivalCohortMap)> {
        self.load_survival_state_chunked(MAP_LOAD_CHUNK_SIZE)
    }

    fn load_survival_state_chunked(
        &self,
        chunk_size: i64,
    ) -> Result<(SurvivalStateMap, SurvivalCohortMap)> {
        let limit = chunk_size.max(1);
        let mut map = HashMap::new();
        let mut cursor: Option<(i64, i64)> = None;

        loop {
            let conn = self.readers.lock_recover();
            let mut count = 0i64;
            let mut last_key = cursor;
            match cursor {
                None => {
                    let mut stmt = conn.prepare(
                        "SELECT txid_hash, vout, creation_day, creation_week, value_zat
                         FROM utxo_survival_map
                         ORDER BY txid_hash, vout
                         LIMIT ?1",
                    )?;
                    let mut rows = stmt.query(params![limit])?;
                    while let Some(r) = rows.next()? {
                        let h: i64 = r.get(0)?;
                        let v: i64 = r.get(1)?;
                        let day: i64 = r.get(2)?;
                        let wk: i64 = r.get(3)?;
                        let val: i64 = r.get(4)?;
                        map.insert(
                            (h as u64, v as u32),
                            SurvivalMapEntry {
                                creation_day: day.clamp(0, u16::MAX as i64) as u16,
                                creation_week: wk.clamp(0, u16::MAX as i64) as u16,
                                value_zat: val,
                            },
                        );
                        last_key = Some((h, v));
                        count += 1;
                    }
                }
                Some((lh, lv)) => {
                    let mut stmt = conn.prepare(
                        "SELECT txid_hash, vout, creation_day, creation_week, value_zat
                         FROM utxo_survival_map
                         WHERE txid_hash > ?1 OR (txid_hash = ?1 AND vout > ?2)
                         ORDER BY txid_hash, vout
                         LIMIT ?3",
                    )?;
                    let mut rows = stmt.query(params![lh, lv, limit])?;
                    while let Some(r) = rows.next()? {
                        let h: i64 = r.get(0)?;
                        let v: i64 = r.get(1)?;
                        let day: i64 = r.get(2)?;
                        let wk: i64 = r.get(3)?;
                        let val: i64 = r.get(4)?;
                        map.insert(
                            (h as u64, v as u32),
                            SurvivalMapEntry {
                                creation_day: day.clamp(0, u16::MAX as i64) as u16,
                                creation_week: wk.clamp(0, u16::MAX as i64) as u16,
                                value_zat: val,
                            },
                        );
                        last_key = Some((h, v));
                        count += 1;
                    }
                }
            }
            drop(conn);
            cursor = last_key;
            if count < limit {
                break;
            }
        }

        let mut cohorts = HashMap::new();
        {
            let conn = self.readers.lock_recover();
            let mut stmt = conn.prepare(
                "SELECT creation_week, original_count, original_zat,
                        surviving_count, surviving_zat
                 FROM utxo_survival_cohorts",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let wk: i64 = r.get(0)?;
                cohorts.insert(
                    wk.clamp(0, u16::MAX as i64) as u16,
                    SurvivalCohortCounts {
                        original_count: r.get(1)?,
                        original_zat: r.get(2)?,
                        surviving_count: r.get(3)?,
                        surviving_zat: r.get(4)?,
                    },
                );
            }
        }
        Ok((map, cohorts))
    }

    /// Atomically persist touched `utxo_survival_map` deltas, running
    /// `utxo_survival_cohorts`, accumulating `spend_cohorts` &
    /// `utxo_creation_cohorts` deltas, and advance `CURSOR_SURVIVAL`.
    pub fn persist_survival_state(
        &self,
        touched: &HashSet<(u64, u32)>,
        map: &HashMap<(u64, u32), SurvivalMapEntry>,
        cohorts: &HashMap<u16, SurvivalCohortCounts>,
        spend_cells: &HashMap<(String, String), (i64, i64, i64)>,
        created_days: &HashMap<String, (i64, i64)>,
        new_cursor: i64,
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut del = tx.prepare_cached(
                "DELETE FROM utxo_survival_map WHERE txid_hash = ?1 AND vout = ?2",
            )?;
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO utxo_survival_map
                 (txid_hash, vout, creation_day, creation_week, value_zat)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for &(h, v) in touched {
                match map.get(&(h, v)) {
                    Some(e) => {
                        ins.execute(params![
                            h as i64,
                            v as i64,
                            e.creation_day as i64,
                            e.creation_week as i64,
                            e.value_zat,
                        ])?;
                    }
                    None => {
                        del.execute(params![h as i64, v as i64])?;
                    }
                }
            }

            let mut cins = tx.prepare_cached(
                "INSERT OR REPLACE INTO utxo_survival_cohorts
                 (creation_week, original_count, original_zat, surviving_count, surviving_zat)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (&wk, c) in cohorts {
                cins.execute(params![
                    wk as i64,
                    c.original_count,
                    c.original_zat,
                    c.surviving_count,
                    c.surviving_zat,
                ])?;
            }

            let mut sins = tx.prepare_cached(
                "INSERT INTO spend_cohorts
                 (spend_date, creation_date, value_zat, spend_count, shielding_value_zat)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(spend_date, creation_date) DO UPDATE SET
                     value_zat = value_zat + excluded.value_zat,
                     spend_count = spend_count + excluded.spend_count,
                     shielding_value_zat = shielding_value_zat + excluded.shielding_value_zat",
            )?;
            for ((spend_date, creation_date), &(val, cnt, shield_val)) in spend_cells {
                sins.execute(params![spend_date, creation_date, val, cnt, shield_val])?;
            }

            let mut cr_ins = tx.prepare_cached(
                "INSERT INTO utxo_creation_cohorts (creation_date, value_zat, utxo_count)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(creation_date) DO UPDATE SET
                     value_zat = value_zat + excluded.value_zat,
                     utxo_count = utxo_count + excluded.utxo_count",
            )?;
            for (creation_date, &(val, cnt)) in created_days {
                cr_ins.execute(params![creation_date, val, cnt])?;
            }
        }
        set_state_conn(&tx, CURSOR_SURVIVAL, &new_cursor.to_string())?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically write one weekly snapshot row-set into `utxo_cohort_survival`.
    pub fn write_survival_snapshot(
        &self,
        snapshot_week: &str,
        rows: &[(String, SurvivalCohortCounts)],
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO utxo_cohort_survival
                 (snapshot_week, creation_week, original_count, original_zat,
                  surviving_count, surviving_zat)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (creation_week, c) in rows {
                if c.original_count <= 0 {
                    continue;
                }
                ins.execute(params![
                    snapshot_week,
                    creation_week,
                    c.original_count,
                    c.original_zat,
                    c.surviving_count,
                    c.surviving_zat,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Query the weekly cohort survival triangle (`utxo_cohort_survival`).
    ///
    /// When `latest_only` is `true`, returns only the newest `snapshot_week`
    /// slice ordered by `creation_week ASC`.
    pub fn get_utxo_survival(&self, latest_only: bool) -> Result<Vec<UtxoSurvivalRow>> {
        let conn = self.readers.lock_recover();
        let order = if latest_only { "DESC" } else { "ASC" };
        let sql = format!(
            "SELECT snapshot_week, creation_week, original_count, original_zat,
                    surviving_count, surviving_zat
             FROM utxo_cohort_survival
             ORDER BY snapshot_week {order}, creation_week ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let iter = stmt.query_map([], |r| {
            Ok(UtxoSurvivalRow {
                snapshot_week: r.get(0)?,
                creation_week: r.get(1)?,
                original_count: r.get(2)?,
                original_zat: r.get(3)?,
                surviving_count: r.get(4)?,
                surviving_zat: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        let mut latest_week: Option<String> = None;
        for row_res in iter {
            let row = row_res?;
            if latest_only {
                match &latest_week {
                    None => latest_week = Some(row.snapshot_week.clone()),
                    Some(w) if *w != row.snapshot_week => break,
                    _ => {}
                }
            }
            out.push(row);
        }
        Ok(out)
    }

    /// Query the transparent spend-cohort matrix (`spend_cohorts`) across an
    /// optional inclusive `[from, to]` spend-date range.
    pub fn get_spend_cohorts(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<SpendCohortRow>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("spend_date", from, to);
        let sql = format!(
            "SELECT spend_date, creation_date, value_zat, spend_count, shielding_value_zat
             FROM spend_cohorts{where_sql}
             ORDER BY spend_date ASC, creation_date ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(SpendCohortRow {
                    spend_date: r.get(0)?,
                    creation_date: r.get(1)?,
                    value_zat: r.get(2)?,
                    spend_count: r.get(3)?,
                    shielding_value_zat: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Reload persisted `utxo_depth_map` for resumable depth-from-coinbase
    /// replay in keyset-paginated 500,000-row chunks, releasing the reader
    /// mutex between chunks.
    pub fn load_depth_state(&self) -> Result<HashMap<(u64, u32), (u8, i64)>> {
        self.load_depth_state_chunked(MAP_LOAD_CHUNK_SIZE)
    }

    fn load_depth_state_chunked(
        &self,
        chunk_size: i64,
    ) -> Result<HashMap<(u64, u32), (u8, i64)>> {
        let limit = chunk_size.max(1);
        let mut map = HashMap::new();
        let mut cursor: Option<(i64, i64)> = None;

        loop {
            let conn = self.readers.lock_recover();
            let mut count = 0i64;
            let mut last_key = cursor;
            match cursor {
                None => {
                    let mut stmt = conn.prepare(
                        "SELECT txid_hash, vout, depth, value_zat
                         FROM utxo_depth_map
                         ORDER BY txid_hash, vout
                         LIMIT ?1",
                    )?;
                    let mut rows = stmt.query(params![limit])?;
                    while let Some(r) = rows.next()? {
                        let h: i64 = r.get(0)?;
                        let v: i64 = r.get(1)?;
                        let d: i64 = r.get(2)?;
                        let val: i64 = r.get(3)?;
                        map.insert(
                            (h as u64, v as u32),
                            (d.clamp(0, u8::MAX as i64) as u8, val),
                        );
                        last_key = Some((h, v));
                        count += 1;
                    }
                }
                Some((lh, lv)) => {
                    let mut stmt = conn.prepare(
                        "SELECT txid_hash, vout, depth, value_zat
                         FROM utxo_depth_map
                         WHERE txid_hash > ?1 OR (txid_hash = ?1 AND vout > ?2)
                         ORDER BY txid_hash, vout
                         LIMIT ?3",
                    )?;
                    let mut rows = stmt.query(params![lh, lv, limit])?;
                    while let Some(r) = rows.next()? {
                        let h: i64 = r.get(0)?;
                        let v: i64 = r.get(1)?;
                        let d: i64 = r.get(2)?;
                        let val: i64 = r.get(3)?;
                        map.insert(
                            (h as u64, v as u32),
                            (d.clamp(0, u8::MAX as i64) as u8, val),
                        );
                        last_key = Some((h, v));
                        count += 1;
                    }
                }
            }
            drop(conn);
            cursor = last_key;
            if count < limit {
                break;
            }
        }
        Ok(map)
    }

    /// Atomically persist touched `utxo_depth_map` deltas and advance `CURSOR_DEPTH`.
    pub fn persist_depth_state(
        &self,
        touched: &HashSet<(u64, u32)>,
        map: &HashMap<(u64, u32), (u8, i64)>,
        new_cursor: i64,
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut del = tx.prepare_cached(
                "DELETE FROM utxo_depth_map WHERE txid_hash = ?1 AND vout = ?2",
            )?;
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO utxo_depth_map (txid_hash, vout, depth, value_zat)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for &(h, v) in touched {
                match map.get(&(h, v)) {
                    Some(&(d, val)) => {
                        ins.execute(params![h as i64, v as i64, d as i64, val])?;
                    }
                    None => {
                        del.execute(params![h as i64, v as i64])?;
                    }
                }
            }
        }
        set_state_conn(&tx, CURSOR_DEPTH, &new_cursor.to_string())?;
        tx.commit()?;
        Ok(())
    }

    /// Aggregate `map` into the 4 depth-from-coinbase buckets (`coinbase`,
    /// `1 hop`, `2-3 hops`, `4+ hops`) and atomically replace `utxo_depth_cohorts`
    /// for `date`.
    pub fn write_depth_snapshot(
        &self,
        date: &str,
        map: &HashMap<(u64, u32), (u8, i64)>,
    ) -> Result<Vec<UtxoDepthRow>> {
        let mut buckets: HashMap<&'static str, (i64, i64)> = HashMap::new();
        for &(depth, val) in map.values() {
            let bucket = match depth {
                0 => "coinbase",
                1 => "1 hop",
                2..=3 => "2-3 hops",
                _ => "4+ hops",
            };
            let entry = buckets.entry(bucket).or_insert((0, 0));
            entry.0 += val;
            entry.1 += 1;
        }

        let mut rows: Vec<UtxoDepthRow> = buckets
            .into_iter()
            .map(|(depth_bucket, (total_zat, utxo_count))| UtxoDepthRow {
                date: date.to_string(),
                depth_bucket: depth_bucket.to_string(),
                total_zat,
                utxo_count,
            })
            .collect();
        rows.sort_by_key(|r| depth_bucket_rank(&r.depth_bucket));

        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM utxo_depth_cohorts WHERE date = ?1", params![date])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO utxo_depth_cohorts (date, depth_bucket, total_zat, utxo_count)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for row in &rows {
                ins.execute(params![
                    &row.date,
                    &row.depth_bucket,
                    row.total_zat,
                    row.utxo_count,
                ])?;
            }
        }
        tx.commit()?;
        Ok(rows)
    }

    /// Query `utxo_depth_cohorts` across an optional inclusive `[from, to]`
    /// date range, ordered by `date ASC` and canonical depth-bucket order.
    pub fn get_utxo_depth(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<UtxoDepthRow>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date, depth_bucket, total_zat, utxo_count
             FROM utxo_depth_cohorts{where_sql}
             ORDER BY date ASC, depth_bucket ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(UtxoDepthRow {
                    date: r.get(0)?,
                    depth_bucket: r.get(1)?,
                    total_zat: r.get(2)?,
                    utxo_count: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.sort_by(|a, b| {
            a.date
                .cmp(&b.date)
                .then_with(|| depth_bucket_rank(&a.depth_bucket).cmp(&depth_bucket_rank(&b.depth_bucket)))
        });
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Transaction Values (`tx_transparent_value`, `tx_value_daily`, `tx_value_hist`)
    // -----------------------------------------------------------------------

    /// Atomically persist per-transaction transparent output values and
    /// optionally advance `CURSOR_TX_VALUES`.
    ///
    /// When `height_range` is `Some((lo, hi))`, collects all distinct prior
    /// dates across `lo..=hi`, deletes stale rows in that inclusive range
    /// before inserting `rows`, and returns those prior dates so callers
    /// recompute their `tx_value_daily` / `tx_value_hist` rollups too.
    pub fn write_tx_value_batch(
        &self,
        rows: &[TxTransparentValueRow],
        height_range: Option<(i64, i64)>,
        new_cursor: Option<i64>,
    ) -> Result<Vec<String>> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        let mut prior_dates = Vec::new();
        {
            if let Some((lo, hi)) = height_range {
                let mut sel_prior = tx.prepare_cached(
                    "SELECT DISTINCT date FROM tx_transparent_value
                     WHERE height BETWEEN ?1 AND ?2
                     ORDER BY date ASC",
                )?;
                prior_dates = sel_prior
                    .query_map(params![lo, hi], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                tx.execute(
                    "DELETE FROM tx_transparent_value WHERE height BETWEEN ?1 AND ?2",
                    params![lo, hi],
                )?;
            }

            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO tx_transparent_value (
                    height, tx_idx, date, value_zat, t_inputs, t_outputs, shields, deshields
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for r in rows {
                ins.execute(params![
                    r.height,
                    r.tx_idx,
                    &r.date,
                    r.value_zat,
                    r.t_inputs,
                    r.t_outputs,
                    i64::from(r.shields),
                    i64::from(r.deshields),
                ])?;
            }
        }
        if let Some(cursor) = new_cursor {
            set_state_conn(&tx, CURSOR_TX_VALUES, &cursor.to_string())?;
        }
        tx.commit()?;
        Ok(prior_dates)
    }

    /// Return the lowest block height stored in `tx_transparent_value`, or
    /// `None` if empty.
    pub fn get_tx_value_min_height(&self) -> Result<Option<i64>> {
        let conn = self.readers.lock_recover();
        let min_h: Option<i64> =
            conn.query_row("SELECT MIN(height) FROM tx_transparent_value", [], |r| {
                r.get(0)
            })?;
        Ok(min_h)
    }

    /// Recompute `tx_value_daily` and `tx_value_hist` for all three cuts
    /// (`transparent`, `deshield`, `all`) on `date` using streaming
    /// nearest-rank percentiles (`p10..p999`), exact modal `(top_value_zat,
    /// top_value_count)`, and 20-bucket/decade log10 histograms.
    pub fn recompute_tx_values_for_date(&self, date: &str) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        recompute_tx_values_for_date_in_tx(&tx, date, false)?;
        tx.commit()?;
        Ok(())
    }

    /// Query `tx_value_daily` with optional `class`, `from`, and `to` filters,
    /// ordered by `date ASC, class ASC`.
    pub fn get_tx_value_daily(
        &self,
        class: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<TxValueDailyRow>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = class_date_range_where(class, from, to);
        let sql = format!(
            "SELECT date, class, tx_count, total_zat, min_zat,
                    p10_zat, p25_zat, p50_zat, p75_zat, p90_zat, p95_zat, p99_zat, p999_zat,
                    max_zat, top_value_zat, top_value_count
             FROM tx_value_daily{where_sql}
             ORDER BY date ASC, class ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(TxValueDailyRow {
                    date: r.get(0)?,
                    class: r.get(1)?,
                    tx_count: r.get(2)?,
                    total_zat: r.get(3)?,
                    min_zat: r.get(4)?,
                    p10_zat: r.get(5)?,
                    p25_zat: r.get(6)?,
                    p50_zat: r.get(7)?,
                    p75_zat: r.get(8)?,
                    p90_zat: r.get(9)?,
                    p95_zat: r.get(10)?,
                    p99_zat: r.get(11)?,
                    p999_zat: r.get(12)?,
                    max_zat: r.get(13)?,
                    top_value_zat: r.get(14)?,
                    top_value_count: r.get(15)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Query `tx_value_hist` with optional `class`, `from`, and `to` filters,
    /// ordered by `date ASC, class ASC, bucket ASC`.
    pub fn get_tx_value_hist(
        &self,
        class: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<TxValueHistRow>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = class_date_range_where(class, from, to);
        let sql = format!(
            "SELECT date, class, bucket, tx_count, total_zat
             FROM tx_value_hist{where_sql}
             ORDER BY date ASC, class ASC, bucket ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(TxValueHistRow {
                    date: r.get(0)?,
                    class: r.get(1)?,
                    bucket: r.get(2)?,
                    tx_count: r.get(3)?,
                    total_zat: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Activity Daily Rollup & `/api/activity` Report
    // -----------------------------------------------------------------------

    /// Recompute the 4-leaf MECE `activity_daily_rollup` row for `date` from
    /// `transparent_activity`. Deletes the rollup row if no activity rows
    /// remain for `date`.
    pub fn recompute_activity_rollup_for_date(&self, date: &str) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        recompute_activity_rollup_for_date_in_tx(&tx, date)?;
        tx.commit()?;
        Ok(())
    }

    /// Query `activity_daily_rollup` across an optional inclusive `[from, to]`
    /// date range, ordered by `date ASC`.
    pub fn get_activity_daily_rollup(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<ActivityRollupRow>> {
        let conn = self.readers.lock_recover();
        let (where_sql, bind_vals) = date_range_where("date", from, to);
        let sql = format!(
            "SELECT date,
                    shielded_savings_zat, shielded_savings_count,
                    shielded_fast_hop_zat, shielded_fast_hop_count,
                    exchange_shaped_zat, exchange_shaped_count,
                    ordinary_transparent_zat, ordinary_transparent_count
             FROM activity_daily_rollup{where_sql}
             ORDER BY date ASC"
        );
        let params_refs: Vec<&dyn ToSql> = bind_vals.iter().map(|s| s as &dyn ToSql).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_refs.as_slice(), |r| {
                Ok(ActivityRollupRow {
                    date: r.get(0)?,
                    shielded_savings_zat: r.get(1)?,
                    shielded_savings_count: r.get(2)?,
                    shielded_fast_hop_zat: r.get(3)?,
                    shielded_fast_hop_count: r.get(4)?,
                    exchange_shaped_zat: r.get(5)?,
                    exchange_shaped_count: r.get(6)?,
                    ordinary_transparent_zat: r.get(7)?,
                    ordinary_transparent_count: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Load the `/api/activity`-compatible [`ActivityReport`] bucketed by
    /// `window` (`"daily"`, `"weekly"`, or `"monthly"`, defaulting to
    /// `"weekly"`). Anchors the 7d / prior-7d / 30d windows on `MAX(date)` from
    /// `daily_stats` (falling back to `MAX(date)` from `activity_daily_rollup`,
    /// then UTC today).
    pub fn load_activity_report(&self, window: &str) -> Result<ActivityReport> {
        self.load_activity_report_internal(window, None)
    }

    /// Load [`ActivityReport`] anchored explicitly on `as_of`.
    pub fn load_activity_report_as_of(
        &self,
        window: &str,
        as_of: NaiveDate,
    ) -> Result<ActivityReport> {
        self.load_activity_report_internal(window, Some(as_of))
    }

    fn load_activity_report_internal(
        &self,
        window: &str,
        explicit_as_of: Option<NaiveDate>,
    ) -> Result<ActivityReport> {
        let norm_window = match window {
            "daily" => "daily",
            "monthly" => "monthly",
            _ => "weekly",
        };

        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;

        let activity_cursor = get_cursor_conn(&tx, CURSOR_ACTIVITY)?;
        let chain_height: Option<i64> =
            tx.query_row("SELECT MAX(height) FROM block_stats", [], |r| r.get(0))?;
        let (earliest_date, latest_date): (Option<String>, Option<String>) = tx.query_row(
            "SELECT MIN(date), MAX(date) FROM activity_daily_rollup",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let latest_daily_date: Option<String> =
            tx.query_row("SELECT MAX(date) FROM daily_stats", [], |r| r.get(0))?;

        let as_of_date = explicit_as_of
            .or_else(|| {
                latest_daily_date
                    .as_deref()
                    .or(latest_date.as_deref())
                    .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
            })
            .unwrap_or_else(|| Utc::now().date_naive());

        let day_str = |days_ago: i64| -> String {
            (as_of_date - ChronoDuration::days(days_ago))
                .format("%Y-%m-%d")
                .to_string()
        };

        type Window8 = (i64, i64, i64, i64, i64, i64, i64, i64);
        let bucket_window = |from: &str, to: &str| -> Result<Window8> {
            let row = tx.query_row(
                "SELECT COALESCE(SUM(shielded_savings_zat), 0),
                        COALESCE(SUM(shielded_savings_count), 0),
                        COALESCE(SUM(shielded_fast_hop_zat), 0),
                        COALESCE(SUM(shielded_fast_hop_count), 0),
                        COALESCE(SUM(exchange_shaped_zat), 0),
                        COALESCE(SUM(exchange_shaped_count), 0),
                        COALESCE(SUM(ordinary_transparent_zat), 0),
                        COALESCE(SUM(ordinary_transparent_count), 0)
                 FROM activity_daily_rollup
                 WHERE date >= ?1 AND date <= ?2",
                params![from, to],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )?;
            Ok(row)
        };

        // Inclusive-inclusive 7-day windows: [d-6..=d] (7 days) vs [d-13..=d-7] (7 days).
        let last_7 = bucket_window(&day_str(6), &day_str(0))?;
        let prior_7 = bucket_window(&day_str(13), &day_str(7))?;
        let last_30 = bucket_window(&day_str(29), &day_str(0))?;

        let make_bucket = |extract: fn(Window8) -> ActivityWindowTotal| -> ActivityBucketSummary {
            let l7 = extract(last_7);
            let p7 = extract(prior_7);
            let l30 = extract(last_30);
            let trend_pct_7d = if p7.value_zat > 0 {
                Some((l7.value_zat as f64 - p7.value_zat as f64) / p7.value_zat as f64 * 100.0)
            } else {
                None
            };
            ActivityBucketSummary {
                last_7d: l7,
                prior_7d: p7,
                last_30d: l30,
                trend_pct_7d,
            }
        };

        let buckets = ActivityBuckets {
            exchanges: make_bucket(|w| ActivityWindowTotal {
                value_zat: w.4,
                count: w.5,
            }),
            shielded_savings: make_bucket(|w| ActivityWindowTotal {
                value_zat: w.0,
                count: w.1,
            }),
            transient_transparent: make_bucket(|w| ActivityWindowTotal {
                value_zat: w.2 + w.6,
                count: w.3 + w.7,
            }),
        };

        // Storage snapshot from latest `utxo_cohorts` date.
        let storage_date: Option<String> =
            tx.query_row("SELECT MAX(date) FROM utxo_cohorts", [], |r| r.get(0))?;
        let mut storage_buckets = Vec::new();
        let mut long_term_zat = 0i64;
        if let Some(ref sd) = storage_date {
            let mut stmt = tx.prepare(
                "SELECT cohort, total_zat, utxo_count
                 FROM utxo_cohorts
                 WHERE date = ?1",
            )?;
            let mut rows = stmt
                .query_map(params![sd], |r| {
                    Ok(UtxoCohortRow {
                        date: sd.clone(),
                        cohort: r.get(0)?,
                        total_zat: r.get(1)?,
                        utxo_count: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.sort_by_key(|r| cohort_rank(&r.cohort));
            for r in &rows {
                if r.cohort == "1-3y" || r.cohort == "3y+" {
                    long_term_zat += r.total_zat;
                }
            }
            storage_buckets = rows;
        }

        // Direction: Ironwood-adjusted 7d and prior-7d shield/deshield volumes.
        let flow_window = |from: &str, to: &str| -> Result<(i64, i64)> {
            let (raw_shield, raw_deshield, iw_total, iw_shielded): (i64, i64, i64, i64) = tx
                .query_row(
                    "SELECT COALESCE(SUM(sprout_inflow_zat + sapling_inflow_zat + orchard_inflow_zat), 0),
                            COALESCE(SUM(sprout_outflow_zat + sapling_outflow_zat + orchard_outflow_zat), 0),
                            COALESCE(SUM(ironwood_inflow_zat), 0),
                            COALESCE(SUM(ironwood_inflow_shielded_zat), 0)
                     FROM daily_stats
                     WHERE date >= ?1 AND date <= ?2",
                    params![from, to],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
            let iw_transparent = (iw_total - iw_shielded).max(0);
            Ok((raw_shield + iw_transparent, (raw_deshield - iw_shielded).max(0)))
        };
        let (shield_7d, deshield_7d) = flow_window(&day_str(6), &day_str(0))?;
        let (shield_prior_7d, deshield_prior_7d) = flow_window(&day_str(13), &day_str(7))?;

        // Period-bucketed time series from `activity_daily_rollup`.
        let mut periods: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT date, exchange_shaped_zat, shielded_savings_zat,
                        shielded_fast_hop_zat, ordinary_transparent_zat
                 FROM activity_daily_rollup
                 ORDER BY date ASC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let date: String = r.get(0)?;
                let exch: i64 = r.get(1)?;
                let sav: i64 = r.get(2)?;
                let fast: i64 = r.get(3)?;
                let ord: i64 = r.get(4)?;
                let key = activity_period_key(&date, norm_window);
                let e = periods.entry(key).or_insert((0, 0, 0));
                e.0 += exch;
                e.1 += sav;
                e.2 += fast + ord;
            }
        }

        tx.commit()?;

        let daily_series = periods
            .into_iter()
            .map(|(date, (exch, sav, trans))| ActivitySeriesPoint {
                date,
                exchanges_zat: exch,
                shielded_savings_zat: sav,
                transient_transparent_zat: trans,
            })
            .collect();

        let activity_backfill_pct = match (activity_cursor, chain_height) {
            (Some(c), Some(h)) if h > 0 => (c as f64 / h as f64 * 100.0).clamp(0.0, 100.0),
            _ => 0.0,
        };

        Ok(ActivityReport {
            as_of: as_of_date.format("%Y-%m-%d").to_string(),
            window: norm_window.to_string(),
            backfill: ActivityBackfillInfo {
                activity_cursor,
                chain_height,
                activity_backfill_pct,
                earliest_classified_date: earliest_date,
                latest_classified_date: latest_date,
            },
            buckets,
            daily_series,
            storage: ActivityStorageSummary {
                date: storage_date,
                buckets: storage_buckets,
                long_term_zat,
            },
            direction: ActivityDirectionSummary {
                shield_zat_7d: shield_7d,
                deshield_zat_7d: deshield_7d,
                net_shield_zat_7d: shield_7d - deshield_7d,
                shield_zat_prior_7d: shield_prior_7d,
                deshield_zat_prior_7d: deshield_prior_7d,
                net_shield_zat_prior_7d: shield_prior_7d - deshield_prior_7d,
            },
        })
    }

    // -----------------------------------------------------------------------
    // Largest Wallets & Address Cache
    // -----------------------------------------------------------------------

    /// Fetch the top `limit` live transparent UTXOs ordered by `value_zat DESC`.
    pub fn top_utxos(&self, limit: usize) -> Result<Vec<(String, u32, i64)>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT txid, vout_idx, value_zat
             FROM utxo_set
             ORDER BY value_zat DESC, txid ASC, vout_idx ASC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u32,
                    r.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Batch-lookup cached `(txid, vout_idx) -> (address, script_type)` rows
    /// in chunks of 500 from `resolved_wallet_addr_cache`.
    pub fn get_cached_wallet_addrs(
        &self,
        txids: &[String],
    ) -> Result<HashMap<(String, u32), (String, String)>> {
        let mut out = HashMap::new();
        if txids.is_empty() {
            return Ok(out);
        }
        let conn = self.readers.lock_recover();
        for chunk in txids.chunks(500) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT txid, vout_idx, address, script_type
                 FROM resolved_wallet_addr_cache
                 WHERE txid IN ({placeholders})"
            );
            let params_refs: Vec<&dyn ToSql> = chunk.iter().map(|s| s as &dyn ToSql).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_refs.as_slice())?;
            while let Some(r) = rows.next()? {
                let txid: String = r.get(0)?;
                let vout: i64 = r.get(1)?;
                let addr: String = r.get(2)?;
                let st: String = r.get(3)?;
                out.insert((txid, vout as u32), (addr, st));
            }
        }
        Ok(out)
    }

    /// Batch-insert `(txid, vout_idx, address, script_type)` entries into
    /// `resolved_wallet_addr_cache`.
    pub fn put_cached_wallet_addrs(&self, entries: &[(String, u32, String, String)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO resolved_wallet_addr_cache
                 (txid, vout_idx, address, script_type)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (txid, vout_idx, address, script_type) in entries {
                stmt.execute(params![txid, *vout_idx as i64, address, script_type])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically replace the `largest_wallets` snapshot table.
    pub fn replace_largest_wallets(&self, rows: &[LargestWalletRow]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM largest_wallets", [])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO largest_wallets
                 (address, script_type, balance_zat, utxo_count, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for r in rows {
                ins.execute(params![
                    &r.address,
                    &r.script_type,
                    r.balance_zat,
                    r.utxo_count,
                    &r.updated_at,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Load the top `limit` entries from `largest_wallets`, ordered by
    /// `balance_zat DESC, address ASC`.
    pub fn load_largest_wallets(&self, limit: usize) -> Result<LargestWalletsReport> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT address, script_type, balance_zat, utxo_count, updated_at
             FROM largest_wallets
             ORDER BY balance_zat DESC, address ASC
             LIMIT ?1",
        )?;
        let wallets = stmt
            .query_map(params![limit as i64], |r| {
                Ok(LargestWalletRow {
                    address: r.get(0)?,
                    script_type: r.get(1)?,
                    balance_zat: r.get(2)?,
                    utxo_count: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let total_tracked_zat: i64 = wallets
            .iter()
            .map(|w| w.balance_zat as i128)
            .sum::<i128>()
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        let updated_at = wallets.first().map(|w| w.updated_at.clone());
        Ok(LargestWalletsReport {
            total_tracked_zat,
            wallet_count: wallets.len(),
            updated_at,
            wallets,
        })
    }

    // -----------------------------------------------------------------------
    // UTXO P&L Cohorts
    // -----------------------------------------------------------------------

    /// Rebuild `utxo_pnl_cohorts` by joining live `utxo_set` against
    /// `block_stats` on `height` and grouping by creation block UTC date.
    /// Returns the number of creation-date cohorts stored.
    pub fn rebuild_pnl_cohorts(&self) -> Result<usize> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM utxo_pnl_cohorts", [])?;
        tx.execute(
            "INSERT INTO utxo_pnl_cohorts (date, value_zat, utxo_count)
             SELECT date(b.time, 'unixepoch'), SUM(u.value_zat), COUNT(*)
             FROM utxo_set u
             JOIN block_stats b ON b.height = u.height
             GROUP BY 1",
            [],
        )?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM utxo_pnl_cohorts", [], |r| r.get(0))?;
        tx.commit()?;
        Ok(count as usize)
    }

    /// Read all transparent UTXO creation-date P&L cohorts ordered by `date ASC`.
    pub fn get_utxo_pnl_cohorts(&self) -> Result<Vec<UtxoPnlCohortInput>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT date, value_zat, utxo_count
             FROM utxo_pnl_cohorts
             ORDER BY date ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(UtxoPnlCohortInput {
                    date: r.get(0)?,
                    value_zat: r.get(1)?,
                    utxo_count: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Privacy, Block Pace, Forensics & News
    // -----------------------------------------------------------------------

    /// Compute the post-NU7 24-hour block arrival pace from `block_stats`
    /// timestamps in `(tip_time - 86_400, tip_time]` at heights `>= NU7_HEIGHT`.
    pub fn get_block_pace_24h(&self) -> Result<Option<BlockPace>> {
        let conn = self.readers.lock_recover();
        let tip_time: Option<i64> = conn
            .query_row(
                "SELECT time FROM block_stats ORDER BY height DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(tip_time) = tip_time else {
            return Ok(None);
        };
        let mut stmt = conn.prepare(
            "SELECT time FROM block_stats
             WHERE time > ?1 AND time <= ?2 AND height >= ?3
             ORDER BY height ASC",
        )?;
        let times = stmt
            .query_map(params![tip_time - 86_400, tip_time, NU7_HEIGHT], |r| {
                r.get::<_, i64>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(compute_block_pace(&times))
    }

    /// Assemble [`OrchardForensicsParams`] from `pool_transfers`, `block_stats`,
    /// and `daily_stats` inside a single read transaction and build the full
    /// [`OrchardForensicsReport`] matching `/api/inflation`.
    pub fn load_orchard_forensics(&self) -> Result<OrchardForensicsReport> {
        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;

        let mut bal_map: HashMap<String, i64> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT date, end_orchard_zat
                 FROM daily_stats
                 WHERE end_orchard_zat IS NOT NULL AND end_orchard_zat <> 0",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                bal_map.insert(r.get(0)?, r.get(1)?);
            }
        }

        let daily: Vec<OrchardDayFlowInput> = {
            let mut stmt = tx.prepare(
                "SELECT date(b.time, 'unixepoch') AS d,
                        SUM(CASE WHEN t.from_pool = 'transparent' AND t.to_pool = 'orchard' THEN t.amount_zat ELSE 0 END),
                        SUM(CASE WHEN t.from_pool = 'orchard' AND t.to_pool = 'transparent' THEN t.amount_zat ELSE 0 END),
                        SUM(CASE WHEN t.to_pool = 'orchard' THEN t.amount_zat ELSE 0 END),
                        SUM(CASE WHEN t.from_pool = 'orchard' THEN t.amount_zat ELSE 0 END)
                 FROM pool_transfers t
                 JOIN block_stats b ON b.height = t.height
                 WHERE t.from_pool = 'orchard' OR t.to_pool = 'orchard'
                 GROUP BY d
                 ORDER BY d ASC",
            )?;
            stmt.query_map([], |r| {
                let date: String = r.get(0)?;
                let end_orchard_zat = bal_map.get(&date).copied().unwrap_or(0);
                Ok(OrchardDayFlowInput {
                    date,
                    transparent_in_zat: r.get(1)?,
                    transparent_out_zat: r.get(2)?,
                    all_in_zat: r.get(3)?,
                    all_out_zat: r.get(4)?,
                    end_orchard_zat,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };

        let mut raw_all_in: i128 = 0;
        let mut raw_all_out: i128 = 0;
        let mut raw_tot_shield: i128 = 0;
        let mut raw_tot_deshield: i128 = 0;
        {
            let mut stmt = tx.prepare(
                "SELECT from_pool, to_pool, amount_zat
                 FROM pool_transfers
                 WHERE from_pool = 'orchard' OR to_pool = 'orchard'",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let fp: String = r.get(0)?;
                let tp: String = r.get(1)?;
                let amt: i64 = r.get(2)?;
                let a = amt as i128;
                if tp == "orchard" {
                    raw_all_in += a;
                    if fp == "transparent" {
                        raw_tot_shield += a;
                    }
                }
                if fp == "orchard" {
                    raw_all_out += a;
                    if tp == "transparent" {
                        raw_tot_deshield += a;
                    }
                }
            }
        }
        let clamp_i64 = |v: i128| v.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        let raw_all_in_zat = clamp_i64(raw_all_in);
        let raw_all_out_zat = clamp_i64(raw_all_out);
        let raw_tot_shield_zat = clamp_i64(raw_tot_shield);
        let raw_tot_deshield_zat = clamp_i64(raw_tot_deshield);

        let latest_orchard_zat: i64 = tx
            .query_row(
                "SELECT end_orchard_zat FROM block_stats
                 WHERE end_orchard_zat IS NOT NULL
                 ORDER BY height DESC
                 LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);

        let orchard_deshield_amounts_zat: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT amount_zat FROM pool_transfers
                 WHERE from_pool = 'orchard'
                   AND to_pool = 'transparent'
                   AND amount_zat >= ?1",
            )?;
            stmt.query_map(params![FEE_THRESHOLD_ZAT], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };

        let q_disc = |sql: &str| -> Result<i64> {
            Ok(tx
                .query_row(sql, params![ORCHARD_DISCLOSURE_DATE], |r| {
                    r.get::<_, Option<i64>>(0)
                })
                .optional()?
                .flatten()
                .unwrap_or(0))
        };

        let bal_at_disclosure_zat = q_disc(
            "SELECT end_orchard_zat FROM daily_stats
             WHERE date <= ?1 AND end_orchard_zat > 0
             ORDER BY date DESC LIMIT 1",
        )?;
        let deshield_since_zat = q_disc(
            "SELECT COALESCE(SUM(t.amount_zat), 0)
             FROM pool_transfers t
             JOIN block_stats b ON b.height = t.height
             WHERE t.from_pool = 'orchard'
               AND t.to_pool = 'transparent'
               AND date(b.time, 'unixepoch') >= ?1",
        )?;
        let migrate_since_zat = q_disc(
            "SELECT COALESCE(SUM(t.amount_zat), 0)
             FROM pool_transfers t
             JOIN block_stats b ON b.height = t.height
             WHERE t.from_pool = 'orchard'
               AND t.to_pool <> 'transparent'
               AND date(b.time, 'unixepoch') >= ?1",
        )?;
        let post_disclosure_days = q_disc(
            "SELECT COUNT(DISTINCT date(b.time, 'unixepoch'))
             FROM block_stats b
             WHERE date(b.time, 'unixepoch') >= ?1",
        )?
        .max(1);
        let pre_disclosure_365d_deshield_zat = q_disc(
            "SELECT COALESCE(SUM(t.amount_zat), 0)
             FROM pool_transfers t
             JOIN block_stats b ON b.height = t.height
             WHERE t.from_pool = 'orchard'
               AND t.to_pool = 'transparent'
               AND date(b.time, 'unixepoch') >= date(?1, '-365 day')
               AND date(b.time, 'unixepoch') < ?1",
        )?;

        tx.commit()?;

        Ok(build_orchard_forensics(&OrchardForensicsParams {
            daily,
            raw_all_in_zat,
            raw_all_out_zat,
            raw_tot_shield_zat,
            raw_tot_deshield_zat,
            latest_orchard_zat,
            orchard_deshield_amounts_zat,
            bal_at_disclosure_zat,
            deshield_since_zat,
            migrate_since_zat,
            post_disclosure_days,
            pre_disclosure_365d_deshield_zat,
        }))
    }

    /// Fetch `(direction, amount_zat)` flows from `block_flows` at heights
    /// `>= cutoff_height` for building the 4-sig-fig `amount_usage` index.
    pub fn get_flows_for_amount_usage(
        &self,
        cutoff_height: i64,
    ) -> Result<Vec<(FlowDirection, i64)>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT direction, amount_zat
             FROM block_flows
             WHERE height >= ?1 AND amount_zat > 0",
        )?;
        let mut rows = stmt.query(params![cutoff_height])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let dir_str: String = r.get(0)?;
            let amt: i64 = r.get(1)?;
            let dir = FlowDirection::parse(&dir_str)
                .ok_or_else(|| anyhow!("unknown flow direction in block_flows: {dir_str}"))?;
            out.push((dir, amt));
        }
        Ok(out)
    }

    /// Atomically replace the `amount_usage` index table.
    pub fn replace_amount_usage(&self, rows: &[AmountUsageRow]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM amount_usage", [])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO amount_usage (rounded_zat, shield_count, deshield_count)
                 VALUES (?1, ?2, ?3)",
            )?;
            for r in rows {
                ins.execute(params![r.rounded_zat, r.shield_count, r.deshield_count])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Read all rows from `amount_usage`, ordered by `rounded_zat ASC`.
    pub fn get_amount_usage(&self) -> Result<Vec<AmountUsageRow>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT rounded_zat, shield_count, deshield_count
             FROM amount_usage
             ORDER BY rounded_zat ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AmountUsageRow {
                    rounded_zat: r.get(0)?,
                    shield_count: r.get(1)?,
                    deshield_count: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Stream `block_flows` and `ironwood_tx_flows JOIN block_stats` in O(1)
    /// memory into the 21 canonical round privacy-suggestion counters and fetch
    /// only the newest `recent_limit` shield (including Ironwood) and deshield
    /// flows.
    pub fn load_privacy_suggestions(&self, recent_limit: usize) -> Result<PrivacySuggestionsReport> {
        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;

        let cands = privacy_candidates();
        let mut shield_counts = vec![0i64; cands.len()];
        let mut deshield_counts = vec![0i64; cands.len()];
        let mut shield_total = 0i64;
        let mut deshield_total = 0i64;

        {
            let mut stmt = tx.prepare(
                "SELECT direction, amount_zat FROM block_flows WHERE amount_zat > 0",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let dir_str: String = r.get(0)?;
                let amount_zat: i64 = r.get(1)?;
                let dir = FlowDirection::parse(&dir_str)
                    .ok_or_else(|| anyhow!("unknown flow direction in block_flows: {dir_str}"))?;
                let amt = zat_to_zec(amount_zat);
                if (SUGGEST_MIN_ZEC..=SUGGEST_MAX_ZEC).contains(&amt) {
                    let idx = nearest_candidate(&cands, amt);
                    match dir {
                        FlowDirection::Shield => {
                            shield_counts[idx] += 1;
                            shield_total += 1;
                        }
                        FlowDirection::Deshield => {
                            deshield_counts[idx] += 1;
                            deshield_total += 1;
                        }
                    }
                }
            }
        }

        // Stream Ironwood shield inflows (joined with block_stats).
        {
            let mut stmt = tx.prepare(
                "SELECT f.inflow_zat
                 FROM ironwood_tx_flows f
                 JOIN block_stats b ON b.height = f.height
                 WHERE f.inflow_zat > 0",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let amount_zat: i64 = r.get(0)?;
                let amt = zat_to_zec(amount_zat);
                if (SUGGEST_MIN_ZEC..=SUGGEST_MAX_ZEC).contains(&amt) {
                    let idx = nearest_candidate(&cands, amt);
                    shield_counts[idx] += 1;
                    shield_total += 1;
                }
            }
        }

        let to_recent = |height: i64, time: i64, amount_zat: i64| -> RecentPrivacyFlow {
            let amount = zat_to_zec(amount_zat);
            let round = if (SUGGEST_MIN_ZEC..=SUGGEST_MAX_ZEC).contains(&amount) {
                Some(cands[nearest_candidate(&cands, amount)])
            } else {
                None
            };
            RecentPrivacyFlow {
                height,
                time,
                amount,
                round,
            }
        };

        let mut recent_shield = Vec::new();
        let mut recent_deshield = Vec::new();
        if recent_limit > 0 {
            {
                let mut stmt = tx.prepare(
                    "SELECT height, time, amount_zat FROM (
                         SELECT f.height AS height, b.time AS time, f.amount_zat AS amount_zat
                         FROM block_flows f
                         JOIN block_stats b ON b.height = f.height
                         WHERE f.direction = 'shield' AND f.amount_zat > 0
                         UNION ALL
                         SELECT f.height AS height, b.time AS time, f.inflow_zat AS amount_zat
                         FROM ironwood_tx_flows f
                         JOIN block_stats b ON b.height = f.height
                         WHERE f.inflow_zat > 0
                     )
                     ORDER BY height DESC, time DESC
                     LIMIT ?1",
                )?;
                let mut rows = stmt.query(params![recent_limit as i64])?;
                while let Some(r) = rows.next()? {
                    recent_shield.push(to_recent(r.get(0)?, r.get(1)?, r.get(2)?));
                }
            }

            {
                let mut stmt = tx.prepare(
                    "SELECT f.height, b.time, f.amount_zat
                     FROM block_flows f
                     JOIN block_stats b ON b.height = f.height
                     WHERE f.direction = 'deshield' AND f.amount_zat > 0
                     ORDER BY f.height DESC, b.time DESC
                     LIMIT ?1",
                )?;
                let mut rows = stmt.query(params![recent_limit as i64])?;
                while let Some(r) = rows.next()? {
                    recent_deshield.push(to_recent(r.get(0)?, r.get(1)?, r.get(2)?));
                }
            }
        }

        tx.commit()?;

        Ok(finalize_privacy_suggestions(
            &cands,
            &shield_counts,
            &deshield_counts,
            shield_total,
            deshield_total,
            recent_shield,
            recent_deshield,
        ))
    }

    /// Fetch every positive `(height, time, pool, direction, amount_zat)` flow
    /// joined with `block_stats.time`, ordered by `time ASC, height ASC`.
    pub fn get_all_flows_with_time(&self) -> Result<Vec<TimedFlowRow>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT f.height, b.time, f.pool, f.direction, f.amount_zat
             FROM block_flows f
             JOIN block_stats b ON b.height = f.height
             WHERE f.amount_zat > 0
             ORDER BY b.time ASC, f.height ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let pool_str: String = r.get(2)?;
            let dir_str: String = r.get(3)?;
            let dir = FlowDirection::parse(&dir_str)
                .ok_or_else(|| anyhow!("unknown flow direction in block_flows: {dir_str}"))?;
            out.push((r.get(0)?, r.get(1)?, parse_pool(&pool_str)?, dir, r.get(4)?));
        }
        Ok(out)
    }

    /// Atomically replace the `wall_of_shame` table with ranked incidents.
    pub fn replace_wall_of_shame(&self, incidents: &[ShameIncident]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM wall_of_shame", [])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO wall_of_shame (
                    shield_height, shield_time, shield_pool,
                    deshield_height, deshield_time, deshield_pool,
                    amount_zat, deshield_zat, shield_usd, deshield_usd,
                    mode, match_pct, gap_seconds
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;
            for inc in incidents {
                ins.execute(params![
                    inc.shield_height,
                    inc.shield_time,
                    inc.shield_pool.as_str(),
                    inc.deshield_height,
                    inc.deshield_time,
                    inc.deshield_pool.as_str(),
                    inc.amount_zat,
                    inc.deshield_zat,
                    inc.shield_usd,
                    inc.deshield_usd,
                    &inc.mode,
                    inc.match_pct,
                    inc.gap_seconds,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Read up to `limit` incidents from `wall_of_shame` ordered newest first
    /// (`shield_time DESC, id ASC`).
    pub fn get_wall_of_shame(&self, limit: usize) -> Result<Vec<ShameIncident>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT shield_height, shield_time, shield_pool,
                    deshield_height, deshield_time, deshield_pool,
                    amount_zat, deshield_zat, shield_usd, deshield_usd,
                    mode, match_pct, gap_seconds
             FROM wall_of_shame
             ORDER BY shield_time DESC, id ASC
             LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![limit as i64])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let sp_str: String = r.get(2)?;
            let dp_str: String = r.get(5)?;
            out.push(ShameIncident {
                shield_height: r.get(0)?,
                shield_time: r.get(1)?,
                shield_pool: parse_pool(&sp_str)?,
                deshield_height: r.get(3)?,
                deshield_time: r.get(4)?,
                deshield_pool: parse_pool(&dp_str)?,
                amount_zat: r.get(6)?,
                deshield_zat: r.get(7)?,
                shield_usd: r.get(8)?,
                deshield_usd: r.get(9)?,
                mode: r.get(10)?,
                match_pct: r.get(11)?,
                gap_seconds: r.get(12)?,
            });
        }
        Ok(out)
    }

    /// Atomically replace the `news_events` table.
    pub fn replace_news_events(&self, events: &[NewsEvent]) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM news_events", [])?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO news_events (
                    date, event_type, theme, severity, importance,
                    headline, body, chart_id, metric_value, z_score
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for ev in events {
                ins.execute(params![
                    &ev.date,
                    &ev.event_type,
                    &ev.theme,
                    &ev.severity,
                    ev.importance,
                    &ev.headline,
                    &ev.body,
                    &ev.chart_id,
                    ev.metric_value,
                    ev.z_score,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Query `news_events` optionally filtered by `theme`, ordered newest and
    /// most important first (`date DESC, importance DESC`).
    pub fn get_news_events(
        &self,
        theme: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NewsEvent>> {
        let conn = self.readers.lock_recover();
        let mut out = Vec::new();
        let map_row = |r: &Row<'_>| -> rusqlite::Result<NewsEvent> {
            Ok(NewsEvent {
                date: r.get(0)?,
                event_type: r.get(1)?,
                theme: r.get(2)?,
                severity: r.get(3)?,
                importance: r.get(4)?,
                headline: r.get(5)?,
                body: r.get(6)?,
                chart_id: r.get(7)?,
                metric_value: r.get(8)?,
                z_score: r.get(9)?,
            })
        };
        if let Some(th) = theme {
            let mut stmt = conn.prepare(
                "SELECT date, event_type, theme, severity, importance,
                        headline, body, chart_id, metric_value, z_score
                 FROM news_events
                 WHERE theme = ?1
                 ORDER BY date DESC, importance DESC
                 LIMIT ?2",
            )?;
            for r in stmt.query_map(params![th, limit as i64], map_row)? {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT date, event_type, theme, severity, importance,
                        headline, body, chart_id, metric_value, z_score
                 FROM news_events
                 ORDER BY date DESC, importance DESC
                 LIMIT ?1",
            )?;
            for r in stmt.query_map(params![limit as i64], map_row)? {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Return the largest shielded-to-shielded cross-pool migration
    /// `(from_pool, to_pool, amount_zat)` for each UTC date.
    pub fn get_largest_daily_cross_pool_migrations(
        &self,
    ) -> Result<HashMap<String, (Pool, Pool, i64)>> {
        let conn = self.readers.lock_recover();
        let mut stmt = conn.prepare(
            "SELECT date(b.time, 'unixepoch') AS d,
                    t.from_pool, t.to_pool, SUM(t.amount_zat) AS amt
             FROM pool_transfers t
             JOIN block_stats b ON b.height = t.height
             WHERE t.from_pool <> 'transparent'
               AND t.to_pool <> 'transparent'
               AND t.from_pool <> t.to_pool
             GROUP BY d, t.from_pool, t.to_pool",
        )?;
        let mut rows = stmt.query([])?;
        let mut best: HashMap<String, (Pool, Pool, i64)> = HashMap::new();
        while let Some(r) = rows.next()? {
            let date: String = r.get(0)?;
            let from_pool = parse_pool(&r.get::<_, String>(1)?)?;
            let to_pool = parse_pool(&r.get::<_, String>(2)?)?;
            let amt: i64 = r.get(3)?;
            if amt <= 0 {
                continue;
            }
            match best.get(&date) {
                Some(&(_, _, cur)) if cur >= amt => {}
                _ => {
                    best.insert(date, (from_pool, to_pool, amt));
                }
            }
        }
        Ok(best)
    }

    // -----------------------------------------------------------------------
    // Arbitrary Address Balance Watch
    // -----------------------------------------------------------------------

    /// Idempotently apply one chunk of decoded address transactions: writes
    /// all outputs first, then marks matching spends, so same-chunk spends of
    /// same-chunk outputs are always matched.
    pub fn apply_addr_watch_chunk(
        &self,
        address: &str,
        txs: &[AddrWatchTxDelta],
    ) -> Result<()> {
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR IGNORE INTO addr_watch_outputs
                 (txid, vout, address, value_zat, height, time)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for t in txs {
                for &(vout, val) in &t.outputs {
                    ins.execute(params![
                        &t.txid,
                        vout as i64,
                        address,
                        val,
                        t.height,
                        t.time,
                    ])?;
                }
            }

            let mut upd = tx.prepare_cached(
                "UPDATE addr_watch_outputs
                 SET spent_height = ?1, spent_time = ?2
                 WHERE txid = ?3 AND vout = ?4 AND address = ?5",
            )?;
            for t in txs {
                for (prev_txid, prev_vout) in &t.spends {
                    upd.execute(params![
                        t.height,
                        t.time,
                        prev_txid,
                        *prev_vout as i64,
                        address,
                    ])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Execute a final spend-update pass across `addr_watch_outputs` for
    /// `(spend_height, spend_time, prev_txid, prev_vout)` entries collected
    /// across multiple chunks so out-of-order / cross-chunk spends always
    /// resolve once all outputs have been inserted.
    pub fn apply_addr_watch_spends(
        &self,
        address: &str,
        spends: &[(i64, i64, String, u32)],
    ) -> Result<()> {
        if spends.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_writer();
        let tx = conn.transaction()?;
        {
            let mut upd = tx.prepare_cached(
                "UPDATE addr_watch_outputs
                 SET spent_height = ?1, spent_time = ?2
                 WHERE txid = ?3 AND vout = ?4 AND address = ?5",
            )?;
            for (spend_height, spend_time, prev_txid, prev_vout) in spends {
                upd.execute(params![
                    spend_height,
                    spend_time,
                    prev_txid,
                    *prev_vout as i64,
                    address,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Upsert replay progress for `address`, preserving prior `matches_node`
    /// verification status when the current pass passes `None`.
    pub fn update_addr_watch_progress(
        &self,
        address: &str,
        scanned_to: i64,
        matches_node: Option<bool>,
    ) -> Result<()> {
        let conn = self.lock_writer();
        let now = Utc::now().to_rfc3339();
        let matches_int = matches_node.map(i64::from);
        conn.execute(
            "INSERT INTO addr_watch_progress (address, scanned_to, updated_at, matches_node)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(address) DO UPDATE SET
                 scanned_to = excluded.scanned_to,
                 updated_at = excluded.updated_at,
                 matches_node = COALESCE(excluded.matches_node, addr_watch_progress.matches_node)",
            params![address, scanned_to, now, matches_int],
        )?;
        Ok(())
    }

    /// Read stored replay progress for `address`.
    pub fn get_addr_watch_progress(&self, address: &str) -> Result<Option<AddrWatchProgress>> {
        let conn = self.readers.lock_recover();
        conn.query_row(
            "SELECT address, scanned_to, updated_at, matches_node
             FROM addr_watch_progress
             WHERE address = ?1",
            params![address],
            |r| {
                let m: Option<i64> = r.get(3)?;
                Ok(AddrWatchProgress {
                    address: r.get(0)?,
                    scanned_to: r.get(1)?,
                    updated_at: r.get(2)?,
                    matches_node: m.map(|v| v != 0),
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    /// Sum currently unspent watched outputs for `address`.
    pub fn get_addr_watch_unspent_balance(&self, address: &str) -> Result<i64> {
        let conn = self.readers.lock_recover();
        let bal: i64 = conn.query_row(
            "SELECT COALESCE(SUM(value_zat), 0)
             FROM addr_watch_outputs
             WHERE address = ?1 AND spent_height IS NULL",
            params![address],
            |r| r.get(0),
        )?;
        Ok(bal)
    }

    /// Load the complete daily balance series and verification summary for
    /// `address` from `addr_watch_outputs` and `addr_watch_progress`.
    pub fn load_addr_watch_history(&self, address: &str) -> Result<AddrWatchSummary> {
        let conn = self.readers.lock_recover();
        let tx = conn.unchecked_transaction()?;

        let progress: Option<(i64, Option<bool>)> = tx
            .query_row(
                "SELECT scanned_to, matches_node FROM addr_watch_progress WHERE address = ?1",
                params![address],
                |r| {
                    let m: Option<i64> = r.get(1)?;
                    Ok((r.get(0)?, m.map(|v| v != 0)))
                },
            )
            .optional()?;

        let current_balance_zat: i64 = tx.query_row(
            "SELECT COALESCE(SUM(value_zat), 0)
             FROM addr_watch_outputs
             WHERE address = ?1 AND spent_height IS NULL",
            params![address],
            |r| r.get(0),
        )?;

        let mut by_day: BTreeMap<String, i64> = BTreeMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT date(time, 'unixepoch') AS d, SUM(value_zat)
                 FROM addr_watch_outputs
                 WHERE address = ?1
                 GROUP BY d",
            )?;
            let mut rows = stmt.query(params![address])?;
            while let Some(r) = rows.next()? {
                let d: String = r.get(0)?;
                let v: i64 = r.get(1)?;
                *by_day.entry(d).or_insert(0) += v;
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT date(spent_time, 'unixepoch') AS d, SUM(value_zat)
                 FROM addr_watch_outputs
                 WHERE address = ?1 AND spent_time IS NOT NULL
                 GROUP BY d",
            )?;
            let mut rows = stmt.query(params![address])?;
            while let Some(r) = rows.next()? {
                let d: String = r.get(0)?;
                let v: i64 = r.get(1)?;
                *by_day.entry(d).or_insert(0) -= v;
            }
        }

        tx.commit()?;

        let mut running = 0i64;
        let series = by_day
            .into_iter()
            .map(|(date, delta)| {
                running += delta;
                AddrBalanceSeriesPoint {
                    date,
                    balance_zat: running,
                }
            })
            .collect();

        let (scanned_to, matches_node) = progress.unwrap_or((0, None));
        Ok(AddrWatchSummary {
            address: address.to_string(),
            scanned_to,
            matches_node,
            current_balance_zat,
            series,
        })
    }
}

// ---------------------------------------------------------------------------
// Schema Initialization
// ---------------------------------------------------------------------------

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS block_stats (
            height INTEGER PRIMARY KEY,
            hash TEXT NOT NULL,
            time INTEGER NOT NULL,
            size INTEGER NOT NULL,
            difficulty REAL NOT NULL,
            tx_count INTEGER NOT NULL,
            tx_transparent_only INTEGER NOT NULL,
            tx_shielding INTEGER NOT NULL,
            tx_deshielding INTEGER NOT NULL,
            tx_fully_shielded INTEGER NOT NULL,
            tx_mixed INTEGER NOT NULL,
            shielded_tx_count INTEGER NOT NULL,
            transparent_inputs INTEGER NOT NULL,
            transparent_outputs INTEGER NOT NULL,
            transparent_volume_zat INTEGER NOT NULL,
            coinbase_zat INTEGER NOT NULL,
            joinsplit_count INTEGER NOT NULL,
            sapling_spends INTEGER NOT NULL,
            sapling_outputs INTEGER NOT NULL,
            orchard_actions INTEGER NOT NULL,
            orchard_actions_shielded INTEGER NOT NULL,
            ironwood_actions INTEGER NOT NULL,
            total_shielded_actions INTEGER NOT NULL,
            sprout_inflow_zat INTEGER NOT NULL,
            sprout_outflow_zat INTEGER NOT NULL,
            sapling_inflow_zat INTEGER NOT NULL,
            sapling_outflow_zat INTEGER NOT NULL,
            orchard_inflow_zat INTEGER NOT NULL,
            orchard_outflow_zat INTEGER NOT NULL,
            ironwood_inflow_zat INTEGER NOT NULL,
            ironwood_outflow_zat INTEGER NOT NULL,
            round_deshield_count INTEGER NOT NULL,
            total_deshield_count INTEGER NOT NULL,
            end_supply_zat INTEGER,
            end_transparent_zat INTEGER,
            end_sprout_zat INTEGER,
            end_sapling_zat INTEGER,
            end_orchard_zat INTEGER,
            end_ironwood_zat INTEGER,
            end_lockbox_zat INTEGER,
            end_fdldf_zat INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_block_stats_time ON block_stats(time);

        CREATE TABLE IF NOT EXISTS block_flows (
            height INTEGER NOT NULL,
            tx_idx INTEGER NOT NULL,
            flow_idx INTEGER NOT NULL DEFAULT 0,
            pool TEXT NOT NULL,
            direction TEXT NOT NULL,
            amount_zat INTEGER NOT NULL,
            PRIMARY KEY (height, tx_idx, flow_idx, pool, direction)
        );

        CREATE TABLE IF NOT EXISTS daily_stats (
            date TEXT PRIMARY KEY,
            block_start INTEGER NOT NULL,
            block_end INTEGER NOT NULL,
            block_count INTEGER NOT NULL,
            total_block_bytes INTEGER NOT NULL,
            avg_difficulty REAL NOT NULL,
            tx_count INTEGER NOT NULL,
            tx_transparent_only INTEGER NOT NULL,
            tx_shielding INTEGER NOT NULL,
            tx_deshielding INTEGER NOT NULL,
            tx_fully_shielded INTEGER NOT NULL,
            tx_mixed INTEGER NOT NULL,
            shielded_tx_count INTEGER NOT NULL,
            transparent_inputs INTEGER NOT NULL,
            transparent_outputs INTEGER NOT NULL,
            transparent_volume_zat INTEGER NOT NULL,
            coinbase_zat INTEGER NOT NULL,
            joinsplit_count INTEGER NOT NULL,
            sapling_spends INTEGER NOT NULL,
            sapling_outputs INTEGER NOT NULL,
            orchard_actions INTEGER NOT NULL,
            orchard_actions_shielded INTEGER NOT NULL,
            ironwood_actions INTEGER NOT NULL,
            total_shielded_actions INTEGER NOT NULL,
            sprout_inflow_zat INTEGER NOT NULL,
            sprout_outflow_zat INTEGER NOT NULL,
            sapling_inflow_zat INTEGER NOT NULL,
            sapling_outflow_zat INTEGER NOT NULL,
            orchard_inflow_zat INTEGER NOT NULL,
            orchard_outflow_zat INTEGER NOT NULL,
            ironwood_inflow_zat INTEGER NOT NULL,
            ironwood_outflow_zat INTEGER NOT NULL,
            ironwood_inflow_shielded_zat INTEGER NOT NULL,
            round_deshield_count INTEGER NOT NULL,
            total_deshield_count INTEGER NOT NULL,
            end_supply_zat INTEGER NOT NULL,
            end_transparent_zat INTEGER NOT NULL,
            end_sprout_zat INTEGER NOT NULL,
            end_sapling_zat INTEGER NOT NULL,
            end_orchard_zat INTEGER NOT NULL,
            end_ironwood_zat INTEGER NOT NULL,
            end_lockbox_zat INTEGER NOT NULL,
            end_fdldf_zat INTEGER NOT NULL,
            end_nsm_zat INTEGER
        );

        CREATE TABLE IF NOT EXISTS pool_transfers (
            height INTEGER NOT NULL,
            from_pool TEXT NOT NULL,
            to_pool TEXT NOT NULL,
            amount_zat INTEGER NOT NULL,
            PRIMARY KEY (height, from_pool, to_pool)
        );

        CREATE TABLE IF NOT EXISTS ironwood_source_flows (
            height INTEGER NOT NULL,
            pool TEXT NOT NULL,
            inflow_zat INTEGER NOT NULL,
            PRIMARY KEY (height, pool)
        );

        CREATE TABLE IF NOT EXISTS ironwood_tx_flows (
            height INTEGER NOT NULL,
            txid TEXT NOT NULL,
            inflow_zat INTEGER NOT NULL,
            PRIMARY KEY (height, txid)
        );
        CREATE INDEX IF NOT EXISTS idx_ironwood_tx_flows_inflow
            ON ironwood_tx_flows(inflow_zat);

        CREATE TABLE IF NOT EXISTS block_fees (
            height INTEGER NOT NULL,
            tx_idx INTEGER NOT NULL,
            date TEXT NOT NULL,
            fee_zat INTEGER NOT NULL,
            PRIMARY KEY (height, tx_idx)
        );
        CREATE INDEX IF NOT EXISTS idx_block_fees_date ON block_fees(date);

        CREATE TABLE IF NOT EXISTS daily_fee_stats (
            date TEXT PRIMARY KEY,
            tx_count INTEGER NOT NULL,
            total_fee_zat INTEGER NOT NULL,
            mean_fee_zat INTEGER NOT NULL,
            min_fee_zat INTEGER NOT NULL,
            p10_fee_zat INTEGER NOT NULL,
            p25_fee_zat INTEGER NOT NULL,
            median_fee_zat INTEGER NOT NULL,
            p75_fee_zat INTEGER NOT NULL,
            p90_fee_zat INTEGER NOT NULL,
            p99_fee_zat INTEGER NOT NULL,
            max_fee_zat INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS resolved_tx_cache (
            txid TEXT PRIMARY KEY,
            blockhash TEXT,
            block_time INTEGER,
            deshields INTEGER NOT NULL,
            vout_values_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS resolved_header_cache (
            blockhash TEXT PRIMARY KEY,
            height INTEGER NOT NULL,
            time INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS t_addr_first_seen (
            addr_hash INTEGER PRIMARY KEY,
            first_height INTEGER NOT NULL
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS t_addr_daily (
            date TEXT PRIMARY KEY,
            new_total INTEGER NOT NULL,
            new_p2pkh INTEGER NOT NULL,
            new_p2sh INTEGER NOT NULL,
            new_coinbase INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS utxo_set (
            txid TEXT NOT NULL,
            vout_idx INTEGER NOT NULL,
            value_zat INTEGER NOT NULL,
            height INTEGER NOT NULL,
            PRIMARY KEY (txid, vout_idx)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS idx_utxo_set_height ON utxo_set(height);
        CREATE INDEX IF NOT EXISTS idx_utxo_set_value ON utxo_set(value_zat DESC);

        CREATE TABLE IF NOT EXISTS utxo_cohorts (
            date TEXT NOT NULL,
            cohort TEXT NOT NULL,
            total_zat INTEGER NOT NULL,
            utxo_count INTEGER NOT NULL,
            PRIMARY KEY (date, cohort)
        );

        CREATE TABLE IF NOT EXISTS transparent_activity (
            height INTEGER NOT NULL,
            tx_idx INTEGER NOT NULL,
            vin_idx INTEGER NOT NULL,
            date TEXT NOT NULL,
            value_zat INTEGER NOT NULL,
            dwell_secs INTEGER NOT NULL,
            is_shield INTEGER NOT NULL,
            origin_deshielded INTEGER NOT NULL,
            is_sweep_shaped INTEGER NOT NULL,
            PRIMARY KEY (height, tx_idx, vin_idx)
        );
        CREATE INDEX IF NOT EXISTS idx_transparent_activity_date_shield_val
            ON transparent_activity(date, is_shield, value_zat);
        CREATE INDEX IF NOT EXISTS idx_transparent_activity_date_shield_sweep_val
            ON transparent_activity(date, is_shield, is_sweep_shaped, value_zat);

        CREATE TABLE IF NOT EXISTS shield_hop_daily (
            date TEXT NOT NULL,
            class TEXT NOT NULL,
            hop_count INTEGER NOT NULL,
            total_zat INTEGER NOT NULL,
            min_zat INTEGER NOT NULL,
            p10_zat INTEGER NOT NULL,
            p25_zat INTEGER NOT NULL,
            p50_zat INTEGER NOT NULL,
            p75_zat INTEGER NOT NULL,
            p90_zat INTEGER NOT NULL,
            p99_zat INTEGER NOT NULL,
            max_zat INTEGER NOT NULL,
            top_value_zat INTEGER NOT NULL,
            top_value_count INTEGER NOT NULL,
            dwell_p50_secs INTEGER NOT NULL,
            PRIMARY KEY (date, class)
        );

        CREATE TABLE IF NOT EXISTS pool_coin_age (
            date TEXT NOT NULL,
            pool TEXT NOT NULL,
            pool_size_zat INTEGER NOT NULL,
            coin_days REAL NOT NULL,
            avg_age_days REAL NOT NULL,
            PRIMARY KEY (date, pool)
        );

        CREATE TABLE IF NOT EXISTS founders_addresses (
            address TEXT PRIMARY KEY,
            balance_zat INTEGER NOT NULL,
            received_zat INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS dirty_dates (
            date TEXT PRIMARY KEY,
            max_height INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS daily_prices (
            date TEXT PRIMARY KEY,
            zec_usd REAL NOT NULL,
            source TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS utxo_survival_map (
            txid_hash INTEGER NOT NULL,
            vout INTEGER NOT NULL,
            creation_day INTEGER NOT NULL,
            creation_week INTEGER NOT NULL,
            value_zat INTEGER NOT NULL,
            PRIMARY KEY (txid_hash, vout)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS utxo_survival_cohorts (
            creation_week INTEGER PRIMARY KEY,
            original_count INTEGER NOT NULL,
            original_zat INTEGER NOT NULL,
            surviving_count INTEGER NOT NULL,
            surviving_zat INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS utxo_cohort_survival (
            snapshot_week TEXT NOT NULL,
            creation_week TEXT NOT NULL,
            original_count INTEGER NOT NULL,
            original_zat INTEGER NOT NULL,
            surviving_count INTEGER NOT NULL,
            surviving_zat INTEGER NOT NULL,
            PRIMARY KEY (snapshot_week, creation_week)
        );

        CREATE TABLE IF NOT EXISTS spend_cohorts (
            spend_date TEXT NOT NULL,
            creation_date TEXT NOT NULL,
            value_zat INTEGER NOT NULL,
            spend_count INTEGER NOT NULL,
            shielding_value_zat INTEGER NOT NULL,
            PRIMARY KEY (spend_date, creation_date)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS utxo_creation_cohorts (
            creation_date TEXT PRIMARY KEY,
            value_zat INTEGER NOT NULL,
            utxo_count INTEGER NOT NULL
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS utxo_depth_map (
            txid_hash INTEGER NOT NULL,
            vout INTEGER NOT NULL,
            depth INTEGER NOT NULL,
            value_zat INTEGER NOT NULL,
            PRIMARY KEY (txid_hash, vout)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS utxo_depth_cohorts (
            date TEXT NOT NULL,
            depth_bucket TEXT NOT NULL,
            total_zat INTEGER NOT NULL,
            utxo_count INTEGER NOT NULL,
            PRIMARY KEY (date, depth_bucket)
        );

        CREATE TABLE IF NOT EXISTS tx_transparent_value (
            height INTEGER NOT NULL,
            tx_idx INTEGER NOT NULL,
            date TEXT NOT NULL,
            value_zat INTEGER NOT NULL,
            t_inputs INTEGER NOT NULL,
            t_outputs INTEGER NOT NULL,
            shields INTEGER NOT NULL,
            deshields INTEGER NOT NULL,
            PRIMARY KEY (height, tx_idx)
        );
        CREATE INDEX IF NOT EXISTS idx_tx_transparent_value_date_val
            ON tx_transparent_value(date, value_zat);

        CREATE TABLE IF NOT EXISTS tx_value_daily (
            date TEXT NOT NULL,
            class TEXT NOT NULL,
            tx_count INTEGER NOT NULL,
            total_zat INTEGER NOT NULL,
            min_zat INTEGER NOT NULL,
            p10_zat INTEGER NOT NULL,
            p25_zat INTEGER NOT NULL,
            p50_zat INTEGER NOT NULL,
            p75_zat INTEGER NOT NULL,
            p90_zat INTEGER NOT NULL,
            p95_zat INTEGER NOT NULL,
            p99_zat INTEGER NOT NULL,
            p999_zat INTEGER NOT NULL,
            max_zat INTEGER NOT NULL,
            top_value_zat INTEGER NOT NULL,
            top_value_count INTEGER NOT NULL,
            PRIMARY KEY (date, class)
        );

        CREATE TABLE IF NOT EXISTS tx_value_hist (
            date TEXT NOT NULL,
            class TEXT NOT NULL,
            bucket INTEGER NOT NULL,
            tx_count INTEGER NOT NULL,
            total_zat INTEGER NOT NULL,
            PRIMARY KEY (date, class, bucket)
        );

        CREATE TABLE IF NOT EXISTS activity_daily_rollup (
            date TEXT PRIMARY KEY,
            shielded_savings_zat INTEGER NOT NULL,
            shielded_savings_count INTEGER NOT NULL,
            shielded_fast_hop_zat INTEGER NOT NULL,
            shielded_fast_hop_count INTEGER NOT NULL,
            exchange_shaped_zat INTEGER NOT NULL,
            exchange_shaped_count INTEGER NOT NULL,
            ordinary_transparent_zat INTEGER NOT NULL,
            ordinary_transparent_count INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS largest_wallets (
            address TEXT PRIMARY KEY,
            script_type TEXT NOT NULL,
            balance_zat INTEGER NOT NULL,
            utxo_count INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS resolved_wallet_addr_cache (
            txid TEXT NOT NULL,
            vout_idx INTEGER NOT NULL,
            address TEXT NOT NULL,
            script_type TEXT NOT NULL,
            PRIMARY KEY (txid, vout_idx)
        );

        CREATE TABLE IF NOT EXISTS utxo_pnl_cohorts (
            date TEXT PRIMARY KEY,
            value_zat INTEGER NOT NULL,
            utxo_count INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS amount_usage (
            rounded_zat INTEGER PRIMARY KEY,
            shield_count INTEGER NOT NULL,
            deshield_count INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS wall_of_shame (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            shield_height INTEGER NOT NULL,
            shield_time INTEGER NOT NULL,
            shield_pool TEXT NOT NULL,
            deshield_height INTEGER NOT NULL,
            deshield_time INTEGER NOT NULL,
            deshield_pool TEXT NOT NULL,
            amount_zat INTEGER NOT NULL,
            deshield_zat INTEGER NOT NULL,
            shield_usd REAL,
            deshield_usd REAL,
            mode TEXT NOT NULL,
            match_pct REAL NOT NULL,
            gap_seconds INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS news_events (
            date TEXT NOT NULL,
            event_type TEXT NOT NULL,
            theme TEXT NOT NULL,
            severity TEXT NOT NULL,
            importance REAL NOT NULL,
            headline TEXT NOT NULL,
            body TEXT NOT NULL,
            chart_id TEXT NOT NULL,
            metric_value REAL NOT NULL,
            z_score REAL NOT NULL,
            PRIMARY KEY (date, event_type)
        );

        CREATE TABLE IF NOT EXISTS addr_watch_outputs (
            txid TEXT NOT NULL,
            vout INTEGER NOT NULL,
            address TEXT NOT NULL,
            value_zat INTEGER NOT NULL,
            height INTEGER NOT NULL,
            time INTEGER NOT NULL,
            spent_height INTEGER,
            spent_time INTEGER,
            PRIMARY KEY (txid, vout)
        );
        CREATE INDEX IF NOT EXISTS idx_addr_watch_outputs_address
            ON addr_watch_outputs(address);

        CREATE TABLE IF NOT EXISTS addr_watch_progress (
            address TEXT PRIMARY KEY,
            scanned_to INTEGER NOT NULL,
            updated_at TEXT NOT NULL,
            matches_node INTEGER
        );",
    )
    .context("initializing SQLite schema")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

const BLOCK_STATS_COLS: &str = "
    height, hash, time, size, difficulty,
    tx_count, tx_transparent_only, tx_shielding, tx_deshielding,
    tx_fully_shielded, tx_mixed, shielded_tx_count,
    transparent_inputs, transparent_outputs, transparent_volume_zat, coinbase_zat,
    joinsplit_count, sapling_spends, sapling_outputs,
    orchard_actions, orchard_actions_shielded, ironwood_actions, total_shielded_actions,
    sprout_inflow_zat, sprout_outflow_zat,
    sapling_inflow_zat, sapling_outflow_zat,
    orchard_inflow_zat, orchard_outflow_zat,
    ironwood_inflow_zat, ironwood_outflow_zat,
    round_deshield_count, total_deshield_count,
    end_supply_zat, end_transparent_zat, end_sprout_zat, end_sapling_zat,
    end_orchard_zat, end_ironwood_zat, end_lockbox_zat, end_fdldf_zat
";

const DAILY_STATS_COLS: &str = "
    date, block_start, block_end, block_count, total_block_bytes, avg_difficulty,
    tx_count, tx_transparent_only, tx_shielding, tx_deshielding,
    tx_fully_shielded, tx_mixed, shielded_tx_count,
    transparent_inputs, transparent_outputs, transparent_volume_zat, coinbase_zat,
    joinsplit_count, sapling_spends, sapling_outputs,
    orchard_actions, orchard_actions_shielded, ironwood_actions, total_shielded_actions,
    sprout_inflow_zat, sprout_outflow_zat,
    sapling_inflow_zat, sapling_outflow_zat,
    orchard_inflow_zat, orchard_outflow_zat,
    ironwood_inflow_zat, ironwood_outflow_zat, ironwood_inflow_shielded_zat,
    round_deshield_count, total_deshield_count,
    end_supply_zat, end_transparent_zat, end_sprout_zat, end_sapling_zat,
    end_orchard_zat, end_ironwood_zat, end_lockbox_zat, end_fdldf_zat,
    end_nsm_zat
";

fn row_to_block_stats(r: &Row<'_>) -> rusqlite::Result<BlockStats> {
    let end_supply: Option<i64> = r.get(33)?;
    let end_pools = end_supply.map(|total_supply_zat| -> rusqlite::Result<PoolBalances> {
        Ok(PoolBalances {
            transparent_zat: r.get::<_, Option<i64>>(34)?.unwrap_or(0),
            sprout_zat: r.get::<_, Option<i64>>(35)?.unwrap_or(0),
            sapling_zat: r.get::<_, Option<i64>>(36)?.unwrap_or(0),
            orchard_zat: r.get::<_, Option<i64>>(37)?.unwrap_or(0),
            ironwood_zat: r.get::<_, Option<i64>>(38)?.unwrap_or(0),
            lockbox_zat: r.get::<_, Option<i64>>(39)?.unwrap_or(0),
            fdldf_zat: r.get::<_, Option<i64>>(40)?.unwrap_or(0),
            total_supply_zat,
        })
    });
    let end_pools = end_pools.transpose()?;

    Ok(BlockStats {
        height: r.get(0)?,
        hash: r.get(1)?,
        time: r.get(2)?,
        size: r.get(3)?,
        difficulty: r.get(4)?,
        tx_count: r.get(5)?,
        tx_transparent_only: r.get(6)?,
        tx_shielding: r.get(7)?,
        tx_deshielding: r.get(8)?,
        tx_fully_shielded: r.get(9)?,
        tx_mixed: r.get(10)?,
        shielded_tx_count: r.get(11)?,
        transparent_inputs: r.get(12)?,
        transparent_outputs: r.get(13)?,
        transparent_volume_zat: r.get(14)?,
        coinbase_zat: r.get(15)?,
        joinsplit_count: r.get(16)?,
        sapling_spends: r.get(17)?,
        sapling_outputs: r.get(18)?,
        orchard_actions: r.get(19)?,
        orchard_actions_shielded: r.get(20)?,
        ironwood_actions: r.get(21)?,
        total_shielded_actions: r.get(22)?,
        sprout_inflow_zat: r.get(23)?,
        sprout_outflow_zat: r.get(24)?,
        sapling_inflow_zat: r.get(25)?,
        sapling_outflow_zat: r.get(26)?,
        orchard_inflow_zat: r.get(27)?,
        orchard_outflow_zat: r.get(28)?,
        ironwood_inflow_zat: r.get(29)?,
        ironwood_outflow_zat: r.get(30)?,
        round_deshield_count: r.get(31)?,
        total_deshield_count: r.get(32)?,
        end_pools,
        unknown_pools: Vec::new(),
    })
}

fn row_to_daily_stats(r: &Row<'_>) -> rusqlite::Result<DailyStats> {
    Ok(DailyStats {
        date: r.get(0)?,
        block_start: r.get(1)?,
        block_end: r.get(2)?,
        block_count: r.get(3)?,
        total_block_bytes: r.get(4)?,
        avg_difficulty: r.get(5)?,
        tx_count: r.get(6)?,
        tx_transparent_only: r.get(7)?,
        tx_shielding: r.get(8)?,
        tx_deshielding: r.get(9)?,
        tx_fully_shielded: r.get(10)?,
        tx_mixed: r.get(11)?,
        shielded_tx_count: r.get(12)?,
        transparent_inputs: r.get(13)?,
        transparent_outputs: r.get(14)?,
        transparent_volume_zat: r.get(15)?,
        coinbase_zat: r.get(16)?,
        joinsplit_count: r.get(17)?,
        sapling_spends: r.get(18)?,
        sapling_outputs: r.get(19)?,
        orchard_actions: r.get(20)?,
        orchard_actions_shielded: r.get(21)?,
        ironwood_actions: r.get(22)?,
        total_shielded_actions: r.get(23)?,
        sprout_inflow_zat: r.get(24)?,
        sprout_outflow_zat: r.get(25)?,
        sapling_inflow_zat: r.get(26)?,
        sapling_outflow_zat: r.get(27)?,
        orchard_inflow_zat: r.get(28)?,
        orchard_outflow_zat: r.get(29)?,
        ironwood_inflow_zat: r.get(30)?,
        ironwood_outflow_zat: r.get(31)?,
        ironwood_inflow_shielded_zat: r.get(32)?,
        round_deshield_count: r.get(33)?,
        total_deshield_count: r.get(34)?,
        end_pools: PoolBalances {
            total_supply_zat: r.get(35)?,
            transparent_zat: r.get(36)?,
            sprout_zat: r.get(37)?,
            sapling_zat: r.get(38)?,
            orchard_zat: r.get(39)?,
            ironwood_zat: r.get(40)?,
            lockbox_zat: r.get(41)?,
            fdldf_zat: r.get(42)?,
        },
        end_nsm_zat: r.get(43)?,
    })
}

fn get_state_conn(conn: &Connection, key: &str) -> Result<Option<String>> {
    conn.query_row(
        "SELECT value FROM sync_state WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )
    .optional()
    .map_err(Into::into)
}

fn set_state_conn(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO sync_state (key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

fn get_cursor_conn(conn: &Connection, key: &str) -> Result<Option<i64>> {
    match get_state_conn(conn, key)? {
        None => Ok(None),
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .with_context(|| format!("parsing cursor '{key}' value '{raw}' as i64"))?;
            Ok(Some(parsed))
        }
    }
}

fn date_bounds_utc(date: &str) -> Result<(i64, i64)> {
    let parsed = NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .with_context(|| format!("invalid UTC date '{date}' (expected YYYY-MM-DD)"))?;
    let start_ts = parsed
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| anyhow!("failed to build midnight timestamp for '{date}'"))?
        .and_utc()
        .timestamp();
    Ok((start_ts, start_ts + 86_400))
}

fn utc_date_from_timestamp(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

fn date_range_where(col: &str, from: Option<&str>, to: Option<&str>) -> (String, Vec<String>) {
    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    if let Some(f) = from {
        binds.push(f.to_string());
        clauses.push(format!("{col} >= ?{}", binds.len()));
    }
    if let Some(t) = to {
        binds.push(t.to_string());
        clauses.push(format!("{col} <= ?{}", binds.len()));
    }
    if clauses.is_empty() {
        (String::new(), binds)
    } else {
        (format!(" WHERE {}", clauses.join(" AND ")), binds)
    }
}

fn parse_pool(s: &str) -> Result<Pool> {
    Pool::from_rpc_id(s).ok_or_else(|| anyhow!("unknown pool id in database: '{s}'"))
}

fn bucket_rank(bucket: &str) -> usize {
    BUCKET_ORDER
        .iter()
        .position(|&b| b == bucket)
        .unwrap_or(BUCKET_ORDER.len())
}

fn cohort_rank(cohort: &str) -> usize {
    COHORT_ORDER
        .iter()
        .position(|&c| c == cohort)
        .unwrap_or(COHORT_ORDER.len())
}

fn depth_bucket_rank(bucket: &str) -> usize {
    DEPTH_BUCKET_ORDER
        .iter()
        .position(|&b| b == bucket)
        .unwrap_or(DEPTH_BUCKET_ORDER.len())
}

/// Map a positive zatoshi amount into its 20-buckets-per-decade log10
/// `tx_value_hist` bucket index.
pub fn tx_value_bucket(zat: i64) -> i64 {
    ((zat.max(1) as f64).log10() * TX_VALUE_BUCKETS_PER_DECADE).floor() as i64
}

fn class_date_range_where(
    class: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> (String, Vec<String>) {
    let mut clauses = Vec::new();
    let mut binds = Vec::new();
    if let Some(c) = class {
        binds.push(c.to_string());
        clauses.push(format!("class = ?{}", binds.len()));
    }
    if let Some(f) = from {
        binds.push(f.to_string());
        clauses.push(format!("date >= ?{}", binds.len()));
    }
    if let Some(t) = to {
        binds.push(t.to_string());
        clauses.push(format!("date <= ?{}", binds.len()));
    }
    if clauses.is_empty() {
        (String::new(), binds)
    } else {
        (format!(" WHERE {}", clauses.join(" AND ")), binds)
    }
}

fn activity_period_key(date: &str, window: &str) -> String {
    match window {
        "monthly" if date.len() >= 7 => format!("{}-01", &date[..7]),
        "weekly" => NaiveDate::parse_from_str(date, "%Y-%m-%d")
            .map(|d| {
                let monday =
                    d - ChronoDuration::days(d.weekday().num_days_from_monday() as i64);
                monday.format("%Y-%m-%d").to_string()
            })
            .unwrap_or_else(|_| date.to_string()),
        _ => date.to_string(),
    }
}

fn pct_index(n: i64, q: f64) -> i64 {
    if n <= 1 {
        return 0;
    }
    let max_idx = (n - 1) as f64;
    (q * max_idx).round().clamp(0.0, max_idx) as i64
}

struct ShieldHopCutStats {
    hop_count: i64,
    total_zat: i64,
    min_zat: i64,
    pcts: [i64; 6],
    max_zat: i64,
    top_value_zat: i64,
    top_value_count: i64,
    dwell_p50_secs: i64,
}

fn compute_shield_hop_cut(
    tx: &Transaction<'_>,
    date: &str,
    sweep: Option<i64>,
    exclude_zat: Option<i64>,
) -> Result<Option<ShieldHopCutStats>> {
    let mut filter = String::from("date = ?1 AND is_shield = 1");
    if let Some(s) = sweep {
        filter.push_str(&format!(" AND is_sweep_shaped = {s}"));
    }
    if let Some(v) = exclude_zat {
        filter.push_str(&format!(" AND value_zat <> {v}"));
    }

    let hop_count: i64 = tx.query_row(
        &format!("SELECT COUNT(*) FROM transparent_activity WHERE {filter}"),
        params![date],
        |r| r.get(0),
    )?;
    if hop_count == 0 {
        return Ok(None);
    }

    let wanted: [i64; 6] = [
        pct_index(hop_count, SHIELD_HOP_PCTS[0]),
        pct_index(hop_count, SHIELD_HOP_PCTS[1]),
        pct_index(hop_count, SHIELD_HOP_PCTS[2]),
        pct_index(hop_count, SHIELD_HOP_PCTS[3]),
        pct_index(hop_count, SHIELD_HOP_PCTS[4]),
        pct_index(hop_count, SHIELD_HOP_PCTS[5]),
    ];

    let mut pcts = [0i64; 6];
    let mut min_zat = 0i64;
    let mut max_zat = 0i64;
    let mut total_sum: i128 = 0;

    {
        let mut stmt = tx.prepare(&format!(
            "SELECT value_zat FROM transparent_activity WHERE {filter} ORDER BY value_zat ASC"
        ))?;
        let mut rows = stmt.query(params![date])?;
        let mut i: i64 = 0;
        while let Some(row) = rows.next()? {
            let v: i64 = row.get(0)?;
            if i == 0 {
                min_zat = v;
            }
            max_zat = v;
            total_sum += v as i128;
            for (slot, &w) in wanted.iter().enumerate() {
                if i == w {
                    pcts[slot] = v;
                }
            }
            i += 1;
        }
        if i != hop_count {
            return Ok(None);
        }
    }

    let (top_value_zat, top_value_count): (i64, i64) = tx.query_row(
        &format!(
            "SELECT value_zat, COUNT(*) AS c FROM transparent_activity
             WHERE {filter}
             GROUP BY value_zat
             ORDER BY c DESC, value_zat DESC
             LIMIT 1"
        ),
        params![date],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let dwell_p50_secs: i64 = tx
        .query_row(
            &format!(
                "SELECT dwell_secs FROM transparent_activity
                 WHERE {filter}
                 ORDER BY dwell_secs ASC
                 LIMIT 1 OFFSET ?2"
            ),
            params![date, pct_index(hop_count, 0.50)],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);

    let total_zat = total_sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64;

    Ok(Some(ShieldHopCutStats {
        hop_count,
        total_zat,
        min_zat,
        pcts,
        max_zat,
        top_value_zat,
        top_value_count,
        dwell_p50_secs,
    }))
}

fn write_shield_hop_row(
    tx: &Transaction<'_>,
    date: &str,
    class: &str,
    s: &ShieldHopCutStats,
) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO shield_hop_daily (
            date, class, hop_count, total_zat, min_zat,
            p10_zat, p25_zat, p50_zat, p75_zat, p90_zat, p99_zat, max_zat,
            top_value_zat, top_value_count, dwell_p50_secs
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            date,
            class,
            s.hop_count,
            s.total_zat,
            s.min_zat,
            s.pcts[0],
            s.pcts[1],
            s.pcts[2],
            s.pcts[3],
            s.pcts[4],
            s.pcts[5],
            s.max_zat,
            s.top_value_zat,
            s.top_value_count,
            s.dwell_p50_secs,
        ],
    )?;
    Ok(())
}

fn write_empty_shield_hop_row(tx: &Transaction<'_>, date: &str, class: &str) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO shield_hop_daily (
            date, class, hop_count, total_zat, min_zat,
            p10_zat, p25_zat, p50_zat, p75_zat, p90_zat, p99_zat, max_zat,
            top_value_zat, top_value_count, dwell_p50_secs
         ) VALUES (?1, ?2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)",
        params![date, class],
    )?;
    Ok(())
}

fn recompute_daily_fee_stats_in_tx(tx: &Transaction<'_>, dates: &[String]) -> Result<()> {
    let mut sel = tx.prepare_cached(
        "SELECT fee_zat FROM block_fees WHERE date = ?1 ORDER BY fee_zat ASC",
    )?;
    let mut del = tx.prepare_cached("DELETE FROM daily_fee_stats WHERE date = ?1")?;
    let mut upsert = tx.prepare_cached(
        "INSERT OR REPLACE INTO daily_fee_stats (
            date, tx_count, total_fee_zat, mean_fee_zat,
            min_fee_zat, p10_fee_zat, p25_fee_zat, median_fee_zat,
            p75_fee_zat, p90_fee_zat, p99_fee_zat, max_fee_zat
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;

    for date in dates {
        let sorted: Vec<i64> = sel
            .query_map(params![date], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        match nearest_rank_percentiles(&sorted) {
            None => {
                del.execute(params![date])?;
            }
            Some(p) => {
                upsert.execute(params![
                    date,
                    p.count as i64,
                    p.total,
                    p.mean,
                    p.min,
                    p.p10,
                    p.p25,
                    p.p50,
                    p.p75,
                    p.p90,
                    p.p99,
                    p.max,
                ])?;
            }
        }
    }
    Ok(())
}

fn recompute_activity_rollup_for_date_in_tx(tx: &Transaction<'_>, date: &str) -> Result<()> {
    let count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM transparent_activity WHERE date = ?1",
        params![date],
        |r| r.get(0),
    )?;

    if count == 0 {
        tx.execute(
            "DELETE FROM activity_daily_rollup WHERE date = ?1",
            params![date],
        )?;
    } else {
        tx.execute(
            "INSERT OR REPLACE INTO activity_daily_rollup (
                date,
                shielded_savings_zat, shielded_savings_count,
                shielded_fast_hop_zat, shielded_fast_hop_count,
                exchange_shaped_zat, exchange_shaped_count,
                ordinary_transparent_zat, ordinary_transparent_count
             )
             SELECT ?1,
                COALESCE(SUM(CASE WHEN is_shield = 1 AND dwell_secs >= ?2 THEN value_zat END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 1 AND dwell_secs >= ?2 THEN 1 END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 1 AND dwell_secs < ?2 THEN value_zat END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 1 AND dwell_secs < ?2 THEN 1 END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 0 AND is_sweep_shaped = 1 THEN value_zat END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 0 AND is_sweep_shaped = 1 THEN 1 END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 0 AND is_sweep_shaped = 0 THEN value_zat END), 0),
                COALESCE(SUM(CASE WHEN is_shield = 0 AND is_sweep_shaped = 0 THEN 1 END), 0)
             FROM transparent_activity
             WHERE date = ?1",
            params![date, SAVINGS_MIN_SECS],
        )?;
    }
    Ok(())
}

fn recompute_shield_hops_for_date_in_tx(
    tx: &Transaction<'_>,
    date: &str,
    delete_if_empty: bool,
) -> Result<()> {
    if delete_if_empty {
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM transparent_activity WHERE date = ?1",
            params![date],
            |r| r.get(0),
        )?;
        if remaining == 0 {
            tx.execute("DELETE FROM shield_hop_daily WHERE date = ?1", params![date])?;
            return Ok(());
        }
    }

    for (base_class, sweep_filter) in SHIELD_HOP_CUTS {
        let modal_value = match compute_shield_hop_cut(tx, date, sweep_filter, None)? {
            Some(stats) => {
                let top = stats.top_value_zat;
                write_shield_hop_row(tx, date, base_class, &stats)?;
                Some(top)
            }
            None => {
                write_empty_shield_hop_row(tx, date, base_class)?;
                None
            }
        };

        let norepeat_class = format!("{base_class}_norepeat");
        match modal_value {
            Some(exclude_val) => {
                match compute_shield_hop_cut(tx, date, sweep_filter, Some(exclude_val))? {
                    Some(stats) => write_shield_hop_row(tx, date, &norepeat_class, &stats)?,
                    None => write_empty_shield_hop_row(tx, date, &norepeat_class)?,
                }
            }
            None => write_empty_shield_hop_row(tx, date, &norepeat_class)?,
        }
    }
    Ok(())
}

fn recompute_tx_values_for_date_in_tx(
    tx: &Transaction<'_>,
    date: &str,
    delete_if_empty: bool,
) -> Result<()> {
    if delete_if_empty {
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tx_transparent_value WHERE date = ?1",
            params![date],
            |r| r.get(0),
        )?;
        if remaining == 0 {
            tx.execute("DELETE FROM tx_value_daily WHERE date = ?1", params![date])?;
            tx.execute("DELETE FROM tx_value_hist WHERE date = ?1", params![date])?;
            return Ok(());
        }
    }

    for (class, pred) in TX_VALUE_CUTS {
        let filter = format!("date = ?1 AND {pred}");
        let (n, total): (i64, i64) = tx.query_row(
            &format!(
                "SELECT COUNT(*), COALESCE(SUM(value_zat), 0)
                 FROM tx_transparent_value
                 WHERE {filter}"
            ),
            params![date],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        tx.execute(
            "DELETE FROM tx_value_hist WHERE date = ?1 AND class = ?2",
            params![date, class],
        )?;

        if n == 0 {
            tx.execute(
                "INSERT OR REPLACE INTO tx_value_daily (
                    date, class, tx_count, total_zat, min_zat,
                    p10_zat, p25_zat, p50_zat, p75_zat, p90_zat, p95_zat, p99_zat, p999_zat,
                    max_zat, top_value_zat, top_value_count
                 ) VALUES (?1, ?2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)",
                params![date, class],
            )?;
            continue;
        }

        let wanted: [i64; 8] = [
            pct_index(n, TX_VALUE_PCTS[0]),
            pct_index(n, TX_VALUE_PCTS[1]),
            pct_index(n, TX_VALUE_PCTS[2]),
            pct_index(n, TX_VALUE_PCTS[3]),
            pct_index(n, TX_VALUE_PCTS[4]),
            pct_index(n, TX_VALUE_PCTS[5]),
            pct_index(n, TX_VALUE_PCTS[6]),
            pct_index(n, TX_VALUE_PCTS[7]),
        ];
        let mut pcts = [0i64; 8];
        let (mut min_zat, mut max_zat) = (0i64, 0i64);
        let mut hist: BTreeMap<i64, (i64, i64)> = BTreeMap::new();

        {
            let mut stmt = tx.prepare(&format!(
                "SELECT value_zat FROM tx_transparent_value
                 WHERE {filter}
                 ORDER BY value_zat ASC"
            ))?;
            let mut rows = stmt.query(params![date])?;
            let mut i = 0i64;
            while let Some(row) = rows.next()? {
                let v: i64 = row.get(0)?;
                if i == 0 {
                    min_zat = v;
                }
                max_zat = v;
                for (slot, &w) in wanted.iter().enumerate() {
                    if i == w {
                        pcts[slot] = v;
                    }
                }
                let e = hist.entry(tx_value_bucket(v)).or_insert((0, 0));
                e.0 += 1;
                e.1 += v;
                i += 1;
            }
        }

        let (top_value_zat, top_value_count): (i64, i64) = tx.query_row(
            &format!(
                "SELECT value_zat, COUNT(*) AS c
                 FROM tx_transparent_value
                 WHERE {filter}
                 GROUP BY value_zat
                 ORDER BY c DESC, value_zat DESC
                 LIMIT 1"
            ),
            params![date],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        tx.execute(
            "INSERT OR REPLACE INTO tx_value_daily (
                date, class, tx_count, total_zat, min_zat,
                p10_zat, p25_zat, p50_zat, p75_zat, p90_zat, p95_zat, p99_zat, p999_zat,
                max_zat, top_value_zat, top_value_count
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                date,
                class,
                n,
                total,
                min_zat,
                pcts[0],
                pcts[1],
                pcts[2],
                pcts[3],
                pcts[4],
                pcts[5],
                pcts[6],
                pcts[7],
                max_zat,
                top_value_zat,
                top_value_count,
            ],
        )?;

        let mut ins_hist = tx.prepare_cached(
            "INSERT INTO tx_value_hist (date, class, bucket, tx_count, total_zat)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (bucket, (cnt, tot)) in hist {
            ins_hist.execute(params![date, class, bucket, cnt, tot])?;
        }
    }

    Ok(())
}

fn purge_secondary_in_tx(tx: &Transaction<'_>, min_height: i64) -> Result<usize> {
    let collect_dates = |sql: &str| -> Result<BTreeSet<String>> {
        let mut stmt = tx.prepare(sql)?;
        let rows = stmt
            .query_map(params![min_height], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().collect())
    };

    let fee_dates = collect_dates("SELECT DISTINCT date FROM block_fees WHERE height >= ?1")?;
    let act_dates =
        collect_dates("SELECT DISTINCT date FROM transparent_activity WHERE height >= ?1")?;
    let txv_dates =
        collect_dates("SELECT DISTINCT date FROM tx_transparent_value WHERE height >= ?1")?;

    let del_fees = tx.execute(
        "DELETE FROM block_fees WHERE height >= ?1",
        params![min_height],
    )?;
    let del_act = tx.execute(
        "DELETE FROM transparent_activity WHERE height >= ?1",
        params![min_height],
    )?;
    let del_txv = tx.execute(
        "DELETE FROM tx_transparent_value WHERE height >= ?1",
        params![min_height],
    )?;

    let clamped = min_height.saturating_sub(1).max(0);
    for key in [CURSOR_FEES, CURSOR_ACTIVITY, CURSOR_TX_VALUES] {
        if let Some(cur) = get_cursor_conn(tx, key)?
            && cur >= min_height
        {
            set_state_conn(tx, key, &clamped.to_string())?;
        }
    }

    if !fee_dates.is_empty() {
        let dates: Vec<String> = fee_dates.into_iter().collect();
        recompute_daily_fee_stats_in_tx(tx, &dates)?;
    }
    for date in &act_dates {
        recompute_activity_rollup_for_date_in_tx(tx, date)?;
        recompute_shield_hops_for_date_in_tx(tx, date, true)?;
    }
    for date in &txv_dates {
        recompute_tx_values_for_date_in_tx(tx, date, true)?;
    }

    Ok(del_fees + del_act + del_txv)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::thread;

    use tempfile::tempdir;

    use super::*;
    use crate::consensus::{ZATOSHIS_PER_ZEC, addr_hash, shielding_bucket};

    fn sample_pools(transparent: i64, orchard: i64, ironwood: i64) -> PoolBalances {
        PoolBalances {
            transparent_zat: transparent,
            sprout_zat: 100,
            sapling_zat: 200,
            orchard_zat: orchard,
            ironwood_zat: ironwood,
            lockbox_zat: 50,
            fdldf_zat: 25,
            total_supply_zat: transparent + 100 + 200 + orchard + ironwood + 50 + 25,
        }
    }

    fn sample_block_stats(height: i64, time: i64, hash: &str) -> BlockStats {
        BlockStats {
            height,
            hash: hash.to_string(),
            time,
            size: 1234,
            difficulty: 42.5,
            tx_count: 5,
            tx_transparent_only: 2,
            tx_shielding: 1,
            tx_deshielding: 1,
            tx_fully_shielded: 1,
            tx_mixed: 0,
            shielded_tx_count: 3,
            transparent_inputs: 4,
            transparent_outputs: 6,
            transparent_volume_zat: 500_000_000,
            coinbase_zat: 156_250_000,
            joinsplit_count: 0,
            sapling_spends: 1,
            sapling_outputs: 2,
            orchard_actions: 4,
            orchard_actions_shielded: 2,
            ironwood_actions: 1,
            total_shielded_actions: 8,
            sprout_inflow_zat: 0,
            sprout_outflow_zat: 0,
            sapling_inflow_zat: 10_000_000,
            sapling_outflow_zat: 5_000_000,
            orchard_inflow_zat: 20_000_000,
            orchard_outflow_zat: 0,
            ironwood_inflow_zat: 30_000_000,
            ironwood_outflow_zat: 0,
            round_deshield_count: 1,
            total_deshield_count: 2,
            end_pools: Some(sample_pools(1_000_000, 500_000, 250_000)),
            unknown_pools: Vec::new(),
        }
    }

    #[test]
    fn on_disk_wal_and_concurrent_read_pool() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("metrics.db");
        let store = Store::open(&db_path).unwrap();
        assert!(!store.is_memory());
        assert_eq!(store.readers().size(), READ_POOL_SIZE);

        // Verify WAL mode is active on the writer.
        let mode: String = store
            .lock_writer()
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        // Write some blocks so readers see committed state.
        let (day_start, _) = date_bounds_utc("2026-12-20").unwrap();
        let entries: Vec<BlockBatchEntry> = (100..120)
            .map(|h| BlockBatchEntry {
                stats: sample_block_stats(h, day_start + (h - 100) * 25, &format!("hash_{h}")),
                flows: vec![BlockFlow {
                    height: h,
                    tx_idx: 1,
                    flow_idx: 0,
                    pool: Pool::Orchard,
                    direction: FlowDirection::Shield,
                    amount_zat: 20_000_000,
                }],
                pool_transfers: vec![PoolTransfer {
                    height: h,
                    from_pool: Pool::Transparent,
                    to_pool: Pool::Orchard,
                    amount_zat: 20_000_000,
                }],
                ironwood_sources: vec![],
                ironwood_txs: vec![],
                date: "2026-12-20".to_string(),
            })
            .collect();
        store.write_block_batch(&entries, Some(119)).unwrap();

        // Spawn 16 concurrent reader threads exercising the 8-connection pool.
        let mut handles = Vec::new();
        for t in 0..16 {
            let s = store.clone_handle();
            handles.push(thread::spawn(move || {
                for i in 0..20 {
                    let h = 100 + ((t + i) % 20) as i64;
                    let b = s.get_block_stats(h).unwrap().unwrap();
                    assert_eq!(b.height, h);
                    assert_eq!(b.hash, format!("hash_{h}"));
                }
                s.status().unwrap()
            }));
        }

        for h in handles {
            let st = h.join().unwrap();
            assert_eq!(st.block_count, 20);
            assert_eq!(st.block_cursor, Some(119));
            assert_eq!(st.min_height, Some(100));
            assert_eq!(st.max_height, Some(119));
        }

        // Verify ReadPool recovers cleanly from a poisoned slot.
        let pool = ReadPool::new(vec![
            Connection::open_in_memory().unwrap(),
            Connection::open_in_memory().unwrap(),
        ]);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = pool.lock().unwrap();
            panic!("intentional poison");
        }));
        for _ in 0..4 {
            let conn = pool.lock_recover();
            let one: i64 = conn.query_row("SELECT 1", [], |r| r.get(0)).unwrap();
            assert_eq!(one, 1);
        }
    }

    #[test]
    fn reorg_height_replacement_moves_dates_and_cleans_children() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.is_memory());

        let (d1_start, _) = date_bounds_utc("2026-08-01").unwrap();
        let (d2_start, _) = date_bounds_utc("2026-08-02").unwrap();

        // Original block 500 at 2026-08-01 23:59:50 UTC.
        let orig = BlockBatchEntry {
            stats: sample_block_stats(500, d1_start + 86_390, "orig_hash"),
            flows: vec![
                BlockFlow {
                    height: 500,
                    tx_idx: 1,
                    flow_idx: 0,
                    pool: Pool::Sapling,
                    direction: FlowDirection::Shield,
                    amount_zat: 50_000_000,
                },
                BlockFlow {
                    height: 500,
                    tx_idx: 2,
                    flow_idx: 0,
                    pool: Pool::Orchard,
                    direction: FlowDirection::Deshield,
                    amount_zat: 100_000_000,
                },
            ],
            pool_transfers: vec![PoolTransfer {
                height: 500,
                from_pool: Pool::Transparent,
                to_pool: Pool::Sapling,
                amount_zat: 50_000_000,
            }],
            ironwood_sources: vec![IronwoodSourceFlow {
                height: 500,
                pool: Pool::Orchard,
                inflow_zat: 77_000_000,
            }],
            ironwood_txs: vec![IronwoodTxFlow {
                height: 500,
                txid: "tx_old".to_string(),
                inflow_zat: 77_000_000,
            }],
            date: "2026-08-01".to_string(),
        };
        store.write_block_batch(&[orig], Some(500)).unwrap();
        assert_eq!(store.get_dirty_dates().unwrap(), vec!["2026-08-01"]);

        // Simulate daily aggregator clearing 2026-08-01 before the reorg arrives.
        store.clear_dirty_date("2026-08-01").unwrap();
        assert!(store.get_dirty_dates().unwrap().is_empty());

        // Reorged block 500 lands at 2026-08-02 00:00:15 UTC with completely different children.
        let reorged = BlockBatchEntry {
            stats: sample_block_stats(500, d2_start + 15, "reorg_hash"),
            flows: vec![BlockFlow {
                height: 500,
                tx_idx: 1,
                flow_idx: 0,
                pool: Pool::Orchard,
                direction: FlowDirection::Shield,
                amount_zat: 900_000_000,
            }],
            pool_transfers: vec![PoolTransfer {
                height: 500,
                from_pool: Pool::Orchard,
                to_pool: Pool::Ironwood,
                amount_zat: 900_000_000,
            }],
            ironwood_sources: vec![IronwoodSourceFlow {
                height: 500,
                pool: Pool::Transparent,
                inflow_zat: 123_000_000,
            }],
            ironwood_txs: vec![IronwoodTxFlow {
                height: 500,
                txid: "tx_new".to_string(),
                inflow_zat: 123_000_000,
            }],
            date: "2026-08-02".to_string(),
        };
        store.write_block_batch(&[reorged], Some(500)).unwrap();

        // BOTH old date (2026-08-01) and new date (2026-08-02) must be dirty.
        assert_eq!(
            store.get_dirty_dates().unwrap(),
            vec!["2026-08-01", "2026-08-02"]
        );

        // Old date has no blocks; new date has the reorged block.
        assert!(store.get_blocks_for_date("2026-08-01").unwrap().is_empty());
        let d2_blocks = store.get_blocks_for_date("2026-08-02").unwrap();
        assert_eq!(d2_blocks.len(), 1);
        assert_eq!(d2_blocks[0].hash, "reorg_hash");

        // Old child rows must be completely gone (no ghost transfers/flows/ironwood rows).
        let transfers = store.get_pool_transfers_for_block(500).unwrap();
        assert_eq!(transfers.len(), 1);
        assert_eq!(transfers[0].from_pool, Pool::Orchard);
        assert_eq!(transfers[0].to_pool, Pool::Ironwood);
        assert_eq!(transfers[0].amount_zat, 900_000_000);

        let iw_totals = store.get_ironwood_source_totals().unwrap();
        assert_eq!(iw_totals.len(), 1);
        assert_eq!(iw_totals.get(&Pool::Transparent), Some(&123_000_000));
        assert_eq!(store.get_ironwood_tx_amounts().unwrap(), vec![123_000_000]);

        let hist = store.get_shielding_histogram().unwrap();
        // Now includes both Orchard block_flow AND Ironwood ironwood_tx_flow via UNION ALL!
        assert_eq!(hist.len(), 2);
        let orch = hist.iter().find(|r| r.pool == Pool::Orchard).unwrap();
        assert_eq!(orch.bucket, "5-10");
        assert_eq!(orch.cumulative_tx_count, 1);
        let iw = hist.iter().find(|r| r.pool == Pool::Ironwood).unwrap();
        assert_eq!(iw.direction, FlowDirection::Shield);
        assert_eq!(iw.bucket, "1-2");
        assert_eq!(iw.cumulative_tx_count, 1);
    }

    #[test]
    fn block_queries_daily_stats_and_audit_helpers() {
        let store = Store::open_in_memory().unwrap();
        let (d1, _) = date_bounds_utc("2026-11-10").unwrap();
        let (d2, _) = date_bounds_utc("2026-11-11").unwrap();

        let b1 = sample_block_stats(10, d1 + 100, "h10");
        let mut b2 = sample_block_stats(11, d1 + 200, "h11");
        // Introduce an intentional pool conservation violation on block 11.
        b2.end_pools.as_mut().unwrap().total_supply_zat += 1;

        let mut b3 = sample_block_stats(12, d2 + 50, "h12");
        // Introduce an intentional 5-way tx partition violation on block 12.
        b3.tx_count = 99;

        store
            .write_block_batch(
                &[
                    BlockBatchEntry {
                        stats: b1.clone(),
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![
                            IronwoodSourceFlow {
                                height: 10,
                                pool: Pool::Transparent,
                                inflow_zat: 1_000,
                            },
                            IronwoodSourceFlow {
                                height: 10,
                                pool: Pool::Orchard,
                                inflow_zat: 4_000,
                            },
                        ],
                        ironwood_txs: vec![],
                        date: "2026-11-10".to_string(),
                    },
                    BlockBatchEntry {
                        stats: b2,
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-11-10".to_string(),
                    },
                    BlockBatchEntry {
                        stats: b3,
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-11-11".to_string(),
                    },
                ],
                Some(12),
            )
            .unwrap();

        assert_eq!(store.min_max_block_height().unwrap(), Some((10, 12)));
        assert_eq!(store.latest_block().unwrap().unwrap().height, 12);
        assert_eq!(store.get_block_range(10, 11).unwrap().len(), 2);
        assert_eq!(
            store.block_at_or_before_time(d1 + 150).unwrap().unwrap().height,
            10
        );
        assert!(store.block_at_or_before_time(d1).unwrap().is_none());

        assert_eq!(store.count_block_pool_conservation_violations().unwrap(), 1);
        assert_eq!(store.count_block_tx_partition_violations().unwrap(), 1);
        assert_eq!(
            store.get_dates_with_blocks().unwrap(),
            vec!["2026-11-10", "2026-11-11"]
        );

        assert_eq!(
            store.get_ironwood_inflow_for_date("2026-11-10").unwrap(),
            (5_000, 4_000)
        );
        assert_eq!(
            store.get_ironwood_daily().unwrap(),
            vec![IronwoodDailySourceRow {
                date: "2026-11-10".to_string(),
                orchard_zat: 4_000,
                shielded_zat: 4_000,
                total_zat: 5_000,
            }]
        );

        // Daily stats round-trip including end_nsm_zat.
        let ds = DailyStats {
            date: "2026-11-10".to_string(),
            block_start: 10,
            block_end: 11,
            block_count: 2,
            total_block_bytes: 2468,
            avg_difficulty: 42.5,
            ironwood_inflow_shielded_zat: 4_000,
            end_pools: sample_pools(10_000, 20_000, 30_000),
            end_nsm_zat: Some(36_858_445_520),
            ..DailyStats::default()
        };
        store.upsert_daily_stats(&ds).unwrap();
        assert_eq!(store.get_daily_stat("2026-11-10").unwrap(), Some(ds.clone()));
        assert_eq!(
            store
                .get_daily_stats(Some("2026-11-01"), Some("2026-11-10"))
                .unwrap(),
            vec![ds]
        );
    }

    #[test]
    fn fee_percentiles_and_caches() {
        let store = Store::open_in_memory().unwrap();
        // 10 fees: 1_000, 2_000, ..., 10_000
        let fees: Vec<(i64, i64, String, i64)> = (1..=10)
            .map(|i| (100, i, "2026-05-01".to_string(), i * 1_000))
            .collect();
        store.write_fee_batch(&fees, Some((100, 100)), Some(100)).unwrap();
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), Some(100));
        assert_eq!(store.min_fee_height().unwrap(), Some(100));

        store
            .recompute_daily_fee_stats(&["2026-05-01".to_string(), "2026-05-02".to_string()])
            .unwrap();

        let stats = store.get_daily_fee_stats(None, None).unwrap();
        assert_eq!(stats.len(), 1);
        let d = &stats[0];
        assert_eq!(d.date, "2026-05-01");
        assert_eq!(d.tx_count, 10);
        assert_eq!(d.total_fee_zat, 55_000);
        assert_eq!(d.mean_fee_zat, 5_500.0);
        assert_eq!(d.min_fee_zat, 1_000);
        assert_eq!(d.p10_fee_zat, 2_000); // round(0.10 * 9) = 1 -> 2_000
        assert_eq!(d.p25_fee_zat, 3_000); // round(0.25 * 9) = 2 -> 3_000
        assert_eq!(d.median_fee_zat, 6_000); // round(0.50 * 9) = 5 -> 6_000
        assert_eq!(d.p75_fee_zat, 8_000); // round(0.75 * 9) = 7 -> 8_000
        assert_eq!(d.p90_fee_zat, 9_000); // round(0.90 * 9) = 8 -> 9_000
        assert_eq!(d.p99_fee_zat, 10_000); // round(0.99 * 9) = 9 -> 10_000
        assert_eq!(d.max_fee_zat, 10_000);

        // Resolved tx & header caches.
        let cached = CachedTx {
            txid: "abc123".to_string(),
            blockhash: Some("blk999".to_string()),
            block_time: Some(1_700_000_000),
            deshields: true,
            vout_values: vec![(0, 100_000_000), (1, 50_000)],
        };
        store.put_cached_txs(std::slice::from_ref(&cached)).unwrap();
        assert_eq!(store.get_cached_tx("abc123").unwrap(), Some(cached));
        assert!(store.get_cached_tx("missing").unwrap().is_none());

        store
            .put_cached_headers(&[("blk999".to_string(), 2_500_000, 1_700_000_000)])
            .unwrap();
        assert_eq!(
            store.get_cached_header("blk999").unwrap(),
            Some((2_500_000, 1_700_000_000))
        );
    }

    #[test]
    fn daily_pool_transfers_and_state_helpers() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.get_state("custom").unwrap().is_none());
        store.set_state("custom", "ok").unwrap();
        assert_eq!(store.get_state("custom").unwrap().as_deref(), Some("ok"));

        store.set_cursor(CURSOR_BLOCKS, 42).unwrap();
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(42));
        store.mark_date_dirty("2026-12-01").unwrap();
        assert_eq!(store.get_dirty_dates().unwrap(), vec!["2026-12-01"]);

        let (d1, _) = date_bounds_utc("2026-12-01").unwrap();
        let (d2, _) = date_bounds_utc("2026-12-02").unwrap();
        store
            .write_block_batch(
                &[
                    BlockBatchEntry {
                        stats: sample_block_stats(1, d1 + 10, "b1"),
                        flows: vec![],
                        pool_transfers: vec![PoolTransfer {
                            height: 1,
                            from_pool: Pool::Transparent,
                            to_pool: Pool::Orchard,
                            amount_zat: 100,
                        }],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-12-01".to_string(),
                    },
                    BlockBatchEntry {
                        stats: sample_block_stats(2, d1 + 60, "b2"),
                        flows: vec![],
                        pool_transfers: vec![PoolTransfer {
                            height: 2,
                            from_pool: Pool::Transparent,
                            to_pool: Pool::Orchard,
                            amount_zat: 250,
                        }],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-12-01".to_string(),
                    },
                    BlockBatchEntry {
                        stats: sample_block_stats(3, d2 + 10, "b3"),
                        flows: vec![],
                        pool_transfers: vec![PoolTransfer {
                            height: 3,
                            from_pool: Pool::Orchard,
                            to_pool: Pool::Ironwood,
                            amount_zat: 500,
                        }],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-12-02".to_string(),
                    },
                ],
                Some(3),
            )
            .unwrap();

        let all = store.get_daily_pool_transfers(None, None).unwrap();
        assert_eq!(
            all,
            vec![
                DailyPoolTransfer {
                    date: "2026-12-01".to_string(),
                    from_pool: Pool::Transparent,
                    to_pool: Pool::Orchard,
                    amount_zat: 350,
                },
                DailyPoolTransfer {
                    date: "2026-12-02".to_string(),
                    from_pool: Pool::Orchard,
                    to_pool: Pool::Ironwood,
                    amount_zat: 500,
                },
            ]
        );
        let d2_only = store
            .get_daily_pool_transfers(Some("2026-12-02"), Some("2026-12-02"))
            .unwrap();
        assert_eq!(d2_only.len(), 1);
        assert_eq!(d2_only[0].amount_zat, 500);
    }

    #[test]
    fn address_deduplication_across_batches() {
        let store = Store::open_in_memory().unwrap();
        let mk = |addr: &str, kind: ScriptKind, cb: bool| AddressOutput {
            address: addr.to_string(),
            addr_hash: addr_hash(addr),
            script_type: kind,
            is_coinbase: cb,
        };

        // Batch 1: addrA appears twice in same block, addrB is P2SH coinbase.
        let batch1 = vec![(
            10,
            "2026-01-01".to_string(),
            vec![
                mk("t1Alpha", ScriptKind::P2pkh, false),
                mk("t1Alpha", ScriptKind::P2pkh, false),
                mk("t3Beta", ScriptKind::P2sh, true),
            ],
        )];
        store.apply_address_batch(&batch1, 10).unwrap();

        // Batch 2: addrA re-appears on same day + addrC new on same day + addrB re-appears on day 2 + addrD new on day 2.
        let batch2 = vec![
            (
                11,
                "2026-01-01".to_string(),
                vec![
                    mk("t1Alpha", ScriptKind::P2pkh, false),
                    mk("t1Gamma", ScriptKind::P2pkh, true),
                ],
            ),
            (
                12,
                "2026-01-02".to_string(),
                vec![
                    mk("t3Beta", ScriptKind::P2sh, false),
                    mk("t1Delta", ScriptKind::Other, false),
                ],
            ),
        ];
        store.apply_address_batch(&batch2, 12).unwrap();

        assert_eq!(store.get_cursor(CURSOR_ADDRESSES).unwrap(), Some(12));
        let daily = store.get_daily_new_addresses(None, None).unwrap();
        assert_eq!(
            daily,
            vec![
                DailyNewAddresses {
                    date: "2026-01-01".to_string(),
                    new_total: 3, // Alpha, Beta, Gamma
                    new_p2pkh: 2, // Alpha, Gamma
                    new_p2sh: 1,  // Beta
                    new_coinbase: 2, // Beta, Gamma
                },
                DailyNewAddresses {
                    date: "2026-01-02".to_string(),
                    new_total: 1, // Delta only (Beta already seen on day 1)
                    new_p2pkh: 0,
                    new_p2sh: 0,
                    new_coinbase: 0,
                },
            ]
        );
    }

    #[test]
    fn utxo_spend_create_and_cohort_bucketing() {
        let store = Store::open_in_memory().unwrap();

        // Tip is post-NU7 so we exercise all three era spacing rates (576, 1152, 3456).
        let tip = NU7_HEIGHT + 34_560; // 10 days after NU7

        // Create UTXOs spanning all 5 age bands, plus one that is created AND spent in the same batch.
        let creates = vec![
            // <30d: created at tip - 10*3456 = NU7_HEIGHT (age = 10d)
            ("tx_young".to_string(), 0, 100, NU7_HEIGHT),
            // 30-180d: ~100 days old -> 90 days before NU7 at 1152/day
            ("tx_mid".to_string(), 0, 200, NU7_HEIGHT - 90 * 1_152),
            // 180d-1y: ~250 days old -> 240 days before NU7 at 1152/day
            ("tx_halfyr".to_string(), 0, 300, NU7_HEIGHT - 240 * 1_152),
            // 1-3y: ~500 days old -> 490 days before NU7 at 1152/day
            ("tx_2y".to_string(), 0, 400, NU7_HEIGHT - 490 * 1_152),
            // 3y+: pre-Blossom coin at height 100_000 (many years old)
            ("tx_ancient".to_string(), 0, 500, 100_000),
            // Created and spent within the same batch -> must NOT survive in utxo_set.
            ("tx_ephemeral".to_string(), 1, 9_999, tip - 1),
        ];
        let spends = vec![("tx_ephemeral".to_string(), 1)];

        store.apply_utxo_batch(&spends, &creates, tip).unwrap();
        assert_eq!(store.get_cursor(CURSOR_UTXO).unwrap(), Some(tip));
        assert_eq!(store.utxo_summary().unwrap(), (1_500, 5));

        let cohorts = store.snapshot_utxo_cohorts("2026-11-16", tip).unwrap();
        assert_eq!(
            cohorts,
            vec![
                UtxoCohortRow {
                    date: "2026-11-16".to_string(),
                    cohort: "<30d".to_string(),
                    total_zat: 100,
                    utxo_count: 1,
                },
                UtxoCohortRow {
                    date: "2026-11-16".to_string(),
                    cohort: "30-180d".to_string(),
                    total_zat: 200,
                    utxo_count: 1,
                },
                UtxoCohortRow {
                    date: "2026-11-16".to_string(),
                    cohort: "180d-1y".to_string(),
                    total_zat: 300,
                    utxo_count: 1,
                },
                UtxoCohortRow {
                    date: "2026-11-16".to_string(),
                    cohort: "1-3y".to_string(),
                    total_zat: 400,
                    utxo_count: 1,
                },
                UtxoCohortRow {
                    date: "2026-11-16".to_string(),
                    cohort: "3y+".to_string(),
                    total_zat: 500,
                    utxo_count: 1,
                },
            ]
        );
        assert_eq!(
            store.get_utxo_cohorts(Some("2026-11-16"), Some("2026-11-16")).unwrap(),
            cohorts
        );

        // Spend one historical UTXO in a subsequent batch and re-snapshot.
        store
            .apply_utxo_batch(&[("tx_young".to_string(), 0)], &[], tip + 1)
            .unwrap();
        assert_eq!(store.utxo_summary().unwrap(), (1_400, 4));
        let updated = store.snapshot_utxo_cohorts("2026-11-16", tip + 1).unwrap();
        assert_eq!(updated.len(), 4);
        assert!(updated.iter().all(|c| c.cohort != "<30d"));
    }

    #[test]
    fn shield_hop_six_cut_calculation() {
        let store = Store::open_in_memory().unwrap();
        let date = "2026-09-10";

        // Build a synthetic day with:
        // - 5 sweep-shaped hops at modal 12_500_000 (0.125 ZEC), dwell = 60s
        // - 1 sweep-shaped hop at 50_000_000 (0.5 ZEC), dwell = 300s
        // - 2 single hops at 100_000_000 (1.0 ZEC), dwell = 600s
        // - 1 single hop at 200_000_000 (2.0 ZEC), dwell = 1_200s
        // - 1 non-shield transparent spend (must be ignored completely!)
        let mut rows = Vec::new();
        for i in 0..5 {
            rows.push(TransparentActivityRow {
                height: 3_000_000,
                tx_idx: 1,
                vin_idx: i,
                date: date.to_string(),
                value_zat: 12_500_000,
                dwell_secs: 60,
                is_shield: true,
                origin_deshielded: false,
                is_sweep_shaped: true,
            });
        }
        rows.push(TransparentActivityRow {
            height: 3_000_000,
            tx_idx: 2,
            vin_idx: 0,
            date: date.to_string(),
            value_zat: 50_000_000,
            dwell_secs: 300,
            is_shield: true,
            origin_deshielded: false,
            is_sweep_shaped: true,
        });
        for i in 0..2 {
            rows.push(TransparentActivityRow {
                height: 3_000_001,
                tx_idx: 1,
                vin_idx: i,
                date: date.to_string(),
                value_zat: 100_000_000,
                dwell_secs: 600,
                is_shield: true,
                origin_deshielded: true,
                is_sweep_shaped: false,
            });
        }
        rows.push(TransparentActivityRow {
            height: 3_000_001,
            tx_idx: 2,
            vin_idx: 0,
            date: date.to_string(),
            value_zat: 200_000_000,
            dwell_secs: 1_200,
            is_shield: true,
            origin_deshielded: false,
            is_sweep_shaped: false,
        });
        rows.push(TransparentActivityRow {
            height: 3_000_001,
            tx_idx: 3,
            vin_idx: 0,
            date: date.to_string(),
            value_zat: 999_000_000,
            dwell_secs: 10,
            is_shield: false,
            origin_deshielded: false,
            is_sweep_shaped: false,
        });

        store
            .write_activity_batch(&rows, Some((3_000_000, 3_000_001)), Some(3_000_001))
            .unwrap();
        assert_eq!(store.get_cursor(CURSOR_ACTIVITY).unwrap(), Some(3_000_001));
        assert_eq!(store.min_activity_height().unwrap(), Some(3_000_000));

        store.recompute_shield_hops_for_date(date).unwrap();

        let all_cuts = store
            .get_shield_hop_daily(None, Some(date), Some(date))
            .unwrap();
        assert_eq!(all_cuts.len(), 6);

        let by_class: BTreeMap<String, DailyShieldHopStats> = all_cuts
            .into_iter()
            .map(|r| (r.class.clone(), r))
            .collect();

        // "all": 9 shield hops; modal is 12_500_000 (count 5).
        // Sorted values: [12.5M x5, 50M, 100M, 100M, 200M] -> median idx = round(0.5*8) = 4 -> 12.5M.
        let cut_all = &by_class["all"];
        assert_eq!(cut_all.hop_count, 9);
        assert_eq!(cut_all.total_zat, 512_500_000);
        assert_eq!(cut_all.min_zat, 12_500_000);
        assert_eq!(cut_all.p50_zat, 12_500_000);
        assert_eq!(cut_all.max_zat, 200_000_000);
        assert_eq!(cut_all.top_value_zat, 12_500_000);
        assert_eq!(cut_all.top_value_count, 5);
        assert_eq!(cut_all.dwell_p50_secs, 60);

        // "all_norepeat": drops 12_500_000 -> [50M, 100M, 100M, 200M] (4 hops).
        // Median idx = round(0.5*3) = 2 -> 100M; dwell sorted [300, 600, 600, 1200] -> idx 2 -> 600.
        // Runner-up modal is 100M (count 2).
        let cut_all_nr = &by_class["all_norepeat"];
        assert_eq!(cut_all_nr.hop_count, 4);
        assert_eq!(cut_all_nr.total_zat, 450_000_000);
        assert_eq!(cut_all_nr.min_zat, 50_000_000);
        assert_eq!(cut_all_nr.p50_zat, 100_000_000);
        assert_eq!(cut_all_nr.max_zat, 200_000_000);
        assert_eq!(cut_all_nr.top_value_zat, 100_000_000);
        assert_eq!(cut_all_nr.top_value_count, 2);
        assert_eq!(cut_all_nr.dwell_p50_secs, 600);

        // "single": [100M, 100M, 200M] -> modal 100M (count 2).
        let cut_single = &by_class["single"];
        assert_eq!(cut_single.hop_count, 3);
        assert_eq!(cut_single.p50_zat, 100_000_000);
        assert_eq!(cut_single.top_value_zat, 100_000_000);
        assert_eq!(cut_single.top_value_count, 2);
        assert_eq!(cut_single.dwell_p50_secs, 600);

        // "single_norepeat": drops 100M -> [200M].
        let cut_single_nr = &by_class["single_norepeat"];
        assert_eq!(cut_single_nr.hop_count, 1);
        assert_eq!(cut_single_nr.p50_zat, 200_000_000);
        assert_eq!(cut_single_nr.top_value_zat, 200_000_000);
        assert_eq!(cut_single_nr.top_value_count, 1);
        assert_eq!(cut_single_nr.dwell_p50_secs, 1_200);

        // "sweep": [12.5M x5, 50M] -> modal 12.5M (count 5).
        let cut_sweep = &by_class["sweep"];
        assert_eq!(cut_sweep.hop_count, 6);
        assert_eq!(cut_sweep.p50_zat, 12_500_000);
        assert_eq!(cut_sweep.top_value_zat, 12_500_000);
        assert_eq!(cut_sweep.top_value_count, 5);
        assert_eq!(cut_sweep.dwell_p50_secs, 60);

        // "sweep_norepeat": drops 12.5M -> [50M].
        let cut_sweep_nr = &by_class["sweep_norepeat"];
        assert_eq!(cut_sweep_nr.hop_count, 1);
        assert_eq!(cut_sweep_nr.p50_zat, 50_000_000);
        assert_eq!(cut_sweep_nr.dwell_p50_secs, 300);

        // Filtering by class returns only that cut.
        let only_single = store
            .get_shield_hop_daily(Some("single_norepeat"), None, None)
            .unwrap();
        assert_eq!(only_single.len(), 1);
        assert_eq!(only_single[0].hop_count, 1);

        // Empty day writes 6 explicit zero rows.
        store.recompute_shield_hops_for_date("2026-09-11").unwrap();
        let empty = store
            .get_shield_hop_daily(None, Some("2026-09-11"), Some("2026-09-11"))
            .unwrap();
        assert_eq!(empty.len(), 6);
        assert!(empty.iter().all(|r| r.hop_count == 0 && r.mean_zat == 0.0));
    }

    #[test]
    fn coin_age_founders_and_histogram_bucket_boundaries() {
        let store = Store::open_in_memory().unwrap();

        // Pool coin age round-trip.
        let ages = vec![
            DailyPoolCoinAge {
                date: "2026-10-01".to_string(),
                pool: Pool::Orchard,
                pool_size_zat: 2_000_000 * ZATOSHIS_PER_ZEC,
                coin_days: 500_000_000.0,
                avg_age_days: 250.0,
            },
            DailyPoolCoinAge {
                date: "2026-10-01".to_string(),
                pool: Pool::Sapling,
                pool_size_zat: 500_000 * ZATOSHIS_PER_ZEC,
                coin_days: 200_000_000.0,
                avg_age_days: 400.0,
            },
        ];
        store.upsert_pool_coin_ages(&ages).unwrap();
        let got_ages = store
            .get_pool_coin_ages(Some("2026-10-01"), Some("2026-10-01"))
            .unwrap();
        assert_eq!(got_ages.len(), 2);

        // Founders address round-trip + status coverage count.
        let fr = FoundersAddressRow {
            address: "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd".to_string(),
            balance_zat: 0,
            received_zat: 4_375_000_000_000,
            updated_at: 1_760_000_000,
        };
        store.upsert_founders_address(&fr).unwrap();
        assert_eq!(store.get_founders_addresses().unwrap(), vec![fr]);
        assert_eq!(store.status().unwrap().founders_covered, 1);

        // Verify every SQL shielding histogram bucket matches consensus::shielding_bucket.
        let probe_amounts = [
            1,
            999_999,
            1_000_000,
            10_000_000,
            50_000_000,
            100_000_000,
            200_000_000,
            500_000_000,
            1_000_000_000,
            2_500_000_000,
            5_000_000_000,
            10_000_000_000,
            50_000_000_000,
            100_000_000_000,
            1_000_000_000_000,
            5_000_000_000_000,
        ];
        let (ts, _) = date_bounds_utc("2026-10-01").unwrap();
        let flows: Vec<BlockFlow> = probe_amounts
            .iter()
            .enumerate()
            .map(|(i, &amt)| BlockFlow {
                height: 1,
                tx_idx: i as i64,
                flow_idx: 0,
                pool: Pool::Orchard,
                direction: FlowDirection::Shield,
                amount_zat: amt,
            })
            .collect();
        store
            .write_block_batch(
                &[BlockBatchEntry {
                    stats: sample_block_stats(1, ts + 10, "h1"),
                    flows,
                    pool_transfers: vec![],
                    ironwood_sources: vec![],
                    ironwood_txs: vec![],
                    date: "2026-10-01".to_string(),
                }],
                Some(1),
            )
            .unwrap();

        let mut expected: BTreeMap<&str, i64> = BTreeMap::new();
        for &amt in &probe_amounts {
            *expected.entry(shielding_bucket(amt)).or_insert(0) += 1;
        }
        let hist = store.get_shielding_histogram().unwrap();
        assert_eq!(hist.len(), expected.len());
        for row in hist {
            assert_eq!(
                Some(&row.cumulative_tx_count),
                expected.get(row.bucket.as_str()),
                "mismatch on bucket {}",
                row.bucket
            );
        }
    }

    #[test]
    fn dirty_date_compare_and_delete_purge_above_and_pool_preservation() {
        let store = Store::open_in_memory().unwrap();
        let (d1, _) = date_bounds_utc("2026-12-01").unwrap();
        let (d2, _) = date_bounds_utc("2026-12-02").unwrap();

        let mut s10 = sample_block_stats(10, d1 + 10, "h10");
        s10.unknown_pools = vec!["future_pool_v9".to_string()];

        store
            .write_block_batch(
                &[
                    BlockBatchEntry {
                        stats: s10,
                        flows: vec![
                            BlockFlow {
                                height: 10,
                                tx_idx: 1,
                                flow_idx: 0,
                                pool: Pool::Sprout,
                                direction: FlowDirection::Shield,
                                amount_zat: 50_000_000,
                            },
                            BlockFlow {
                                height: 10,
                                tx_idx: 1,
                                flow_idx: 1,
                                pool: Pool::Sprout,
                                direction: FlowDirection::Shield,
                                amount_zat: 75_000_000,
                            },
                        ],
                        pool_transfers: vec![],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-12-01".to_string(),
                    },
                    BlockBatchEntry {
                        stats: sample_block_stats(11, d2 + 10, "h11"),
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![IronwoodSourceFlow {
                            height: 11,
                            pool: Pool::Orchard,
                            inflow_zat: 500_000_000,
                        }],
                        ironwood_txs: vec![IronwoodTxFlow {
                            height: 11,
                            txid: "iw_h11".to_string(),
                            inflow_zat: 500_000_000,
                        }],
                        date: "2026-12-02".to_string(),
                    },
                ],
                Some(11),
            )
            .unwrap();

        // Unknown pool persisted in sync_state.
        assert_eq!(
            store.get_state(STATE_UNKNOWN_POOL_ID).unwrap().as_deref(),
            Some("future_pool_v9")
        );

        // Both Sprout JoinSplits (flow_idx 0 and 1) survived in block_flows!
        let hist = store.get_shielding_histogram().unwrap();
        let sprout_cnt: i64 = hist
            .iter()
            .filter(|r| r.pool == Pool::Sprout)
            .map(|r| r.cumulative_tx_count)
            .sum();
        assert_eq!(sprout_cnt, 2);

        // Compare-and-delete on dirty_dates: clearing with stale token 9 keeps token 10.
        assert_eq!(
            store.get_dirty_dates_with_tokens().unwrap(),
            vec![
                ("2026-12-01".to_string(), 10),
                ("2026-12-02".to_string(), 11),
            ]
        );
        store.clear_dirty_date_if_le("2026-12-01", 9).unwrap();
        assert_eq!(store.get_dirty_dates().unwrap().len(), 2);
        store.clear_dirty_date_if_le("2026-12-01", 10).unwrap();
        assert_eq!(store.get_dirty_dates().unwrap(), vec!["2026-12-02"]);
        store.clear_dirty_date("2026-12-02").unwrap();

        // purge_blocks_above(10) removes block 11, its ironwood rows, marks 2026-12-02 dirty, and clamps cursor to 10.
        let purged = store.purge_blocks_above(10).unwrap();
        assert_eq!(purged, 1);
        assert!(store.get_block_stats(11).unwrap().is_none());
        assert!(store.get_ironwood_source_totals().unwrap().is_empty());
        assert!(store.get_ironwood_tx_amounts().unwrap().is_empty());
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(10));
        assert_eq!(store.get_dirty_dates().unwrap(), vec!["2026-12-02"]);

        // upsert_daily_stats preserves existing non-zero end_*_zat when new row has 0.
        let ds_full = DailyStats {
            date: "2026-12-01".to_string(),
            block_start: 10,
            block_end: 10,
            block_count: 1,
            end_pools: sample_pools(10_000, 20_000, 30_000),
            end_nsm_zat: Some(36_858_445_520),
            ..DailyStats::default()
        };
        store.upsert_daily_stats(&ds_full).unwrap();

        let ds_zero_pools = DailyStats {
            date: "2026-12-01".to_string(),
            block_start: 10,
            block_end: 10,
            block_count: 1,
            tx_count: 99,
            end_pools: PoolBalances {
                transparent_zat: 15_000, // updated
                ..PoolBalances::default() // others 0 -> must preserve existing!
            },
            end_nsm_zat: None, // must preserve existing!
            ..DailyStats::default()
        };
        store.upsert_daily_stats(&ds_zero_pools).unwrap();
        let after = store.get_daily_stat("2026-12-01").unwrap().unwrap();
        assert_eq!(after.tx_count, 99);
        assert_eq!(after.end_pools.transparent_zat, 15_000);
        assert_eq!(after.end_pools.orchard_zat, 20_000);
        assert_eq!(after.end_pools.ironwood_zat, 30_000);
        assert_eq!(after.end_nsm_zat, Some(36_858_445_520));

        // delete_daily_stats_for_date removes both daily_stats and pool_coin_age.
        store
            .upsert_pool_coin_ages(&[DailyPoolCoinAge {
                date: "2026-12-01".to_string(),
                pool: Pool::Orchard,
                pool_size_zat: 20_000,
                coin_days: 100.0,
                avg_age_days: 5.0,
            }])
            .unwrap();
        store.delete_daily_stats_for_date("2026-12-01").unwrap();
        assert!(store.get_daily_stat("2026-12-01").unwrap().is_none());
        assert!(store.get_pool_coin_ages(None, None).unwrap().is_empty());
    }

    #[test]
    fn reindex_range_cleanup_batched_caches_utxo_snapshot_and_ironwood_report() {
        let store = Store::open_in_memory().unwrap();

        // Fee batch re-index cleans stale rows across date shift and returns prior dates.
        let prior0 = store
            .write_fee_batch(
                &[
                    (100, 1, "2026-05-01".to_string(), 10_000),
                    (100, 2, "2026-05-01".to_string(), 20_000),
                ],
                Some((100, 100)),
                Some(100),
            )
            .unwrap();
        assert!(prior0.is_empty());

        let prior1 = store
            .write_fee_batch(
                &[(100, 1, "2026-05-02".to_string(), 50_000)],
                Some((100, 100)),
                Some(100),
            )
            .unwrap();
        assert_eq!(prior1, vec!["2026-05-01"]);
        store
            .recompute_daily_fee_stats(&["2026-05-01".to_string(), "2026-05-02".to_string()])
            .unwrap();
        let fee_days = store.get_daily_fee_stats(None, None).unwrap();
        assert_eq!(fee_days.len(), 1);
        assert_eq!(fee_days[0].date, "2026-05-02");
        assert_eq!(fee_days[0].total_fee_zat, 50_000);

        // Activity batch re-index cleans stale rows and returns prior dates.
        store
            .write_activity_batch(
                &[TransparentActivityRow {
                    height: 200,
                    tx_idx: 1,
                    vin_idx: 0,
                    date: "2026-05-01".to_string(),
                    value_zat: 100_000_000,
                    dwell_secs: 60,
                    is_shield: true,
                    origin_deshielded: false,
                    is_sweep_shaped: false,
                }],
                Some((200, 200)),
                Some(200),
            )
            .unwrap();
        let act_prior = store
            .write_activity_batch(&[], Some((200, 200)), Some(200))
            .unwrap();
        assert_eq!(act_prior, vec!["2026-05-01"]);
        assert_eq!(store.min_activity_height().unwrap(), None);

        // Batched tx & header cache lookups.
        let txs: Vec<CachedTx> = (0..3)
            .map(|i| CachedTx {
                txid: format!("tx_{i}"),
                blockhash: Some(format!("bh_{i}")),
                block_time: Some(1_700_000_000 + i),
                deshields: i % 2 == 0,
                vout_values: vec![(0, 1000 * (i + 1))],
            })
            .collect();
        store.put_cached_txs(&txs).unwrap();
        let got_txs = store
            .get_cached_txs(&["tx_0".into(), "tx_2".into(), "missing".into()])
            .unwrap();
        assert_eq!(got_txs.len(), 2);
        assert_eq!(got_txs["tx_2"].vout_values, vec![(0, 3000)]);

        store
            .put_cached_headers(&[
                ("bh_0".into(), 10, 1_700_000_010),
                ("bh_1".into(), 11, 1_700_000_020),
            ])
            .unwrap();
        let got_hdrs = store
            .get_cached_headers(&["bh_0".into(), "bh_1".into(), "missing".into()])
            .unwrap();
        assert_eq!(got_hdrs.len(), 2);
        assert_eq!(got_hdrs["bh_1"], (11, 1_700_000_020));

        // UTXO reconcile snapshot round-trip.
        assert!(store.get_utxo_reconcile_snapshot().unwrap().is_none());
        store
            .apply_utxo_batch(&[], &[("u1".into(), 0, 5_000, 10)], 10)
            .unwrap();
        let (val, cnt) = store.save_utxo_reconcile_snapshot(10).unwrap();
        assert_eq!((val, cnt), (5_000, 1));
        assert_eq!(
            store.get_utxo_reconcile_snapshot().unwrap(),
            Some((10, 1, 5_000))
        );

        // load_ironwood_report: prefers IRONWOOD_HEIGHT, falls back to IRONWOOD_HEIGHT - 1 if end_pools is None.
        let (d_iw, _) = date_bounds_utc("2026-07-28").unwrap();
        let mut pre_iw = sample_block_stats(IRONWOOD_HEIGHT - 1, d_iw + 10, "pre_iw");
        pre_iw.end_pools = Some(sample_pools(1_000, 1_000_000, 0));
        let mut at_iw = sample_block_stats(IRONWOOD_HEIGHT, d_iw + 85, "at_iw");
        at_iw.end_pools = None; // triggers fallback to IRONWOOD_HEIGHT - 1
        let mut post_iw = sample_block_stats(IRONWOOD_HEIGHT + 1, d_iw + 160, "post_iw");
        post_iw.end_pools = Some(sample_pools(1_000, 750_000, 250_000));

        store
            .write_block_batch(
                &[
                    BlockBatchEntry {
                        stats: pre_iw,
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2026-07-28".to_string(),
                    },
                    BlockBatchEntry {
                        stats: at_iw,
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![IronwoodSourceFlow {
                            height: IRONWOOD_HEIGHT,
                            pool: Pool::Orchard,
                            inflow_zat: 200_000,
                        }],
                        ironwood_txs: vec![IronwoodTxFlow {
                            height: IRONWOOD_HEIGHT,
                            txid: "iw_tx1".to_string(),
                            inflow_zat: 200_000,
                        }],
                        date: "2026-07-28".to_string(),
                    },
                    BlockBatchEntry {
                        stats: post_iw,
                        flows: vec![],
                        pool_transfers: vec![],
                        ironwood_sources: vec![IronwoodSourceFlow {
                            height: IRONWOOD_HEIGHT + 1,
                            pool: Pool::Transparent,
                            inflow_zat: 50_000,
                        }],
                        ironwood_txs: vec![IronwoodTxFlow {
                            height: IRONWOOD_HEIGHT + 1,
                            txid: "iw_tx2".to_string(),
                            inflow_zat: 50_000,
                        }],
                        date: "2026-07-28".to_string(),
                    },
                ],
                Some(IRONWOOD_HEIGHT + 1),
            )
            .unwrap();

        let rep = store.load_ironwood_report().unwrap();
        assert_eq!(rep.scanned_height, IRONWOOD_HEIGHT + 1);
        assert_eq!(rep.orchard_base_zat, Some(1_000_000));
        assert_eq!(rep.total_zat, 250_000);
        assert!((rep.orchard_migration_pct.unwrap() - 20.0).abs() < 1e-12);
        assert_eq!(rep.days.len(), 1);
        assert_eq!(rep.days[0].orchard_zat, 200_000);
        assert_eq!(rep.days[0].total_zat, 250_000);

        // Height-bounded queries exclude IRONWOOD_HEIGHT + 1.
        let src_at = store
            .get_ironwood_source_totals_up_to(IRONWOOD_HEIGHT)
            .unwrap();
        assert_eq!(src_at.len(), 1);
        assert_eq!(src_at.get(&Pool::Orchard), Some(&200_000));
        assert_eq!(
            store.get_ironwood_tx_amounts_up_to(IRONWOOD_HEIGHT).unwrap(),
            vec![200_000]
        );
    }

    #[test]
    fn daily_prices_spot_price_and_status_round_trip() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.get_spot_price().unwrap().is_none());
        let (empty_map, empty_src) = store.get_daily_price_map().unwrap();
        assert!(empty_map.is_empty());
        assert_eq!(empty_src, "none");

        let written = store
            .upsert_daily_prices(&[
                DailyPrice {
                    date: "2024-01-01".into(),
                    zec_usd: 25.5,
                    source: "coinmetrics".into(),
                },
                DailyPrice {
                    date: "2024-01-02".into(),
                    zec_usd: 28.0,
                    source: "coinmetrics".into(),
                },
                DailyPrice {
                    date: "2024-01-03".into(),
                    zec_usd: -1.0, // ignored
                    source: "bad".into(),
                },
            ])
            .unwrap();
        assert_eq!(written, 2);

        let range = store
            .get_daily_prices(Some("2024-01-02"), Some("2024-01-02"))
            .unwrap();
        assert_eq!(range.len(), 1);
        assert_eq!(range[0].zec_usd, 28.0);

        let (map, src) = store.get_daily_price_map().unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map["2024-01-01"], 25.5);
        assert_eq!(src, "coinmetrics");

        let spot = SpotPrice {
            timestamp: "2024-01-02T12:00:00Z".into(),
            zec_usd: 29.25,
            source: "kraken".into(),
        };
        store.save_spot_price(&spot).unwrap();
        assert_eq!(store.get_spot_price().unwrap(), Some(spot));

        let st = store.status().unwrap();
        assert_eq!(st.daily_prices_count, 2);
    }

    #[test]
    fn utxo_survival_spend_cohorts_and_depth_round_trip() {
        let store = Store::open_in_memory().unwrap();

        let mut map = HashMap::new();
        map.insert(
            (0x1111, 0),
            SurvivalMapEntry {
                creation_day: 10,
                creation_week: 1,
                value_zat: 500_000_000,
            },
        );
        let mut touched = HashSet::new();
        touched.insert((0x1111, 0));
        let mut cohorts = HashMap::new();
        cohorts.insert(
            1,
            SurvivalCohortCounts {
                original_count: 2,
                original_zat: 1_000_000_000,
                surviving_count: 1,
                surviving_zat: 500_000_000,
            },
        );
        let mut spends = HashMap::new();
        spends.insert(
            ("2016-11-10".to_string(), "2016-11-07".to_string()),
            (500_000_000, 1, 200_000_000),
        );
        let mut created = HashMap::new();
        created.insert("2016-11-07".to_string(), (1_000_000_000, 2));

        store
            .persist_survival_state(&touched, &map, &cohorts, &spends, &created, 4032)
            .unwrap();

        // Accumulating upsert adds on second persist.
        store
            .persist_survival_state(&HashSet::new(), &map, &cohorts, &spends, &created, 4033)
            .unwrap();
        assert_eq!(store.get_cursor(CURSOR_SURVIVAL).unwrap(), Some(4033));

        let (loaded_map, loaded_cohorts) = store.load_survival_state().unwrap();
        assert_eq!(loaded_map, map);
        assert_eq!(loaded_cohorts, cohorts);

        let sc = store
            .get_spend_cohorts(Some("2016-11-01"), Some("2016-11-30"))
            .unwrap();
        assert_eq!(sc.len(), 1);
        assert_eq!(sc[0].value_zat, 1_000_000_000);
        assert_eq!(sc[0].spend_count, 2);
        assert_eq!(sc[0].shielding_value_zat, 400_000_000);

        store
            .write_survival_snapshot("2016-11-04", &[("2016-11-04".into(), cohorts[&1])])
            .unwrap();
        store
            .write_survival_snapshot("2016-11-11", &[("2016-11-04".into(), cohorts[&1])])
            .unwrap();
        assert_eq!(store.get_utxo_survival(false).unwrap().len(), 2);
        let latest = store.get_utxo_survival(true).unwrap();
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].snapshot_week, "2016-11-11");

        // Depth persistence + snapshot
        let mut dmap = HashMap::new();
        dmap.insert((1, 0), (0u8, 100 * ZATOSHIS_PER_ZEC));
        dmap.insert((2, 0), (1u8, 50 * ZATOSHIS_PER_ZEC));
        dmap.insert((3, 0), (2u8, 30 * ZATOSHIS_PER_ZEC));
        dmap.insert((4, 0), (3u8, 20 * ZATOSHIS_PER_ZEC));
        dmap.insert((5, 0), (7u8, 10 * ZATOSHIS_PER_ZEC));
        let dtouched: HashSet<(u64, u32)> = dmap.keys().copied().collect();
        store.persist_depth_state(&dtouched, &dmap, 25_000).unwrap();
        assert_eq!(store.get_cursor(CURSOR_DEPTH).unwrap(), Some(25_000));
        assert_eq!(store.load_depth_state().unwrap(), dmap);

        let snapped = store.write_depth_snapshot("2024-01-01", &dmap).unwrap();
        assert_eq!(snapped.len(), 4);
        assert_eq!(snapped[0].depth_bucket, "coinbase");
        assert_eq!(snapped[1].depth_bucket, "1 hop");
        assert_eq!(snapped[2].depth_bucket, "2-3 hops");
        assert_eq!(snapped[2].total_zat, 50 * ZATOSHIS_PER_ZEC);
        assert_eq!(snapped[2].utxo_count, 2);
        assert_eq!(snapped[3].depth_bucket, "4+ hops");
        assert_eq!(
            store
                .get_utxo_depth(Some("2024-01-01"), Some("2024-01-01"))
                .unwrap(),
            snapped
        );
    }

    #[test]
    fn tx_values_cuts_percentiles_mode_and_histogram() {
        let store = Store::open_in_memory().unwrap();
        let rows = vec![
            TxTransparentValueRow {
                height: 10,
                tx_idx: 1,
                date: "2026-09-10".into(),
                value_zat: 12_500_000,
                t_inputs: 1,
                t_outputs: 2,
                shields: false,
                deshields: false,
            },
            TxTransparentValueRow {
                height: 10,
                tx_idx: 2,
                date: "2026-09-10".into(),
                value_zat: 12_500_000,
                t_inputs: 1,
                t_outputs: 1,
                shields: false,
                deshields: false,
            },
            TxTransparentValueRow {
                height: 10,
                tx_idx: 3,
                date: "2026-09-10".into(),
                value_zat: 100_000_000,
                t_inputs: 2,
                t_outputs: 2,
                shields: false,
                deshields: false,
            },
            TxTransparentValueRow {
                height: 11,
                tx_idx: 1,
                date: "2026-09-10".into(),
                value_zat: 500_000_000,
                t_inputs: 0,
                t_outputs: 1,
                shields: false,
                deshields: true,
            },
            TxTransparentValueRow {
                height: 11,
                tx_idx: 2,
                date: "2026-09-10".into(),
                value_zat: 20_000,
                t_inputs: 1,
                t_outputs: 1,
                shields: true,
                deshields: false,
            },
        ];

        let prior = store
            .write_tx_value_batch(&rows, Some((10, 11)), Some(11))
            .unwrap();
        assert!(prior.is_empty());
        assert_eq!(store.get_cursor(CURSOR_TX_VALUES).unwrap(), Some(11));

        store.recompute_tx_values_for_date("2026-09-10").unwrap();

        let tr = store
            .get_tx_value_daily(Some("transparent"), None, None)
            .unwrap();
        assert_eq!(tr.len(), 1);
        assert_eq!(tr[0].tx_count, 3);
        assert_eq!(tr[0].total_zat, 125_000_000);
        assert_eq!(tr[0].p50_zat, 12_500_000);
        assert_eq!(tr[0].top_value_zat, 12_500_000);
        assert_eq!(tr[0].top_value_count, 2);

        let de = store
            .get_tx_value_daily(Some("deshield"), None, None)
            .unwrap();
        assert_eq!(de[0].tx_count, 1);
        assert_eq!(de[0].total_zat, 500_000_000);

        let all = store.get_tx_value_daily(Some("all"), None, None).unwrap();
        assert_eq!(all[0].tx_count, 5);

        let hist = store
            .get_tx_value_hist(Some("transparent"), Some("2026-09-10"), Some("2026-09-10"))
            .unwrap();
        let hist_cnt: i64 = hist.iter().map(|h| h.tx_count).sum();
        let hist_tot: i64 = hist.iter().map(|h| h.total_zat).sum();
        assert_eq!(hist_cnt, tr[0].tx_count);
        assert_eq!(hist_tot, tr[0].total_zat);
        assert_eq!(tx_value_bucket(100_000_000), 160);
        assert_eq!(tx_value_bucket(99_999_999), 159);
    }

    #[test]
    fn activity_rollup_and_report_with_ironwood_direction_adjustment() {
        let store = Store::open_in_memory().unwrap();

        // Populate 2 weeks of transparent_activity across prior 7d and last 7d.
        let rows = vec![
            // Prior 7d: 2026-08-05
            TransparentActivityRow {
                height: 100,
                tx_idx: 1,
                vin_idx: 0,
                date: "2026-08-05".into(),
                value_zat: 100_000_000,
                dwell_secs: SAVINGS_MIN_SECS,
                is_shield: true,
                origin_deshielded: false,
                is_sweep_shaped: false,
            },
            TransparentActivityRow {
                height: 100,
                tx_idx: 2,
                vin_idx: 0,
                date: "2026-08-05".into(),
                value_zat: 200_000_000,
                dwell_secs: 60,
                is_shield: false,
                origin_deshielded: false,
                is_sweep_shaped: true,
            },
            // Last 7d: 2026-08-12
            TransparentActivityRow {
                height: 200,
                tx_idx: 1,
                vin_idx: 0,
                date: "2026-08-12".into(),
                value_zat: 150_000_000,
                dwell_secs: SAVINGS_MIN_SECS + 10,
                is_shield: true,
                origin_deshielded: false,
                is_sweep_shaped: true, // savings takes priority over sweep
            },
            TransparentActivityRow {
                height: 200,
                tx_idx: 2,
                vin_idx: 0,
                date: "2026-08-12".into(),
                value_zat: 40_000_000,
                dwell_secs: 30,
                is_shield: true,
                origin_deshielded: false,
                is_sweep_shaped: false,
            },
            TransparentActivityRow {
                height: 200,
                tx_idx: 3,
                vin_idx: 0,
                date: "2026-08-12".into(),
                value_zat: 60_000_000,
                dwell_secs: 30,
                is_shield: false,
                origin_deshielded: false,
                is_sweep_shaped: false,
            },
        ];
        store
            .write_activity_batch(&rows, Some((100, 200)), Some(200))
            .unwrap();
        store.recompute_activity_rollup_for_date("2026-08-05").unwrap();
        store.recompute_activity_rollup_for_date("2026-08-12").unwrap();

        // Daily stats with Orchard->Ironwood migration (must NOT look like deshielding!).
        let d_stats = DailyStats {
            date: "2026-08-12".into(),
            block_start: 200,
            block_end: 200,
            block_count: 1,
            orchard_inflow_zat: 10_000,
            orchard_outflow_zat: 1_000_000, // 900_000 migrated to Ironwood, 100_000 real deshield
            ironwood_inflow_zat: 950_000,   // 900_000 shielded + 50_000 transparent
            ironwood_inflow_shielded_zat: 900_000,
            ..DailyStats::default()
        };
        store.upsert_daily_stats(&d_stats).unwrap();

        let report = store.load_activity_report("daily").unwrap();
        assert_eq!(report.as_of, "2026-08-12");
        assert_eq!(report.buckets.shielded_savings.last_7d.value_zat, 150_000_000);
        assert_eq!(report.buckets.shielded_savings.prior_7d.value_zat, 100_000_000);
        assert!(
            (report.buckets.shielded_savings.trend_pct_7d.unwrap() - 50.0).abs() < 1e-9
        );
        assert_eq!(
            report.buckets.transient_transparent.last_7d.value_zat,
            100_000_000
        );
        assert_eq!(report.buckets.transient_transparent.last_7d.count, 2);
        // Ironwood-adjusted direction: shield = 10_000 + 50_000 = 60_000; deshield = 1_000_000 - 900_000 = 100_000.
        assert_eq!(report.direction.shield_zat_7d, 60_000);
        assert_eq!(report.direction.deshield_zat_7d, 100_000);
        assert_eq!(report.direction.net_shield_zat_7d, -40_000);
        assert_eq!(report.daily_series.len(), 2);

        // Weekly & monthly bucketing collapse dates cleanly.
        let weekly = store.load_activity_report("weekly").unwrap();
        assert_eq!(weekly.window, "weekly");
        assert_eq!(weekly.daily_series.len(), 2); // 2026-08-03 and 2026-08-10 Mondays
        let monthly = store.load_activity_report("monthly").unwrap();
        assert_eq!(monthly.daily_series.len(), 1);
        assert_eq!(monthly.daily_series[0].date, "2026-08-01");
    }

    #[test]
    fn largest_wallets_pnl_cohorts_privacy_news_and_addr_watch_round_trip() {
        let store = Store::open_in_memory().unwrap();

        // Seed blocks (post-NU7 for block pace + Orchard forensics) & UTXOs.
        let b1_time = 1_781_000_000i64; // 2026-06-09 (post-disclosure)
        let b2_time = b1_time + 25;
        let b3_time = b2_time + 25;
        let make_blk = |h: i64, t: i64, orch: i64| BlockBatchEntry {
            stats: BlockStats {
                height: h,
                hash: format!("h_{h}"),
                time: t,
                size: 1000,
                difficulty: 10.0,
                tx_count: 1,
                tx_transparent_only: 1,
                end_pools: Some(sample_pools(1_000_000, orch, 0)),
                ..BlockStats::default()
            },
            flows: vec![BlockFlow {
                height: h,
                tx_idx: 0,
                flow_idx: 0,
                pool: Pool::Orchard,
                direction: FlowDirection::Shield,
                amount_zat: 123_456_789,
            }],
            pool_transfers: vec![PoolTransfer {
                height: h,
                from_pool: Pool::Transparent,
                to_pool: Pool::Orchard,
                amount_zat: 123_456_789,
            }],
            ironwood_sources: vec![],
            ironwood_txs: vec![],
            date: utc_date_from_timestamp(t),
        };
        store
            .write_block_batch(
                &[
                    make_blk(NU7_HEIGHT, b1_time, 123_456_789),
                    make_blk(NU7_HEIGHT + 1, b2_time, 246_913_578),
                    make_blk(NU7_HEIGHT + 2, b3_time, 370_370_367),
                ],
                Some(NU7_HEIGHT + 2),
            )
            .unwrap();

        // 24h post-NU7 block pace.
        let pace = store.get_block_pace_24h().unwrap().unwrap();
        assert_eq!(pace.blocks_24h, 3);
        assert_eq!(pace.median_gap_secs, 25);

        // Orchard forensics.
        let forensics = store.load_orchard_forensics().unwrap();
        assert_eq!(forensics.turnstile.days, 1);
        assert!(!forensics.turnstile.ever_negative);
        assert!(forensics.turnstile.reconcile_gap_zec.abs() < 1e-9);

        // UTXOs + largest wallets + cache + P&L cohorts.
        store
            .apply_utxo_batch(
                &[],
                &[
                    ("tx1".into(), 0, 500_000_000, NU7_HEIGHT),
                    ("tx2".into(), 1, 900_000_000, NU7_HEIGHT + 1),
                ],
                NU7_HEIGHT + 1,
            )
            .unwrap();
        let top = store.top_utxos(1).unwrap();
        assert_eq!(top, vec![("tx2".into(), 1, 900_000_000)]);

        store
            .put_cached_wallet_addrs(&[("tx2".into(), 1, "t1whale".into(), "pubkeyhash".into())])
            .unwrap();
        let cached = store.get_cached_wallet_addrs(&["tx2".into()]).unwrap();
        assert_eq!(
            cached.get(&("tx2".into(), 1)),
            Some(&("t1whale".into(), "pubkeyhash".into()))
        );

        store
            .replace_largest_wallets(&[LargestWalletRow {
                address: "t1whale".into(),
                script_type: "pubkeyhash".into(),
                balance_zat: 900_000_000,
                utxo_count: 1,
                updated_at: "2026-06-09T00:00:00Z".into(),
            }])
            .unwrap();
        let lw = store.load_largest_wallets(10).unwrap();
        assert_eq!(lw.wallet_count, 1);
        assert_eq!(lw.total_tracked_zat, 900_000_000);

        let pnl_cnt = store.rebuild_pnl_cohorts().unwrap();
        assert_eq!(pnl_cnt, 1);
        let pnl = store.get_utxo_pnl_cohorts().unwrap();
        assert_eq!(pnl[0].value_zat, 1_400_000_000);
        assert_eq!(pnl[0].utxo_count, 2);

        // Amount usage, Wall of Shame, News events.
        let raw_flows = store.get_flows_for_amount_usage(NU7_HEIGHT).unwrap();
        assert_eq!(raw_flows.len(), 3);
        store
            .replace_amount_usage(&[AmountUsageRow {
                rounded_zat: 123_500_000,
                shield_count: 3,
                deshield_count: 0,
            }])
            .unwrap();
        assert_eq!(store.get_amount_usage().unwrap().len(), 1);
        assert_eq!(store.get_all_flows_with_time().unwrap().len(), 3);

        let inc = ShameIncident {
            shield_height: NU7_HEIGHT,
            shield_time: b1_time,
            shield_pool: Pool::Orchard,
            deshield_height: NU7_HEIGHT + 2,
            deshield_time: b3_time,
            deshield_pool: Pool::Orchard,
            amount_zat: 123_456_789,
            deshield_zat: 123_450_000,
            shield_usd: Some(5000.0),
            deshield_usd: Some(4999.0),
            mode: "both".into(),
            match_pct: 0.0055,
            gap_seconds: 50,
        };
        store
            .replace_wall_of_shame(std::slice::from_ref(&inc))
            .unwrap();
        assert_eq!(store.get_wall_of_shame(10).unwrap(), vec![inc]);

        let ev = NewsEvent {
            date: "2026-06-09".into(),
            event_type: "tx_volume_spike".into(),
            theme: "tx".into(),
            severity: "major".into(),
            importance: 88.0,
            headline: "Spike".into(),
            body: "Body".into(),
            chart_id: "tx".into(),
            metric_value: 1000.0,
            z_score: 4.0,
        };
        store
            .replace_news_events(std::slice::from_ref(&ev))
            .unwrap();
        assert_eq!(store.get_news_events(Some("tx"), 10).unwrap(), vec![ev]);
        assert!(store.get_news_events(Some("price"), 10).unwrap().is_empty());

        // Arbitrary address balance watch.
        store
            .apply_addr_watch_chunk(
                "t1watch",
                &[
                    AddrWatchTxDelta {
                        txid: "tx_spend".into(),
                        height: 20,
                        time: 1_767_312_000, // 2026-01-02
                        outputs: vec![(1, 200)],
                        spends: vec![("tx_recv".into(), 0)],
                    },
                    AddrWatchTxDelta {
                        txid: "tx_recv".into(),
                        height: 10,
                        time: 1_767_225_600, // 2026-01-01
                        outputs: vec![(0, 700)],
                        spends: vec![],
                    },
                ],
            )
            .unwrap();
        store
            .update_addr_watch_progress("t1watch", 20, Some(true))
            .unwrap();
        // Passing None preserves previous matches_node = Some(true).
        store
            .update_addr_watch_progress("t1watch", 25, None)
            .unwrap();
        let prog = store.get_addr_watch_progress("t1watch").unwrap().unwrap();
        assert_eq!(prog.scanned_to, 25);
        assert_eq!(prog.matches_node, Some(true));

        let hist = store.load_addr_watch_history("t1watch").unwrap();
        assert_eq!(hist.current_balance_zat, 200);
        assert_eq!(
            hist.series,
            vec![
                AddrBalanceSeriesPoint {
                    date: "2026-01-01".into(),
                    balance_zat: 700,
                },
                AddrBalanceSeriesPoint {
                    date: "2026-01-02".into(),
                    balance_zat: 200,
                },
            ]
        );
    }

    #[test]
    fn streaming_privacy_suggestions_includes_ironwood_and_caps_recent() {
        let store = Store::open_in_memory().unwrap();
        let t0 = 1_780_000_000i64;
        let d = utc_date_from_timestamp(t0);

        let e1 = BlockBatchEntry {
            stats: sample_block_stats(10, t0, "h10"),
            flows: vec![
                BlockFlow {
                    height: 10,
                    tx_idx: 1,
                    flow_idx: 0,
                    pool: Pool::Orchard,
                    direction: FlowDirection::Shield,
                    amount_zat: 5 * ZATOSHIS_PER_ZEC,
                },
                BlockFlow {
                    height: 10,
                    tx_idx: 2,
                    flow_idx: 0,
                    pool: Pool::Orchard,
                    direction: FlowDirection::Deshield,
                    amount_zat: 100 * ZATOSHIS_PER_ZEC,
                },
            ],
            pool_transfers: vec![],
            ironwood_sources: vec![],
            ironwood_txs: vec![],
            date: d.clone(),
        };
        let e2 = BlockBatchEntry {
            stats: sample_block_stats(11, t0 + 25, "h11"),
            flows: vec![],
            pool_transfers: vec![],
            ironwood_sources: vec![],
            ironwood_txs: vec![IronwoodTxFlow {
                height: 11,
                txid: "iw_tx_1".into(),
                inflow_zat: 5 * ZATOSHIS_PER_ZEC,
            }],
            date: d,
        };
        store.write_block_batch(&[e1, e2], Some(11)).unwrap();

        let rep = store.load_privacy_suggestions(1).unwrap();
        assert_eq!(rep.shield_total, 2, "must count both block_flows and ironwood_tx_flows");
        assert_eq!(rep.deshield_total, 1);
        assert_eq!(rep.recent_shield.len(), 1);
        assert_eq!(
            rep.recent_shield[0].height, 11,
            "newest Ironwood shield must appear first in recent_shield"
        );
        assert_eq!(rep.recent_shield[0].round, Some(5.0));
        assert_eq!(rep.recent_deshield.len(), 1);
        assert_eq!(rep.recent_deshield[0].round, Some(100.0));
    }

    #[test]
    fn orchard_forensics_non_tautological_gap_and_wall_of_shame_ordering() {
        let store = Store::open_in_memory().unwrap();
        let t0 = 1_781_000_000i64;
        // Block has end_orchard_zat = None (no valuePools), while pool_transfers has 10 ZEC in.
        // Non-tautological fallback must be 0, yielding reconcile_gap_zec == 10.0 (not 0.0!).
        let mut stats = sample_block_stats(100, t0, "no_pools");
        stats.end_pools = None;
        store
            .write_block_batch(
                &[BlockBatchEntry {
                    stats,
                    flows: vec![],
                    pool_transfers: vec![PoolTransfer {
                        height: 100,
                        from_pool: Pool::Transparent,
                        to_pool: Pool::Orchard,
                        amount_zat: 10 * ZATOSHIS_PER_ZEC,
                    }],
                    ironwood_sources: vec![],
                    ironwood_txs: vec![],
                    date: utc_date_from_timestamp(t0),
                }],
                Some(100),
            )
            .unwrap();
        let rep = store.load_orchard_forensics().unwrap();
        assert!(
            (rep.turnstile.reconcile_gap_zec - 10.0).abs() < 1e-9,
            "expected non-tautological gap 10.0 ZEC, got {}",
            rep.turnstile.reconcile_gap_zec
        );

        // Wall of Shame orders by shield_time DESC, id ASC.
        let mk = |h: i64, st: i64| ShameIncident {
            shield_height: h,
            shield_time: st,
            shield_pool: Pool::Orchard,
            deshield_height: h + 1,
            deshield_time: st + 100,
            deshield_pool: Pool::Orchard,
            amount_zat: 123_456_789,
            deshield_zat: 123_456_789,
            shield_usd: Some(5000.0),
            deshield_usd: Some(5000.0),
            mode: "both".into(),
            match_pct: 0.0,
            gap_seconds: 100,
        };
        store
            .replace_wall_of_shame(&[mk(1, 1_700_000_100), mk(2, 1_700_000_500), mk(3, 1_700_000_500)])
            .unwrap();
        let ordered = store.get_wall_of_shame(10).unwrap();
        assert_eq!(
            ordered.iter().map(|i| i.shield_height).collect::<Vec<_>>(),
            vec![2, 3, 1]
        );
    }

    #[test]
    fn chunked_survival_and_depth_loads_handle_negative_hashes_and_keyset_boundaries() {
        let store = Store::open_in_memory().unwrap();
        let mut smap = HashMap::new();
        let mut touched = HashSet::new();
        let keys = [
            (u64::MAX, 0u32),       // i64 = -1
            (1u64 << 63, 0u32),     // i64 = i64::MIN
            (1u64 << 63, 2u32),     // same txid_hash, higher vout
            (0u64, 0u32),
            (42u64, 1u32),
            (42u64, 5u32),
            (i64::MAX as u64, 0u32),
        ];
        for (idx, &k) in keys.iter().enumerate() {
            smap.insert(
                k,
                SurvivalMapEntry {
                    creation_day: idx as u16,
                    creation_week: 1,
                    value_zat: (idx as i64 + 1) * 1_000,
                },
            );
            touched.insert(k);
        }
        let mut cohorts = HashMap::new();
        cohorts.insert(
            1u16,
            SurvivalCohortCounts {
                original_count: 7,
                original_zat: 28_000,
                surviving_count: 7,
                surviving_zat: 28_000,
            },
        );
        store
            .persist_survival_state(&touched, &smap, &cohorts, &HashMap::new(), &HashMap::new(), 10)
            .unwrap();
        let (loaded_s, loaded_c) = store.load_survival_state_chunked(2).unwrap();
        assert_eq!(loaded_s, smap);
        assert_eq!(loaded_c, cohorts);

        let dmap: HashMap<(u64, u32), (u8, i64)> = keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, (i as u8, (i as i64 + 1) * 500)))
            .collect();
        store.persist_depth_state(&touched, &dmap, 10).unwrap();
        let loaded_d = store.load_depth_state_chunked(2).unwrap();
        assert_eq!(loaded_d, dmap);
    }

    #[test]
    fn purge_secondary_from_and_activity_as_of_anchor() {
        let store = Store::open_in_memory().unwrap();
        // Seed 2 days across heights 10 (day 1) and 20 (day 2).
        store
            .write_fee_batch(
                &[
                    (10, 1, "2026-08-01".into(), 10_000),
                    (20, 1, "2026-08-02".into(), 20_000),
                ],
                None,
                Some(20),
            )
            .unwrap();
        store
            .recompute_daily_fee_stats(&["2026-08-01".into(), "2026-08-02".into()])
            .unwrap();

        store
            .write_activity_batch(
                &[
                    TransparentActivityRow {
                        height: 10,
                        tx_idx: 1,
                        vin_idx: 0,
                        date: "2026-08-01".into(),
                        value_zat: 100_000_000,
                        dwell_secs: SAVINGS_MIN_SECS + 10,
                        is_shield: true,
                        origin_deshielded: false,
                        is_sweep_shaped: false,
                    },
                    TransparentActivityRow {
                        height: 20,
                        tx_idx: 1,
                        vin_idx: 0,
                        date: "2026-08-02".into(),
                        value_zat: 200_000_000,
                        dwell_secs: SAVINGS_MIN_SECS + 10,
                        is_shield: true,
                        origin_deshielded: false,
                        is_sweep_shaped: false,
                    },
                ],
                None,
                Some(20),
            )
            .unwrap();
        for d in ["2026-08-01", "2026-08-02"] {
            store.recompute_activity_rollup_for_date(d).unwrap();
            store.recompute_shield_hops_for_date(d).unwrap();
        }

        store
            .write_tx_value_batch(
                &[
                    TxTransparentValueRow {
                        height: 10,
                        tx_idx: 1,
                        date: "2026-08-01".into(),
                        value_zat: 100_000_000,
                        t_inputs: 1,
                        t_outputs: 1,
                        shields: false,
                        deshields: false,
                    },
                    TxTransparentValueRow {
                        height: 20,
                        tx_idx: 1,
                        date: "2026-08-02".into(),
                        value_zat: 200_000_000,
                        t_inputs: 1,
                        t_outputs: 1,
                        shields: false,
                        deshields: false,
                    },
                ],
                None,
                Some(20),
            )
            .unwrap();
        for d in ["2026-08-01", "2026-08-02"] {
            store.recompute_tx_values_for_date(d).unwrap();
        }
        assert_eq!(store.get_tx_value_min_height().unwrap(), Some(10));

        // Purge from height 20 -> day 2 emptied and deleted cleanly; cursors clamped to 19!
        let deleted = store.purge_secondary_from(20).unwrap();
        assert_eq!(deleted, 3);
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), Some(19));
        assert_eq!(store.get_cursor(CURSOR_ACTIVITY).unwrap(), Some(19));
        assert_eq!(store.get_cursor(CURSOR_TX_VALUES).unwrap(), Some(19));

        assert_eq!(store.get_daily_fee_stats(None, None).unwrap().len(), 1);
        assert_eq!(store.get_activity_daily_rollup(None, None).unwrap().len(), 1);
        assert!(
            store
                .get_shield_hop_daily(None, Some("2026-08-02"), Some("2026-08-02"))
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .get_tx_value_daily(None, Some("2026-08-02"), Some("2026-08-02"))
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .get_tx_value_hist(None, Some("2026-08-02"), Some("2026-08-02"))
                .unwrap()
                .is_empty()
        );

        // Activity report anchors as_of on MAX(date) FROM daily_stats even when ahead of activity rollup!
        store
            .upsert_daily_stats(&DailyStats {
                date: "2026-08-10".into(),
                block_start: 100,
                block_end: 100,
                block_count: 1,
                ..DailyStats::default()
            })
            .unwrap();
        let act = store.load_activity_report("daily").unwrap();
        assert_eq!(act.as_of, "2026-08-10");
    }
}
