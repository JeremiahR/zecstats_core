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

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, PoisonError, TryLockError};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, NaiveDate};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, ToSql, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::consensus::{
    BLOSSOM_HEIGHT, IRONWOOD_HEIGHT, NU7_HEIGHT, Pool, nearest_rank_percentiles,
};
use crate::model::{
    AddressOutput, BlockFlow, BlockStats, DailyFeeStats, DailyNewAddresses, DailyPoolCoinAge,
    DailyShieldHopStats, DailyStats, FlowDirection, FoundersAddressRow, IronwoodDailySourceRow,
    IronwoodSourceFlow, IronwoodTxFlow, PoolBalances, PoolTransfer, ScriptKind,
    TransparentActivityRow, UtxoCohortRow,
};

/// Number of read-only SQLite connections opened in [`ReadPool`] for on-disk
/// databases.
pub const READ_POOL_SIZE: usize = 8;

/// Well-known `sync_state` cursor keys.
pub const CURSOR_BLOCKS: &str = "block_cursor";
pub const CURSOR_FEES: &str = "fee_cursor";
pub const CURSOR_ADDRESSES: &str = "address_cursor";
pub const CURSOR_UTXO: &str = "utxo_cursor";
pub const CURSOR_ACTIVITY: &str = "activity_cursor";

/// Well-known `sync_state` metadata keys for UTXO reconciliation snapshots and
/// unrecognized value-pool alerts.
pub const STATE_UTXO_RECONCILE_COUNT: &str = "utxo_reconcile_count";
pub const STATE_UTXO_RECONCILE_VALUE_ZAT: &str = "utxo_reconcile_value_zat";
pub const STATE_UTXO_RECONCILE_HEIGHT: &str = "utxo_reconcile_height";
pub const STATE_UNKNOWN_POOL_ID: &str = "unknown_pool_id";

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

/// Shield-hop sweep-shape cuts: `(class_prefix, is_sweep_shaped_filter)`.
const SHIELD_HOP_CUTS: [(&str, Option<i64>); 3] = [
    ("all", None),
    ("single", Some(0)),
    ("sweep", Some(1)),
];

/// Percentile points computed for `shield_hop_daily`.
const SHIELD_HOP_PCTS: [f64; 6] = [0.10, 0.25, 0.50, 0.75, 0.90, 0.99];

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
    pub dirty_dates: i64,
    pub founders_covered: i64,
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

    /// Atomically purge all blocks and per-height child rows strictly above
    /// `max_height` (e.g. when a reorg shortens the canonical chain below the
    /// highest stored height), mark every affected UTC date dirty, and clamp
    /// `CURSOR_BLOCKS` to `<= max_height`.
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
        {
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
        }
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

        for (base_class, sweep_filter) in SHIELD_HOP_CUTS {
            let modal_value = match compute_shield_hop_cut(&tx, date, sweep_filter, None)? {
                Some(stats) => {
                    let top = stats.top_value_zat;
                    write_shield_hop_row(&tx, date, base_class, &stats)?;
                    Some(top)
                }
                None => {
                    write_empty_shield_hop_row(&tx, date, base_class)?;
                    None
                }
            };

            let norepeat_class = format!("{base_class}_norepeat");
            match modal_value {
                Some(exclude_val) => {
                    match compute_shield_hop_cut(&tx, date, sweep_filter, Some(exclude_val))? {
                        Some(stats) => write_shield_hop_row(&tx, date, &norepeat_class, &stats)?,
                        None => write_empty_shield_hop_row(&tx, date, &norepeat_class)?,
                    }
                }
                None => write_empty_shield_hop_row(&tx, date, &norepeat_class)?,
            }
        }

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
}
