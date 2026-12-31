//! Resumable, reorg-safe, memory-bounded Zcash indexing pipelines.
//!
//! Built on top of [`crate::rpc::ZcashRpc`], [`crate::extract`],
//! [`crate::metrics`], and [`crate::store::Store`].
//!
//! Key invariants enforced across every pipeline:
//! - **Contiguous-prefix commits**: batch fetches run concurrently through
//!   `ZcashRpc` (governed by `RpcClient`'s semaphore & rate gate), but only the
//!   longest contiguous error-free prefix from the start of each batch is ever
//!   committed or allowed to advance a cursor. A failed block is never skipped.
//! - **Timestamp-based UTC day assignment**: every daily grouping derives its
//!   `YYYY-MM-DD` UTC date from `block.time` via `DateTime::from_timestamp`,
//!   never from `height / 576`.
//! - **Bounded prevout resolution**: fee and activity indexers resolve missing
//!   previous transactions and headers in fixed chunks of [`RESOLVE_CHUNK`]
//!   (`200`), extracting minimal [`CachedTx`] records immediately so full JSON
//!   payloads are dropped before the next chunk is fetched.
//! - **Reorg safety**: shallow reorgs near the tip are detected by hash
//!   comparison and atomically overwritten (cleaning child rows and marking
//!   both old and new UTC dates dirty); forward-only UTXO and address replays
//!   stop [`crate::consensus::UTXO_REORG_SAFETY`] blocks behind the live tip by
//!   default.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use futures::future::join_all;
use serde::{Deserialize, Serialize};

use crate::consensus::{
    FOUNDERS_ADDRESSES, RESCAN_OVERLAP, TIP_BUFFER, UTXO_REORG_SAFETY, blocks_per_day_at,
    height_to_chain_days, spacing_secs,
};
use crate::extract;
use crate::metrics;
use crate::model::{
    BlockV2, FoundersAddressRow, RawTransaction, TipSnapshot, TransparentActivityRow, TxInBlock,
};
use crate::prices::PriceProvider;
use crate::privacy::{self, NewsDayInput, ShameFlowInput};
use crate::rpc::{self, ZcashRpc};
use crate::store::{
    AddrWatchSummary, AddrWatchTxDelta, BlockBatchEntry, CURSOR_ACTIVITY, CURSOR_ADDRESSES,
    CURSOR_BLOCKS, CURSOR_DEPTH, CURSOR_FEES, CURSOR_SURVIVAL, CURSOR_TX_VALUES, CURSOR_UTXO,
    CachedTx, LargestWalletRow, Store, SurvivalCohortCounts, SurvivalMapEntry,
    TxTransparentValueRow,
};

/// Default number of blocks fetched concurrently per batch.
pub const DEFAULT_BATCH_SIZE: usize = 32;

/// Maximum number of missing prevout transactions or block headers resolved
/// concurrently in a single chunk to keep memory usage bounded.
pub const RESOLVE_CHUNK: usize = 200;

/// Retry attempts per Founders' Reward address balance query.
const FOUNDERS_RETRY_ATTEMPTS: usize = 3;

/// Delay between consecutive Founders' Reward address query retries.
const FOUNDERS_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Retry attempts for prevout transaction and origin header resolution.
const RESOLVE_RETRY_ATTEMPTS: usize = 3;

/// Delay between consecutive prevout / header resolution retries.
const RESOLVE_RETRY_DELAY: Duration = Duration::from_millis(200);

/// Block interval between intermediate `utxo_cohorts` and `utxo_depth_cohorts`
/// snapshots during replay.
const UTXO_MILESTONE_INTERVAL: i64 = 25_000;

/// Block interval (~1 week) between `utxo_cohort_survival` triangle snapshots.
const SURVIVAL_SNAPSHOT_INTERVAL: i64 = 4_032;

/// Number of largest live transparent UTXOs resolved for `largest_wallets`.
const LARGEST_WALLETS_TOP_N: usize = 2_000;

/// Bounded concurrent `getrawtransaction` chunk size for `sync_largest_wallets`.
const LARGEST_WALLETS_CHUNK: usize = 50;

/// Bounded concurrent `getrawtransaction` chunk size for `sync_address_history`.
const ADDR_WATCH_CHUNK: usize = 100;

/// Default blocks behind tip for `sync_address_history` when `to_height` is `None`.
const ADDR_WATCH_REORG_MARGIN: i64 = 20;

/// Number of preceding blocks scanned around midnight for Zcash MTP jitter.
const MTP_SAFETY_WINDOW: i64 = 11;

// ---------------------------------------------------------------------------
// Configuration & Report Types
// ---------------------------------------------------------------------------

/// Configuration controlling a [`sync_all`] run.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Inclusive starting height. When `None`, each pipeline resumes from its
    /// persisted `cursor + 1` (or height `1` on an empty store).
    pub from_height: Option<i64>,
    /// Inclusive ending height. When `None`, block/fee/activity sync stops at
    /// `tip - TIP_BUFFER`, and forward-only address/UTXO replays stop at
    /// `tip - UTXO_REORG_SAFETY`.
    pub to_height: Option<i64>,
    /// Number of blocks fetched concurrently per batch (default `32`).
    pub batch_size: usize,
    /// Run exact per-transaction fee backfill (`block_fees`, `daily_fee_stats`).
    pub include_fees: bool,
    /// Run forward-only first-seen transparent address backfill.
    pub include_addresses: bool,
    /// Run forward-only transparent UTXO set replay and cohort snapshot.
    pub include_utxo: bool,
    /// Run spent-UTXO behavioral activity & 6-cut shield-hop backfill.
    pub include_activity: bool,
    /// Sweep all 48 transparent Founders' Reward address balances.
    pub include_founders: bool,
    /// Run forward-only UTXO cohort survival & spend-cohort matrix replay.
    pub include_survival: bool,
    /// Run forward-only UTXO depth-from-coinbase replay.
    pub include_depth: bool,
    /// Run per-transaction transparent value distribution & histogram backfill.
    pub include_tx_values: bool,
    /// Resolve top transparent UTXOs into `largest_wallets`.
    pub include_largest_wallets: bool,
    /// Rebuild derived analytics (`utxo_pnl_cohorts`, `amount_usage`,
    /// `wall_of_shame`, `news_events`).
    pub include_derived: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            from_height: None,
            to_height: None,
            batch_size: DEFAULT_BATCH_SIZE,
            include_fees: false,
            include_addresses: false,
            include_utxo: false,
            include_activity: false,
            include_founders: false,
            include_survival: false,
            include_depth: false,
            include_tx_values: false,
            include_largest_wallets: false,
            include_derived: false,
        }
    }
}

/// Summary of work performed during a [`sync_all`] invocation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncReport {
    pub chain_tip: i64,
    pub blocks_synced: usize,
    pub block_cursor: Option<i64>,
    pub reorg_repaired: usize,
    pub days_aggregated: usize,
    pub fees_synced_blocks: usize,
    pub addresses_synced_blocks: usize,
    pub utxo_synced_blocks: usize,
    pub activity_synced_blocks: usize,
    pub founders_updated: usize,
    pub prices_synced: usize,
    pub survival_synced_blocks: usize,
    pub depth_synced_blocks: usize,
    pub tx_values_synced_blocks: usize,
    pub largest_wallets_updated: usize,
    pub pnl_cohorts_updated: usize,
    pub news_events_updated: usize,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Core Tip Snapshot & Trailing-Days Helpers
// ---------------------------------------------------------------------------

/// Fetch a live chain-tip [`TipSnapshot`] from `rpc`.
///
/// Requires `getblockchaininfo`, and enriches it on a best-effort basis with
/// `getnetworkhashps`, `getblock(..., 2)` at the tip height (for block time and
/// coinbase reward), and `getinfo` / `getnetworkinfo`.
pub async fn fetch_tip_snapshot(rpc: &dyn ZcashRpc) -> Result<TipSnapshot> {
    let info = rpc
        .get_blockchain_info()
        .await
        .context("fetching getblockchaininfo for tip snapshot")?;

    let (hashps_res, tip_block_res, node_info_res) = tokio::join!(
        rpc.get_network_hash_ps(),
        rpc.get_block_v2(info.blocks),
        rpc.get_node_info(),
    );

    let hashps = match hashps_res {
        Ok(h) => Some(h),
        Err(err) => {
            tracing::debug!(error = %err, "best-effort getnetworkhashps failed");
            None
        }
    };
    let tip_block = match tip_block_res {
        Ok(b) => Some(b),
        Err(err) => {
            tracing::debug!(height = info.blocks, error = %err, "best-effort tip getblock_v2 failed");
            None
        }
    };
    let node_info = match node_info_res {
        Ok(n) => Some(n),
        Err(err) => {
            tracing::debug!(error = %err, "best-effort get_node_info failed");
            None
        }
    };

    Ok(extract::extract_tip_snapshot(
        &info,
        hashps,
        tip_block.as_ref(),
        node_info.as_ref(),
    ))
}

/// Find the exact starting block height covering `days` complete UTC days
/// ending at `tip_height` (clamped to `>= 1`).
///
/// Floors the target timestamp to `00:00:00 UTC`, probes backward using
/// [`blocks_per_day_at`] with a 15% safety buffer, binary-searches to the
/// earliest height `h` with `block(h).time >= day_start_utc`, and scans up to
/// [`MTP_SAFETY_WINDOW`] preceding blocks to account for Zcash median-time-past
/// clock jitter without pulling in an extraneous partial leading day.
pub async fn height_for_days_ago(
    rpc: &dyn ZcashRpc,
    tip_height: i64,
    days: u32,
) -> Result<i64> {
    if tip_height <= 1 {
        return Ok(1);
    }

    let tip_block = rpc
        .get_block_v1(tip_height as u64)
        .await
        .with_context(|| format!("fetching tip block header at height {tip_height}"))?;

    let target_ts = tip_block.time - i64::from(days) * 86_400;
    let day_start_utc = target_ts - target_ts.rem_euclid(86_400);
    if tip_block.time < day_start_utc {
        return Ok(tip_height);
    }

    let bpd = blocks_per_day_at(tip_height as u64) as f64;
    let est_blocks = ((f64::from(days) + 1.0) * bpd * 1.15).ceil() as i64;
    let mut lo = (tip_height - est_blocks).max(1);
    let mut hi = tip_height;

    let mut blk = rpc
        .get_block_v1(lo as u64)
        .await
        .with_context(|| format!("fetching probe block at height {lo}"))?;

    while lo > 1 && blk.time >= day_start_utc {
        hi = lo;
        let deficit_secs = (blk.time - day_start_utc).max(1);
        let sp = spacing_secs(lo).max(1) as f64;
        let step = (((deficit_secs as f64 / sp) * 1.15).ceil() as i64).max(16);
        let next_height = (lo - step).max(1);
        if next_height == lo {
            break;
        }
        lo = next_height;
        blk = rpc
            .get_block_v1(lo as u64)
            .await
            .with_context(|| format!("fetching step-back block at height {lo}"))?;
    }

    if lo == 1 && blk.time >= day_start_utc {
        return Ok(1);
    }

    let floor_bound = lo;
    // Invariant: block(lo).time < day_start_utc <= block(hi).time, lo < hi.
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        let mid_blk = rpc
            .get_block_v1(mid as u64)
            .await
            .with_context(|| format!("binary searching block at height {mid}"))?;
        if mid_blk.time < day_start_utc {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    // Account for small non-monotonic block timestamp jitter allowed by Zcash MTP:
    // if any block within MTP_SAFETY_WINDOW before `hi` already crossed
    // `day_start_utc`, start from the earliest such block.
    let mut earliest = hi;
    let scan_lo = floor_bound.max(hi.saturating_sub(MTP_SAFETY_WINDOW));
    if scan_lo < hi {
        let scan_heights: Vec<i64> = (scan_lo..hi).collect();
        let scan_res = join_all(scan_heights.iter().map(|&h| rpc.get_block_v1(h as u64))).await;
        for (h, res) in scan_heights.into_iter().zip(scan_res) {
            let b = res.with_context(|| format!("checking MTP boundary block at height {h}"))?;
            if b.time >= day_start_utc && h < earliest {
                earliest = h;
            }
        }
    }

    Ok(earliest)
}

// ---------------------------------------------------------------------------
// Reorg Detection & Repair (Tip Purge + Deep Backward Step)
// ---------------------------------------------------------------------------

/// Purge any stored blocks strictly above `chain_tip` and inspect stored blocks
/// stepping backward in chunks of `window` while the lowest checked height
/// still mismatches the node's canonical hash.
///
/// Overwrites pass through [`Store::write_block_batch`], which purges stale
/// per-height flows/transfers/Ironwood rows and marks both the prior and new
/// UTC dates dirty for re-aggregation. Returns the total number of purged and
/// overwritten blocks.
pub async fn check_and_repair_reorgs(
    rpc: &dyn ZcashRpc,
    store: &Store,
    chain_tip: i64,
    window: i64,
) -> Result<usize> {
    let purged = store.purge_blocks_above(chain_tip)?;
    if purged > 0 {
        tracing::warn!(
            purged,
            chain_tip,
            "purged stored blocks above canonical chain tip"
        );
    }

    if window <= 0 {
        return Ok(purged);
    }

    let Some((min_h, max_h)) = store.min_max_block_height()? else {
        return Ok(purged);
    };

    let floor_h = min_h.max(1);
    let mut cursor_hi = max_h.min(chain_tip);
    let mut mismatched_heights = Vec::new();

    while cursor_hi >= floor_h {
        let start_h = (cursor_hi - window + 1).max(floor_h);
        let stored = store.get_block_range(start_h, cursor_hi)?;
        if stored.is_empty() {
            break;
        }

        let hash_results =
            join_all(stored.iter().map(|b| rpc.get_block_hash(b.height as u64))).await;

        let mut lowest_mismatched = false;
        for (idx, (block, hash_res)) in stored.iter().zip(hash_results).enumerate() {
            let canonical_hash = hash_res.with_context(|| {
                format!(
                    "checking canonical block hash for reorg at height {}",
                    block.height
                )
            })?;
            if canonical_hash != block.hash {
                tracing::warn!(
                    height = block.height,
                    stored_hash = %block.hash,
                    canonical_hash = %canonical_hash,
                    "detected reorg; scheduling repair"
                );
                mismatched_heights.push(block.height);
                if idx == 0 {
                    lowest_mismatched = true;
                }
            }
        }

        if lowest_mismatched && start_h > floor_h {
            cursor_hi = start_h - 1;
        } else {
            break;
        }
    }

    if mismatched_heights.is_empty() {
        return Ok(purged);
    }

    mismatched_heights.sort_unstable();
    mismatched_heights.dedup();
    let min_repaired_height = mismatched_heights[0];

    let mut repaired = 0usize;
    for chunk in mismatched_heights.chunks(DEFAULT_BATCH_SIZE) {
        let block_results = join_all(chunk.iter().map(|&h| rpc.get_block_v2(h as u64))).await;

        let mut entries = Vec::with_capacity(chunk.len());
        for (&h, block_res) in chunk.iter().zip(block_results) {
            let block = block_res
                .with_context(|| format!("re-fetching reorged block at height {h}"))?;
            entries.push(build_block_batch_entry(&block));
        }

        store.write_block_batch(&entries, None)?;
        repaired += entries.len();
    }

    // Purge any stale secondary per-height facts (fees, activity, tx_values) from
    // the earliest repaired height onward so their cursors and daily rollups stay
    // consistent with the canonical chain.
    let secondary_purged = store.purge_secondary_from(min_repaired_height)?;
    tracing::info!(
        purged,
        repaired,
        min_repaired_height,
        secondary_purged,
        "repaired reorged blocks"
    );
    Ok(purged + repaired)
}

// ---------------------------------------------------------------------------
// Core Block Sync
// ---------------------------------------------------------------------------

/// Index blocks in the inclusive range `from_height..=to_height` in batches of
/// `batch_size`, extracting per-block stats, flows, pool transfers, and
/// Ironwood attributions.
///
/// Enforces:
/// - **Contiguous-prefix commits**: if block `k` inside a batch fails, only
///   `0..k` is committed and the error is returned.
/// - **Monotonic cursor gap protection**: `CURSOR_BLOCKS` is only advanced
///   when `start <= existing_cursor.unwrap_or(0) + 1`, never jumping across an
///   unindexed gap or regressing an already higher cursor.
pub async fn sync_blocks(
    rpc: &dyn ZcashRpc,
    store: &Store,
    from_height: i64,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    let start = from_height.max(1);
    if start > to_height {
        return Ok(0);
    }

    let step = batch_size.max(1) as i64;
    let mut existing_cursor = store.get_cursor(CURSOR_BLOCKS)?;
    let can_advance_cursor = start <= existing_cursor.unwrap_or(0) + 1;
    let mut synced = 0usize;

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| rpc.get_block_v2(ht as u64))).await;

        let mut entries = Vec::with_capacity(heights.len());
        let mut last_ok_height: Option<i64> = None;
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => {
                    entries.push(build_block_batch_entry(&block));
                    last_ok_height = Some(ht);
                }
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !entries.is_empty() {
            let commit_cursor = if can_advance_cursor {
                last_ok_height.filter(|&c| existing_cursor.is_none_or(|cur| c > cur))
            } else {
                None
            };
            store.write_block_batch(&entries, commit_cursor)?;
            if let Some(c) = commit_cursor {
                existing_cursor = Some(c);
            }
            synced += entries.len();
        }

        if let Some((failed_h, err)) = first_err {
            return Err(err.context(format!(
                "sync_blocks failed at height {failed_h} after committing {synced} blocks"
            )));
        }

        h = batch_end + 1;
    }

    Ok(synced)
}

// ---------------------------------------------------------------------------
// Daily Aggregation & Pool Coin Age
// ---------------------------------------------------------------------------

/// Roll up all dirty UTC dates into `daily_stats`, deleting stale daily rows
/// for dates emptied by a midnight reorg or tip purge, clearing dirty flags via
/// compare-and-delete tokens, and recomputing `pool_coin_age` when full history
/// from height `1` is present.
///
/// Returns the number of UTC days upserted into `daily_stats`.
pub fn aggregate_dirty_days(store: &Store) -> Result<usize> {
    let dirty = store.get_dirty_dates_with_tokens()?;
    if dirty.is_empty() {
        return Ok(0);
    }

    let mut aggregated = 0usize;
    for (date, token) in &dirty {
        let blocks = store.get_blocks_for_date(date)?;
        if blocks.is_empty() {
            store.delete_daily_stats_for_date(date)?;
        } else {
            let (iw_total, iw_shielded) = store.get_ironwood_inflow_for_date(date)?;
            if let Some(daily) =
                metrics::aggregate_blocks_into_daily(date, &blocks, iw_total, iw_shielded)
            {
                store.upsert_daily_stats(&daily)?;
                aggregated += 1;
            }
        }
        store.clear_dirty_date_if_le(date, *token)?;
    }

    if let Some((min_h, _)) = store.min_max_block_height()?
        && min_h == 1
    {
        let all_daily = store.get_daily_stats(None, None)?;
        let coin_ages = metrics::compute_pool_coin_ages(&all_daily);
        if !coin_ages.is_empty() {
            store.upsert_pool_coin_ages(&coin_ages)?;
        }
    }

    Ok(aggregated)
}

// ---------------------------------------------------------------------------
// Fee Backfill (Chunked Prevout Resolution)
// ---------------------------------------------------------------------------

/// Compute exact per-transaction fees across `from_height..=to_height` and
/// recompute affected `daily_fee_stats`.
///
/// - V7 (NU8) transactions read their explicit `valuePoolDeltas` fee delta with
///   zero prevout lookups.
/// - Legacy (v1–v6) transactions resolve unique missing transparent prevouts in
///   bounded chunks of [`RESOLVE_CHUNK`] (`200`), caching minimal [`CachedTx`]
///   summaries in `resolved_tx_cache` and propagating unrecoverable RPC errors.
/// - Enforces contiguous-prefix commits, monotonic cursor gap protection,
///   per-item backfill permits, re-index range cleanup, and deferred daily
///   rollup flushes across UTC day rollovers.
pub async fn sync_fees(
    rpc: &dyn ZcashRpc,
    store: &Store,
    from_height: i64,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    let start = from_height.max(1);
    if start > to_height {
        return Ok(0);
    }

    let step = batch_size.max(1) as i64;
    let mut existing_cursor = store.get_cursor(CURSOR_FEES)?;
    let can_advance_cursor = start <= existing_cursor.unwrap_or(0) + 1;
    let mut synced_blocks = 0usize;
    let mut pending_dates: BTreeSet<String> = BTreeSet::new();

    let flush_all_fees = |pending: &mut BTreeSet<String>| -> Result<()> {
        if !pending.is_empty() {
            let dates: Vec<String> = std::mem::take(pending).into_iter().collect();
            store.recompute_daily_fee_stats(&dates)?;
        }
        Ok(())
    };

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut blocks = Vec::with_capacity(heights.len());
        let mut last_ok_height: Option<i64> = None;
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => {
                    blocks.push(block);
                    last_ok_height = Some(ht);
                }
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !blocks.is_empty() {
            let mut needed_txids: HashSet<String> = HashSet::new();
            for blk in &blocks {
                for tx in &blk.tx {
                    if tx.is_coinbase() || tx.value_pool_deltas.is_some() {
                        continue;
                    }
                    for (prev_txid, _) in tx.transparent_inputs() {
                        needed_txids.insert(prev_txid);
                    }
                }
            }

            let resolved = match resolve_prevout_txs(rpc, store, &blocks, needed_txids).await {
                Ok(r) => r,
                Err(err) => {
                    let _ = flush_all_fees(&mut pending_dates);
                    return Err(err);
                }
            };

            let mut fee_rows: Vec<(i64, i64, String, i64)> = Vec::new();
            let mut batch_min_date: Option<String> = None;

            for blk in &blocks {
                let date = utc_date(blk.time);
                if batch_min_date.as_ref().is_none_or(|d| date < *d) {
                    batch_min_date = Some(date.clone());
                }
                for (tx_idx, tx) in blk.tx.iter().enumerate() {
                    if tx.is_coinbase() {
                        continue;
                    }
                    let fee_opt = extract::compute_tx_fee_zat(tx, |prev_txid, prev_vout| {
                        resolved.get(prev_txid).and_then(|ct| {
                            ct.vout_values
                                .iter()
                                .find(|&&(idx, _)| idx == prev_vout)
                                .map(|&(_, val)| val)
                        })
                    });

                    if let Some(fee) = fee_opt {
                        if fee < 0 {
                            tracing::warn!(
                                height = blk.height,
                                tx_idx,
                                txid = %tx.txid,
                                fee_zat = fee,
                                "discarding negative computed transaction fee"
                            );
                            continue;
                        }
                        pending_dates.insert(date.clone());
                        fee_rows.push((blk.height, tx_idx as i64, date.clone(), fee));
                    }
                }
            }

            let batch_lo = blocks.first().map(|b| b.height).unwrap_or(h);
            let batch_hi = blocks.last().map(|b| b.height).unwrap_or(batch_end);
            let commit_cursor = if can_advance_cursor {
                last_ok_height.filter(|&c| existing_cursor.is_none_or(|cur| c > cur))
            } else {
                None
            };
            let prior_dates = match store.write_fee_batch(
                &fee_rows,
                Some((batch_lo, batch_hi)),
                commit_cursor,
            ) {
                Ok(dates) => dates,
                Err(err) => {
                    let _ = flush_all_fees(&mut pending_dates);
                    return Err(err);
                }
            };
            pending_dates.extend(prior_dates);
            if let Some(c) = commit_cursor {
                existing_cursor = Some(c);
            }
            if let Some(min_date) = batch_min_date {
                let ready: Vec<String> = pending_dates
                    .iter()
                    .filter(|d| **d < min_date)
                    .cloned()
                    .collect();
                if !ready.is_empty() {
                    if let Err(err) = store.recompute_daily_fee_stats(&ready) {
                        let _ = flush_all_fees(&mut pending_dates);
                        return Err(err);
                    }
                    for d in &ready {
                        pending_dates.remove(d);
                    }
                }
            }
            synced_blocks += blocks.len();
        }

        if let Some((failed_h, err)) = first_err {
            let _ = flush_all_fees(&mut pending_dates);
            return Err(err.context(format!(
                "sync_fees failed at height {failed_h} after committing {synced_blocks} blocks"
            )));
        }

        h = batch_end + 1;
    }

    flush_all_fees(&mut pending_dates)?;
    Ok(synced_blocks)
}

// ---------------------------------------------------------------------------
// New Transparent Addresses Backfill (Forward-Only)
// ---------------------------------------------------------------------------

/// Forward-only backfill of first-seen transparent addresses from
/// `address_cursor + 1` up to `to_height`.
///
/// Enforces contiguous-prefix commits and per-item backfill permits so
/// `t_addr_first_seen`, `t_addr_daily`, and `address_cursor` stay strictly
/// synchronized.
pub async fn sync_addresses(
    rpc: &dyn ZcashRpc,
    store: &Store,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    let start = store.get_cursor(CURSOR_ADDRESSES)?.unwrap_or(0) + 1;
    if start > to_height {
        return Ok(0);
    }

    let step = batch_size.max(1) as i64;
    let mut synced = 0usize;

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut entries = Vec::with_capacity(heights.len());
        let mut last_ok_height: Option<i64> = None;
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => {
                    let date = utc_date(block.time);
                    let outputs = extract::extract_block_addresses(&block);
                    entries.push((block.height, date, outputs));
                    last_ok_height = Some(ht);
                }
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if let Some(new_cursor) = last_ok_height {
            store.apply_address_batch(&entries, new_cursor)?;
            synced += entries.len();
        }

        if let Some((failed_h, err)) = first_err {
            return Err(err.context(format!(
                "sync_addresses failed at height {failed_h} after committing {synced} blocks"
            )));
        }

        h = batch_end + 1;
    }

    Ok(synced)
}

// ---------------------------------------------------------------------------
// UTXO Set Replay (Forward-Only)
// ---------------------------------------------------------------------------

/// Forward-only transparent UTXO set replay from `utxo_cursor + 1` up to
/// `to_height`.
///
/// Tracks both legacy (`vin`/`vout`) and post-quantum (`pqvin`/`pqvout`)
/// transparent outputs with `value_zat > 0` and non-empty `txid`. Snapshots
/// `utxo_cohorts` at every 25,000-block milestone and at the final applied
/// height, and saves an O(1) UTXO reconcile snapshot in `sync_state`.
pub async fn sync_utxo(
    rpc: &dyn ZcashRpc,
    store: &Store,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    let start = store.get_cursor(CURSOR_UTXO)?.unwrap_or(0) + 1;
    if start > to_height {
        return Ok(0);
    }

    let step = batch_size.max(1) as i64;
    let mut synced = 0usize;
    let mut last_applied: Option<(i64, String)> = None;

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut blocks = Vec::with_capacity(heights.len());
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => {
                    blocks.push(block);
                }
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !blocks.is_empty() {
            let mut spends: Vec<(String, u32)> = Vec::new();
            let mut creates: Vec<(String, u32, i64, i64)> = Vec::new();

            for (idx, blk) in blocks.iter().enumerate() {
                for tx in &blk.tx {
                    if !tx.is_coinbase() {
                        spends.extend(tx.transparent_inputs());
                    }
                    if tx.txid.is_empty() {
                        continue;
                    }
                    for (vout_idx, value_zat) in tx.transparent_outputs() {
                        if value_zat > 0 {
                            creates.push((tx.txid.clone(), vout_idx, value_zat, blk.height));
                        }
                    }
                }

                let is_milestone = blk.height % UTXO_MILESTONE_INTERVAL == 0;
                let is_last_in_batch = idx + 1 == blocks.len();
                if is_milestone || is_last_in_batch {
                    store.apply_utxo_batch(&spends, &creates, blk.height)?;
                    spends.clear();
                    creates.clear();
                    let date = utc_date(blk.time);
                    if is_milestone {
                        store.snapshot_utxo_cohorts(&date, blk.height)?;
                    }
                    last_applied = Some((blk.height, date));
                }
            }
            synced += blocks.len();
        }

        if let Some((failed_h, err)) = first_err {
            if let Some((tip_h, date)) = last_applied {
                if tip_h % UTXO_MILESTONE_INTERVAL != 0 {
                    store.snapshot_utxo_cohorts(&date, tip_h)?;
                }
                store.save_utxo_reconcile_snapshot(tip_h)?;
            }
            return Err(err.context(format!(
                "sync_utxo failed at height {failed_h} after committing {synced} blocks"
            )));
        }

        h = batch_end + 1;
    }

    if let Some((tip_h, date)) = last_applied {
        if tip_h % UTXO_MILESTONE_INTERVAL != 0 {
            store.snapshot_utxo_cohorts(&date, tip_h)?;
        }
        store.save_utxo_reconcile_snapshot(tip_h)?;
    }

    Ok(synced)
}

// ---------------------------------------------------------------------------
// Transparent Activity & Shield-Bound Hops
// ---------------------------------------------------------------------------

/// Index spent transparent UTXO behavioral facts (`transparent_activity`) and
/// recompute all six `shield_hop_daily` cuts for touched dates across
/// `from_height..=to_height`.
///
/// Resolves origin transactions and (when `block_time` is absent) origin block
/// headers in bounded chunks of [`RESOLVE_CHUNK`] (`200`), caching both in
/// SQLite and propagating unrecoverable RPC failures. Negative dwell times
/// (caused by block clock skew) are skipped.
pub async fn sync_activity(
    rpc: &dyn ZcashRpc,
    store: &Store,
    from_height: i64,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    let start = from_height.max(1);
    if start > to_height {
        return Ok(0);
    }

    let step = batch_size.max(1) as i64;
    let mut existing_cursor = store.get_cursor(CURSOR_ACTIVITY)?;
    let can_advance_cursor = start <= existing_cursor.unwrap_or(0) + 1;
    let mut synced_blocks = 0usize;
    let mut pending_dates: BTreeSet<String> = BTreeSet::new();

    let flush_all_hops = |pending: &mut BTreeSet<String>| -> Result<()> {
        let dates: Vec<String> = std::mem::take(pending).into_iter().collect();
        for date in &dates {
            store.recompute_shield_hops_for_date(date)?;
            store.recompute_activity_rollup_for_date(date)?;
        }
        Ok(())
    };

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut blocks = Vec::with_capacity(heights.len());
        let mut last_ok_height: Option<i64> = None;
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => {
                    blocks.push(block);
                    last_ok_height = Some(ht);
                }
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !blocks.is_empty() {
            let mut needed_txids: HashSet<String> = HashSet::new();
            for blk in &blocks {
                for tx in &blk.tx {
                    if tx.is_coinbase() {
                        continue;
                    }
                    for (prev_txid, _) in tx.transparent_inputs() {
                        needed_txids.insert(prev_txid);
                    }
                }
            }

            let resolved_txs = match resolve_prevout_txs(rpc, store, &blocks, needed_txids).await {
                Ok(r) => r,
                Err(err) => {
                    let _ = flush_all_hops(&mut pending_dates);
                    return Err(err);
                }
            };

            // Resolve origin block headers for any cached tx missing block_time.
            let mut needed_hashes: HashSet<String> = HashSet::new();
            for ct in resolved_txs.values() {
                if ct.block_time.is_none()
                    && let Some(bh) = &ct.blockhash
                {
                    needed_hashes.insert(bh.clone());
                }
            }
            let header_times = match resolve_header_times(rpc, store, &blocks, needed_hashes).await
            {
                Ok(t) => t,
                Err(err) => {
                    let _ = flush_all_hops(&mut pending_dates);
                    return Err(err);
                }
            };

            let mut activity_rows: Vec<TransparentActivityRow> = Vec::new();
            let mut batch_min_date: Option<String> = None;

            for blk in &blocks {
                let date = utc_date(blk.time);
                if batch_min_date.as_ref().is_none_or(|d| date < *d) {
                    batch_min_date = Some(date.clone());
                }
                for (tx_idx, tx) in blk.tx.iter().enumerate() {
                    if tx.is_coinbase() {
                        continue;
                    }
                    let is_shield = extract::tx_value_flow(tx).shields;
                    let sweep_shaped = extract::is_sweep_shaped(tx);

                    for (vin_idx, (prev_txid, prev_vout)) in
                        tx.transparent_inputs().into_iter().enumerate()
                    {
                        let Some(origin_tx) = resolved_txs.get(&prev_txid) else {
                            continue;
                        };
                        let Some(value_zat) = origin_tx
                            .vout_values
                            .iter()
                            .find(|&&(idx, _)| idx == prev_vout)
                            .map(|&(_, val)| val)
                            .filter(|&v| v > 0)
                        else {
                            continue;
                        };
                        let Some(origin_time) = origin_tx.block_time.or_else(|| {
                            origin_tx
                                .blockhash
                                .as_deref()
                                .and_then(|bh| header_times.get(bh).copied())
                        }) else {
                            continue;
                        };

                        let dwell_secs = blk.time - origin_time;
                        if dwell_secs < 0 {
                            tracing::debug!(
                                height = blk.height,
                                tx_idx,
                                vin_idx,
                                dwell_secs,
                                "skipping transparent spend with negative dwell time"
                            );
                            continue;
                        }

                        pending_dates.insert(date.clone());
                        activity_rows.push(TransparentActivityRow {
                            height: blk.height,
                            tx_idx: tx_idx as i64,
                            vin_idx: vin_idx as i64,
                            date: date.clone(),
                            value_zat,
                            dwell_secs,
                            is_shield,
                            origin_deshielded: origin_tx.deshields,
                            is_sweep_shaped: sweep_shaped,
                        });
                    }
                }
            }

            let batch_lo = blocks.first().map(|b| b.height).unwrap_or(h);
            let batch_hi = blocks.last().map(|b| b.height).unwrap_or(batch_end);
            let commit_cursor = if can_advance_cursor {
                last_ok_height.filter(|&c| existing_cursor.is_none_or(|cur| c > cur))
            } else {
                None
            };
            let prior_dates = match store.write_activity_batch(
                &activity_rows,
                Some((batch_lo, batch_hi)),
                commit_cursor,
            ) {
                Ok(dates) => dates,
                Err(err) => {
                    let _ = flush_all_hops(&mut pending_dates);
                    return Err(err);
                }
            };
            pending_dates.extend(prior_dates);
            if let Some(c) = commit_cursor {
                existing_cursor = Some(c);
            }
            if let Some(min_date) = batch_min_date {
                let ready: Vec<String> = pending_dates
                    .iter()
                    .filter(|d| **d < min_date)
                    .cloned()
                    .collect();
                for d in &ready {
                    if let Err(err) = store.recompute_shield_hops_for_date(d) {
                        let _ = flush_all_hops(&mut pending_dates);
                        return Err(err);
                    }
                    if let Err(err) = store.recompute_activity_rollup_for_date(d) {
                        let _ = flush_all_hops(&mut pending_dates);
                        return Err(err);
                    }
                    pending_dates.remove(d);
                }
            }
            synced_blocks += blocks.len();
        }

        if let Some((failed_h, err)) = first_err {
            let _ = flush_all_hops(&mut pending_dates);
            return Err(err.context(format!(
                "sync_activity failed at height {failed_h} after committing {synced_blocks} blocks"
            )));
        }

        h = batch_end + 1;
    }

    flush_all_hops(&mut pending_dates)?;
    Ok(synced_blocks)
}

// ---------------------------------------------------------------------------
// Founders' Reward Address Sweep
// ---------------------------------------------------------------------------

/// Sequentially query all 48 mainnet Founders' Reward addresses via
/// `getaddressbalance` with retry, upserting each address individually so
/// partial failures never erase prior snapshots.
///
/// If the first address fails with an unsupported-RPC error (e.g. `-32601` or
/// address index disabled), exits immediately without retry spam and returns
/// `Ok(0)`. Transient transport errors on address 0 log a warning and continue
/// sweeping addresses `1..48`.
pub async fn sync_founders(rpc: &dyn ZcashRpc, store: &Store) -> Result<usize> {
    sync_founders_with_retry(rpc, store, FOUNDERS_RETRY_ATTEMPTS, FOUNDERS_RETRY_DELAY).await
}

async fn sync_founders_with_retry(
    rpc: &dyn ZcashRpc,
    store: &Store,
    attempts: usize,
    delay: Duration,
) -> Result<usize> {
    let total_attempts = attempts.max(1);
    let mut updated = 0usize;

    for (idx, &addr) in FOUNDERS_ADDRESSES.iter().enumerate() {
        let mut last_err = None;
        let mut result = None;

        for attempt in 0..total_attempts {
            let call_res = {
                let _permit = rpc.acquire_backfill_permit().await;
                rpc.get_address_balance(addr).await
            };
            match call_res {
                Ok(bal) => {
                    result = Some(bal);
                    break;
                }
                Err(err) => {
                    let unsupported = rpc::is_unsupported_rpc_error(&err);
                    last_err = Some(err);
                    if unsupported {
                        break;
                    }
                    if attempt + 1 < total_attempts && !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }

        match result {
            Some(bal) => {
                let row = FoundersAddressRow {
                    address: addr.to_string(),
                    balance_zat: bal.balance,
                    received_zat: bal.received,
                    updated_at: Utc::now().timestamp(),
                };
                store.upsert_founders_address(&row)?;
                updated += 1;
            }
            None => {
                let err = last_err.expect("total_attempts >= 1 guarantees error on failure");
                if idx == 0 && rpc::is_unsupported_rpc_error(&err) {
                    tracing::warn!(
                        address = addr,
                        error = %err,
                        "node does not support getaddressbalance; skipping Founders' Reward sweep"
                    );
                    return Ok(0);
                }
                tracing::warn!(
                    address = addr,
                    error = %err,
                    "failed to query Founders' Reward address balance; continuing sweep"
                );
            }
        }
    }

    Ok(updated)
}

// ---------------------------------------------------------------------------
// ZEC/USD Price Sync (Explicitly Disclosed External Feed)
// ---------------------------------------------------------------------------

/// Fetch historical daily ZEC/USD closes and the latest spot price from
/// `provider`, persisting both into `store`.
///
/// Returns the number of daily price rows written to `daily_prices`.
pub async fn sync_prices(
    provider: &dyn PriceProvider,
    store: &Store,
    from: Option<&str>,
    to: Option<&str>,
) -> Result<usize> {
    let daily = provider
        .fetch_daily_history(from, to)
        .await
        .context("fetching ZEC/USD daily price history")?;
    let written = store.upsert_daily_prices(&daily)?;

    let spot = provider
        .fetch_spot_usd()
        .await
        .context("fetching ZEC/USD spot price")?;
    store.save_spot_price(&spot)?;

    Ok(written)
}

// ---------------------------------------------------------------------------
// UTXO Survival & Spend-Cohort Matrix Replay (Forward-Only)
// ---------------------------------------------------------------------------

/// Forward-only UTXO cohort survival and spend-cohort matrix replay from
/// `survival_cursor + 1` up to `to_height`.
///
/// Enforces contiguous error-free prefix commits, per-item backfill permits,
/// 4,032-block weekly snapshots into `utxo_cohort_survival` plus a final
/// snapshot, and atomic persistence of `utxo_survival_map`,
/// `utxo_survival_cohorts`, `spend_cohorts`, `utxo_creation_cohorts`, and
/// `CURSOR_SURVIVAL`.
pub async fn sync_utxo_survival(
    rpc: &dyn ZcashRpc,
    store: &Store,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    const PERSIST_INTERVAL: i64 = 5_000;

    let start = store.get_cursor(CURSOR_SURVIVAL)?.unwrap_or(0) + 1;
    if start > to_height {
        return Ok(0);
    }

    let (mut map, mut cohorts) = store.load_survival_state()?;
    let step = batch_size.max(1) as i64;
    let mut synced = 0usize;
    let mut last_applied: Option<i64> = None;
    let mut blocks_since_persist: i64 = 0;

    let mut touched: HashSet<(u64, u32)> = HashSet::new();
    let mut spend_cells: HashMap<(String, String), (i64, i64, i64)> = HashMap::new();
    let mut created_days: HashMap<String, (i64, i64)> = HashMap::new();

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut blocks = Vec::with_capacity(heights.len());
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => blocks.push(block),
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !blocks.is_empty() {
            for blk in &blocks {
                let creation_wk = height_to_week(blk.height.max(0) as u64);
                let day = day_index(blk.time);
                let spend_date = day_to_date(day);

                for tx in &blk.tx {
                    if tx.txid.is_empty() {
                        continue;
                    }
                    let th = txid_hash(&tx.txid);
                    let is_shielding = extract::tx_value_flow(tx).shields;

                    if !tx.is_coinbase() {
                        for (stxid, vi) in tx.transparent_inputs() {
                            let key = (txid_hash(&stxid), vi);
                            if let Some(entry) = map.remove(&key) {
                                touched.insert(key);
                                if let Some(c) = cohorts.get_mut(&entry.creation_week) {
                                    c.surviving_count -= 1;
                                    c.surviving_zat -= entry.value_zat;
                                }
                                let creation_date = day_to_date(entry.creation_day);
                                let cell = spend_cells
                                    .entry((spend_date.clone(), creation_date))
                                    .or_insert((0, 0, 0));
                                cell.0 += entry.value_zat;
                                cell.1 += 1;
                                if is_shielding {
                                    cell.2 += entry.value_zat;
                                }
                            }
                        }
                    }

                    for (vout_idx, val) in tx.transparent_outputs() {
                        if val <= 0 {
                            continue;
                        }
                        let key = (th, vout_idx);
                        map.insert(
                            key,
                            SurvivalMapEntry {
                                creation_day: day,
                                creation_week: creation_wk,
                                value_zat: val,
                            },
                        );
                        touched.insert(key);
                        let c = cohorts.entry(creation_wk).or_default();
                        c.original_count += 1;
                        c.original_zat += val;
                        c.surviving_count += 1;
                        c.surviving_zat += val;
                        let cr = created_days.entry(spend_date.clone()).or_insert((0, 0));
                        cr.0 += val;
                        cr.1 += 1;
                    }
                }

                blocks_since_persist += 1;
                last_applied = Some(blk.height);
                let is_snapshot = blk.height % SURVIVAL_SNAPSHOT_INTERVAL == 0;
                if is_snapshot || blocks_since_persist >= PERSIST_INTERVAL {
                    store.persist_survival_state(
                        &touched,
                        &map,
                        &cohorts,
                        &spend_cells,
                        &created_days,
                        blk.height,
                    )?;
                    touched.clear();
                    spend_cells.clear();
                    created_days.clear();
                    blocks_since_persist = 0;
                    if is_snapshot {
                        write_survival_snapshot_for_height(store, blk.height, &cohorts)?;
                    }
                }
            }
            synced += blocks.len();
        }

        if let Some((failed_h, err)) = first_err {
            if let Some(tip_h) = last_applied {
                if blocks_since_persist > 0 {
                    store.persist_survival_state(
                        &touched,
                        &map,
                        &cohorts,
                        &spend_cells,
                        &created_days,
                        tip_h,
                    )?;
                }
                if tip_h % SURVIVAL_SNAPSHOT_INTERVAL != 0 {
                    write_survival_snapshot_for_height(store, tip_h, &cohorts)?;
                }
            }
            return Err(err.context(format!(
                "sync_utxo_survival failed at height {failed_h} after committing {synced} blocks"
            )));
        }

        h = batch_end + 1;
    }

    if let Some(tip_h) = last_applied {
        if blocks_since_persist > 0 {
            store.persist_survival_state(
                &touched,
                &map,
                &cohorts,
                &spend_cells,
                &created_days,
                tip_h,
            )?;
        }
        if tip_h % SURVIVAL_SNAPSHOT_INTERVAL != 0 {
            write_survival_snapshot_for_height(store, tip_h, &cohorts)?;
        }
    }

    Ok(synced)
}

// ---------------------------------------------------------------------------
// UTXO Depth-from-Coinbase Replay (Forward-Only)
// ---------------------------------------------------------------------------

/// Forward-only UTXO depth-from-coinbase replay from `depth_cursor + 1` up to
/// `to_height`.
///
/// Coinbase outputs receive depth `0`; non-coinbase outputs receive
/// `max(spent input depths).saturating_add(1)`. Writes `utxo_depth_cohorts`
/// snapshots at 25,000-block milestones and at the final applied height, and
/// atomically persists `utxo_depth_map` and `CURSOR_DEPTH`.
pub async fn sync_utxo_depth(
    rpc: &dyn ZcashRpc,
    store: &Store,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    const PERSIST_INTERVAL: i64 = 5_000;

    let start = store.get_cursor(CURSOR_DEPTH)?.unwrap_or(0) + 1;
    if start > to_height {
        return Ok(0);
    }

    let mut map = store.load_depth_state()?;
    let step = batch_size.max(1) as i64;
    let mut synced = 0usize;
    let mut last_applied: Option<(i64, String)> = None;
    let mut blocks_since_persist: i64 = 0;
    let mut touched: HashSet<(u64, u32)> = HashSet::new();

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut blocks = Vec::with_capacity(heights.len());
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => blocks.push(block),
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !blocks.is_empty() {
            for blk in &blocks {
                for tx in &blk.tx {
                    if tx.txid.is_empty() {
                        continue;
                    }
                    let is_coinbase = tx.is_coinbase();
                    let mut max_input_depth: u8 = 0;
                    if !is_coinbase {
                        for (stxid, vi) in tx.transparent_inputs() {
                            let key = (txid_hash(&stxid), vi);
                            if let Some((d, _)) = map.remove(&key) {
                                max_input_depth = max_input_depth.max(d);
                                touched.insert(key);
                            }
                        }
                    }
                    let out_depth = if is_coinbase {
                        0
                    } else {
                        max_input_depth.saturating_add(1)
                    };
                    let th = txid_hash(&tx.txid);
                    for (vout_idx, val) in tx.transparent_outputs() {
                        if val <= 0 {
                            continue;
                        }
                        let key = (th, vout_idx);
                        map.insert(key, (out_depth, val));
                        touched.insert(key);
                    }
                }

                blocks_since_persist += 1;
                let date = utc_date(blk.time);
                let is_milestone = blk.height % UTXO_MILESTONE_INTERVAL == 0;
                if is_milestone || blocks_since_persist >= PERSIST_INTERVAL {
                    store.persist_depth_state(&touched, &map, blk.height)?;
                    touched.clear();
                    blocks_since_persist = 0;
                    if is_milestone {
                        store.write_depth_snapshot(&date, &map)?;
                    }
                }
                last_applied = Some((blk.height, date));
            }
            synced += blocks.len();
        }

        if let Some((failed_h, err)) = first_err {
            if let Some((tip_h, date)) = last_applied {
                if blocks_since_persist > 0 {
                    store.persist_depth_state(&touched, &map, tip_h)?;
                }
                if tip_h % UTXO_MILESTONE_INTERVAL != 0 {
                    store.write_depth_snapshot(&date, &map)?;
                }
            }
            return Err(err.context(format!(
                "sync_utxo_depth failed at height {failed_h} after committing {synced} blocks"
            )));
        }

        h = batch_end + 1;
    }

    if let Some((tip_h, date)) = last_applied {
        if blocks_since_persist > 0 {
            store.persist_depth_state(&touched, &map, tip_h)?;
        }
        if tip_h % UTXO_MILESTONE_INTERVAL != 0 {
            store.write_depth_snapshot(&date, &map)?;
        }
    }

    Ok(synced)
}

// ---------------------------------------------------------------------------
// Transaction Transparent Values Backfill
// ---------------------------------------------------------------------------

/// Index per-transaction transparent output values (`tx_transparent_value`)
/// across `from_height..=to_height` and recompute all three daily cuts
/// (`transparent`, `deshield`, `all`) and 20-bucket/decade log10 histograms
/// (`tx_value_daily`, `tx_value_hist`) on UTC date rollover and completion.
///
/// Enforces contiguous-prefix commits, per-item backfill permits, monotonic
/// cursor gap protection (`CURSOR_TX_VALUES`), and reorg-safe range cleanup.
pub async fn sync_tx_values(
    rpc: &dyn ZcashRpc,
    store: &Store,
    from_height: i64,
    to_height: i64,
    batch_size: usize,
) -> Result<usize> {
    let start = from_height.max(1);
    if start > to_height {
        return Ok(0);
    }

    let step = batch_size.max(1) as i64;
    let mut existing_cursor = store.get_cursor(CURSOR_TX_VALUES)?;
    let can_advance_cursor = start <= existing_cursor.unwrap_or(0) + 1;
    let mut synced_blocks = 0usize;
    let mut pending_dates: BTreeSet<String> = BTreeSet::new();

    let flush_all = |pending: &mut BTreeSet<String>| -> Result<()> {
        let dates: Vec<String> = std::mem::take(pending).into_iter().collect();
        for date in &dates {
            store.recompute_tx_values_for_date(date)?;
        }
        Ok(())
    };

    let mut h = start;
    while h <= to_height {
        let batch_end = (h + step - 1).min(to_height);
        let heights: Vec<i64> = (h..=batch_end).collect();

        let results = join_all(heights.iter().map(|&ht| async move {
            let _permit = rpc.acquire_backfill_permit().await;
            rpc.get_block_v2(ht as u64).await
        }))
        .await;

        let mut blocks = Vec::with_capacity(heights.len());
        let mut last_ok_height: Option<i64> = None;
        let mut first_err: Option<(i64, anyhow::Error)> = None;

        for (ht, res) in heights.into_iter().zip(results) {
            match res {
                Ok(block) => {
                    blocks.push(block);
                    last_ok_height = Some(ht);
                }
                Err(err) => {
                    first_err = Some((ht, err));
                    break;
                }
            }
        }

        if !blocks.is_empty() {
            let mut rows = Vec::new();
            let mut batch_min_date: Option<String> = None;

            for blk in &blocks {
                let date = utc_date(blk.time);
                if batch_min_date.as_ref().is_none_or(|d| date < *d) {
                    batch_min_date = Some(date.clone());
                }
                for (tx_idx, tx) in blk.tx.iter().enumerate() {
                    if tx.is_coinbase() || tx.transparent_output_count() == 0 {
                        continue;
                    }
                    let value_zat = tx.transparent_output_value_zat();
                    if value_zat <= 0 {
                        continue;
                    }
                    let flow = extract::tx_value_flow(tx);
                    pending_dates.insert(date.clone());
                    rows.push(TxTransparentValueRow {
                        height: blk.height,
                        tx_idx: tx_idx as i64,
                        date: date.clone(),
                        value_zat,
                        t_inputs: tx.transparent_input_count() as i64,
                        t_outputs: tx.transparent_output_count() as i64,
                        shields: flow.shields,
                        deshields: flow.deshields,
                    });
                }
            }

            let batch_lo = blocks.first().map(|b| b.height).unwrap_or(h);
            let batch_hi = blocks.last().map(|b| b.height).unwrap_or(batch_end);
            let commit_cursor = if can_advance_cursor {
                last_ok_height.filter(|&c| existing_cursor.is_none_or(|cur| c > cur))
            } else {
                None
            };
            let prior_dates = match store.write_tx_value_batch(
                &rows,
                Some((batch_lo, batch_hi)),
                commit_cursor,
            ) {
                Ok(dates) => dates,
                Err(err) => {
                    let _ = flush_all(&mut pending_dates);
                    return Err(err);
                }
            };
            pending_dates.extend(prior_dates);
            if let Some(c) = commit_cursor {
                existing_cursor = Some(c);
            }

            if let Some(min_date) = batch_min_date {
                let ready: Vec<String> = pending_dates
                    .iter()
                    .filter(|d| **d < min_date)
                    .cloned()
                    .collect();
                for d in &ready {
                    if let Err(err) = store.recompute_tx_values_for_date(d) {
                        let _ = flush_all(&mut pending_dates);
                        return Err(err);
                    }
                    pending_dates.remove(d);
                }
            }
            synced_blocks += blocks.len();
        }

        if let Some((failed_h, err)) = first_err {
            let _ = flush_all(&mut pending_dates);
            return Err(err.context(format!(
                "sync_tx_values failed at height {failed_h} after committing {synced_blocks} blocks"
            )));
        }

        h = batch_end + 1;
    }

    flush_all(&mut pending_dates)?;
    Ok(synced_blocks)
}

// ---------------------------------------------------------------------------
// Largest Transparent Wallets Snapshot
// ---------------------------------------------------------------------------

/// Resolve the top [`LARGEST_WALLETS_TOP_N`] (`2,000`) live UTXOs from
/// `utxo_set` into per-address transparent balances using
/// `resolved_wallet_addr_cache` and bounded chunks of 50 `getrawtransaction`
/// calls with per-item backfill permits, then replace `largest_wallets`.
///
/// Returns the number of distinct addresses stored in `largest_wallets`.
pub async fn sync_largest_wallets(rpc: &dyn ZcashRpc, store: &Store) -> Result<usize> {
    let candidates = store.top_utxos(LARGEST_WALLETS_TOP_N)?;
    if candidates.is_empty() {
        return Ok(0);
    }

    let mut resolved: HashMap<(String, u32), (String, String)> = HashMap::new();

    for chunk in candidates.chunks(LARGEST_WALLETS_CHUNK) {
        let txids: Vec<String> = chunk.iter().map(|(t, _, _)| t.clone()).collect();
        let cached = store.get_cached_wallet_addrs(&txids)?;

        let mut missing: Vec<String> = chunk
            .iter()
            .filter(|(t, v, _)| !cached.contains_key(&(t.clone(), *v)))
            .map(|(t, _, _)| t.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        missing.sort_unstable();

        let fetched = join_all(missing.iter().map(|txid| async move {
            let res = rpc::call_with_retry(RESOLVE_RETRY_ATTEMPTS, RESOLVE_RETRY_DELAY, || async {
                let _permit = rpc.acquire_backfill_permit().await;
                rpc.get_raw_transaction(txid).await
            })
            .await;
            (txid.clone(), res)
        }))
        .await;

        let mut to_cache: Vec<(String, u32, String, String)> = Vec::new();
        for (txid, res) in fetched {
            match res {
                Ok(raw) => {
                    for (n, addr, script_type) in extract_raw_tx_vout_addresses(&raw) {
                        to_cache.push((txid.clone(), n, addr, script_type));
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        txid = %txid,
                        error = %err,
                        "sync_largest_wallets: getrawtransaction failed; skipping candidate"
                    );
                }
            }
        }

        if !to_cache.is_empty() {
            store.put_cached_wallet_addrs(&to_cache)?;
            for (txid, vout, addr, st) in to_cache {
                resolved.insert((txid, vout), (addr, st));
            }
        }
        for (k, v) in cached {
            resolved.insert(k, v);
        }
    }

    let mut agg: HashMap<String, (i64, i64, String)> = HashMap::new();
    for (txid, vout, value_zat) in &candidates {
        if let Some((addr, st)) = resolved.get(&(txid.clone(), *vout)) {
            let entry = agg.entry(addr.clone()).or_insert((0, 0, st.clone()));
            entry.0 += value_zat;
            entry.1 += 1;
        }
    }
    if agg.is_empty() {
        return Ok(0);
    }

    let now = Utc::now().to_rfc3339();
    let mut rows: Vec<LargestWalletRow> = agg
        .into_iter()
        .map(|(address, (balance_zat, utxo_count, script_type))| LargestWalletRow {
            address,
            script_type,
            balance_zat,
            utxo_count,
            updated_at: now.clone(),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.balance_zat
            .cmp(&a.balance_zat)
            .then_with(|| a.address.cmp(&b.address))
    });

    store.replace_largest_wallets(&rows)?;
    Ok(rows.len())
}

// ---------------------------------------------------------------------------
// Derived Local Analytics (P&L Cohorts, Amount Usage, Wall of Shame, News)
// ---------------------------------------------------------------------------

/// Rebuild all local SQLite-derived analytics tables without RPC calls:
/// 1. `utxo_pnl_cohorts` (from `utxo_set JOIN block_stats`)
/// 2. `amount_usage` (4-sig-fig recent flows from `block_flows`)
/// 3. `wall_of_shame` (priced USD+ZEC mode when `daily_prices` is populated,
///    or pure on-chain ZEC mode when empty)
/// 4. `news_events` (pure on-chain anomalies + optional ZEC/USD price moves
///    when `daily_prices` is populated)
///
/// Returns `(pnl_cohorts_count, amount_usage_count, wall_of_shame_count,
/// news_events_count)`.
pub fn sync_derived_analytics(store: &Store) -> Result<(usize, usize, usize, usize)> {
    // 1. Transparent UTXO P&L cohorts.
    let pnl_count = store.rebuild_pnl_cohorts()?;

    // 2. 4-sig-fig recent amount usage.
    let tip = store
        .min_max_block_height()?
        .map(|(_, hi)| hi)
        .unwrap_or(0);
    let cutoff = (tip - privacy::recent_window_blocks(tip, privacy::AMOUNT_RECENT_DAYS)).max(0);
    let recent_flows = store.get_flows_for_amount_usage(cutoff)?;
    let usage = privacy::aggregate_amount_usage(&recent_flows);
    store.replace_amount_usage(&usage)?;

    // 3. Wall of Shame (uses exact-date daily_prices if present, else pure-ZEC mode with 10 ZEC floor).
    let (price_map, _) = store.get_daily_price_map()?;
    let has_prices = !price_map.is_empty();
    let all_flows = store.get_all_flows_with_time()?;
    let shame_inputs: Vec<ShameFlowInput> = all_flows
        .into_iter()
        .map(|(height, time, pool, direction, amount_zat)| {
            let usd_price = if has_prices {
                let d = utc_date(time);
                price_map.get(&d).copied()
            } else {
                None
            };
            ShameFlowInput {
                height,
                time,
                pool,
                direction,
                amount_zat,
                usd_price,
            }
        })
        .collect();
    let incidents = if has_prices {
        privacy::compute_wall_of_shame(
            &shame_inputs,
            Some(privacy::SHAME_MIN_USD),
            None,
            privacy::SHAME_MAX_INCIDENTS,
        )
    } else {
        privacy::compute_wall_of_shame(
            &shame_inputs,
            None,
            Some(10.0),
            privacy::SHAME_MAX_INCIDENTS,
        )
    };
    store.replace_wall_of_shame(&incidents)?;

    // 4. On-chain (+ optional ZEC/USD price) news & anomaly events.
    let daily = store.get_daily_stats(None, None)?;
    let migrations = store.get_largest_daily_cross_pool_migrations()?;
    let news_inputs: Vec<NewsDayInput> = daily
        .iter()
        .map(|d| NewsDayInput {
            date: d.date.clone(),
            tx_count: d.tx_count,
            tx_fully_shielded: d.tx_fully_shielded,
            sapling_inflow_zat: d.sapling_inflow_zat,
            sapling_outflow_zat: d.sapling_outflow_zat,
            orchard_inflow_zat: d.orchard_inflow_zat,
            orchard_outflow_zat: d.orchard_outflow_zat,
            avg_difficulty: d.avg_difficulty,
            end_supply_zat: d.end_pools.total_supply_zat,
            shielded_pool_zat: d.end_pools.shielded_zat(),
            zec_usd: price_map.get(&d.date).copied(),
            largest_cross_pool_migration: migrations.get(&d.date).copied(),
        })
        .collect();
    // Mark the final day provisional whenever its latest indexed block timestamp
    // is earlier than 23:55 UTC (day_end_ts - 300), falling back to today's UTC
    // date if block_stats lacks the boundary block.
    let provisional: Option<String> = daily.last().and_then(|last_day| {
        let day_end_ts = NaiveDate::parse_from_str(&last_day.date, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| dt.and_utc().timestamp() + 86_400);
        match (
            store.get_block_stats(last_day.block_end).ok().flatten(),
            day_end_ts,
        ) {
            (Some(blk), Some(end_ts)) => (blk.time < end_ts - 300).then(|| last_day.date.clone()),
            _ => {
                let today_utc = Utc::now().format("%Y-%m-%d").to_string();
                (last_day.date == today_utc).then(|| last_day.date.clone())
            }
        }
    });
    let events = privacy::detect_news_history_with_prices(
        &news_inputs,
        provisional.as_deref(),
        if has_prices { Some(&price_map) } else { None },
    );
    store.replace_news_events(&events)?;

    Ok((pnl_count, usage.len(), incidents.len(), events.len()))
}

// ---------------------------------------------------------------------------
// Arbitrary Transparent Address Balance History Replay
// ---------------------------------------------------------------------------

/// Replay and verify daily transparent balance histories for one or more
/// watched addresses via `getaddresstxids`, chunked `getrawtransaction`, and
/// `getaddressbalance` cross-checks.
pub async fn sync_address_history(
    rpc: &dyn ZcashRpc,
    store: &Store,
    addresses: &[String],
    to_height: Option<i64>,
) -> Result<Vec<AddrWatchSummary>> {
    if addresses.is_empty() {
        return Ok(Vec::new());
    }

    let tip = rpc
        .get_blockchain_info()
        .await
        .context("fetching chain tip for sync_address_history")?
        .blocks as i64;
    let target_to = to_height.unwrap_or_else(|| (tip - ADDR_WATCH_REORG_MARGIN).max(0));

    let mut summaries = Vec::with_capacity(addresses.len());
    for address in addresses {
        let scanned_to = store
            .get_addr_watch_progress(address)?
            .map(|p| p.scanned_to.max(0))
            .unwrap_or(0);

        if scanned_to < target_to && target_to > 0 {
            let from = (scanned_to + 1) as u64;
            let to = target_to as u64;
            let raw_txids =
                rpc::call_with_retry(RESOLVE_RETRY_ATTEMPTS, RESOLVE_RETRY_DELAY, || {
                    rpc.get_address_txids(address, from, to)
                })
                .await
                .with_context(|| {
                    format!("getaddresstxids failed for {address} ({from}..={to})")
                })?;

            // Deduplicate txids preserving first-seen order.
            let mut seen_txids = HashSet::with_capacity(raw_txids.len());
            let txids: Vec<String> = raw_txids
                .into_iter()
                .filter(|id| seen_txids.insert(id.clone()))
                .collect();

            let mut all_spends: Vec<(i64, i64, String, u32)> = Vec::new();
            for chunk in txids.chunks(ADDR_WATCH_CHUNK) {
                let fetched = join_all(chunk.iter().map(|txid| async move {
                    let res = rpc::call_with_retry(
                        RESOLVE_RETRY_ATTEMPTS,
                        RESOLVE_RETRY_DELAY,
                        || async {
                            let _permit = rpc.acquire_backfill_permit().await;
                            rpc.get_raw_transaction(txid).await
                        },
                    )
                    .await;
                    (txid.clone(), res)
                }))
                .await;

                let mut deltas = Vec::with_capacity(fetched.len());
                for (txid, res) in fetched {
                    let raw = res.with_context(|| {
                        format!("sync_address_history: failed to fetch tx {txid} for {address}")
                    })?;
                    let delta = extract_addr_watch_delta(&raw, address).ok_or_else(|| {
                        anyhow::anyhow!(
                            "sync_address_history: tx {txid} for {address} missing height or timestamp"
                        )
                    })?;
                    for (prev_txid, prev_vout) in &delta.spends {
                        all_spends.push((delta.height, delta.time, prev_txid.clone(), *prev_vout));
                    }
                    deltas.push(delta);
                }

                deltas.sort_by_key(|d| d.height);
                store.apply_addr_watch_chunk(address, &deltas)?;
            }

            // Final cross-chunk spend-update pass after all chunks' outputs have been inserted.
            if !all_spends.is_empty() {
                store.apply_addr_watch_spends(address, &all_spends)?;
            }

            // Verify replayed unspent balance against the node's getaddressbalance
            // when no activity occurred in the reorg margin above `target_to`.
            let matches_node = verify_addr_watch_balance(rpc, store, address, target_to, tip).await;
            store.update_addr_watch_progress(address, target_to, matches_node)?;
        }

        summaries.push(store.load_addr_watch_history(address)?);
    }

    Ok(summaries)
}

async fn verify_addr_watch_balance(
    rpc: &dyn ZcashRpc,
    store: &Store,
    address: &str,
    to: i64,
    tip: i64,
) -> Option<bool> {
    if tip > to {
        let recent = rpc.get_address_txids(address, (to + 1) as u64, tip as u64).await;
        match recent {
            Ok(list) if !list.is_empty() => return None,
            Err(_) => return None,
            Ok(_) => {}
        }
    }
    let node_bal = rpc.get_address_balance(address).await.ok()?.balance;
    let ours = store.get_addr_watch_unspent_balance(address).ok()?;
    if ours != node_bal {
        tracing::warn!(
            address,
            replayed_zat = ours,
            node_zat = node_bal,
            "sync_address_history balance mismatch against getaddressbalance"
        );
    }
    Some(ours == node_bal)
}

// ---------------------------------------------------------------------------
// Top-Level Orchestrator
// ---------------------------------------------------------------------------

/// Run a coordinated indexing pass according to [`SyncOptions`].
///
/// Steps executed in order:
/// 1. Fetch chain tip via `getblockchaininfo`.
/// 2. Purge any blocks above `chain_tip` and check/repair reorgs stepping
///    backward in chunks of [`RESCAN_OVERLAP`].
/// 3. Sync new blocks up to `to_height` (or `tip - TIP_BUFFER`).
/// 4. Aggregate all dirty UTC dates and refresh `pool_coin_age` (when full
///    history from height `1` is present).
/// 5. Optionally run fee, new-address, UTXO, activity, and Founders' Reward
///    pipelines. Fee, address, UTXO, and activity backfills all clamp to
///    `tip - UTXO_REORG_SAFETY` unless `opts.to_height` is explicitly set.
pub async fn sync_all(
    rpc: &dyn ZcashRpc,
    store: &Store,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    let info = rpc
        .get_blockchain_info()
        .await
        .context("fetching chain tip for sync_all")?;
    let chain_tip = info.blocks as i64;

    let mut report = SyncReport {
        chain_tip,
        ..SyncReport::default()
    };

    // 1. Reorg detection, above-tip purge, & deep backward repair.
    report.reorg_repaired = check_and_repair_reorgs(rpc, store, chain_tip, RESCAN_OVERLAP).await?;

    // 2. Core block sync.
    let block_to = opts
        .to_height
        .unwrap_or_else(|| (chain_tip - TIP_BUFFER).max(0));
    let block_from = match opts.from_height {
        Some(h) => h.max(1),
        None => store.get_cursor(CURSOR_BLOCKS)?.map_or(1, |c| c + 1),
    };
    if block_from <= block_to {
        report.blocks_synced =
            sync_blocks(rpc, store, block_from, block_to, opts.batch_size).await?;
    }
    report.block_cursor = store.get_cursor(CURSOR_BLOCKS)?;

    // 3. Daily rollups & coin age.
    report.days_aggregated = aggregate_dirty_days(store)?;

    // Reorg-safe ceiling shared by fee, activity, and tx_values pipelines
    // unless opts.to_height is explicitly specified.
    let forward_to = opts
        .to_height
        .unwrap_or_else(|| (chain_tip - UTXO_REORG_SAFETY).max(0));

    // Irreversible forward-only pipelines (addresses, UTXO, survival, depth)
    // must never ingest unfinalized blocks near the tip when the chain exceeds
    // UTXO_REORG_SAFETY, even when opts.to_height is explicitly set near tip.
    let irreversible_to = if chain_tip > UTXO_REORG_SAFETY {
        forward_to.min((chain_tip - UTXO_REORG_SAFETY).max(0))
    } else {
        forward_to
    };

    // 4. Optional fee backfill (clamped to tip - UTXO_REORG_SAFETY by default).
    if opts.include_fees {
        if forward_to > 0 {
            let fee_from = match opts.from_height {
                Some(h) => h.max(1),
                None => store.get_cursor(CURSOR_FEES)?.map_or(1, |c| c + 1),
            };
            if fee_from <= forward_to {
                report.fees_synced_blocks =
                    sync_fees(rpc, store, fee_from, forward_to, opts.batch_size).await?;
            }
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping fee backfill"
            ));
        }
    }

    // 5. Optional forward-only address & UTXO replays.
    if opts.include_addresses {
        if irreversible_to > 0 {
            report.addresses_synced_blocks =
                sync_addresses(rpc, store, irreversible_to, opts.batch_size).await?;
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping address replay"
            ));
        }
    }

    if opts.include_utxo {
        if irreversible_to > 0 {
            report.utxo_synced_blocks =
                sync_utxo(rpc, store, irreversible_to, opts.batch_size).await?;
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping UTXO replay"
            ));
        }
    }

    // 6. Optional transparent activity & shield-hop backfill (clamped to tip - UTXO_REORG_SAFETY).
    if opts.include_activity {
        if forward_to > 0 {
            let act_from = match opts.from_height {
                Some(h) => h.max(1),
                None => store.get_cursor(CURSOR_ACTIVITY)?.map_or(1, |c| c + 1),
            };
            if act_from <= forward_to {
                report.activity_synced_blocks =
                    sync_activity(rpc, store, act_from, forward_to, opts.batch_size).await?;
            }
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping activity backfill"
            ));
        }
    }

    // 7. Optional Founders' Reward address sweep.
    if opts.include_founders {
        let updated = sync_founders(rpc, store).await?;
        report.founders_updated = updated;
        if updated < FOUNDERS_ADDRESSES.len() {
            report.warnings.push(format!(
                "founders sweep updated {}/{} addresses",
                updated,
                FOUNDERS_ADDRESSES.len()
            ));
        }
    }

    // 8. Optional forward-only UTXO survival & spend-cohort matrix replay.
    if opts.include_survival {
        if irreversible_to > 0 {
            report.survival_synced_blocks =
                sync_utxo_survival(rpc, store, irreversible_to, opts.batch_size).await?;
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping survival replay"
            ));
        }
    }

    // 9. Optional forward-only UTXO depth-from-coinbase replay.
    if opts.include_depth {
        if irreversible_to > 0 {
            report.depth_synced_blocks =
                sync_utxo_depth(rpc, store, irreversible_to, opts.batch_size).await?;
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping depth replay"
            ));
        }
    }

    // 10. Optional transparent transaction-value distribution backfill.
    if opts.include_tx_values {
        if forward_to > 0 {
            let txv_from = match opts.from_height {
                Some(h) => h.max(1),
                None => store.get_cursor(CURSOR_TX_VALUES)?.map_or(1, |c| c + 1),
            };
            if txv_from <= forward_to {
                report.tx_values_synced_blocks =
                    sync_tx_values(rpc, store, txv_from, forward_to, opts.batch_size).await?;
            }
        } else {
            report.warnings.push(format!(
                "chain tip ({chain_tip}) is within UTXO_REORG_SAFETY ({UTXO_REORG_SAFETY}); skipping tx_values backfill"
            ));
        }
    }

    // 11. Optional largest transparent wallets resolution.
    if opts.include_largest_wallets {
        report.largest_wallets_updated = sync_largest_wallets(rpc, store).await?;
    }

    // 12. Optional local derived analytics (P&L cohorts, amount usage, Wall of Shame, news).
    if opts.include_derived {
        let (pnl, _usage, _shame, news) = sync_derived_analytics(store)?;
        report.pnl_cohorts_updated = pnl;
        report.news_events_updated = news;
    }

    Ok(report)
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn utc_date(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

fn genesis_date() -> NaiveDate {
    NaiveDate::from_ymd_opt(2016, 10, 28).expect("valid Zcash genesis date")
}

fn height_to_week(height: u64) -> u16 {
    (height_to_chain_days(height) / 7).min(u16::MAX as u64) as u16
}

fn week_to_date(week: u16) -> String {
    (genesis_date() + ChronoDuration::weeks(i64::from(week)))
        .format("%Y-%m-%d")
        .to_string()
}

fn day_index(block_time: i64) -> u16 {
    let Some(dt) = DateTime::from_timestamp(block_time, 0) else {
        return 0;
    };
    let days = (dt.date_naive() - genesis_date()).num_days();
    days.clamp(0, i64::from(u16::MAX)) as u16
}

fn day_to_date(day: u16) -> String {
    (genesis_date() + ChronoDuration::days(i64::from(day)))
        .format("%Y-%m-%d")
        .to_string()
}

/// Compact 64-bit hash of a txid: matches `zecstats` (`u64` prefix of 64-char
/// hex txids) on all real Zcash txids, with a UTF-8-safe byte-wise FNV-1a
/// fallback for non-hex or non-ASCII synthetic identifiers so slicing never
/// panics.
fn txid_hash(txid: &str) -> u64 {
    if txid.is_ascii()
        && let Some(prefix) = txid.get(..16)
        && let Ok(v) = u64::from_str_radix(prefix, 16)
    {
        return v;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in txid.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn write_survival_snapshot_for_height(
    store: &Store,
    height: i64,
    cohorts: &HashMap<u16, SurvivalCohortCounts>,
) -> Result<()> {
    let snap_week = week_to_date(height_to_week(height.max(0) as u64));
    let mut rows: Vec<(String, SurvivalCohortCounts)> = cohorts
        .iter()
        .filter(|(_, c)| c.original_count > 0)
        .map(|(&wk, &c)| (week_to_date(wk), c))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    store.write_survival_snapshot(&snap_week, &rows)
}

fn extract_raw_tx_vout_addresses(raw: &RawTransaction) -> Vec<(u32, String, String)> {
    let base = raw.tx.vout.len() as u32;
    let mut out = Vec::new();
    for (idx, vo) in raw.tx.vout.iter().enumerate() {
        if let Some(spk) = &vo.script_pub_key
            && let Some(addr) = spk.primary_address()
        {
            let st = spk.script_type.as_deref().unwrap_or("unknown");
            out.push((vo.n.unwrap_or(idx as u32), addr.to_string(), st.to_string()));
        }
    }
    for (idx, vo) in raw.tx.pqvout.iter().enumerate() {
        if let Some(spk) = &vo.script_pub_key
            && let Some(addr) = spk.primary_address()
        {
            let st = spk.script_type.as_deref().unwrap_or("unknown");
            out.push((
                vo.n.unwrap_or(base + idx as u32),
                addr.to_string(),
                st.to_string(),
            ));
        }
    }
    out
}

fn extract_addr_watch_delta(raw: &RawTransaction, address: &str) -> Option<AddrWatchTxDelta> {
    if raw.tx.txid.is_empty() {
        return None;
    }
    let height = raw.height?;
    let time = raw.blocktime.or(raw.time)?;
    let matches_addr = |spk: &crate::model::ScriptPubKey| -> bool {
        spk.addresses.iter().any(|a| a == address) || spk.address.as_deref() == Some(address)
    };

    let base = raw.tx.vout.len() as u32;
    let mut outputs = Vec::new();
    for (idx, vo) in raw.tx.vout.iter().enumerate() {
        if vo.script_pub_key.as_ref().is_some_and(matches_addr) {
            outputs.push((vo.n.unwrap_or(idx as u32), vo.amount_zat()));
        }
    }
    for (idx, vo) in raw.tx.pqvout.iter().enumerate() {
        if vo.script_pub_key.as_ref().is_some_and(matches_addr) {
            outputs.push((vo.n.unwrap_or(base + idx as u32), vo.amount_zat()));
        }
    }

    let spends = if raw.tx.is_coinbase() {
        Vec::new()
    } else {
        raw.tx.transparent_inputs()
    };

    Some(AddrWatchTxDelta {
        txid: raw.tx.txid.clone(),
        height,
        time,
        outputs,
        spends,
    })
}

fn build_block_batch_entry(block: &BlockV2) -> BlockBatchEntry {
    let (stats, flows) = extract::extract_block_stats(block);
    let pool_transfers = extract::decompose_block_pool_transfers(block);
    let (ironwood_sources, ironwood_txs) = extract::extract_ironwood_attribution(block);
    let date = utc_date(block.time);
    BlockBatchEntry {
        stats,
        flows,
        pool_transfers,
        ironwood_sources,
        ironwood_txs,
        date,
    }
}

fn cached_tx_from_raw(requested_txid: &str, raw: &RawTransaction) -> Result<CachedTx> {
    if !raw.tx.txid.is_empty() && raw.tx.txid != requested_txid {
        bail!(
            "getrawtransaction txid mismatch: requested {requested_txid}, node returned {}",
            raw.tx.txid
        );
    }
    let deshields = extract::tx_value_flow(&raw.tx).deshields;
    let vout_values = raw.tx.transparent_outputs();
    Ok(CachedTx {
        txid: requested_txid.to_string(),
        blockhash: raw.blockhash.clone(),
        block_time: raw.blocktime.or(raw.time),
        deshields,
        vout_values,
    })
}

fn cached_tx_from_block_tx(block: &BlockV2, tx: &TxInBlock) -> CachedTx {
    let deshields = extract::tx_value_flow(tx).deshields;
    let vout_values = tx.transparent_outputs();
    CachedTx {
        txid: tx.txid.clone(),
        blockhash: Some(block.hash.clone()),
        block_time: Some(block.time),
        deshields,
        vout_values,
    }
}

/// Resolve a set of needed prevout `txid`s using:
/// 1. batched `store.get_cached_txs`,
/// 2. transactions already decoded in the current `blocks` batch, and
/// 3. chunked (`RESOLVE_CHUNK = 200`) `rpc.get_raw_transaction` calls with
///    per-item backfill permits and bounded retries.
///
/// Unrecoverable resolution errors are propagated rather than silently dropped
/// so callers never under-report fees/activity or advance cursors past missing
/// data.
async fn resolve_prevout_txs(
    rpc: &dyn ZcashRpc,
    store: &Store,
    blocks: &[BlockV2],
    needed_txids: HashSet<String>,
) -> Result<HashMap<String, CachedTx>> {
    let mut resolved: HashMap<String, CachedTx> = HashMap::with_capacity(needed_txids.len());
    if needed_txids.is_empty() {
        return Ok(resolved);
    }

    let needed_vec: Vec<String> = needed_txids.into_iter().collect();
    let cached_map = store.get_cached_txs(&needed_vec)?;

    let mut in_batch: HashMap<&str, (&BlockV2, &TxInBlock)> = HashMap::new();
    for blk in blocks {
        for tx in &blk.tx {
            if !tx.txid.is_empty() {
                in_batch.insert(tx.txid.as_str(), (blk, tx));
            }
        }
    }

    let mut missing: Vec<String> = Vec::new();
    let mut batch_to_cache: Vec<CachedTx> = Vec::new();

    for txid in needed_vec {
        if let Some(cached) = cached_map.get(&txid) {
            resolved.insert(txid, cached.clone());
        } else if let Some(&(blk, tx)) = in_batch.get(txid.as_str()) {
            let cached = cached_tx_from_block_tx(blk, tx);
            batch_to_cache.push(cached.clone());
            resolved.insert(txid, cached);
        } else {
            missing.push(txid);
        }
    }

    if !batch_to_cache.is_empty() {
        store.put_cached_txs(&batch_to_cache)?;
    }

    missing.sort_unstable();
    for chunk in missing.chunks(RESOLVE_CHUNK) {
        let fetched = join_all(chunk.iter().map(|id| async move {
            rpc::call_with_retry(RESOLVE_RETRY_ATTEMPTS, RESOLVE_RETRY_DELAY, || async {
                let _permit = rpc.acquire_backfill_permit().await;
                rpc.get_raw_transaction(id).await
            })
            .await
        }))
        .await;

        let mut to_cache = Vec::with_capacity(chunk.len());
        let mut first_err: Option<anyhow::Error> = None;

        for (txid, res) in chunk.iter().zip(fetched) {
            match res {
                Ok(raw) => match cached_tx_from_raw(txid, &raw) {
                    Ok(cached) => {
                        to_cache.push(cached.clone());
                        resolved.insert(txid.clone(), cached);
                    }
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                },
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err.context(format!(
                            "failed to resolve prevout transaction {txid} via getrawtransaction"
                        )));
                    }
                }
            }
        }
        if !to_cache.is_empty() {
            store.put_cached_txs(&to_cache)?;
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }

    Ok(resolved)
}

/// Resolve missing block timestamps by `blockhash` using batched
/// `store.get_cached_headers`, current batch blocks, and chunked
/// (`RESOLVE_CHUNK = 200`) `getblockheader` calls with per-item backfill
/// permits and bounded retries. Unrecoverable errors are propagated via `?`.
async fn resolve_header_times(
    rpc: &dyn ZcashRpc,
    store: &Store,
    blocks: &[BlockV2],
    needed_hashes: HashSet<String>,
) -> Result<HashMap<String, i64>> {
    let mut times: HashMap<String, i64> = HashMap::with_capacity(needed_hashes.len());
    if needed_hashes.is_empty() {
        return Ok(times);
    }

    let needed_vec: Vec<String> = needed_hashes.into_iter().collect();
    let cached_map = store.get_cached_headers(&needed_vec)?;

    let in_batch: HashMap<&str, (i64, i64)> = blocks
        .iter()
        .map(|b| (b.hash.as_str(), (b.height, b.time)))
        .collect();

    let mut missing: Vec<String> = Vec::new();
    let mut batch_to_cache: Vec<(String, i64, i64)> = Vec::new();

    for hash in needed_vec {
        if let Some(&(_, time)) = cached_map.get(&hash) {
            times.insert(hash, time);
        } else if let Some(&(height, time)) = in_batch.get(hash.as_str()) {
            batch_to_cache.push((hash.clone(), height, time));
            times.insert(hash, time);
        } else {
            missing.push(hash);
        }
    }

    if !batch_to_cache.is_empty() {
        store.put_cached_headers(&batch_to_cache)?;
    }

    missing.sort_unstable();
    for chunk in missing.chunks(RESOLVE_CHUNK) {
        let fetched = join_all(chunk.iter().map(|h| async move {
            rpc::call_with_retry(RESOLVE_RETRY_ATTEMPTS, RESOLVE_RETRY_DELAY, || async {
                let _permit = rpc.acquire_backfill_permit().await;
                rpc.get_block_header(h).await
            })
            .await
        }))
        .await;

        let mut to_cache = Vec::with_capacity(chunk.len());
        let mut first_err: Option<anyhow::Error> = None;

        for (hash, res) in chunk.iter().zip(fetched) {
            match res {
                Ok(hdr) => {
                    to_cache.push((hash.clone(), hdr.height, hdr.time));
                    times.insert(hash.clone(), hdr.time);
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err.context(format!(
                            "failed to resolve origin block header {hash} via getblockheader"
                        )));
                    }
                }
            }
        }
        if !to_cache.is_empty() {
            store.put_cached_headers(&to_cache)?;
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }

    Ok(times)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{Pool, ZATOSHIS_PER_ZEC};
    use crate::model::{
        ActionBundle, AddressBalance, BlockHeader, ChainSupply, NodeInfo, ScriptPubKey, TxVin,
        TxVout, ValuePoolDelta, ValuePoolEntry,
    };
    use crate::rpc::MockRpc;
    use serde_json::json;

    const DAY1_TS: i64 = 1_700_006_400; // 2023-11-15 00:00:00 UTC
    const DAY2_TS: i64 = DAY1_TS + 86_400; // 2023-11-16 00:00:00 UTC

    fn coinbase_tx(txid: &str, value_zat: i64, addr: &str, script_type: &str) -> TxInBlock {
        TxInBlock {
            txid: txid.to_string(),
            vin: vec![TxVin {
                coinbase: Some("03c0ffee".to_string()),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(value_zat),
                n: Some(0),
                script_pub_key: Some(ScriptPubKey {
                    addresses: vec![addr.to_string()],
                    script_type: Some(script_type.to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn make_pools(transparent: i64, orchard: i64) -> (Vec<ValuePoolEntry>, Option<ChainSupply>) {
        let total = transparent + orchard;
        (
            vec![
                ValuePoolEntry {
                    id: "transparent".into(),
                    chain_value_zat: Some(transparent),
                    ..Default::default()
                },
                ValuePoolEntry {
                    id: "orchard".into(),
                    chain_value_zat: Some(orchard),
                    ..Default::default()
                },
            ],
            Some(ChainSupply {
                chain_value_zat: Some(total),
                ..Default::default()
            }),
        )
    }

    fn make_block(
        height: i64,
        hash: &str,
        time: i64,
        txs: Vec<TxInBlock>,
        transparent_pool: i64,
        orchard_pool: i64,
    ) -> BlockV2 {
        let (value_pools, chain_supply) = make_pools(transparent_pool, orchard_pool);
        BlockV2 {
            hash: hash.to_string(),
            height,
            time,
            size: 1_500,
            difficulty: 200_000.0,
            chain_supply,
            value_pools,
            tx: txs,
        }
    }

    // -----------------------------------------------------------------------
    // 1. Multi-day block sync + daily aggregation + coin age + tip snapshot
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn multi_day_block_sync_daily_aggregation_and_coin_age() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Day 1: blocks 1 & 2 (block 2 shields 1 ZEC into Orchard)
        let b1 = make_block(
            1,
            "h1",
            DAY1_TS + 3_600,
            vec![coinbase_tx("cb1", 5 * ZATOSHIS_PER_ZEC, "t1miner1", "pubkeyhash")],
            5 * ZATOSHIS_PER_ZEC,
            0,
        );
        let shield_tx = TxInBlock {
            txid: "tx_shield_1".into(),
            vin: vec![TxVin {
                txid: Some("cb1".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(399_990_000),
                n: Some(0),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({}), json!({})],
                value_balance_zat: Some(-ZATOSHIS_PER_ZEC),
                ..Default::default()
            }),
            ..Default::default()
        };
        let b2 = make_block(
            2,
            "h2",
            DAY1_TS + 7_200,
            vec![
                coinbase_tx("cb2", 5 * ZATOSHIS_PER_ZEC, "t1miner2", "pubkeyhash"),
                shield_tx,
            ],
            9 * ZATOSHIS_PER_ZEC,
            ZATOSHIS_PER_ZEC,
        );

        // Day 2: blocks 3 & 4 (block 3 shields 2 ZEC into Orchard)
        let shield_tx2 = TxInBlock {
            txid: "tx_shield_2".into(),
            vin: vec![TxVin {
                txid: Some("cb2".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(299_990_000),
                n: Some(0),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-2 * ZATOSHIS_PER_ZEC),
                ..Default::default()
            }),
            ..Default::default()
        };
        let b3 = make_block(
            3,
            "h3",
            DAY2_TS + 1_800,
            vec![
                coinbase_tx("cb3", 5 * ZATOSHIS_PER_ZEC, "t1miner1", "pubkeyhash"),
                shield_tx2,
            ],
            12 * ZATOSHIS_PER_ZEC,
            3 * ZATOSHIS_PER_ZEC,
        );
        let b4 = make_block(
            4,
            "h4",
            DAY2_TS + 5_400,
            vec![coinbase_tx("cb4", 5 * ZATOSHIS_PER_ZEC, "t1miner1", "pubkeyhash")],
            17 * ZATOSHIS_PER_ZEC,
            3 * ZATOSHIS_PER_ZEC,
        );

        rpc.insert_block_v2(b1)
            .insert_block_v2(b2)
            .insert_block_v2(b3)
            .insert_block_v2(b4)
            .set_hashps(12_345_678.0)
            .set_node_info(NodeInfo {
                build: Some("v5.0.0".into()),
                ..Default::default()
            });

        // Tip snapshot helper
        let snap = fetch_tip_snapshot(&rpc).await.unwrap();
        assert_eq!(snap.height, 4);
        assert_eq!(snap.block_time, Some(DAY2_TS + 5_400));
        assert_eq!(snap.block_reward_zat, Some(5 * ZATOSHIS_PER_ZEC));
        assert_eq!(snap.network_hashps, Some(12_345_678.0));
        assert_eq!(snap.node_version.as_deref(), Some("v5.0.0"));

        // height_for_days_ago clamps safely to >= 1 on short chain
        assert_eq!(height_for_days_ago(&rpc, 4, 7).await.unwrap(), 1);

        // Full sync via sync_all
        let opts = SyncOptions {
            to_height: Some(4),
            batch_size: 2,
            ..Default::default()
        };
        let report = sync_all(&rpc, &store, &opts).await.unwrap();
        assert_eq!(report.chain_tip, 4);
        assert_eq!(report.blocks_synced, 4);
        assert_eq!(report.block_cursor, Some(4));
        assert_eq!(report.days_aggregated, 2);
        assert!(store.get_dirty_dates().unwrap().is_empty());

        let daily = store.get_daily_stats(None, None).unwrap();
        assert_eq!(daily.len(), 2);
        assert_eq!(daily[0].date, "2023-11-15");
        assert_eq!(daily[0].block_start, 1);
        assert_eq!(daily[0].block_end, 2);
        assert_eq!(daily[0].block_count, 2);
        assert_eq!(daily[0].orchard_inflow_zat, ZATOSHIS_PER_ZEC);
        assert_eq!(daily[0].end_pools.orchard_zat, ZATOSHIS_PER_ZEC);

        assert_eq!(daily[1].date, "2023-11-16");
        assert_eq!(daily[1].block_start, 3);
        assert_eq!(daily[1].block_end, 4);
        assert_eq!(daily[1].block_count, 2);
        assert_eq!(daily[1].orchard_inflow_zat, 2 * ZATOSHIS_PER_ZEC);
        assert_eq!(daily[1].end_pools.orchard_zat, 3 * ZATOSHIS_PER_ZEC);

        // Coin age computed for both days (Orchard day 1 = 0.0 days, day 2 = 1/3 day)
        let ages = store.get_pool_coin_ages(None, None).unwrap();
        let orch_d2 = ages
            .iter()
            .find(|a| a.date == "2023-11-16" && a.pool == Pool::Orchard)
            .expect("orchard coin age on day 2");
        assert_eq!(orch_d2.pool_size_zat, 3 * ZATOSHIS_PER_ZEC);
        assert!((orch_d2.avg_age_days - (1.0 / 3.0)).abs() < 1e-9);
    }

    // -----------------------------------------------------------------------
    // 2. Contiguous-prefix failure handling
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn contiguous_prefix_failure_commits_only_prefix_and_stops_cursor() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        for h in 1..=5 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("h{h}"),
                DAY1_TS + h * 75,
                vec![coinbase_tx(
                    &format!("cb{h}"),
                    ZATOSHIS_PER_ZEC,
                    "t1miner",
                    "pubkeyhash",
                )],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }
        // Block 3 fails inside a single batch of 5.
        rpc.fail_height(3);

        let err = sync_blocks(&rpc, &store, 1, 5, 5).await.unwrap_err();
        assert!(err.to_string().contains("height 3"));

        // Blocks 1..=2 MUST be committed, cursor == 2, blocks 3..=5 MUST NOT exist!
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(2));
        assert!(store.get_block_stats(1).unwrap().is_some());
        assert!(store.get_block_stats(2).unwrap().is_some());
        assert!(store.get_block_stats(3).unwrap().is_none());
        assert!(store.get_block_stats(4).unwrap().is_none());
        assert!(store.get_block_stats(5).unwrap().is_none());

        // Clearing the failure and resuming picks up cleanly at height 3.
        rpc.clear_fail_height(3);
        let resumed = sync_blocks(&rpc, &store, 3, 5, 5).await.unwrap();
        assert_eq!(resumed, 3);
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(5));
        assert!(store.get_block_stats(5).unwrap().is_some());

        // Backfilling an older range MUST NOT regress block_cursor below 5.
        let backfilled = sync_blocks(&rpc, &store, 1, 2, 2).await.unwrap();
        assert_eq!(backfilled, 2);
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(5));
    }

    // -----------------------------------------------------------------------
    // 3. Shallow reorg detection & repair
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn shallow_reorg_detection_repairs_block_and_reaggregates_daily() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        for h in 1..=4 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("orig_h{h}"),
                DAY1_TS + h * 100,
                vec![coinbase_tx(
                    &format!("cb{h}"),
                    ZATOSHIS_PER_ZEC,
                    "t1a",
                    "pubkeyhash",
                )],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }

        sync_blocks(&rpc, &store, 1, 4, 4).await.unwrap();
        assert_eq!(aggregate_dirty_days(&store).unwrap(), 1);
        assert_eq!(
            store.get_daily_stat("2023-11-15").unwrap().unwrap().tx_count,
            4
        );

        // Mutate height 3 on the node (different hash, extra Orchard shielding tx,
        // AND timestamp crossing UTC midnight into Day 2!).
        let reorg_tx = TxInBlock {
            txid: "reorg_shield".into(),
            vin: vec![TxVin {
                txid: Some("cb1".into()),
                vout: Some(0),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-50_000_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            3,
            "reorg_h3_new",
            DAY2_TS + 60,
            vec![
                coinbase_tx("cb3_new", ZATOSHIS_PER_ZEC, "t1b", "pubkeyhash"),
                reorg_tx,
            ],
            3 * ZATOSHIS_PER_ZEC - 50_000_000,
            50_000_000,
        ));

        let repaired = check_and_repair_reorgs(&rpc, &store, 4, RESCAN_OVERLAP)
            .await
            .unwrap();
        assert_eq!(repaired, 1);

        let updated_b3 = store.get_block_stats(3).unwrap().unwrap();
        assert_eq!(updated_b3.hash, "reorg_h3_new");
        assert_eq!(updated_b3.tx_count, 2);
        assert_eq!(updated_b3.orchard_inflow_zat, 50_000_000);

        // Both old date (Day 1) and new date (Day 2) must have been marked dirty.
        let dirty = store.get_dirty_dates().unwrap();
        assert_eq!(dirty, vec!["2023-11-15", "2023-11-16"]);

        let reagg = aggregate_dirty_days(&store).unwrap();
        assert_eq!(reagg, 2);

        let d1 = store.get_daily_stat("2023-11-15").unwrap().unwrap();
        assert_eq!(d1.block_count, 3);
        assert_eq!(d1.tx_count, 3);

        let d2 = store.get_daily_stat("2023-11-16").unwrap().unwrap();
        assert_eq!(d2.block_count, 1);
        assert_eq!(d2.tx_count, 2);
        assert_eq!(d2.orchard_inflow_zat, 50_000_000);
    }

    // -----------------------------------------------------------------------
    // 4. Exact fee backfill (legacy prevout + V7 explicit + cache reuse)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn fee_backfill_handles_legacy_v7_and_cache_reuse() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Block 1 creates two outputs on tx "origin_tx": vout 0 = 2 ZEC, vout 1 = 3 ZEC.
        let origin_tx = TxInBlock {
            txid: "origin_tx".into(),
            vin: vec![TxVin {
                coinbase: Some("01".into()),
                ..Default::default()
            }],
            vout: vec![
                TxVout {
                    value_zat: Some(200_000_000),
                    n: Some(0),
                    ..Default::default()
                },
                TxVout {
                    value_zat: Some(300_000_000),
                    n: Some(1),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(1, "b1", DAY1_TS + 10, vec![origin_tx], 500_000_000, 0));

        // Block 2 has:
        // - legacy tx spending origin_tx:0 (2.0 ZEC) -> 1.9999 ZEC output => fee = 10_000 zat
        // - V7 tx with explicit valuePoolDeltas fee delta = -25_000 zat => fee = 25_000 zat
        //   (must NOT touch getrawtransaction!)
        let legacy_tx = TxInBlock {
            txid: "legacy_spend_1".into(),
            vin: vec![TxVin {
                txid: Some("origin_tx".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(199_990_000),
                n: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        let v7_tx = TxInBlock {
            txid: "v7_tx".into(),
            version: Some(7),
            vin: vec![TxVin {
                txid: Some("nonexistent_for_v7".into()),
                vout: Some(0),
                ..Default::default()
            }],
            value_pool_deltas: Some(vec![ValuePoolDelta {
                bundle_type: 5,
                value_zat: -25_000,
            }]),
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            2,
            "b2",
            DAY1_TS + 100,
            vec![
                coinbase_tx("cb2", 100_000_000, "t1m", "pubkeyhash"),
                legacy_tx,
                v7_tx,
            ],
            600_000_000,
            0,
        ));

        // Block 3 spends origin_tx:1 (3.0 ZEC) -> 2.9997 ZEC => fee = 30_000 zat.
        // Because origin_tx was already cached while syncing block 2, block 3 must
        // incur ZERO additional getrawtransaction RPC calls!
        let legacy_tx2 = TxInBlock {
            txid: "legacy_spend_2".into(),
            vin: vec![TxVin {
                txid: Some("origin_tx".into()),
                vout: Some(1),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(299_970_000),
                n: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            3,
            "b3",
            DAY1_TS + 200,
            vec![
                coinbase_tx("cb3", 100_000_000, "t1m", "pubkeyhash"),
                legacy_tx2,
            ],
            700_000_000,
            0,
        ));

        let n1 = sync_fees(&rpc, &store, 1, 2, 2).await.unwrap();
        assert_eq!(n1, 2);
        // origin_tx was in the same batch (block 1), so ZERO getrawtransaction RPC calls needed!
        assert_eq!(rpc.call_count("getrawtransaction"), 0);
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), Some(2));

        let n2 = sync_fees(&rpc, &store, 3, 3, 1).await.unwrap();
        assert_eq!(n2, 1);
        // Cache hit: still ZERO getrawtransaction calls!
        assert_eq!(rpc.call_count("getrawtransaction"), 0);
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), Some(3));

        let daily_fees = store.get_daily_fee_stats(None, None).unwrap();
        assert_eq!(daily_fees.len(), 1);
        let df = &daily_fees[0];
        assert_eq!(df.date, "2023-11-15");
        assert_eq!(df.tx_count, 3);
        assert_eq!(df.total_fee_zat, 65_000);
        assert_eq!(df.min_fee_zat, 10_000);
        assert_eq!(df.median_fee_zat, 25_000);
        assert_eq!(df.max_fee_zat, 30_000);
    }

    // -----------------------------------------------------------------------
    // 5. New transparent addresses forward-only dedup
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn addresses_forward_only_deduplicates_across_blocks() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        let b1 = make_block(
            1,
            "a1",
            DAY1_TS + 10,
            vec![
                coinbase_tx("cb1", 100_000_000, "t1alice", "pubkeyhash"),
                TxInBlock {
                    txid: "tx1".into(),
                    vout: vec![
                        TxVout {
                            value_zat: Some(50_000_000),
                            n: Some(0),
                            script_pub_key: Some(ScriptPubKey {
                                addresses: vec!["t3multisig".into()],
                                script_type: Some("scripthash".into()),
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                        // Duplicate of t1alice in same block
                        TxVout {
                            value_zat: Some(10_000_000),
                            n: Some(1),
                            script_pub_key: Some(ScriptPubKey {
                                addresses: vec!["t1alice".into()],
                                script_type: Some("pubkeyhash".into()),
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            160_000_000,
            0,
        );
        let b2 = make_block(
            2,
            "a2",
            DAY2_TS + 10,
            vec![
                // Repeat t1alice (already seen on Day 1)
                coinbase_tx("cb2", 100_000_000, "t1alice", "pubkeyhash"),
                TxInBlock {
                    txid: "tx2".into(),
                    vout: vec![TxVout {
                        value_zat: Some(20_000_000),
                        n: Some(0),
                        script_pub_key: Some(ScriptPubKey {
                            address: Some("t1bob".into()),
                            script_type: Some("pubkeyhash".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            280_000_000,
            0,
        );

        rpc.insert_block_v2(b1).insert_block_v2(b2);

        assert_eq!(sync_addresses(&rpc, &store, 1, 2).await.unwrap(), 1);
        assert_eq!(store.get_cursor(CURSOR_ADDRESSES).unwrap(), Some(1));
        assert_eq!(sync_addresses(&rpc, &store, 2, 2).await.unwrap(), 1);
        assert_eq!(store.get_cursor(CURSOR_ADDRESSES).unwrap(), Some(2));
        // Re-running with same to_height is a no-op
        assert_eq!(sync_addresses(&rpc, &store, 2, 2).await.unwrap(), 0);

        let rows = store.get_daily_new_addresses(None, None).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].date, "2023-11-15");
        assert_eq!(rows[0].new_total, 2);
        assert_eq!(rows[0].new_p2pkh, 1);
        assert_eq!(rows[0].new_p2sh, 1);
        assert_eq!(rows[0].new_coinbase, 1);

        assert_eq!(rows[1].date, "2023-11-16");
        assert_eq!(rows[1].new_total, 1);
        assert_eq!(rows[1].new_p2pkh, 1);
        assert_eq!(rows[1].new_p2sh, 0);
        assert_eq!(rows[1].new_coinbase, 0);
    }

    // -----------------------------------------------------------------------
    // 6. UTXO replay + cohort snapshot + exact reconciliation with end_transparent_zat
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn utxo_replay_reconciles_exactly_with_end_transparent_pool() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Block 1: coinbase 10 ZEC -> transparent = 10 ZEC
        let b1 = make_block(
            1,
            "u1",
            DAY1_TS + 10,
            vec![coinbase_tx("cb1", 10 * ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash")],
            10 * ZATOSHIS_PER_ZEC,
            0,
        );
        // Block 2: coinbase 10 ZEC; spend cb1:0 (10 ZEC) -> 6 ZEC change + 4 ZEC shielded to Orchard.
        // Transparent live UTXOs: cb2:0 (10 ZEC) + tx_s:0 (6 ZEC) = 16 ZEC.
        let tx_spend = TxInBlock {
            txid: "tx_s".into(),
            vin: vec![TxVin {
                txid: Some("cb1".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![
                TxVout {
                    value_zat: Some(6 * ZATOSHIS_PER_ZEC),
                    n: Some(0),
                    ..Default::default()
                },
                // Zero-value OP_RETURN must be ignored
                TxVout {
                    value_zat: Some(0),
                    n: Some(1),
                    ..Default::default()
                },
            ],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-4 * ZATOSHIS_PER_ZEC),
                ..Default::default()
            }),
            ..Default::default()
        };
        let b2 = make_block(
            2,
            "u2",
            DAY1_TS + 200,
            vec![
                coinbase_tx("cb2", 10 * ZATOSHIS_PER_ZEC, "t1b", "pubkeyhash"),
                tx_spend,
            ],
            16 * ZATOSHIS_PER_ZEC,
            4 * ZATOSHIS_PER_ZEC,
        );

        rpc.insert_block_v2(b1).insert_block_v2(b2);

        sync_blocks(&rpc, &store, 1, 2, 4).await.unwrap();
        let replayed = sync_utxo(&rpc, &store, 2, 4).await.unwrap();
        assert_eq!(replayed, 2);
        assert_eq!(store.get_cursor(CURSOR_UTXO).unwrap(), Some(2));

        let (utxo_total, utxo_count) = store.utxo_summary().unwrap();
        let b2_stats = store.get_block_stats(2).unwrap().unwrap();
        let end_transparent = b2_stats.end_pools.unwrap().transparent_zat;
        assert_eq!(utxo_total, end_transparent);
        assert_eq!(utxo_count, 2);

        let cohorts = store.get_utxo_cohorts(None, None).unwrap();
        assert_eq!(cohorts.len(), 1);
        assert_eq!(cohorts[0].date, "2023-11-15");
        assert_eq!(cohorts[0].cohort, "<30d");
        assert_eq!(cohorts[0].total_zat, 16 * ZATOSHIS_PER_ZEC);
        assert_eq!(cohorts[0].utxo_count, 2);
    }

    // -----------------------------------------------------------------------
    // 7. Activity + 6-cut shield-hop calculation + header cache fallback
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn activity_backfill_computes_dwell_and_six_shield_hop_cuts() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Origin tx in an earlier block with NO blocktime on RawTransaction (forces header lookup!)
        let origin_raw = RawTransaction {
            blockhash: Some("hdr_origin".into()),
            height: Some(1),
            blocktime: None,
            time: None,
            tx: TxInBlock {
                txid: "deshield_origin".into(),
                orchard: Some(ActionBundle {
                    actions: vec![json!({})],
                    value_balance_zat: Some(500_000_000), // deshields 5 ZEC (> FEE_THRESHOLD)
                    ..Default::default()
                }),
                vout: vec![
                    TxVout {
                        value_zat: Some(100_000_000),
                        n: Some(0),
                        ..Default::default()
                    },
                    TxVout {
                        value_zat: Some(100_000_000),
                        n: Some(1),
                        ..Default::default()
                    },
                    TxVout {
                        value_zat: Some(250_000_000),
                        n: Some(2),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        };
        rpc.insert_raw_tx(origin_raw).insert_header(BlockHeader {
            hash: "hdr_origin".into(),
            height: 1,
            time: DAY1_TS,
            difficulty: Some(100.0),
        });

        // Block 2 (at DAY1_TS + 600):
        // - single-style shielding tx spending vout 0 (1 ZEC), vout 1 (1 ZEC), vout 2 (2.5 ZEC)
        //   (3 inputs < SWEEP_MIN_INPUTS=15 => single, not sweep!)
        // - modal value is 100_000_000 (count 2); _norepeat excludes it leaving 250_000_000.
        let shield_spend = TxInBlock {
            txid: "shield_spend".into(),
            vin: vec![
                TxVin {
                    txid: Some("deshield_origin".into()),
                    vout: Some(0),
                    ..Default::default()
                },
                TxVin {
                    txid: Some("deshield_origin".into()),
                    vout: Some(1),
                    ..Default::default()
                },
                TxVin {
                    txid: Some("deshield_origin".into()),
                    vout: Some(2),
                    ..Default::default()
                },
            ],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-449_990_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            2,
            "act_b2",
            DAY1_TS + 600,
            vec![
                coinbase_tx("cb2", 100_000_000, "t1m", "pubkeyhash"),
                shield_spend,
            ],
            100_000_000,
            450_000_000,
        ));

        // Simulate block 1 already synced so cursor is contiguous at height 2.
        store.set_cursor(CURSOR_ACTIVITY, 1).unwrap();
        let n = sync_activity(&rpc, &store, 2, 2, 4).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(store.get_cursor(CURSOR_ACTIVITY).unwrap(), Some(2));
        // Header cache must have been populated via getblockheader!
        assert_eq!(rpc.call_count("getblockheader"), 1);
        assert_eq!(
            store.get_cached_header("hdr_origin").unwrap(),
            Some((1, DAY1_TS))
        );

        let hops = store.get_shield_hop_daily(None, None, None).unwrap();
        assert_eq!(hops.len(), 6);

        let all = hops.iter().find(|r| r.class == "all").unwrap();
        assert_eq!(all.hop_count, 3);
        assert_eq!(all.total_zat, 450_000_000);
        assert_eq!(all.top_value_zat, 100_000_000);
        assert_eq!(all.top_value_count, 2);
        assert_eq!(all.dwell_p50_secs, 600);

        let all_nr = hops.iter().find(|r| r.class == "all_norepeat").unwrap();
        assert_eq!(all_nr.hop_count, 1);
        assert_eq!(all_nr.total_zat, 250_000_000);
        assert_eq!(all_nr.p50_zat, 250_000_000);

        let sweep = hops.iter().find(|r| r.class == "sweep").unwrap();
        assert_eq!(sweep.hop_count, 0);
    }

    // -----------------------------------------------------------------------
    // 8. Founders' Reward sweep (unsupported fast-exit, transient continue, full 48)
    // -----------------------------------------------------------------------

    struct UnsupportedAddressIndexRpc {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ZcashRpc for UnsupportedAddressIndexRpc {
        async fn get_blockchain_info(&self) -> Result<crate::model::BlockchainInfo> {
            bail!("unused")
        }
        async fn get_block_hash(&self, _height: u64) -> Result<String> {
            bail!("unused")
        }
        async fn get_block_v2(&self, _height: u64) -> Result<BlockV2> {
            bail!("unused")
        }
        async fn get_block_v1(&self, _height: u64) -> Result<crate::model::BlockV1> {
            bail!("unused")
        }
        async fn get_raw_transaction(&self, _txid: &str) -> Result<RawTransaction> {
            bail!("unused")
        }
        async fn get_block_header(&self, _hash: &str) -> Result<BlockHeader> {
            bail!("unused")
        }
        async fn get_network_hash_ps(&self) -> Result<f64> {
            bail!("unused")
        }
        async fn get_node_info(&self) -> Result<NodeInfo> {
            bail!("unused")
        }
        async fn get_address_balance(&self, _address: &str) -> Result<AddressBalance> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(rpc::RpcError::JsonRpc {
                method: "getaddressbalance".to_string(),
                status: 500,
                error: json!({"code": -32601, "message": "Method not found"}),
            }
            .into())
        }
        async fn get_address_txids(
            &self,
            _address: &str,
            _start: u64,
            _end: u64,
        ) -> Result<Vec<String>> {
            bail!("unused")
        }
    }

    #[tokio::test]
    async fn founders_sweep_graceful_degradation_partial_and_full_success() {
        let store = Store::open_in_memory().unwrap();

        // Case A: Node returns -32601 unsupported RPC error on idx 0 -> exits after ONE call (no retry spam).
        let unsupported_rpc = UnsupportedAddressIndexRpc {
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let count_none = sync_founders_with_retry(&unsupported_rpc, &store, 3, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(count_none, 0);
        assert_eq!(
            unsupported_rpc
                .calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // Case B: Transient error on idx 0 MUST NOT abort; continues sweeping 1..48!
        let transient_idx0_rpc = MockRpc::new();
        for (i, &addr) in FOUNDERS_ADDRESSES.iter().enumerate() {
            if i == 0 {
                continue; // causes non-JsonRpc error on idx 0
            }
            transient_idx0_rpc.insert_address_balance(
                addr,
                AddressBalance {
                    balance: (i as i64) * 5_000,
                    received: 500_000_000,
                },
            );
        }
        let count_47 = sync_founders_with_retry(&transient_idx0_rpc, &store, 2, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(count_47, 47);

        // Case C: Full 48-address success.
        let full_rpc = MockRpc::new();
        for (i, &addr) in FOUNDERS_ADDRESSES.iter().enumerate() {
            full_rpc.insert_address_balance(
                addr,
                AddressBalance {
                    balance: (i as i64) * 10_000,
                    received: 1_000_000_000,
                },
            );
        }
        let count_full = sync_founders_with_retry(&full_rpc, &store, 2, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(count_full, 48);
        assert_eq!(store.get_founders_addresses().unwrap().len(), 48);

        // Case D: Partial failure (address #5 missing on RPC) updates 47 and preserves prior row #5!
        let partial_rpc = MockRpc::new();
        for (i, &addr) in FOUNDERS_ADDRESSES.iter().enumerate() {
            if i == 5 {
                continue;
            }
            partial_rpc.insert_address_balance(
                addr,
                AddressBalance {
                    balance: (i as i64) * 20_000,
                    received: 2_000_000_000,
                },
            );
        }
        let count_partial = sync_founders_with_retry(&partial_rpc, &store, 2, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(count_partial, 47);

        let stored = store.get_founders_addresses().unwrap();
        assert_eq!(stored.len(), 48);
        let addr5 = stored
            .iter()
            .find(|r| r.address == FOUNDERS_ADDRESSES[5])
            .unwrap();
        // Preserved from prior full sweep (never blanked!)
        assert_eq!(addr5.balance_zat, 5 * 10_000);
        assert_eq!(addr5.received_zat, 1_000_000_000);

        let addr0 = stored
            .iter()
            .find(|r| r.address == FOUNDERS_ADDRESSES[0])
            .unwrap();
        assert_eq!(addr0.received_zat, 2_000_000_000);
    }

    // -----------------------------------------------------------------------
    // 9. height_for_days_ago step-back & sync_all safety buffer clamping
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn height_for_days_ago_steps_back_when_blocks_are_faster_than_nominal() {
        let rpc = MockRpc::new();
        // Post-Blossom tip at 700_000 (nominal 1152 blocks/day).
        // Simulate 25s spacing so 1.5 days (129,600s) is 5,184 blocks before tip -> height 694_816.
        let tip = 700_000i64;
        let tip_time = DAY2_TS + 43_200; // Day 2 noon UTC
        // Target for days = 1 is DAY1_TS (Day 1 00:00 UTC).
        for h in (tip - 6_000)..=tip {
            let t = tip_time - (tip - h) * 25;
            rpc.insert_block_v2(make_block(h, &format!("fb{h}"), t, vec![], 0, 0));
        }

        let start = height_for_days_ago(&rpc, tip, 1).await.unwrap();
        let start_blk = rpc.get_block_v1(start as u64).await.unwrap();
        let prev_blk = rpc.get_block_v1((start - 1) as u64).await.unwrap();
        assert_eq!(start, tip - 5_184);
        assert!(
            start_blk.time >= DAY1_TS,
            "expected start block time {} >= target UTC midnight {}",
            start_blk.time,
            DAY1_TS
        );
        assert!(
            prev_blk.time < DAY1_TS,
            "expected previous block time {} < target UTC midnight {}",
            prev_blk.time,
            DAY1_TS
        );
    }

    #[tokio::test]
    async fn sync_all_respects_tip_buffer_and_utxo_reorg_safety_clamping() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        for h in 1..=6 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("sb{h}"),
                DAY1_TS + h * 75,
                vec![coinbase_tx(
                    &format!("cb{h}"),
                    ZATOSHIS_PER_ZEC,
                    "t1miner",
                    "pubkeyhash",
                )],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }

        let opts = SyncOptions {
            from_height: None,
            to_height: None,
            batch_size: 4,
            include_fees: true,
            include_addresses: true,
            include_utxo: true,
            include_activity: true,
            include_founders: false,
            ..SyncOptions::default()
        };
        let report = sync_all(&rpc, &store, &opts).await.unwrap();
        assert_eq!(report.chain_tip, 6);
        // Stops at tip - TIP_BUFFER = 4
        assert_eq!(report.blocks_synced, 4);
        assert_eq!(report.block_cursor, Some(4));
        // Tip (6) <= UTXO_REORG_SAFETY (100): fees, addresses, UTXO, and activity ALL skipped with warnings!
        assert_eq!(report.fees_synced_blocks, 0);
        assert_eq!(report.addresses_synced_blocks, 0);
        assert_eq!(report.utxo_synced_blocks, 0);
        assert_eq!(report.activity_synced_blocks, 0);
        assert_eq!(report.warnings.len(), 4);
    }

    // -----------------------------------------------------------------------
    // 10. Negative fee discard & negative dwell skip
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn negative_fee_is_discarded_and_negative_dwell_is_skipped() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Origin tx in a "future-timestamped" block (clock skew) with 1 ZEC output.
        let origin = RawTransaction {
            blockhash: Some("future_blk".into()),
            height: Some(1),
            blocktime: Some(DAY1_TS + 1_000),
            time: Some(DAY1_TS + 1_000),
            tx: TxInBlock {
                txid: "future_origin".into(),
                vout: vec![TxVout {
                    value_zat: Some(100_000_000),
                    n: Some(0),
                    ..Default::default()
                }],
                ..Default::default()
            },
        };
        rpc.insert_raw_tx(origin);

        // Block 2 (time DAY1_TS + 500 < origin time):
        // Spends 1 ZEC input -> creates 2 ZEC output (malformed negative fee = -1 ZEC)
        // AND has negative dwell (-500s).
        let bad_tx = TxInBlock {
            txid: "bad_tx".into(),
            vin: vec![TxVin {
                txid: Some("future_origin".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(200_000_000),
                n: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            2,
            "b2_neg",
            DAY1_TS + 500,
            vec![
                coinbase_tx("cb2", 100_000_000, "t1m", "pubkeyhash"),
                bad_tx,
            ],
            200_000_000,
            0,
        ));

        assert_eq!(sync_fees(&rpc, &store, 2, 2, 2).await.unwrap(), 1);
        assert!(store.get_daily_fee_stats(None, None).unwrap().is_empty());

        assert_eq!(sync_activity(&rpc, &store, 2, 2, 2).await.unwrap(), 1);
        assert!(
            store
                .get_shield_hop_daily(None, None, None)
                .unwrap()
                .is_empty()
        );
    }

    // -----------------------------------------------------------------------
    // 11. Midnight reorg emptying a day deletes stale daily_stats & pool_coin_age
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn midnight_reorg_emptying_day_deletes_stale_daily_and_coin_age() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Block 1 is the ONLY block on Day 1 (2023-11-15 23:59:50 UTC).
        rpc.insert_block_v2(make_block(
            1,
            "d1_only",
            DAY1_TS + 86_390,
            vec![coinbase_tx("cb1", ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash")],
            ZATOSHIS_PER_ZEC,
            0,
        ));
        sync_blocks(&rpc, &store, 1, 1, 2).await.unwrap();
        assert_eq!(aggregate_dirty_days(&store).unwrap(), 1);
        assert!(store.get_daily_stat("2023-11-15").unwrap().is_some());
        assert!(!store.get_pool_coin_ages(Some("2023-11-15"), Some("2023-11-15")).unwrap().is_empty());

        // Reorg moves Block 1 across midnight into Day 2 (2023-11-16 00:00:10 UTC).
        rpc.insert_block_v2(make_block(
            1,
            "d2_reorged",
            DAY2_TS + 10,
            vec![coinbase_tx("cb1_new", ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash")],
            ZATOSHIS_PER_ZEC,
            0,
        ));
        assert_eq!(check_and_repair_reorgs(&rpc, &store, 1, 10).await.unwrap(), 1);
        assert_eq!(aggregate_dirty_days(&store).unwrap(), 1);

        // Day 1 MUST be completely deleted from both daily_stats and pool_coin_age!
        assert!(store.get_daily_stat("2023-11-15").unwrap().is_none());
        assert!(
            store
                .get_pool_coin_ages(Some("2023-11-15"), Some("2023-11-15"))
                .unwrap()
                .is_empty()
        );
        // Day 2 now exists.
        assert!(store.get_daily_stat("2023-11-16").unwrap().is_some());
    }

    // -----------------------------------------------------------------------
    // 12. Reorg above tip purges excess heights & deep reorg steps backward
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn reorg_above_tip_purges_and_deep_reorg_steps_backward() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        for h in 1..=10 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("chain_a_{h}"),
                DAY1_TS + h * 75,
                vec![coinbase_tx(&format!("cb_a_{h}"), ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash")],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }
        sync_blocks(&rpc, &store, 1, 10, 5).await.unwrap();
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(10));

        // Canonical chain shrinks to tip = 8 AND reorgs heights 3..=8 (depth 6 > window 2!).
        for h in 3..=8 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("chain_b_{h}"),
                DAY1_TS + h * 75,
                vec![coinbase_tx(&format!("cb_b_{h}"), ZATOSHIS_PER_ZEC, "t1b", "pubkeyhash")],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }

        let repaired = check_and_repair_reorgs(&rpc, &store, 8, 2).await.unwrap();
        // 2 purged (9, 10) + 6 overwritten (3..=8) = 8 total.
        assert_eq!(repaired, 8);
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(8));
        assert!(store.get_block_stats(9).unwrap().is_none());
        assert!(store.get_block_stats(10).unwrap().is_none());
        assert_eq!(store.get_block_stats(2).unwrap().unwrap().hash, "chain_a_2");
        for h in 3..=8 {
            assert_eq!(
                store.get_block_stats(h).unwrap().unwrap().hash,
                format!("chain_b_{h}")
            );
        }
    }

    // -----------------------------------------------------------------------
    // 13. Gap sync never advances monotonic cursors & skips coin age if min_h > 1
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn gap_sync_does_not_advance_monotonic_cursors_or_fabricate_coin_age() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        for h in 5..=7 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("g{h}"),
                DAY1_TS + h * 75,
                vec![coinbase_tx(&format!("gcb{h}"), ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash")],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }

        // Empty store (cursor None): syncing from height 5 leaves a gap 1..=4 -> cursor MUST stay None!
        assert_eq!(sync_blocks(&rpc, &store, 5, 7, 4).await.unwrap(), 3);
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), None);

        assert_eq!(sync_fees(&rpc, &store, 5, 7, 4).await.unwrap(), 3);
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), None);

        assert_eq!(sync_activity(&rpc, &store, 5, 7, 4).await.unwrap(), 3);
        assert_eq!(store.get_cursor(CURSOR_ACTIVITY).unwrap(), None);

        // Partial DB (min_h == 5 > 1): aggregate_dirty_days creates daily_stats, skips pool_coin_age!
        assert_eq!(aggregate_dirty_days(&store).unwrap(), 1);
        assert!(store.get_daily_stat("2023-11-15").unwrap().is_some());
        assert!(store.get_pool_coin_ages(None, None).unwrap().is_empty());

        // Existing cursor at 2: syncing from 5..=7 leaves gap 3..=4 -> cursor stays Some(2)!
        store.set_cursor(CURSOR_BLOCKS, 2).unwrap();
        assert_eq!(sync_blocks(&rpc, &store, 5, 7, 4).await.unwrap(), 3);
        assert_eq!(store.get_cursor(CURSOR_BLOCKS).unwrap(), Some(2));
    }

    // -----------------------------------------------------------------------
    // 14. Missing prevout propagates error without advancing fee/activity cursor
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn missing_prevout_propagates_error_without_advancing_cursors() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        let orphan_spend = TxInBlock {
            txid: "orphan_spend".into(),
            vin: vec![TxVin {
                txid: Some("nonexistent_prevout_tx".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(50_000_000),
                n: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            1,
            "b1_missing_prev",
            DAY1_TS + 100,
            vec![
                coinbase_tx("cb1", ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash"),
                orphan_spend,
            ],
            ZATOSHIS_PER_ZEC,
            0,
        ));

        let fee_err = sync_fees(&rpc, &store, 1, 1, 1).await.unwrap_err();
        assert!(fee_err.to_string().contains("nonexistent_prevout_tx"));
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), None);

        let act_err = sync_activity(&rpc, &store, 1, 1, 1).await.unwrap_err();
        assert!(act_err.to_string().contains("nonexistent_prevout_tx"));
        assert_eq!(store.get_cursor(CURSOR_ACTIVITY).unwrap(), None);
    }

    // -----------------------------------------------------------------------
    // 15. UTXO replay persists reconcile snapshot & skips empty txid outputs
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn utxo_replay_saves_reconcile_snapshot_and_skips_empty_txid() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        let empty_txid_tx = TxInBlock {
            txid: String::new(),
            vout: vec![TxVout {
                value_zat: Some(999_000_000),
                n: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            1,
            "u_snap_1",
            DAY1_TS + 10,
            vec![
                coinbase_tx("cb1", 5 * ZATOSHIS_PER_ZEC, "t1a", "pubkeyhash"),
                empty_txid_tx,
            ],
            5 * ZATOSHIS_PER_ZEC,
            0,
        ));

        sync_utxo(&rpc, &store, 1, 2).await.unwrap();
        assert_eq!(store.utxo_summary().unwrap(), (5 * ZATOSHIS_PER_ZEC, 1));
        assert_eq!(
            store.get_utxo_reconcile_snapshot().unwrap(),
            Some((1, 1, 5 * ZATOSHIS_PER_ZEC))
        );
    }

    // -----------------------------------------------------------------------
    // 16. sync_prices (daily history + spot)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn sync_prices_saves_daily_history_and_spot_quote() {
        use crate::prices::{DailyPrice, MockPriceProvider, SpotPrice};

        let store = Store::open_in_memory().unwrap();
        let provider = MockPriceProvider::from_daily(
            "coinmetrics",
            vec![
                DailyPrice {
                    date: "2023-11-15".into(),
                    zec_usd: 26.5,
                    source: "coinmetrics".into(),
                },
                DailyPrice {
                    date: "2023-11-16".into(),
                    zec_usd: 29.0,
                    source: "coinmetrics".into(),
                },
            ],
        );
        provider.set_spot(SpotPrice {
            timestamp: "2023-11-16T18:00:00Z".into(),
            zec_usd: 29.75,
            source: "coinmetrics".into(),
        });

        let written = sync_prices(&provider, &store, None, None).await.unwrap();
        assert_eq!(written, 2);

        let (map, src) = store.get_daily_price_map().unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map["2023-11-15"], 26.5);
        assert_eq!(map["2023-11-16"], 29.0);
        assert_eq!(src, "coinmetrics");

        let spot = store.get_spot_price().unwrap().unwrap();
        assert_eq!(spot.zec_usd, 29.75);
        assert_eq!(spot.source, "coinmetrics");
    }

    // -----------------------------------------------------------------------
    // 17. sync_utxo_survival & sync_utxo_depth (resume + contiguous prefix)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn sync_utxo_survival_and_depth_track_hops_spends_and_resume() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Block 1 (day 1): coinbase creates 10 ZEC (depth 0).
        rpc.insert_block_v2(make_block(
            1,
            "sd_h1",
            DAY1_TS + 10,
            vec![coinbase_tx(
                "0000000000000001",
                10 * ZATOSHIS_PER_ZEC,
                "t1a",
                "pubkeyhash",
            )],
            10 * ZATOSHIS_PER_ZEC,
            0,
        ));

        // Block 2 (day 2): spends coinbase output into a 1-hop transparent tx (6 ZEC)
        // AND shields 4 ZEC into Orchard.
        let tx_hop1 = TxInBlock {
            txid: "0000000000000002".into(),
            vin: vec![TxVin {
                txid: Some("0000000000000001".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(6 * ZATOSHIS_PER_ZEC),
                n: Some(0),
                script_pub_key: Some(ScriptPubKey {
                    addresses: vec!["t1b".into()],
                    script_type: Some("pubkeyhash".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-4 * ZATOSHIS_PER_ZEC),
                ..Default::default()
            }),
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            2,
            "sd_h2",
            DAY2_TS + 10,
            vec![
                coinbase_tx("0000000000000003", 5 * ZATOSHIS_PER_ZEC, "t1m", "pubkeyhash"),
                tx_hop1,
            ],
            11 * ZATOSHIS_PER_ZEC,
            4 * ZATOSHIS_PER_ZEC,
        ));

        // Block 3 (day 2): spends 1-hop output -> depth 2 ("2-3 hops").
        let tx_hop2 = TxInBlock {
            txid: "0000000000000004".into(),
            vin: vec![TxVin {
                txid: Some("0000000000000002".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(5 * ZATOSHIS_PER_ZEC),
                n: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        rpc.insert_block_v2(make_block(
            3,
            "sd_h3",
            DAY2_TS + 100,
            vec![tx_hop2],
            10 * ZATOSHIS_PER_ZEC,
            4 * ZATOSHIS_PER_ZEC,
        ));

        // Fail height 3 on first pass -> commits blocks 1..=2 contiguously.
        rpc.fail_height(3);
        assert!(sync_utxo_survival(&rpc, &store, 3, 4).await.is_err());
        assert_eq!(store.get_cursor(CURSOR_SURVIVAL).unwrap(), Some(2));
        assert!(sync_utxo_depth(&rpc, &store, 3, 4).await.is_err());
        assert_eq!(store.get_cursor(CURSOR_DEPTH).unwrap(), Some(2));

        // Clear failure and resume cleanly through height 3.
        rpc.clear_fail_height(3);
        assert_eq!(sync_utxo_survival(&rpc, &store, 3, 4).await.unwrap(), 1);
        assert_eq!(store.get_cursor(CURSOR_SURVIVAL).unwrap(), Some(3));
        assert_eq!(sync_utxo_depth(&rpc, &store, 3, 4).await.unwrap(), 1);
        assert_eq!(store.get_cursor(CURSOR_DEPTH).unwrap(), Some(3));

        // Verify spend cohorts recorded the shielding spend on day 2 from day 1!
        let spends = store.get_spend_cohorts(None, None).unwrap();
        let day1_to_day2 = spends
            .iter()
            .find(|s| s.spend_date == "2023-11-16" && s.creation_date == "2023-11-15")
            .expect("expected spend cohort cell (day2, day1)");
        assert_eq!(day1_to_day2.value_zat, 10 * ZATOSHIS_PER_ZEC);
        assert_eq!(day1_to_day2.shielding_value_zat, 10 * ZATOSHIS_PER_ZEC);
        assert_eq!(day1_to_day2.spend_count, 1);

        // Verify survival triangle snapshot exists and surviving_zat = 5 + 5 = 10 ZEC.
        let surv = store.get_utxo_survival(true).unwrap();
        assert_eq!(surv.len(), 1);
        assert_eq!(surv[0].surviving_zat, 10 * ZATOSHIS_PER_ZEC);
        assert_eq!(surv[0].surviving_count, 2);

        // Verify depth buckets: 1 coinbase (5 ZEC) + 1 "2-3 hops" (5 ZEC).
        let depth = store.get_utxo_depth(None, None).unwrap();
        assert_eq!(depth.len(), 2);
        assert_eq!(depth[0].depth_bucket, "coinbase");
        assert_eq!(depth[0].total_zat, 5 * ZATOSHIS_PER_ZEC);
        assert_eq!(depth[1].depth_bucket, "2-3 hops");
        assert_eq!(depth[1].total_zat, 5 * ZATOSHIS_PER_ZEC);
    }

    // -----------------------------------------------------------------------
    // 18. sync_tx_values, sync_largest_wallets, sync_derived_analytics, sync_address_history
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn sync_tx_values_largest_wallets_derived_and_address_history() {
        use crate::prices::{DailyPrice, MockPriceProvider};

        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Build 3 blocks across 2 UTC days:
        // Block 1 (DAY1): coinbase 10 ZEC -> t1whale; unusual shield of 12.3456 ZEC into Orchard.
        // Block 2 (DAY1 + 600s): transparent tx 2 ZEC (t1whale -> t1bob), plus unusual deshield 12.3456 ZEC.
        // Block 3 (DAY2): coinbase 4 ZEC -> t1whale; t1whale spends 10 ZEC -> 7 ZEC change to t1whale + 3 ZEC to t1other.
        let shield_tx = TxInBlock {
            txid: "tx_shield_1".into(),
            vin: vec![TxVin {
                txid: Some("prev_ext".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(100_000),
                n: Some(0),
                script_pub_key: Some(ScriptPubKey {
                    addresses: vec!["t1change".into()],
                    script_type: Some("pubkeyhash".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-1_234_560_000), // 12.3456 ZEC (distinctive!)
                ..Default::default()
            }),
            ..Default::default()
        };
        let deshield_tx = TxInBlock {
            txid: "tx_deshield_2".into(),
            vout: vec![TxVout {
                value_zat: Some(1_234_560_000),
                n: Some(0),
                script_pub_key: Some(ScriptPubKey {
                    addresses: vec!["t1bob".into()],
                    script_type: Some("pubkeyhash".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(1_234_560_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spend_whale = TxInBlock {
            txid: "tx_whale_spend".into(),
            vin: vec![TxVin {
                txid: Some("cb_whale_1".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![
                TxVout {
                    value_zat: Some(7 * ZATOSHIS_PER_ZEC),
                    n: Some(0),
                    script_pub_key: Some(ScriptPubKey {
                        addresses: vec!["t1whale".into()],
                        script_type: Some("pubkeyhash".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                TxVout {
                    value_zat: Some(3 * ZATOSHIS_PER_ZEC),
                    n: Some(1),
                    script_pub_key: Some(ScriptPubKey {
                        addresses: vec!["t1other".into()],
                        script_type: Some("scripthash".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        rpc.insert_block_v2(make_block(
            1,
            "full_h1",
            DAY1_TS + 100,
            vec![
                coinbase_tx("cb_whale_1", 10 * ZATOSHIS_PER_ZEC, "t1whale", "pubkeyhash"),
                shield_tx,
            ],
            10 * ZATOSHIS_PER_ZEC,
            1_234_560_000,
        ));
        rpc.insert_block_v2(make_block(
            2,
            "full_h2",
            DAY1_TS + 700,
            vec![deshield_tx],
            11_234_560_000,
            0,
        ));
        rpc.insert_block_v2(make_block(
            3,
            "full_h3",
            DAY2_TS + 100,
            vec![
                coinbase_tx("cb_whale_3", 4 * ZATOSHIS_PER_ZEC, "t1whale", "pubkeyhash"),
                spend_whale,
            ],
            15_234_560_000,
            0,
        ));
        // Current unspent balance of t1whale at height 3: 4 ZEC (cb_whale_3) + 7 ZEC (change) = 11 ZEC!
        rpc.insert_address_balance(
            "t1whale",
            AddressBalance {
                balance: 11 * ZATOSHIS_PER_ZEC,
                received: 21 * ZATOSHIS_PER_ZEC,
            },
        );
        // Provide external prevout for sync_activity so activity_daily_rollup gets populated too.
        rpc.insert_raw_tx(RawTransaction {
            blockhash: Some("prev_blk".into()),
            height: Some(0),
            blocktime: Some(DAY1_TS - 10 * 86_400),
            time: Some(DAY1_TS - 10 * 86_400),
            tx: TxInBlock {
                txid: "prev_ext".into(),
                vout: vec![TxVout {
                    value_zat: Some(2 * ZATOSHIS_PER_ZEC),
                    n: Some(0),
                    ..Default::default()
                }],
                ..Default::default()
            },
        });

        // Sync prices first so derived Wall of Shame runs in priced USD mode!
        let price_prov = MockPriceProvider::from_daily(
            "csv",
            vec![
                DailyPrice {
                    date: "2023-11-15".into(),
                    zec_usd: 100.0,
                    source: "csv".into(),
                },
                DailyPrice {
                    date: "2023-11-16".into(),
                    zec_usd: 105.0,
                    source: "csv".into(),
                },
            ],
        );
        sync_prices(&price_prov, &store, None, None).await.unwrap();

        // Run sync_all with ALL new pipelines enabled!
        let report = sync_all(
            &rpc,
            &store,
            &SyncOptions {
                from_height: Some(1),
                to_height: Some(3),
                batch_size: 2,
                include_utxo: true,
                include_activity: true,
                include_survival: true,
                include_depth: true,
                include_tx_values: true,
                include_largest_wallets: true,
                include_derived: true,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(report.blocks_synced, 3);
        assert_eq!(report.utxo_synced_blocks, 3);
        assert_eq!(report.activity_synced_blocks, 3);
        assert_eq!(report.survival_synced_blocks, 3);
        assert_eq!(report.depth_synced_blocks, 3);
        assert_eq!(report.tx_values_synced_blocks, 3);
        assert!(report.largest_wallets_updated >= 2);
        assert_eq!(report.pnl_cohorts_updated, 2);

        // Verify activity_daily_rollup was populated alongside shield_hop_daily!
        let act_report = store.load_activity_report("daily").unwrap();
        assert_eq!(act_report.daily_series.len(), 2);

        // Verify tx_value_daily & tx_value_hist cuts across both days.
        let de = store
            .get_tx_value_daily(Some("deshield"), Some("2023-11-15"), Some("2023-11-15"))
            .unwrap();
        assert_eq!(de.len(), 1);
        assert_eq!(de[0].tx_count, 1);
        assert_eq!(de[0].total_zat, 1_234_560_000);

        let tr_day2 = store
            .get_tx_value_daily(Some("transparent"), Some("2023-11-16"), Some("2023-11-16"))
            .unwrap();
        assert_eq!(tr_day2.len(), 1);
        assert_eq!(tr_day2[0].total_zat, 10 * ZATOSHIS_PER_ZEC);

        // Verify largest_wallets sorted by balance DESC: t1bob (12.3456 ZEC) then t1whale (4 + 7 = 11 ZEC, 2 UTXOs).
        let lw = store.load_largest_wallets(10).unwrap();
        assert_eq!(lw.wallets[0].address, "t1bob");
        assert_eq!(lw.wallets[0].balance_zat, 1_234_560_000);
        assert_eq!(lw.wallets[0].utxo_count, 1);
        assert_eq!(lw.wallets[1].address, "t1whale");
        assert_eq!(lw.wallets[1].balance_zat, 11 * ZATOSHIS_PER_ZEC);
        assert_eq!(lw.wallets[1].utxo_count, 2);

        // Second run of sync_largest_wallets hits cache and issues 0 new getrawtransaction calls!
        let before_raw_calls = rpc.call_count("getrawtransaction");
        assert_eq!(sync_largest_wallets(&rpc, &store).await.unwrap(), lw.wallet_count);
        assert_eq!(rpc.call_count("getrawtransaction"), before_raw_calls);

        // Verify derived analytics: amount_usage & Wall of Shame detected the 12.3456 ZEC round-trip!
        assert!(!store.get_amount_usage().unwrap().is_empty());
        let shame = store.get_wall_of_shame(10).unwrap();
        assert_eq!(shame.len(), 1);
        assert_eq!(shame[0].amount_zat, 1_234_560_000);
        assert_eq!(shame[0].gap_seconds, 600);
        assert!(shame[0].shield_usd.is_some());

        // Verify sync_address_history replays t1whale accurately and matches_node == Some(true)!
        let summaries = sync_address_history(&rpc, &store, &["t1whale".into()], Some(3))
            .await
            .unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].scanned_to, 3);
        assert_eq!(summaries[0].matches_node, Some(true));
        assert_eq!(summaries[0].current_balance_zat, 11 * ZATOSHIS_PER_ZEC);
        assert_eq!(summaries[0].series.len(), 2);
        assert_eq!(summaries[0].series[0].date, "2023-11-15");
        assert_eq!(summaries[0].series[0].balance_zat, 10 * ZATOSHIS_PER_ZEC);
        assert_eq!(summaries[0].series[1].date, "2023-11-16");
        assert_eq!(summaries[0].series[1].balance_zat, 11 * ZATOSHIS_PER_ZEC);
    }

    // -----------------------------------------------------------------------
    // 19. Carbon Audit Pass A regression tests (M-1, H-3, H-4, H-5, M-4, M-5)
    // -----------------------------------------------------------------------

    #[test]
    fn txid_hash_handles_multibyte_utf8_and_pqvout_unified_outpoint_index() {
        // Multi-byte UTF-8 straddling byte index 16 must NEVER panic!
        let non_ascii = "zzzzzzzzzzzzzzz🔥abcdef";
        let h1 = txid_hash(non_ascii);
        let h2 = txid_hash(non_ascii);
        assert_eq!(h1, h2);
        assert_eq!(txid_hash("00000000000000ff"), 0xff);

        // NU8 pqvout without explicit `n` gets unified outpoint index `vout.len() + idx`.
        let raw = RawTransaction {
            blockhash: Some("bh".into()),
            height: Some(3_700_000),
            blocktime: Some(DAY1_TS + 100),
            time: Some(DAY1_TS + 100),
            tx: TxInBlock {
                txid: "tx_pq_unified".into(),
                vout: vec![
                    TxVout {
                        value_zat: Some(100),
                        n: None,
                        script_pub_key: Some(ScriptPubKey {
                            addresses: vec!["t1legacy0".into()],
                            script_type: Some("pubkeyhash".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    TxVout {
                        value_zat: Some(200),
                        n: None,
                        script_pub_key: Some(ScriptPubKey {
                            addresses: vec!["t1legacy1".into()],
                            script_type: Some("pubkeyhash".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                ],
                pqvout: vec![crate::model::PqVout {
                    value_zat: Some(300),
                    n: None,
                    script_pub_key: Some(ScriptPubKey {
                        addresses: vec!["t1pq".into()],
                        script_type: Some("pq_p2pk".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            },
        };
        let vouts = extract_raw_tx_vout_addresses(&raw);
        assert_eq!(vouts.len(), 3);
        assert_eq!(vouts[0].0, 0);
        assert_eq!(vouts[1].0, 1);
        assert_eq!(vouts[2], (2, "t1pq".to_string(), "pq_p2pk".to_string()));

        let delta = extract_addr_watch_delta(&raw, "t1pq").unwrap();
        assert_eq!(delta.outputs, vec![(2, 300)]);
    }

    #[tokio::test]
    async fn sync_address_history_dedups_txids_and_resolves_cross_chunk_spends() {
        let store = Store::open_in_memory().unwrap();

        // Construct > ADDR_WATCH_CHUNK (100) txids where tx #0 (in chunk 1) SPENDS
        // an output created by tx #105 (in chunk 2), plus duplicate txids!
        struct OutOfOrderAddrRpc {
            txids: Vec<String>,
            txs: HashMap<String, RawTransaction>,
            tip: u64,
            bal: i64,
            raw_calls: std::sync::atomic::AtomicUsize,
        }

        #[async_trait::async_trait]
        impl ZcashRpc for OutOfOrderAddrRpc {
            async fn get_blockchain_info(&self) -> Result<crate::model::BlockchainInfo> {
                Ok(crate::model::BlockchainInfo {
                    blocks: self.tip,
                    ..Default::default()
                })
            }
            async fn get_block_hash(&self, _height: u64) -> Result<String> {
                bail!("unused")
            }
            async fn get_block_v2(&self, _height: u64) -> Result<BlockV2> {
                bail!("unused")
            }
            async fn get_block_v1(&self, _height: u64) -> Result<crate::model::BlockV1> {
                bail!("unused")
            }
            async fn get_raw_transaction(&self, txid: &str) -> Result<RawTransaction> {
                self.raw_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.txs
                    .get(txid)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("missing tx {txid}"))
            }
            async fn get_block_header(&self, _hash: &str) -> Result<BlockHeader> {
                bail!("unused")
            }
            async fn get_network_hash_ps(&self) -> Result<f64> {
                bail!("unused")
            }
            async fn get_node_info(&self) -> Result<NodeInfo> {
                bail!("unused")
            }
            async fn get_address_balance(&self, _address: &str) -> Result<AddressBalance> {
                Ok(AddressBalance {
                    balance: self.bal,
                    received: 1_000,
                })
            }
            async fn get_address_txids(
                &self,
                _address: &str,
                start: u64,
                _end: u64,
            ) -> Result<Vec<String>> {
                if start == 1 {
                    Ok(self.txids.clone())
                } else {
                    Ok(Vec::new())
                }
            }
        }

        let mut txids = Vec::new();
        let mut txs = HashMap::new();
        // Put the SPEND tx first (chunk 1) and duplicate it!
        let spend_tx = RawTransaction {
            blockhash: Some("bh200".into()),
            height: Some(200),
            blocktime: Some(DAY2_TS + 10),
            time: Some(DAY2_TS + 10),
            tx: TxInBlock {
                txid: "tx_spend_late".into(),
                vin: vec![TxVin {
                    txid: Some("tx_fund_early".into()),
                    vout: Some(0),
                    ..Default::default()
                }],
                vout: vec![TxVout {
                    value_zat: Some(300),
                    n: Some(0),
                    script_pub_key: Some(ScriptPubKey {
                        addresses: vec!["t1cross".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            },
        };
        txs.insert("tx_spend_late".into(), spend_tx);
        txids.push("tx_spend_late".into());
        txids.push("tx_spend_late".into()); // duplicate!

        // Add 100 filler txs in between so tx_fund_early lands in chunk 2!
        for i in 0..102 {
            let id = format!("tx_fill_{i:03}");
            txs.insert(
                id.clone(),
                RawTransaction {
                    blockhash: Some("bh150".into()),
                    height: Some(150),
                    blocktime: Some(DAY1_TS + 500),
                    time: Some(DAY1_TS + 500),
                    tx: TxInBlock {
                        txid: id.clone(),
                        vout: vec![TxVout {
                            value_zat: Some(1),
                            n: Some(0),
                            script_pub_key: Some(ScriptPubKey {
                                addresses: vec!["t1other".into()],
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                },
            );
            txids.push(id);
        }

        // Put the FUNDING tx in chunk 2 (height 100)
        let fund_tx = RawTransaction {
            blockhash: Some("bh100".into()),
            height: Some(100),
            blocktime: Some(DAY1_TS + 10),
            time: Some(DAY1_TS + 10),
            tx: TxInBlock {
                txid: "tx_fund_early".into(),
                vout: vec![TxVout {
                    value_zat: Some(1_000),
                    n: Some(0),
                    script_pub_key: Some(ScriptPubKey {
                        addresses: vec!["t1cross".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            },
        };
        txs.insert("tx_fund_early".into(), fund_tx);
        txids.push("tx_fund_early".into());

        let rpc = OutOfOrderAddrRpc {
            txids,
            txs,
            tip: 200,
            bal: 300,
            raw_calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let out = sync_address_history(&rpc, &store, &["t1cross".into()], Some(200))
            .await
            .unwrap();
        // 104 unique txids (duplicate tx_spend_late was deduplicated!).
        assert_eq!(
            rpc.raw_calls.load(std::sync::atomic::Ordering::SeqCst),
            104
        );
        // Cross-chunk spend resolved: 1000 funded on day 1, spent on day 2 leaving 300 change!
        assert_eq!(out[0].current_balance_zat, 300);
        assert_eq!(out[0].matches_node, Some(true));
    }

    #[tokio::test]
    async fn reorg_purges_secondary_and_sync_all_clamps_irreversible_pipelines() {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        // Build 110 blocks (> UTXO_REORG_SAFETY = 100) so irreversible clamping triggers!
        for h in 1..=110 {
            rpc.insert_block_v2(make_block(
                h,
                &format!("h_{h}"),
                DAY1_TS + h * 75,
                vec![coinbase_tx(
                    &format!("cb_{h:04}"),
                    ZATOSHIS_PER_ZEC,
                    "t1m",
                    "pubkeyhash",
                )],
                h * ZATOSHIS_PER_ZEC,
                0,
            ));
        }

        // Even with explicit to_height = Some(110), irreversible pipelines MUST clamp to 110 - 100 = 10!
        let rep = sync_all(
            &rpc,
            &store,
            &SyncOptions {
                from_height: Some(1),
                to_height: Some(110),
                batch_size: 32,
                include_addresses: true,
                include_utxo: true,
                include_survival: true,
                include_depth: true,
                include_tx_values: true,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(rep.blocks_synced, 110);
        assert_eq!(rep.addresses_synced_blocks, 10);
        assert_eq!(rep.utxo_synced_blocks, 10);
        assert_eq!(rep.survival_synced_blocks, 10);
        assert_eq!(rep.depth_synced_blocks, 10);
        assert_eq!(store.get_cursor(CURSOR_UTXO).unwrap(), Some(10));
        assert_eq!(store.get_cursor(CURSOR_SURVIVAL).unwrap(), Some(10));
        assert_eq!(store.get_cursor(CURSOR_DEPTH).unwrap(), Some(10));
        assert_eq!(store.get_cursor(CURSOR_TX_VALUES).unwrap(), Some(110));

        // Seed a fee row at height 108, then reorg height 108 -> secondary purge must clamp CURSOR_FEES to 107!
        store
            .write_fee_batch(&[(108, 1, "2023-11-15".into(), 5_000)], None, Some(108))
            .unwrap();
        rpc.insert_block_v2(make_block(
            108,
            "h_108_reorg",
            DAY1_TS + 108 * 75,
            vec![coinbase_tx("cb_108_reorg", ZATOSHIS_PER_ZEC, "t1m", "pubkeyhash")],
            108 * ZATOSHIS_PER_ZEC,
            0,
        ));
        let repaired = check_and_repair_reorgs(&rpc, &store, 110, 10).await.unwrap();
        assert_eq!(repaired, 1);
        assert_eq!(store.get_cursor(CURSOR_FEES).unwrap(), Some(107));
        assert_eq!(store.get_cursor(CURSOR_TX_VALUES).unwrap(), Some(107));
    }

    #[test]
    fn derived_analytics_pure_zec_shame_floor_and_provisional_2355_utc_news() {
        let store = Store::open_in_memory().unwrap();
        // Two unusual round-trips with NO prices: 5.1234 ZEC (< 10 ZEC floor -> excluded!)
        // and 12.3456 ZEC (>= 10 ZEC floor -> included!).
        let t0 = DAY1_TS + 3_600;
        store
            .write_block_batch(
                &[
                    BlockBatchEntry {
                        stats: make_block(1, "p1", t0, vec![], 10 * ZATOSHIS_PER_ZEC, 0)
                            .into_test_stats(),
                        flows: vec![
                            crate::model::BlockFlow {
                                height: 1,
                                tx_idx: 1,
                                flow_idx: 0,
                                pool: Pool::Orchard,
                                direction: crate::model::FlowDirection::Shield,
                                amount_zat: 512_340_000, // 5.1234 ZEC (< 10 ZEC)
                            },
                            crate::model::BlockFlow {
                                height: 1,
                                tx_idx: 2,
                                flow_idx: 0,
                                pool: Pool::Orchard,
                                direction: crate::model::FlowDirection::Shield,
                                amount_zat: 1_234_560_000, // 12.3456 ZEC (>= 10 ZEC)
                            },
                        ],
                        pool_transfers: vec![],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2023-11-15".into(),
                    },
                    BlockBatchEntry {
                        stats: make_block(2, "p2", t0 + 600, vec![], 10 * ZATOSHIS_PER_ZEC, 0)
                            .into_test_stats(),
                        flows: vec![
                            crate::model::BlockFlow {
                                height: 2,
                                tx_idx: 1,
                                flow_idx: 0,
                                pool: Pool::Orchard,
                                direction: crate::model::FlowDirection::Deshield,
                                amount_zat: 512_340_000,
                            },
                            crate::model::BlockFlow {
                                height: 2,
                                tx_idx: 2,
                                flow_idx: 0,
                                pool: Pool::Orchard,
                                direction: crate::model::FlowDirection::Deshield,
                                amount_zat: 1_234_560_000,
                            },
                        ],
                        pool_transfers: vec![],
                        ironwood_sources: vec![],
                        ironwood_txs: vec![],
                        date: "2023-11-15".into(),
                    },
                ],
                Some(2),
            )
            .unwrap();

        sync_derived_analytics(&store).unwrap();
        let shame = store.get_wall_of_shame(10).unwrap();
        assert_eq!(shame.len(), 1);
        assert_eq!(
            shame[0].amount_zat, 1_234_560_000,
            "pure-ZEC Wall of Shame must enforce 10.0 ZEC floor"
        );
    }

    trait TestBlockExt {
        fn into_test_stats(self) -> crate::model::BlockStats;
    }

    impl TestBlockExt for BlockV2 {
        fn into_test_stats(self) -> crate::model::BlockStats {
            extract::extract_block_stats(&self).0
        }
    }
}
