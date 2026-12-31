//! Pure, zero-I/O high-level analytics and report builders for `zec-metrics`.
//!
//! Turns extracted per-block, daily, flow, fee, address, and Founders' Reward
//! records into `zecstats`-compatible reports and metric summaries.
//!
//! Every monetary total is accumulated in signed 64-bit integer zatoshis
//! (`i64`, with `i128` intermediates where summation could overflow) and only
//! converted to `f64` ZEC at report presentation boundaries via
//! [`crate::consensus::zat_to_zec`].

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::consensus::{
    BLOSSOM_HEIGHT, FIRST_HALVING_HEIGHT, FOUNDERS_ADDRESSES, FOUNDERS_TOTAL_ISSUED_ZAT,
    FoundersDayAttribution, FoundersDayInput, INITIAL_NSM_BALANCE_ZAT, LAST_FR_HEIGHT,
    NSM_REISSUANCE_HEIGHT, NU5_HEIGHT, NU7_HEIGHT, Pool, SLOW_START_INTERVAL, ZATOSHIS_PER_ZEC,
    attribute_founders_days, hashrate_on_date, nsm_balance_zat, zat_to_zec,
};
use crate::model::{
    BlockStats, DailyFeeStats, DailyNewAddresses, DailyPoolCoinAge, DailyStats, FoundersAddressRow,
    IronwoodDailySourceRow, PoolBalances,
};

// ---------------------------------------------------------------------------
// 1. Daily Aggregation
// ---------------------------------------------------------------------------

/// Aggregate a UTC day's extracted [`BlockStats`] into a single [`DailyStats`]
/// rollup row.
///
/// - Returns `None` if `blocks` is empty.
/// - Computes `block_start = min(height)`, `block_end = max(height)`,
///   `block_count = blocks.len() as i64`, and `avg_difficulty = sum / n`.
/// - Sums all additive block counters and pool flow columns in exact `i64`
///   zatoshis.
/// - Carries forward non-zero `end_pools` columns independently across blocks
///   in ascending height order so a block with partial or zero pool fields
///   never wipes out an earlier block's non-zero pool balance.
/// - Sets `ironwood_inflow_zat = ironwood_inflow_total_zat` directly (matching
///   `ironwood_source_flows` attribution) and records
///   `ironwood_inflow_shielded_zat`.
/// - Computes `end_nsm_zat = nsm_balance_zat(block_end, end_pools.total_supply_zat)`
///   when `end_pools.total_supply_zat > 0` (which is `None` before
///   `NU7_HEIGHT - 1`).
pub fn aggregate_blocks_into_daily(
    date: &str,
    blocks: &[BlockStats],
    ironwood_inflow_total_zat: i64,
    ironwood_inflow_shielded_zat: i64,
) -> Option<DailyStats> {
    if blocks.is_empty() {
        return None;
    }

    let mut block_start = i64::MAX;
    let mut block_end = i64::MIN;
    let mut total_block_bytes = 0i64;
    let mut difficulty_sum = 0.0f64;

    let mut tx_count = 0i64;
    let mut tx_transparent_only = 0i64;
    let mut tx_shielding = 0i64;
    let mut tx_deshielding = 0i64;
    let mut tx_fully_shielded = 0i64;
    let mut tx_mixed = 0i64;
    let mut shielded_tx_count = 0i64;

    let mut transparent_inputs = 0i64;
    let mut transparent_outputs = 0i64;
    let mut transparent_volume_zat = 0i64;
    let mut coinbase_zat = 0i64;

    let mut joinsplit_count = 0i64;
    let mut sapling_spends = 0i64;
    let mut sapling_outputs = 0i64;
    let mut orchard_actions = 0i64;
    let mut orchard_actions_shielded = 0i64;
    let mut ironwood_actions = 0i64;
    let mut total_shielded_actions = 0i64;

    let mut sprout_inflow_zat = 0i64;
    let mut sprout_outflow_zat = 0i64;
    let mut sapling_inflow_zat = 0i64;
    let mut sapling_outflow_zat = 0i64;
    let mut orchard_inflow_zat = 0i64;
    let mut orchard_outflow_zat = 0i64;
    let mut ironwood_outflow_zat = 0i64;

    let mut round_deshield_count = 0i64;
    let mut total_deshield_count = 0i64;

    let mut pool_blocks: Vec<(i64, &PoolBalances)> = Vec::new();

    for b in blocks {
        if b.height < block_start {
            block_start = b.height;
        }
        if b.height > block_end {
            block_end = b.height;
        }
        total_block_bytes += b.size;
        difficulty_sum += b.difficulty;

        tx_count += b.tx_count;
        tx_transparent_only += b.tx_transparent_only;
        tx_shielding += b.tx_shielding;
        tx_deshielding += b.tx_deshielding;
        tx_fully_shielded += b.tx_fully_shielded;
        tx_mixed += b.tx_mixed;
        shielded_tx_count += b.shielded_tx_count;

        transparent_inputs += b.transparent_inputs;
        transparent_outputs += b.transparent_outputs;
        transparent_volume_zat += b.transparent_volume_zat;
        coinbase_zat += b.coinbase_zat;

        joinsplit_count += b.joinsplit_count;
        sapling_spends += b.sapling_spends;
        sapling_outputs += b.sapling_outputs;
        orchard_actions += b.orchard_actions;
        orchard_actions_shielded += b.orchard_actions_shielded;
        ironwood_actions += b.ironwood_actions;
        total_shielded_actions += b.total_shielded_actions;

        sprout_inflow_zat += b.sprout_inflow_zat;
        sprout_outflow_zat += b.sprout_outflow_zat;
        sapling_inflow_zat += b.sapling_inflow_zat;
        sapling_outflow_zat += b.sapling_outflow_zat;
        orchard_inflow_zat += b.orchard_inflow_zat;
        orchard_outflow_zat += b.orchard_outflow_zat;
        ironwood_outflow_zat += b.ironwood_outflow_zat;

        round_deshield_count += b.round_deshield_count;
        total_deshield_count += b.total_deshield_count;

        if let Some(ref pools) = b.end_pools {
            pool_blocks.push((b.height, pools));
        }
    }

    pool_blocks.sort_by_key(|(h, _)| *h);
    let mut end_pools = PoolBalances::default();
    for (_, p) in pool_blocks {
        if p.total_supply_zat != 0 {
            end_pools.total_supply_zat = p.total_supply_zat;
        }
        if p.transparent_zat != 0 {
            end_pools.transparent_zat = p.transparent_zat;
        }
        if p.sprout_zat != 0 {
            end_pools.sprout_zat = p.sprout_zat;
        }
        if p.sapling_zat != 0 {
            end_pools.sapling_zat = p.sapling_zat;
        }
        if p.orchard_zat != 0 {
            end_pools.orchard_zat = p.orchard_zat;
        }
        if p.ironwood_zat != 0 {
            end_pools.ironwood_zat = p.ironwood_zat;
        }
        if p.lockbox_zat != 0 {
            end_pools.lockbox_zat = p.lockbox_zat;
        }
        if p.fdldf_zat != 0 {
            end_pools.fdldf_zat = p.fdldf_zat;
        }
    }

    let block_count = blocks.len() as i64;
    let avg_difficulty = difficulty_sum / (blocks.len() as f64);
    let end_nsm_zat = if end_pools.total_supply_zat > 0 {
        nsm_balance_zat(block_end, end_pools.total_supply_zat)
    } else {
        None
    };

    Some(DailyStats {
        date: date.to_string(),
        block_start,
        block_end,
        block_count,
        total_block_bytes,
        avg_difficulty,
        tx_count,
        tx_transparent_only,
        tx_shielding,
        tx_deshielding,
        tx_fully_shielded,
        tx_mixed,
        shielded_tx_count,
        transparent_inputs,
        transparent_outputs,
        transparent_volume_zat,
        coinbase_zat,
        joinsplit_count,
        sapling_spends,
        sapling_outputs,
        orchard_actions,
        orchard_actions_shielded,
        ironwood_actions,
        total_shielded_actions,
        sprout_inflow_zat,
        sprout_outflow_zat,
        sapling_inflow_zat,
        sapling_outflow_zat,
        orchard_inflow_zat,
        orchard_outflow_zat,
        ironwood_inflow_zat: ironwood_inflow_total_zat,
        ironwood_outflow_zat,
        ironwood_inflow_shielded_zat,
        round_deshield_count,
        total_deshield_count,
        end_pools,
        end_nsm_zat,
    })
}

// ---------------------------------------------------------------------------
// 2. NSM Report (parity with `/api/nsm`)
// ---------------------------------------------------------------------------

/// Live Network Sustainability Mechanism (ZIP 237) snapshot at the newest
/// indexed block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NsmNow {
    pub height: i64,
    pub time: i64,
    pub balance_zec: f64,
    pub balance_zat: i64,
    pub burned_since_nu7_zec: f64,
    pub burned_24h_zec: Option<f64>,
}

/// One UTC day's NSM balance and fee-burn totals.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NsmDay {
    pub date: String,
    pub balance_zat: i64,
    pub balance_zec: f64,
    pub burned_zat: i64,
    pub burned_zec: f64,
    pub cumulative_burned_zat: i64,
    pub cumulative_burned_zec: f64,
}

/// Full NSM report matching `zecstats` `/api/nsm`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NsmReport {
    pub seed_zat: i64,
    pub seed_zec: f64,
    pub reissuance_height: i64,
    pub days: Vec<NsmDay>,
    pub now: Option<NsmNow>,
}

/// Build the NSM balance and daily fee-burn report from ascending daily
/// statistics and optional tip / 24h-ago block snapshots.
///
/// Filters `daily` to rows where `block_end >= NU7_HEIGHT - 1` and
/// `end_nsm_zat.is_some()`. When the first qualifying row covers NU7
/// activation (`block_start <= NU7_HEIGHT`), seeds `prev = INITIAL_NSM_BALANCE_ZAT`;
/// on a partial post-NU7 slice (`block_start > NU7_HEIGHT`), seeds `prev = bal`
/// on that first row (`burned_zat = 0`) while keeping
/// `cumulative_burned_zat = bal - INITIAL_NSM_BALANCE_ZAT` exact.
pub fn build_nsm_report(
    daily: &[DailyStats],
    latest_block: Option<&BlockStats>,
    block_24h_ago: Option<&BlockStats>,
) -> NsmReport {
    let mut prev: Option<i64> = None;
    let mut days = Vec::new();

    for d in daily {
        if d.block_end < NU7_HEIGHT - 1 {
            continue;
        }
        let Some(bal) = d.end_nsm_zat else {
            continue;
        };
        let prev_bal = match prev {
            Some(p) => p,
            None => {
                if d.block_start > NU7_HEIGHT {
                    bal
                } else {
                    INITIAL_NSM_BALANCE_ZAT
                }
            }
        };
        let burned = bal - prev_bal;
        prev = Some(bal);
        let cumulative_burned = bal - INITIAL_NSM_BALANCE_ZAT;
        days.push(NsmDay {
            date: d.date.clone(),
            balance_zat: bal,
            balance_zec: zat_to_zec(bal),
            burned_zat: burned,
            burned_zec: zat_to_zec(burned),
            cumulative_burned_zat: cumulative_burned,
            cumulative_burned_zec: zat_to_zec(cumulative_burned),
        });
    }

    let now = latest_block.and_then(|b| {
        let supply = b
            .end_pools
            .as_ref()
            .map(|p| p.total_supply_zat)
            .filter(|&s| s > 0)?;
        let balance_zat = nsm_balance_zat(b.height, supply)?;
        let burned_since_nu7_zat = balance_zat - INITIAL_NSM_BALANCE_ZAT;
        let burned_24h_zec = block_24h_ago.and_then(|prev_b| {
            let prev_supply = prev_b
                .end_pools
                .as_ref()
                .map(|p| p.total_supply_zat)
                .filter(|&s| s > 0)?;
            let prev_bal = nsm_balance_zat(prev_b.height, prev_supply)?;
            Some(zat_to_zec(balance_zat - prev_bal))
        });
        Some(NsmNow {
            height: b.height,
            time: b.time,
            balance_zec: zat_to_zec(balance_zat),
            balance_zat,
            burned_since_nu7_zec: zat_to_zec(burned_since_nu7_zat),
            burned_24h_zec,
        })
    });

    NsmReport {
        seed_zat: INITIAL_NSM_BALANCE_ZAT,
        seed_zec: zat_to_zec(INITIAL_NSM_BALANCE_ZAT),
        reissuance_height: NSM_REISSUANCE_HEIGHT,
        days,
        now,
    }
}

// ---------------------------------------------------------------------------
// 3. Dev Fund Lockbox Report (parity with `/api/dev-fund`)
// ---------------------------------------------------------------------------

/// One UTC day's cumulative dev-fund lockbox accrual, disbursements, balance,
/// and paid-out share.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DevFundDay {
    pub date: String,
    pub cumulative_in_zec: f64,
    pub cumulative_out_zec: f64,
    pub balance_zec: f64,
    pub pct_paid: f64,
}

/// Deferred development fund lockbox report matching `zecstats` `/api/dev-fund`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DevFundReport {
    pub total_in_zec: f64,
    pub total_out_zec: f64,
    pub balance_zec: f64,
    pub pct_paid_now: f64,
    pub days: Vec<DevFundDay>,
}

/// Build the deferred dev-fund lockbox report from ascending daily statistics.
///
/// Positive day-over-day changes in `end_pools.lockbox_zat` accrue to
/// `cumulative_in`; negative changes accrue to `cumulative_out`. The first
/// positive day's balance is counted as opening inflow so the denominator is
/// never understated.
pub fn build_dev_fund_report(daily: &[DailyStats]) -> DevFundReport {
    let mut cum_in = 0i64;
    let mut cum_out = 0i64;
    let mut prev: Option<i64> = None;
    let mut days = Vec::new();

    for d in daily {
        let bal = d.end_pools.lockbox_zat;
        if bal < 0 || (bal == 0 && (prev.is_none() || d.end_pools.total_supply_zat == 0)) {
            continue;
        }
        match prev {
            None => cum_in += bal,
            Some(p) if bal > p => cum_in += bal - p,
            Some(p) if bal < p => cum_out += p - bal,
            _ => {}
        }
        prev = Some(bal);
        let pct_paid = if cum_in > 0 {
            cum_out as f64 / cum_in as f64 * 100.0
        } else {
            0.0
        };
        days.push(DevFundDay {
            date: d.date.clone(),
            cumulative_in_zec: zat_to_zec(cum_in),
            cumulative_out_zec: zat_to_zec(cum_out),
            balance_zec: zat_to_zec(bal),
            pct_paid,
        });
    }

    let pct_paid_now = if cum_in > 0 {
        cum_out as f64 / cum_in as f64 * 100.0
    } else {
        0.0
    };

    DevFundReport {
        total_in_zec: zat_to_zec(cum_in),
        total_out_zec: zat_to_zec(cum_out),
        balance_zec: zat_to_zec(prev.unwrap_or(0)),
        pct_paid_now,
        days,
    }
}

// ---------------------------------------------------------------------------
// 4. Ironwood Turnstile & Migration Report
// ---------------------------------------------------------------------------

/// Headline percentage of Orchard's activation-block balance that has migrated
/// into Ironwood.
///
/// Returns `None` when `orchard_base_zat` is `None` or non-positive, and
/// clamps negative numerators to `0.0` and results above 100% to `100.0`.
pub fn orchard_migration_pct(
    orchard_migrated_zat: i64,
    orchard_base_zat: Option<i64>,
) -> Option<f64> {
    let base = orchard_base_zat.filter(|&b| b > 0)? as f64;
    Some(((orchard_migrated_zat.max(0) as f64 / base) * 100.0).min(100.0))
}

/// One point on the empirical cumulative distribution function (CDF) of
/// Ironwood migration transaction sizes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct CdfPoint {
    pub zat: i64,
    pub cum: f64,
}

/// Summary distribution and sampled CDF of per-transaction Ironwood inflows,
/// matching `zecstats` `/api/ironwood-tx-sizes`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IronwoodTxSizes {
    pub count: usize,
    pub total_zat: i64,
    pub min_zat: i64,
    pub p10_zat: i64,
    pub p25_zat: i64,
    pub median_zat: i64,
    pub p75_zat: i64,
    pub p90_zat: i64,
    pub p99_zat: i64,
    pub max_zat: i64,
    pub points: Vec<CdfPoint>,
}

/// Compute exact nearest-rank percentiles and a ~200-point sampled CDF over
/// positive Ironwood transaction inflow amounts (in zatoshis).
///
/// Matches `/api/ironwood-tx-sizes`: filters to positive amounts, sorts
/// ascending, computes exact nearest-rank percentiles
/// `idx = ceil(p / 100 * n).saturating_sub(1).min(n - 1)` on the full set, and
/// samples up to ~200 CDF points always ending on the true maximum at `cum = 1.0`.
pub fn build_ironwood_tx_sizes(amounts_zat: &[i64]) -> IronwoodTxSizes {
    const CDF_POINTS: usize = 200;

    let mut amounts: Vec<i64> = amounts_zat.iter().copied().filter(|&v| v > 0).collect();
    let n = amounts.len();
    if n == 0 {
        return IronwoodTxSizes::default();
    }
    amounts.sort_unstable();

    let pct = |p: f64| -> i64 {
        let idx = ((p / 100.0 * n as f64).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        amounts[idx]
    };

    let sum: i128 = amounts.iter().map(|&v| v as i128).sum();
    let total_zat = sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64;

    let step = (n as f64 / CDF_POINTS as f64).max(1.0);
    let mut points = Vec::with_capacity(CDF_POINTS + 2);
    let mut i = 0usize;
    while i < n {
        points.push(CdfPoint {
            zat: amounts[i],
            cum: (i + 1) as f64 / n as f64,
        });
        i = ((i as f64 + step) as usize).max(i + 1);
    }
    let max_zat = amounts[n - 1];
    if points
        .last()
        .is_none_or(|p| p.zat != max_zat || p.cum < 1.0)
    {
        points.push(CdfPoint {
            zat: max_zat,
            cum: 1.0,
        });
    }

    IronwoodTxSizes {
        count: n,
        total_zat,
        min_zat: amounts[0],
        p10_zat: pct(10.0),
        p25_zat: pct(25.0),
        median_zat: pct(50.0),
        p75_zat: pct(75.0),
        p90_zat: pct(90.0),
        p99_zat: pct(99.0),
        max_zat,
        points,
    }
}

/// Daily Ironwood migration inflow row (Orchard-sourced vs all-sources total).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IronwoodDailyRow {
    pub date: String,
    pub orchard_zat: i64,
    pub total_zat: i64,
}

/// Combined Ironwood turnstile migration report matching `/api/ironwood-sources`,
/// `/api/ironwood-daily`, and `/api/ironwood-tx-sizes`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IronwoodReport {
    pub scanned_height: i64,
    pub total_zat: i64,
    pub sources: BTreeMap<Pool, i64>,
    pub orchard_base_zat: Option<i64>,
    pub orchard_migration_pct: Option<f64>,
    pub days: Vec<IronwoodDailyRow>,
    pub tx_sizes: IronwoodTxSizes,
}

/// Build the combined Ironwood turnstile and migration report.
pub fn build_ironwood_report(
    scanned_height: i64,
    sources: BTreeMap<Pool, i64>,
    orchard_base_zat: Option<i64>,
    daily: Vec<IronwoodDailySourceRow>,
    tx_amounts: &[i64],
) -> IronwoodReport {
    let total_sum: i128 = sources.values().map(|&v| v as i128).sum();
    let total_zat = total_sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let orchard_migrated = sources.get(&Pool::Orchard).copied().unwrap_or(0);
    let pct = orchard_migration_pct(orchard_migrated, orchard_base_zat);

    let days = daily
        .into_iter()
        .map(|r| IronwoodDailyRow {
            date: r.date,
            orchard_zat: r.orchard_zat,
            total_zat: r.total_zat,
        })
        .collect();

    let tx_sizes = build_ironwood_tx_sizes(tx_amounts);

    IronwoodReport {
        scanned_height,
        total_zat,
        sources,
        orchard_base_zat,
        orchard_migration_pct: pct,
        days,
        tx_sizes,
    }
}

// ---------------------------------------------------------------------------
// 5. Founders' Reward Report (parity with `/api/founders-reward` on-chain)
// ---------------------------------------------------------------------------

/// Consensus height landmarks defining the Founders' Reward era (`1..=1_046_399`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FoundersEra {
    pub first_height: i64,
    pub last_height: i64,
    pub halving_height: i64,
    pub blossom_height: i64,
    pub slow_start_interval: i64,
}

/// Current unmoved balance across the 48 transparent Founders' Reward addresses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FoundersUnmoved {
    pub addresses_total: usize,
    pub addresses_covered: usize,
    pub balance_zat: i64,
    pub balance_zec: f64,
    pub received_zat: i64,
    pub received_zec: f64,
    pub still_holding: Vec<FoundersAddressRow>,
}

/// On-chain Founders' Reward report matching `zecstats` `/api/founders-reward`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FoundersReport {
    pub era: FoundersEra,
    pub schedule_zat: i64,
    pub schedule_zec: f64,
    pub covered_zat: i64,
    pub covered_zec: f64,
    pub supply_zec: Option<f64>,
    pub pct_of_supply: Option<f64>,
    pub unmoved: FoundersUnmoved,
    pub days: Vec<FoundersDayAttribution>,
}

/// Build the on-chain Founders' Reward report from ascending daily block ranges,
/// address balance snapshots, and optional current total supply in zatoshis.
pub fn build_founders_report(
    daily: &[DailyStats],
    addrs: &[FoundersAddressRow],
    tip_supply_zat: Option<i64>,
) -> FoundersReport {
    let inputs: Vec<FoundersDayInput> = daily
        .iter()
        .filter(|d| d.block_start <= LAST_FR_HEIGHT)
        .map(|d| FoundersDayInput {
            date: d.date.clone(),
            block_start: d.block_start,
            block_end: d.block_end,
        })
        .collect();
    let days = attribute_founders_days(&inputs);

    let schedule_zat = FOUNDERS_TOTAL_ISSUED_ZAT;
    let schedule_zec = zat_to_zec(schedule_zat);
    let covered_zat: i64 = days.iter().map(|d| d.zec_zat).sum();
    let covered_zec = zat_to_zec(covered_zat);

    let supply_zec = tip_supply_zat.filter(|&s| s > 0).map(zat_to_zec);
    let pct_of_supply = supply_zec.map(|s| schedule_zec / s * 100.0);

    let balance_zat: i64 = addrs.iter().map(|a| a.balance_zat).sum();
    let received_zat: i64 = addrs.iter().map(|a| a.received_zat).sum();
    let mut still_holding: Vec<FoundersAddressRow> = addrs
        .iter()
        .filter(|a| a.balance_zat > 0)
        .cloned()
        .collect();
    still_holding.sort_by(|a, b| {
        b.balance_zat
            .cmp(&a.balance_zat)
            .then_with(|| a.address.cmp(&b.address))
    });

    FoundersReport {
        era: FoundersEra {
            first_height: 1,
            last_height: LAST_FR_HEIGHT,
            halving_height: FIRST_HALVING_HEIGHT,
            blossom_height: BLOSSOM_HEIGHT,
            slow_start_interval: SLOW_START_INTERVAL,
        },
        schedule_zat,
        schedule_zec,
        covered_zat,
        covered_zec,
        supply_zec,
        pct_of_supply,
        unmoved: FoundersUnmoved {
            addresses_total: FOUNDERS_ADDRESSES.len(),
            addresses_covered: addrs.len(),
            balance_zat,
            balance_zec: zat_to_zec(balance_zat),
            received_zat,
            received_zec: zat_to_zec(received_zat),
            still_holding,
        },
        days,
    }
}

// ---------------------------------------------------------------------------
// 6. Orchard Turnstile Soundness Report
// ---------------------------------------------------------------------------

/// Summary of Orchard turnstile conservation: cumulative inflows vs outflows,
/// reconciliation against node-reported end balance, and negative-balance
/// breach checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrchardTurnstileReport {
    pub total_shield_zat: i64,
    pub total_deshield_zat: i64,
    pub net_flow_zat: i64,
    pub latest_balance_zat: i64,
    pub reconcile_gap_zat: i64,
    pub min_balance_zat: i64,
    pub min_reconstructed_zat: i64,
    pub covers_activation: bool,
    pub ever_negative: bool,
    pub days: usize,
    pub days_deshield_gt_shield: usize,
}

/// Audit the Orchard turnstile across ascending daily statistics.
///
/// Only days with Orchard activity or a non-zero Orchard balance are counted,
/// so pre-NU5 history does not inflate `days` or dilute minimums.
///
/// When `daily` begins at or before `NU5_HEIGHT` (`covers_activation == true`),
/// both the node-reported pool balance and the reconstructed cumulative net
/// flow are checked for negativity. On partial post-NU5 windows
/// (`covers_activation == false`), only `min_balance_zat < 0` marks a breach
/// because a legitimate post-Ironwood drain has negative cumulative net flow
/// over the partial window.
pub fn build_orchard_turnstile_report(daily: &[DailyStats]) -> OrchardTurnstileReport {
    let covers_activation = daily.first().is_some_and(|d| d.block_start <= NU5_HEIGHT);

    let mut total_shield_zat = 0i64;
    let mut total_deshield_zat = 0i64;
    let mut latest_balance_zat = 0i64;
    let mut min_balance_zat = i64::MAX;
    let mut min_reconstructed_zat = i64::MAX;
    let mut days = 0usize;
    let mut days_deshield_gt_shield = 0usize;

    for d in daily {
        let shield = d.orchard_inflow_zat;
        let deshield = d.orchard_outflow_zat;
        let bal = d.end_pools.orchard_zat;
        if shield == 0 && deshield == 0 && bal == 0 {
            continue;
        }
        total_shield_zat += shield;
        total_deshield_zat += deshield;
        let recon = total_shield_zat - total_deshield_zat;

        if recon < min_reconstructed_zat {
            min_reconstructed_zat = recon;
        }
        if bal < min_balance_zat {
            min_balance_zat = bal;
        }
        latest_balance_zat = bal;
        if deshield > shield {
            days_deshield_gt_shield += 1;
        }
        days += 1;
    }

    if days == 0 {
        return OrchardTurnstileReport {
            covers_activation,
            ..OrchardTurnstileReport::default()
        };
    }

    let net_flow_zat = total_shield_zat - total_deshield_zat;
    let reconcile_gap_zat = (net_flow_zat - latest_balance_zat).abs();
    let ever_negative = if covers_activation {
        min_balance_zat < 0 || min_reconstructed_zat < 0
    } else {
        min_balance_zat < 0
    };

    OrchardTurnstileReport {
        total_shield_zat,
        total_deshield_zat,
        net_flow_zat,
        latest_balance_zat,
        reconcile_gap_zat,
        min_balance_zat,
        min_reconstructed_zat,
        covers_activation,
        ever_negative,
        days,
        days_deshield_gt_shield,
    }
}

// ---------------------------------------------------------------------------
// 7. Pool Residency Time / Coin Age
// ---------------------------------------------------------------------------

/// Compute daily average coin age (residency time) for every tracked user pool,
/// matching `update_all_coin_ages` in `zecstats`.
///
/// - **Flow-based** (`Sprout`, `Sapling`, `Orchard`): starts at `(0, 0.0)`,
///   ages prior coins by 1 day, adds daily inflow at age 0, and removes daily
///   outflow at the post-inflow average age.
/// - **Balance-based** (`Transparent`, `Ironwood`): tracks node-reported EOD
///   balance directly; positive net changes leave aged coin-days unchanged,
///   negative net changes destroy coin-days proportionally to the prior pool's
///   average age.
/// - `Transparent` is skipped on days with `end_pools.transparent_zat <= 0`.
/// - `Ironwood` is skipped while `end_pools.ironwood_zat == 0` and no prior
///   positive balance history exists (pre-activation).
pub fn compute_pool_coin_ages(daily: &[DailyStats]) -> Vec<DailyPoolCoinAge> {
    let mut sprout_state = (0i64, 0.0f64);
    let mut sapling_state = (0i64, 0.0f64);
    let mut orchard_state = (0i64, 0.0f64);
    let mut transparent_state: Option<(i64, f64)> = None;
    let mut ironwood_state: Option<(i64, f64)> = None;

    let mut out = Vec::with_capacity(daily.len() * 5);

    for d in daily {
        // Shielded pools: flow-based tracking.
        let flow_updates = [
            (
                Pool::Sprout,
                d.sprout_inflow_zat,
                d.sprout_outflow_zat,
                &mut sprout_state,
            ),
            (
                Pool::Sapling,
                d.sapling_inflow_zat,
                d.sapling_outflow_zat,
                &mut sapling_state,
            ),
            (
                Pool::Orchard,
                d.orchard_inflow_zat,
                d.orchard_outflow_zat,
                &mut orchard_state,
            ),
        ];

        for (pool, inflow_zat, outflow_zat, state) in flow_updates {
            let (prev_pool, prev_coin_days) = *state;
            let aged_coin_days = prev_coin_days + prev_pool as f64;
            let pool_before_outflow = prev_pool + inflow_zat;
            let avg_age = if pool_before_outflow > 0 {
                aged_coin_days / pool_before_outflow as f64
            } else {
                0.0
            };
            let coin_days = (aged_coin_days - outflow_zat as f64 * avg_age).max(0.0);
            let pool_size = (pool_before_outflow - outflow_zat).max(0);
            let final_avg_age = if pool_size > 0 {
                coin_days / pool_size as f64
            } else {
                0.0
            };
            *state = (pool_size, coin_days);
            out.push(DailyPoolCoinAge {
                date: d.date.clone(),
                pool,
                pool_size_zat: pool_size,
                coin_days,
                avg_age_days: final_avg_age,
            });
        }

        // Transparent pool: balance-based tracking when balance > 0.
        let t_bal = d.end_pools.transparent_zat;
        if t_bal > 0 {
            let (pool_size, coin_days, final_avg_age) =
                step_balance_coin_age(transparent_state, t_bal);
            transparent_state = Some((pool_size, coin_days));
            out.push(DailyPoolCoinAge {
                date: d.date.clone(),
                pool: Pool::Transparent,
                pool_size_zat: pool_size,
                coin_days,
                avg_age_days: final_avg_age,
            });
        }

        // Ironwood pool: balance-based tracking, skipped pre-activation.
        let iw_bal = d.end_pools.ironwood_zat;
        let has_history = ironwood_state.is_some_and(|(p, _)| p > 0);
        if iw_bal > 0 || has_history {
            let (pool_size, coin_days, final_avg_age) =
                step_balance_coin_age(ironwood_state, iw_bal);
            ironwood_state = Some((pool_size, coin_days));
            out.push(DailyPoolCoinAge {
                date: d.date.clone(),
                pool: Pool::Ironwood,
                pool_size_zat: pool_size,
                coin_days,
                avg_age_days: final_avg_age,
            });
        }
    }

    out
}

fn step_balance_coin_age(prev: Option<(i64, f64)>, current_bal: i64) -> (i64, f64, f64) {
    let (prev_pool, prev_coin_days) = prev.unwrap_or((current_bal, 0.0));
    let aged_coin_days = prev_coin_days + prev_pool as f64;
    let net_change = current_bal - prev_pool;

    let coin_days = if net_change >= 0 {
        aged_coin_days
    } else {
        let avg_age = if prev_pool > 0 {
            aged_coin_days / prev_pool as f64
        } else {
            0.0
        };
        let removed = (-net_change) as f64 * avg_age;
        (aged_coin_days - removed).max(0.0)
    };
    let pool_size = current_bal;
    let final_avg_age = if pool_size > 0 {
        coin_days / pool_size as f64
    } else {
        0.0
    };
    (pool_size, coin_days, final_avg_age)
}

// ---------------------------------------------------------------------------
// 8. CSV Export (`build_tx_by_pool_csv`)
// ---------------------------------------------------------------------------

/// Render the daily transaction-by-pool partition CSV matching
/// `/api/tx-by-pool.csv`.
///
/// Header: `date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx\n`
pub fn build_tx_by_pool_csv(daily: &[DailyStats]) -> String {
    let mut out = String::with_capacity(64 + daily.len() * 48);
    out.push_str("date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx\n");
    for d in daily {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{}",
            d.date,
            d.tx_transparent_only,
            d.tx_shielding,
            d.tx_deshielding,
            d.tx_fully_shielded,
            d.tx_mixed,
            d.tx_count
        );
    }
    out
}

// ---------------------------------------------------------------------------
// 9. MetricSpec Summary Table (`build_metric_summary`)
// ---------------------------------------------------------------------------

/// Windowing convention used for a summary metric.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MetricWindowKind {
    /// End-of-day snapshot on the latest complete day.
    LevelEod,
    /// Trailing 7-day simple average ending on the latest complete day.
    Trailing7dAvg,
}

/// One headline metric snapshot in the summary table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricSnapshot {
    pub name: String,
    pub category: String,
    pub unit: String,
    pub window: MetricWindowKind,
    pub value: f64,
    pub as_of: String,
}

/// Build the pure on-chain metric summary table matching `zecstats`
/// `src/web/metrics.rs`.
///
/// Drops the in-progress edge day (`&daily[..daily.len() - 1]`) whenever
/// `daily.len() > 1` so additive rate metrics are never biased downward by a
/// partial UTC day (INVARIANTS §10.1).
///
/// Always emits the 23 core on-chain metrics when `daily` is non-empty, plus
/// `"Total Fees Paid / Day (ZEC)"` when `fees` is non-empty and
/// `"New Transparent Addresses / Day"` when `addresses` is non-empty.
pub fn build_metric_summary(
    daily: &[DailyStats],
    fees: &[DailyFeeStats],
    addresses: &[DailyNewAddresses],
) -> Vec<MetricSnapshot> {
    if daily.is_empty() {
        return Vec::new();
    }

    let days = if daily.len() > 1 {
        &daily[..daily.len() - 1]
    } else {
        daily
    };
    let last_idx = days.len() - 1;
    let last = &days[last_idx];
    let as_of = last.date.clone();

    let win_start = last_idx.saturating_sub(6);
    let window = &days[win_start..=last_idx];
    let avg7 = |f: fn(&DailyStats) -> f64| -> f64 {
        window.iter().map(f).sum::<f64>() / window.len() as f64
    };

    let mut out = Vec::with_capacity(25);
    let mut push = |name: &str,
                    category: &str,
                    unit: &str,
                    window_kind: MetricWindowKind,
                    value: f64| {
        out.push(MetricSnapshot {
            name: name.to_string(),
            category: category.to_string(),
            unit: unit.to_string(),
            window: window_kind,
            value,
            as_of: as_of.clone(),
        });
    };

    // --- Supply (EOD levels) ---
    let supply_zec = zat_to_zec(last.end_pools.total_supply_zat);
    let nsm_zec = last
        .end_nsm_zat
        .or_else(|| {
            if last.end_pools.total_supply_zat > 0 {
                nsm_balance_zat(last.block_end, last.end_pools.total_supply_zat)
            } else {
                None
            }
        })
        .map(zat_to_zec)
        .unwrap_or(0.0);

    push(
        "Total Supply",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        supply_zec,
    );
    push(
        "Transparent Pool",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.transparent_zat),
    );
    push(
        "Sprout Pool",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.sprout_zat),
    );
    push(
        "Sapling Pool",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.sapling_zat),
    );
    push(
        "Orchard Pool",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.orchard_zat),
    );
    push(
        "Ironwood Pool",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.ironwood_zat),
    );
    push(
        "Lockbox (Dev Fund)",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.lockbox_zat),
    );
    push(
        "FDLDF Lockbox",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.fdldf_zat),
    );
    push(
        "NSM Balance",
        "Supply",
        "ZEC",
        MetricWindowKind::LevelEod,
        nsm_zec,
    );

    // --- Shielded ---
    push(
        "Shielded Supply",
        "Shielded",
        "ZEC",
        MetricWindowKind::LevelEod,
        zat_to_zec(last.end_pools.shielded_zat()),
    );
    push(
        "Shielded % of Supply",
        "Shielded",
        "%",
        MetricWindowKind::LevelEod,
        last.end_pools.shielded_pct(),
    );
    push(
        "Shielded Tx / Day",
        "Shielded",
        "count",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| d.shielded_tx_count as f64),
    );
    push(
        "Shielded Actions / Day",
        "Shielded",
        "count",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| d.total_shielded_actions as f64),
    );
    push(
        "Sapling Outputs / Day",
        "Shielded",
        "count",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| d.sapling_outputs as f64),
    );

    // --- Activity (excluding coinbase txs, one per block) ---
    push(
        "Transactions / Day",
        "Activity",
        "count",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| (d.tx_count - d.block_count).max(0) as f64),
    );
    push(
        "Transparent Volume / Day",
        "Activity",
        "ZEC",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| zat_to_zec(d.transparent_volume_zat)),
    );
    push(
        "Shielded Tx Share",
        "Activity",
        "%",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| {
            let user = (d.tx_count - d.block_count).max(0) as f64;
            if user > 0.0 {
                d.shielded_tx_count as f64 / user * 100.0
            } else {
                0.0
            }
        }),
    );

    if !addresses.is_empty() {
        let addr_map: HashMap<&str, f64> = addresses
            .iter()
            .map(|a| (a.date.as_str(), a.new_total as f64))
            .collect();
        if window.iter().all(|d| addr_map.contains_key(d.date.as_str())) {
            let avg_new_addrs = window
                .iter()
                .map(|d| addr_map[d.date.as_str()])
                .sum::<f64>()
                / window.len() as f64;
            push(
                "New Transparent Addresses / Day",
                "Activity",
                "count",
                MetricWindowKind::Trailing7dAvg,
                avg_new_addrs,
            );
        }
    }

    // --- Mining ---
    let emission_per_day = avg7(|d| zat_to_zec(d.coinbase_zat));
    let annualised_inflation_pct = if supply_zec > 0.0 && emission_per_day > 0.0 {
        (emission_per_day * 365.0 / supply_zec) * 100.0
    } else {
        0.0
    };

    push(
        "Emission / Day",
        "Mining",
        "ZEC",
        MetricWindowKind::Trailing7dAvg,
        emission_per_day,
    );
    push(
        "Annualised Inflation %",
        "Mining",
        "%",
        MetricWindowKind::Trailing7dAvg,
        annualised_inflation_pct,
    );
    push(
        "Blocks / Day",
        "Mining",
        "count",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| d.block_count as f64),
    );
    push(
        "Avg Block Size (KB)",
        "Mining",
        "KB",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| {
            if d.block_count > 0 {
                (d.total_block_bytes as f64 / d.block_count as f64) / 1024.0
            } else {
                0.0
            }
        }),
    );
    push(
        "Avg Difficulty",
        "Mining",
        "difficulty",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| d.avg_difficulty),
    );
    push(
        "Network Hashrate (Sol/s)",
        "Mining",
        "Sol/s",
        MetricWindowKind::Trailing7dAvg,
        avg7(|d| hashrate_on_date(d.avg_difficulty, &d.date)),
    );

    if !fees.is_empty() {
        let fee_map: HashMap<&str, f64> = fees
            .iter()
            .map(|f| {
                let fee_zec = if f.total_fee_zat > 0 {
                    zat_to_zec(f.total_fee_zat)
                } else if f.tx_count > 0 && f.mean_fee_zat > 0.0 {
                    (f.mean_fee_zat * f.tx_count as f64) / ZATOSHIS_PER_ZEC as f64
                } else {
                    0.0
                };
                (f.date.as_str(), fee_zec)
            })
            .collect();
        if window.iter().all(|d| fee_map.contains_key(d.date.as_str())) {
            let avg_fees_zec = window
                .iter()
                .map(|d| fee_map[d.date.as_str()])
                .sum::<f64>()
                / window.len() as f64;
            push(
                "Total Fees Paid / Day (ZEC)",
                "Mining",
                "ZEC",
                MetricWindowKind::Trailing7dAvg,
                avg_fees_zec,
            );
        }
    }

    out
}

// ---------------------------------------------------------------------------
// 10. Canonical Metric Catalog Registry
// ---------------------------------------------------------------------------

/// Canonical documentation entry for a metric computed by `zecstats_core`.
///
/// Used both for programmatic discovery (CLI / HTTP / JSON-RPC catalog
/// endpoints) and by integration tests enforcing 100% README coverage.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetricDoc {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub requires_price: bool,
    pub summary: &'static str,
}

/// Complete registry of every pure on-chain (`requires_price: false`) and
/// explicitly-disclosed ZEC/USD hybrid (`requires_price: true`) metric
/// supported by `zecstats_core`.
pub const METRIC_CATALOG: &[MetricDoc] = &[
    // --- Supply & Consensus Pools (Pure Node) ---
    MetricDoc {
        id: "total_supply",
        name: "Total Supply",
        category: "Supply",
        requires_price: false,
        summary: "Consensus-monitored total ZEC supply in zatoshis from node chainSupply.",
    },
    MetricDoc {
        id: "pool_balances",
        name: "Value Pool Balances",
        category: "Supply",
        requires_price: false,
        summary: "End-of-block and end-of-day balances across Transparent, Sprout, Sapling, Orchard, Ironwood, Lockbox, and FDLDF pools.",
    },
    MetricDoc {
        id: "shielded_supply",
        name: "Shielded Supply",
        category: "Supply",
        requires_price: false,
        summary: "Total ZEC held across Sprout, Sapling, Orchard, and Ironwood shielded value pools.",
    },
    MetricDoc {
        id: "shielding_rate",
        name: "Shielding Rate (%)",
        category: "Supply",
        requires_price: false,
        summary: "Percentage of total ZEC supply currently held in shielded pools.",
    },
    MetricDoc {
        id: "nsm_balance",
        name: "Network Sustainability Mechanism (NSM) Balance",
        category: "Supply",
        requires_price: false,
        summary: "ZIP 237 NSM pool balance, cumulative fees burned since NU7, and 24-hour fee removal rate.",
    },
    MetricDoc {
        id: "dev_fund_lockbox",
        name: "Deferred Dev Fund Lockbox",
        category: "Supply",
        requires_price: false,
        summary: "Cumulative lockbox inflows, disbursements, current balance, and percent paid out.",
    },
    MetricDoc {
        id: "halving_schedule",
        name: "Block Subsidy & Halving Schedule",
        category: "Supply",
        requires_price: false,
        summary: "Exact consensus subsidy, next halving height, and remaining time across Blossom, Canopy, NU6, NU7, and NU8.",
    },
    // --- Transactions & Flows (Pure Node) ---
    MetricDoc {
        id: "tx_counts_by_type",
        name: "Transactions by Privacy Type",
        category: "Transactions",
        requires_price: false,
        summary: "Exact 5-way daily partition: transparent-only, shielding, deshielding, fully-shielded, and mixed.",
    },
    MetricDoc {
        id: "shielded_tx_share",
        name: "Shielded Share of Transactions",
        category: "Transactions",
        requires_price: false,
        summary: "Share of non-coinbase transactions involving at least one shielded pool.",
    },
    MetricDoc {
        id: "shielded_actions",
        name: "Shielded Actions & Descriptions",
        category: "Transactions",
        requires_price: false,
        summary: "Daily Sprout JoinSplits, Sapling spends/outputs, Orchard actions (total & fully-shielded), and Ironwood actions.",
    },
    MetricDoc {
        id: "pool_flows",
        name: "Pool Inflows & Outflows",
        category: "Transactions",
        requires_price: false,
        summary: "Daily gross inflows and outflows in zatoshis for Sprout, Sapling, Orchard, and Ironwood.",
    },
    MetricDoc {
        id: "pool_transfers",
        name: "Directed Cross-Pool Transfers",
        category: "Transactions",
        requires_price: false,
        summary: "Exact proportional decomposition of per-transaction value transfers between all pool pairs.",
    },
    MetricDoc {
        id: "shielding_histogram",
        name: "Shielding Size Histogram",
        category: "Transactions",
        requires_price: false,
        summary: "Cumulative shield and deshield transaction counts across 14 canonical ZEC amount buckets.",
    },
    MetricDoc {
        id: "transparent_volume",
        name: "Transparent Output Volume",
        category: "Transactions",
        requires_price: false,
        summary: "Daily total value paid to legacy and post-quantum transparent outputs.",
    },
    MetricDoc {
        id: "tx_value_distribution",
        name: "Transparent Transaction Value Distribution",
        category: "Transactions",
        requires_price: false,
        summary: "Daily nearest-rank percentiles (p10..p99.9), mode, and 20-per-decade log10 histograms across transparent, deshield, and all cuts.",
    },
    // --- Ironwood Migration (Pure Node) ---
    MetricDoc {
        id: "ironwood_migration_sources",
        name: "Ironwood Migration Source Attribution",
        category: "Ironwood",
        requires_price: false,
        summary: "Per-source-pool attribution of Ironwood inflows separating Orchard/shielded migrations from transparent shields.",
    },
    MetricDoc {
        id: "ironwood_orchard_migration_pct",
        name: "Orchard-to-Ironwood Migration Progress (%)",
        category: "Ironwood",
        requires_price: false,
        summary: "Share of Orchard's activation-height balance migrated into Ironwood.",
    },
    MetricDoc {
        id: "ironwood_tx_sizes",
        name: "Ironwood Migration Transaction Sizes",
        category: "Ironwood",
        requires_price: false,
        summary: "Nearest-rank percentiles and empirical CDF of per-transaction Ironwood inflow sizes.",
    },
    // --- Mining & Network (Pure Node) ---
    MetricDoc {
        id: "emission_and_inflation",
        name: "Daily Emission & Annualised Inflation",
        category: "Mining",
        requires_price: false,
        summary: "Trailing 7-day average daily ZEC emission and annualised supply inflation rate.",
    },
    MetricDoc {
        id: "difficulty_and_hashrate",
        name: "Difficulty & Network Hashrate",
        category: "Mining",
        requires_price: false,
        summary: "Daily average mining difficulty and estimated Equihash Sol/s hashrate adjusted for Blossom and NU7 spacing.",
    },
    MetricDoc {
        id: "block_size_and_count",
        name: "Blocks per Day & Average Block Size",
        category: "Mining",
        requires_price: false,
        summary: "Daily mined block counts and average serialized block size in kilobytes.",
    },
    MetricDoc {
        id: "block_pace_24h",
        name: "24-Hour Post-NU7 Block Pace",
        category: "Mining",
        requires_price: false,
        summary: "Trailing 24-hour post-NU7 block count and median inter-block arrival gap in seconds.",
    },
    MetricDoc {
        id: "tx_fees",
        name: "Transaction Fees (Exact Per-Tx)",
        category: "Mining",
        requires_price: false,
        summary: "Daily fee totals, mean, and exact nearest-rank percentiles (min, p10..p99, max) across legacy and V7 transactions.",
    },
    MetricDoc {
        id: "p2p_peer_discovery",
        name: "P2P Network Peer Discovery",
        category: "Network",
        requires_price: false,
        summary: "Pure Zcash mainnet P2P handshake probing, DNS seed resolution, and BIP 155 addrv2 peer crawling.",
    },
    // --- UTXOs, Addresses & Activity (Pure Node) ---
    MetricDoc {
        id: "new_transparent_addresses",
        name: "New Transparent Addresses per Day",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Forward-only first-seen daily transparent addresses split by P2PKH, P2SH, and coinbase.",
    },
    MetricDoc {
        id: "utxo_set_and_age_cohorts",
        name: "Transparent UTXO Set & Age Cohorts",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Live transparent UTXO count/value reconciled against node supply and 5 age bands (<30d to 3y+).",
    },
    MetricDoc {
        id: "utxo_cohort_survival",
        name: "UTXO Weekly Cohort Survival Triangle",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Weekly snapshots tracking surviving UTXO count and ZEC value per creation-week cohort.",
    },
    MetricDoc {
        id: "utxo_spend_cohorts",
        name: "Transparent Spend-Cohort Matrix",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Daily `(spend_date, creation_date)` spent value, count, and shielding-spend subset.",
    },
    MetricDoc {
        id: "utxo_depth_from_coinbase",
        name: "UTXO Depth from Coinbase",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Live transparent UTXO distribution by hop distance from coinbase (coinbase, 1 hop, 2-3 hops, 4+ hops).",
    },
    MetricDoc {
        id: "pool_coin_age",
        name: "Pool Residency Time (Coin Age)",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Daily average coin age in days across Transparent, Sprout, Sapling, Orchard, and Ironwood pools.",
    },
    MetricDoc {
        id: "transparent_activity_taxonomy",
        name: "Transparent Activity 4-Leaf Taxonomy",
        category: "Activity",
        requires_price: false,
        summary: "MECE daily classification into exchanges (sweep-shaped), shielded savings, and transient transparent activity with Ironwood-adjusted 7d direction.",
    },
    MetricDoc {
        id: "shield_hop_sizes",
        name: "Shield-Bound Hop Sizes",
        category: "Activity",
        requires_price: false,
        summary: "Six daily shield-hop cuts (all/single/sweep plus modal-excluded _norepeat twins) with percentiles and median dwell.",
    },
    MetricDoc {
        id: "largest_transparent_wallets",
        name: "Largest Transparent Wallets",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Per-address balances and UTXO counts resolved from the top 2,000 live transparent UTXOs.",
    },
    MetricDoc {
        id: "founders_reward_onchain",
        name: "Founders' Reward Schedule & Unmoved Balances",
        category: "Supply",
        requires_price: false,
        summary: "Exact block-level Founders' Reward issuance attribution (2.1M ZEC) and live balances across all 48 consensus addresses.",
    },
    MetricDoc {
        id: "address_balance_history",
        name: "Arbitrary Address Balance History",
        category: "UTXO & Addresses",
        requires_price: false,
        summary: "Replayed daily transparent balance history for user-selected addresses verified against getaddressbalance.",
    },
    // --- Privacy, Forensics & Anomalies (Pure Node / Optional Price) ---
    MetricDoc {
        id: "orchard_turnstile_forensics",
        name: "Orchard Turnstile Forensics & Inflation Suspicion Index",
        category: "Privacy & Forensics",
        requires_price: false,
        summary: "Turnstile balance conservation audit, lagged shield/deshield correlation profile, Benford MAD, post-disclosure extraction, and composite ISI.",
    },
    MetricDoc {
        id: "amount_usage_and_suggest",
        name: "4-Sig-Fig Amount Usage & Blend-In Suggestions",
        category: "Privacy & Forensics",
        requires_price: false,
        summary: "Recent 365-day rounded shield/deshield amount frequencies and nearest blend-in amount suggestions.",
    },
    MetricDoc {
        id: "privacy_round_suggestions",
        name: "Round-Amount Anonymity Set Leaders",
        category: "Privacy & Forensics",
        requires_price: false,
        summary: "Ranked anonymity-set counts across the 21 canonical round ZEC amounts grouped by order of magnitude.",
    },
    MetricDoc {
        id: "wall_of_shame",
        name: "Wall of Shame Round-Trip Detector",
        category: "Privacy & Forensics",
        requires_price: false,
        summary: "Distinctive shield-to-deshield round-trip matching within 7 days in pure-ZEC mode (or ZEC+USD mode when prices are loaded).",
    },
    MetricDoc {
        id: "onchain_news_anomalies",
        name: "On-Chain News & Anomaly Detection",
        category: "Privacy & Forensics",
        requires_price: false,
        summary: "Trailing 30-day z-score anomalies, 7-day movers, cross-pool migrations, ATHs, and 5% shielding milestones (with optional ZEC/USD price alerts).",
    },
    // --- Hybrid On-Chain + ZEC/USD Price Metrics (Explicitly Disclosed) ---
    MetricDoc {
        id: "zec_usd_prices",
        name: "ZEC/USD Spot & Daily Price History",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "User-configured ZEC/USD daily close history and spot quote from CoinMetrics, Kraken, Coinbase, CoinGecko, Zecstats, Custom URL, or local CSV.",
    },
    MetricDoc {
        id: "market_cap_and_fdv",
        name: "Market Cap & Fully Diluted Valuation (USD)",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Circulating supply and 21M ZEC cap valued at ZEC/USD spot or daily close.",
    },
    MetricDoc {
        id: "pool_cost_basis",
        name: "Per-Pool Average Acquisition Price",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Running average USD cost basis for Transparent, Sprout, Sapling, Orchard, and Ironwood pools.",
    },
    MetricDoc {
        id: "realized_cap_and_price",
        name: "Realized Capitalization & Realized Price",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Chain-wide realized cap and realized price derived from the shared 5-pool cost-basis walk.",
    },
    MetricDoc {
        id: "mvrv_and_zscore",
        name: "MVRV Ratio & Expanding-Sigma MVRV Z-Score",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Market-value-to-realized-value ratio, expanding-window MVRV Z-Score, and ZEC-native 5th/95th percentile bands.",
    },
    MetricDoc {
        id: "nupl",
        name: "Net Unrealized Profit/Loss (NUPL)",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Daily `(market_cap - realized_cap) / market_cap` with ZEC-native 5th/95th percentile bands.",
    },
    MetricDoc {
        id: "puell_multiple",
        name: "Puell Multiple",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Daily Δsupply USD issuance divided by its trailing 365-day moving average with ZEC-native 5th/95th bands.",
    },
    MetricDoc {
        id: "thermocap",
        name: "Thermocap & Market-Cap-to-Thermocap",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Cumulative historical USD value of newly issued ZEC and its ratio to market cap.",
    },
    MetricDoc {
        id: "transparent_utxo_pnl",
        name: "Transparent UTXO Profitability (P&L)",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Percent of transparent ZEC/UTXOs in profit, unrealized USD P&L, transparent realized price, and cost-basis histogram.",
    },
    MetricDoc {
        id: "pool_pnl",
        name: "5-Pool Profitability Distribution",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Per-pool percent in profit, realized price, MVRV, and 50-buckets/decade log-price histograms across all five pools.",
    },
    MetricDoc {
        id: "founders_reward_usd",
        name: "Founders' Reward Historical USD Valuation",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Day-by-day historical USD valuation of the 2.1M ZEC Founders' Reward with honest unpriced tracking.",
    },
    MetricDoc {
        id: "adoption_beta_index",
        name: "Price-Adjusted Adoption Beta Indexes",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "48-month OLS log-change price-elasticity fits and price-adjusted adoption indexes against spot and realized prices.",
    },
    MetricDoc {
        id: "zec_dca_simulator",
        name: "ZEC/USD Dollar-Cost Averaging (DCA) Simulator",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Daily/weekly/monthly/quarterly DCA backtest with XIRR, Sharpe, Sortino, annualized volatility, and downside deviation.",
    },
    MetricDoc {
        id: "tx_value_usd_distribution",
        name: "USD-Rebinned Transaction Value Distribution",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Quarter-decade USD histogram, 20-per-decade sampled CDF, and pooled nearest-rank USD percentiles.",
    },
    MetricDoc {
        id: "daily_fees_usd",
        name: "Daily Transaction Fees (USD)",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Total daily on-chain transaction fees valued in USD.",
    },
    MetricDoc {
        id: "ironwood_usd_rate",
        name: "Daily Ironwood Migration Rate (USD)",
        category: "Valuation (ZEC/USD)",
        requires_price: true,
        summary: "Daily Ironwood migration inflow valued in USD.",
    },
];

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{
        BLOSSOM_DATE, NU7_DATE, block_subsidy_zat, cumulative_scheduled_issuance_zat,
    };

    const ZAT: i64 = ZATOSHIS_PER_ZEC;
    /// Observed mainnet supply at height `NU7_HEIGHT - 1` (`3_543_404`).
    const SUPPLY_BEFORE_NU7: i64 = 1_702_620_172_804_480;

    fn sample_block(height: i64) -> BlockStats {
        BlockStats {
            height,
            hash: format!("hash_{height}"),
            time: 1_700_000_000 + height * 25,
            size: 10_240,
            difficulty: 100.0,
            tx_count: 5,
            tx_transparent_only: 2,
            tx_shielding: 1,
            tx_deshielding: 1,
            tx_fully_shielded: 1,
            tx_mixed: 0,
            shielded_tx_count: 3,
            transparent_inputs: 4,
            transparent_outputs: 6,
            transparent_volume_zat: 10 * ZAT,
            coinbase_zat: 52_083_333,
            joinsplit_count: 0,
            sapling_spends: 1,
            sapling_outputs: 2,
            orchard_actions: 3,
            orchard_actions_shielded: 2,
            ironwood_actions: 4,
            total_shielded_actions: 10,
            sprout_inflow_zat: 0,
            sprout_outflow_zat: 0,
            sapling_inflow_zat: 2 * ZAT,
            sapling_outflow_zat: ZAT,
            orchard_inflow_zat: 5 * ZAT,
            orchard_outflow_zat: 3 * ZAT,
            ironwood_inflow_zat: 7 * ZAT,
            ironwood_outflow_zat: 0,
            round_deshield_count: 1,
            total_deshield_count: 2,
            end_pools: None,
            unknown_pools: Vec::new(),
        }
    }

    // --- 1. aggregate_blocks_into_daily ---

    #[test]
    fn aggregate_blocks_empty_returns_none() {
        assert!(aggregate_blocks_into_daily("2026-11-06", &[], 0, 0).is_none());
    }

    #[test]
    fn aggregate_blocks_sums_fields_and_picks_highest_pools_and_nsm() {
        let mut b1 = sample_block(NU7_HEIGHT + 10);
        b1.difficulty = 100.0;
        b1.end_pools = Some(PoolBalances {
            transparent_zat: 1_000 * ZAT,
            total_supply_zat: SUPPLY_BEFORE_NU7 + 11 * block_subsidy_zat(NU7_HEIGHT) - 10_000,
            ..Default::default()
        });

        let mut b2 = sample_block(NU7_HEIGHT);
        b2.difficulty = 200.0;
        b2.end_pools = Some(PoolBalances {
            transparent_zat: 900 * ZAT,
            total_supply_zat: SUPPLY_BEFORE_NU7 + block_subsidy_zat(NU7_HEIGHT),
            ..Default::default()
        });

        // Highest block has `end_pools: None`, so b1's pools must be selected.
        let mut b3 = sample_block(NU7_HEIGHT + 20);
        b3.difficulty = 300.0;
        b3.end_pools = None;

        // Pass unsorted to verify min/max height & highest-height pool selection.
        let daily =
            aggregate_blocks_into_daily("2026-11-06", &[b1.clone(), b3, b2], 50 * ZAT, 40 * ZAT)
                .unwrap();

        assert_eq!(daily.date, "2026-11-06");
        assert_eq!(daily.block_start, NU7_HEIGHT);
        assert_eq!(daily.block_end, NU7_HEIGHT + 20);
        assert_eq!(daily.block_count, 3);
        assert_eq!(daily.total_block_bytes, 3 * 10_240);
        assert!((daily.avg_difficulty - 200.0).abs() < 1e-12);
        assert_eq!(daily.tx_count, 15);
        assert_eq!(daily.tx_transparent_only, 6);
        assert_eq!(daily.tx_shielding, 3);
        assert_eq!(daily.tx_deshielding, 3);
        assert_eq!(daily.tx_fully_shielded, 3);
        assert_eq!(daily.shielded_tx_count, 9);
        assert_eq!(daily.transparent_volume_zat, 30 * ZAT);
        assert_eq!(daily.ironwood_actions, 12);
        assert_eq!(daily.total_shielded_actions, 30);
        // Uses ironwood_inflow_total_zat directly (exact match with ironwood_source_flows).
        assert_eq!(daily.ironwood_inflow_zat, 50 * ZAT);
        assert_eq!(daily.ironwood_inflow_shielded_zat, 40 * ZAT);
        assert_eq!(daily.end_pools, b1.end_pools.unwrap());

        let expected_nsm = nsm_balance_zat(daily.block_end, daily.end_pools.total_supply_zat);
        assert_eq!(daily.end_nsm_zat, expected_nsm);
        assert!(daily.end_nsm_zat.is_some());

        // When external ironwood_inflow_total_zat is 0, daily ironwood_inflow_zat is 0 (exact attribution).
        let daily2 =
            aggregate_blocks_into_daily("2026-11-06", &[sample_block(100), sample_block(101)], 0, 0)
                .unwrap();
        assert_eq!(daily2.ironwood_inflow_zat, 0);
        assert_eq!(daily2.end_nsm_zat, None);
    }

    #[test]
    fn aggregate_blocks_carries_forward_nonzero_pool_columns_independently() {
        let mut earlier = sample_block(100);
        earlier.end_pools = Some(PoolBalances {
            transparent_zat: 1_000 * ZAT,
            sprout_zat: 50 * ZAT,
            sapling_zat: 200 * ZAT,
            orchard_zat: 300 * ZAT,
            ironwood_zat: 400 * ZAT,
            lockbox_zat: 10 * ZAT,
            fdldf_zat: 5 * ZAT,
            total_supply_zat: 1_965 * ZAT,
        });

        // Higher block omits orchard and fdldf (0), updates transparent & total_supply.
        let mut later = sample_block(101);
        later.end_pools = Some(PoolBalances {
            transparent_zat: 1_050 * ZAT,
            sprout_zat: 0,
            sapling_zat: 0,
            orchard_zat: 0,
            ironwood_zat: 410 * ZAT,
            lockbox_zat: 0,
            fdldf_zat: 0,
            total_supply_zat: 2_025 * ZAT,
        });

        // Pass out of height order to verify sorting before carry-forward.
        let daily = aggregate_blocks_into_daily("2026-12-20", &[later, earlier], 0, 0).unwrap();
        assert_eq!(daily.end_pools.transparent_zat, 1_050 * ZAT);
        assert_eq!(daily.end_pools.sprout_zat, 50 * ZAT);
        assert_eq!(daily.end_pools.sapling_zat, 200 * ZAT);
        assert_eq!(daily.end_pools.orchard_zat, 300 * ZAT);
        assert_eq!(daily.end_pools.ironwood_zat, 410 * ZAT);
        assert_eq!(daily.end_pools.lockbox_zat, 10 * ZAT);
        assert_eq!(daily.end_pools.fdldf_zat, 5 * ZAT);
        assert_eq!(daily.end_pools.total_supply_zat, 2_025 * ZAT);
    }

    // --- 2. build_nsm_report ---

    #[test]
    fn nsm_report_matches_seed_daily_burns_and_live_24h_burn() {
        let sub = block_subsidy_zat(NU7_HEIGHT);
        let h1 = NU7_HEIGHT + 999;
        let h2 = NU7_HEIGHT + 1_999;
        let s1 = SUPPLY_BEFORE_NU7 + 1_000 * sub - 50_000;
        let s2 = SUPPLY_BEFORE_NU7 + 2_000 * sub - 80_000;

        let daily = vec![
            // Pre-NU7 day must be filtered out even if end_nsm_zat is somehow Some.
            DailyStats {
                date: "2026-11-05".into(),
                block_end: NU7_HEIGHT - 10,
                end_nsm_zat: Some(INITIAL_NSM_BALANCE_ZAT),
                ..Default::default()
            },
            // Day with None end_nsm_zat must be skipped.
            DailyStats {
                date: "2026-11-05b".into(),
                block_end: NU7_HEIGHT - 1,
                end_nsm_zat: None,
                ..Default::default()
            },
            DailyStats {
                date: "2026-11-06".into(),
                block_end: h1,
                end_pools: PoolBalances {
                    total_supply_zat: s1,
                    ..Default::default()
                },
                end_nsm_zat: nsm_balance_zat(h1, s1),
                ..Default::default()
            },
            DailyStats {
                date: "2026-11-07".into(),
                block_end: h2,
                end_pools: PoolBalances {
                    total_supply_zat: s2,
                    ..Default::default()
                },
                end_nsm_zat: nsm_balance_zat(h2, s2),
                ..Default::default()
            },
        ];

        let mut prev_b = sample_block(NU7_HEIGHT + 3_455);
        prev_b.time = 1_794_086_400;
        prev_b.end_pools = Some(PoolBalances {
            total_supply_zat: SUPPLY_BEFORE_NU7 + 3_456 * sub - 7_000,
            ..Default::default()
        });

        let mut tip_b = sample_block(NU7_HEIGHT + 6_911);
        tip_b.time = 1_794_172_800;
        tip_b.end_pools = Some(PoolBalances {
            total_supply_zat: SUPPLY_BEFORE_NU7 + 6_912 * sub - 10_000,
            ..Default::default()
        });

        let report = build_nsm_report(&daily, Some(&tip_b), Some(&prev_b));
        assert_eq!(report.seed_zat, INITIAL_NSM_BALANCE_ZAT);
        assert_eq!(report.reissuance_height, NSM_REISSUANCE_HEIGHT);
        assert_eq!(report.days.len(), 2);

        assert_eq!(report.days[0].date, "2026-11-06");
        assert_eq!(report.days[0].burned_zat, 50_000);
        assert_eq!(report.days[0].cumulative_burned_zat, 50_000);
        assert_eq!(report.days[0].balance_zat, INITIAL_NSM_BALANCE_ZAT + 50_000);

        assert_eq!(report.days[1].date, "2026-11-07");
        assert_eq!(report.days[1].burned_zat, 30_000);
        assert_eq!(report.days[1].cumulative_burned_zat, 80_000);
        assert_eq!(report.days[1].balance_zat, INITIAL_NSM_BALANCE_ZAT + 80_000);

        let now = report.now.expect("post-NU7 tip");
        assert_eq!(now.height, tip_b.height);
        assert_eq!(now.time, tip_b.time);
        assert_eq!(now.balance_zat, INITIAL_NSM_BALANCE_ZAT + 10_000);
        assert!((now.burned_since_nu7_zec - zat_to_zec(10_000)).abs() < 1e-12);
        assert!((now.burned_24h_zec.unwrap() - zat_to_zec(3_000)).abs() < 1e-12);
    }

    #[test]
    fn nsm_report_pre_nu7_tip_has_no_now_and_pre_nu7_24h_block_yields_none() {
        let mut pre_b = sample_block(NU7_HEIGHT - 100);
        pre_b.end_pools = Some(PoolBalances {
            total_supply_zat: SUPPLY_BEFORE_NU7,
            ..Default::default()
        });
        let report_pre = build_nsm_report(&[], Some(&pre_b), None);
        assert!(report_pre.now.is_none());

        let mut tip_b = sample_block(NU7_HEIGHT);
        tip_b.end_pools = Some(PoolBalances {
            total_supply_zat: cumulative_scheduled_issuance_zat(NU7_HEIGHT)
                - INITIAL_NSM_BALANCE_ZAT
                - 1_234,
            ..Default::default()
        });
        let report_post = build_nsm_report(&[], Some(&tip_b), Some(&pre_b));
        let now = report_post.now.unwrap();
        assert_eq!(now.balance_zat, INITIAL_NSM_BALANCE_ZAT + 1_234);
        assert!(now.burned_24h_zec.is_none());
    }

    #[test]
    fn nsm_report_partial_post_nu7_window_seeds_first_day_without_fabricating_burn() {
        let daily = vec![
            DailyStats {
                date: "2026-11-20".into(),
                block_start: NU7_HEIGHT + 50_000,
                block_end: NU7_HEIGHT + 53_455,
                end_nsm_zat: Some(INITIAL_NSM_BALANCE_ZAT + 500_000),
                ..Default::default()
            },
            DailyStats {
                date: "2026-11-21".into(),
                block_start: NU7_HEIGHT + 53_456,
                block_end: NU7_HEIGHT + 56_911,
                end_nsm_zat: Some(INITIAL_NSM_BALANCE_ZAT + 540_000),
                ..Default::default()
            },
        ];

        let report = build_nsm_report(&daily, None, None);
        assert_eq!(report.days.len(), 2);
        // Day 1 of partial window must NOT fabricate 500_000 burned_zat on that single day.
        assert_eq!(report.days[0].burned_zat, 0);
        assert_eq!(report.days[0].cumulative_burned_zat, 500_000);
        // Day 2 computes exact day-over-day burn and exact cumulative burn since NU7.
        assert_eq!(report.days[1].burned_zat, 40_000);
        assert_eq!(report.days[1].cumulative_burned_zat, 540_000);
    }

    // --- 3. build_dev_fund_report ---

    #[test]
    fn dev_fund_report_tracks_accrual_and_disbursements() {
        let daily = vec![
            // Pre-NU6 day with 0 lockbox should be ignored.
            DailyStats {
                date: "2024-11-22".into(),
                ..Default::default()
            },
            // Opening balance = 100 ZEC -> cum_in = 100, cum_out = 0.
            DailyStats {
                date: "2024-11-23".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 100 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            // Accrues +50 ZEC -> bal 150, cum_in = 150, cum_out = 0.
            DailyStats {
                date: "2024-11-24".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 150 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            // Disburses -30 ZEC -> bal 120, cum_in = 150, cum_out = 30 (20% paid).
            DailyStats {
                date: "2024-11-25".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 120 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            // Flat day -> bal 120, unchanged.
            DailyStats {
                date: "2024-11-26".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 120 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            // Accrues +80 ZEC -> bal 200, cum_in = 230, cum_out = 30.
            DailyStats {
                date: "2024-11-27".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 200 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let report = build_dev_fund_report(&daily);
        assert_eq!(report.days.len(), 5);
        assert!((report.total_in_zec - 230.0).abs() < 1e-12);
        assert!((report.total_out_zec - 30.0).abs() < 1e-12);
        assert!((report.balance_zec - 200.0).abs() < 1e-12);
        assert!((report.pct_paid_now - (30.0 / 230.0 * 100.0)).abs() < 1e-12);
        assert!((report.days[2].pct_paid - 20.0).abs() < 1e-12);
        assert!((report.days[3].balance_zec - 120.0).abs() < 1e-12);

        let empty = build_dev_fund_report(&[]);
        assert_eq!(empty.total_in_zec, 0.0);
        assert_eq!(empty.total_out_zec, 0.0);
        assert_eq!(empty.balance_zec, 0.0);
        assert_eq!(empty.pct_paid_now, 0.0);
        assert!(empty.days.is_empty());
    }

    #[test]
    fn dev_fund_report_records_full_disbursement_to_zero_and_skips_missing_pools() {
        let daily = vec![
            DailyStats {
                date: "2025-01-01".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 100 * ZAT,
                    total_supply_zat: 16_000_000 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            // Missing pool snapshot (total_supply_zat == 0, lockbox_zat == 0) must be skipped.
            DailyStats {
                date: "2025-01-02".into(),
                end_pools: PoolBalances::default(),
                ..Default::default()
            },
            // Real disbursement emptying the lockbox to 0 (with valid total_supply_zat > 0).
            DailyStats {
                date: "2025-01-03".into(),
                end_pools: PoolBalances {
                    lockbox_zat: 0,
                    total_supply_zat: 16_001_000 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let report = build_dev_fund_report(&daily);
        assert_eq!(report.days.len(), 2);
        assert_eq!(report.days[1].date, "2025-01-03");
        assert!((report.total_in_zec - 100.0).abs() < 1e-12);
        assert!((report.total_out_zec - 100.0).abs() < 1e-12);
        assert!((report.balance_zec - 0.0).abs() < 1e-12);
        assert!((report.pct_paid_now - 100.0).abs() < 1e-12);
        assert!((report.days[1].pct_paid - 100.0).abs() < 1e-12);
    }

    // --- 4. Ironwood turnstile & migration ---

    #[test]
    fn orchard_migration_pct_edge_cases() {
        assert_eq!(orchard_migration_pct(500, None), None);
        assert_eq!(orchard_migration_pct(500, Some(0)), None);
        assert_eq!(orchard_migration_pct(500, Some(-10)), None);
        assert_eq!(orchard_migration_pct(-50, Some(1000)), Some(0.0));
        assert!((orchard_migration_pct(250, Some(1000)).unwrap() - 25.0).abs() < 1e-12);
        assert_eq!(orchard_migration_pct(1500, Some(1000)), Some(100.0));
        // Tiny nonzero share stays strictly positive.
        assert!(orchard_migration_pct(1, Some(100_000_000_000_000)).unwrap() > 0.0);
    }

    #[test]
    fn ironwood_tx_sizes_percentiles_and_cdf_invariants() {
        assert_eq!(build_ironwood_tx_sizes(&[]), IronwoodTxSizes::default());
        assert_eq!(
            build_ironwood_tx_sizes(&[0, -10]),
            IronwoodTxSizes::default()
        );

        // Unsorted 1..=100 plus a 0 that must be ignored.
        let mut amounts: Vec<i64> = (1..=100).rev().collect();
        amounts.push(0);
        let sizes = build_ironwood_tx_sizes(&amounts);
        assert_eq!(sizes.count, 100);
        assert_eq!(sizes.total_zat, 5_050);
        assert_eq!(sizes.min_zat, 1);
        assert_eq!(sizes.p10_zat, 10);
        assert_eq!(sizes.p25_zat, 25);
        assert_eq!(sizes.median_zat, 50);
        assert_eq!(sizes.p75_zat, 75);
        assert_eq!(sizes.p90_zat, 90);
        assert_eq!(sizes.p99_zat, 99);
        assert_eq!(sizes.max_zat, 100);
        assert_eq!(sizes.points.last().unwrap().zat, 100);
        assert_eq!(sizes.points.last().unwrap().cum, 1.0);

        // Large dataset: CDF payload stays bounded around ~200 points and ends on exact max.
        let large: Vec<i64> = (1..=5_000).map(|i| i * 7).collect();
        let big = build_ironwood_tx_sizes(&large);
        assert_eq!(big.count, 5_000);
        assert!(big.points.len() <= 210);
        assert_eq!(big.points.last().unwrap().zat, 35_000);
        assert_eq!(big.points.last().unwrap().cum, 1.0);
        for w in big.points.windows(2) {
            assert!(w[1].zat >= w[0].zat);
            assert!(w[1].cum >= w[0].cum);
        }
    }

    #[test]
    fn build_ironwood_report_combines_sources_daily_and_sizes() {
        let mut sources = BTreeMap::new();
        sources.insert(Pool::Orchard, 600 * ZAT);
        sources.insert(Pool::Sapling, 100 * ZAT);
        sources.insert(Pool::Transparent, 50 * ZAT);

        let report = build_ironwood_report(
            3_500_000,
            sources,
            Some(1_000 * ZAT),
            vec![
                IronwoodDailySourceRow {
                    date: "2026-07-28".into(),
                    orchard_zat: 200 * ZAT,
                    shielded_zat: 220 * ZAT,
                    total_zat: 250 * ZAT,
                },
                IronwoodDailySourceRow {
                    date: "2026-07-29".into(),
                    orchard_zat: 400 * ZAT,
                    shielded_zat: 450 * ZAT,
                    total_zat: 500 * ZAT,
                },
            ],
            &[10 * ZAT, 20 * ZAT, 30 * ZAT],
        );

        assert_eq!(report.scanned_height, 3_500_000);
        assert_eq!(report.total_zat, 750 * ZAT);
        assert_eq!(report.orchard_base_zat, Some(1_000 * ZAT));
        assert!((report.orchard_migration_pct.unwrap() - 60.0).abs() < 1e-12);
        assert_eq!(report.days.len(), 2);
        assert_eq!(report.days[0].orchard_zat, 200 * ZAT);
        assert_eq!(report.days[0].total_zat, 250 * ZAT);
        assert_eq!(report.days[1].orchard_zat, 400 * ZAT);
        assert_eq!(report.days[1].total_zat, 500 * ZAT);
        assert_eq!(report.tx_sizes.count, 3);
        assert_eq!(report.tx_sizes.median_zat, 20 * ZAT);
    }

    // --- 5. build_founders_report ---

    #[test]
    fn founders_report_full_era_matches_2_1m_zec_and_tracks_unmoved() {
        let daily = vec![
            DailyStats {
                date: "2016-10-28".into(),
                block_start: 1,
                block_end: 500_000,
                ..Default::default()
            },
            // Overlapping block_start (499_990) must be watermark-clamped.
            DailyStats {
                date: "2019-12-11".into(),
                block_start: 499_990,
                block_end: BLOSSOM_HEIGHT + 100,
                ..Default::default()
            },
            DailyStats {
                date: "2020-11-18".into(),
                block_start: BLOSSOM_HEIGHT + 101,
                block_end: FIRST_HALVING_HEIGHT + 50,
                ..Default::default()
            },
            // Post-era day must contribute nothing.
            DailyStats {
                date: "2020-11-19".into(),
                block_start: FIRST_HALVING_HEIGHT + 51,
                block_end: FIRST_HALVING_HEIGHT + 1_200,
                ..Default::default()
            },
        ];

        let addrs = vec![
            FoundersAddressRow {
                address: FOUNDERS_ADDRESSES[0].into(),
                balance_zat: 0,
                received_zat: 50_000 * ZAT,
                updated_at: 1_700_000_000,
            },
            FoundersAddressRow {
                address: FOUNDERS_ADDRESSES[1].into(),
                balance_zat: 100 * ZAT,
                received_zat: 40_000 * ZAT,
                updated_at: 1_700_000_000,
            },
            FoundersAddressRow {
                address: FOUNDERS_ADDRESSES[2].into(),
                balance_zat: 500 * ZAT,
                received_zat: 30_000 * ZAT,
                updated_at: 1_700_000_000,
            },
        ];

        let report = build_founders_report(&daily, &addrs, Some(16_800_000 * ZAT));
        assert_eq!(report.era.first_height, 1);
        assert_eq!(report.era.last_height, LAST_FR_HEIGHT);
        assert_eq!(report.era.halving_height, FIRST_HALVING_HEIGHT);
        assert_eq!(report.era.blossom_height, BLOSSOM_HEIGHT);
        assert_eq!(report.era.slow_start_interval, SLOW_START_INTERVAL);

        assert_eq!(report.schedule_zat, FOUNDERS_TOTAL_ISSUED_ZAT);
        assert_eq!(report.covered_zat, FOUNDERS_TOTAL_ISSUED_ZAT);
        assert!((report.schedule_zec - 2_100_000.0).abs() < 1e-9);
        assert!((report.covered_zec - 2_100_000.0).abs() < 1e-9);
        assert!((report.supply_zec.unwrap() - 16_800_000.0).abs() < 1e-9);
        assert!((report.pct_of_supply.unwrap() - 12.5).abs() < 1e-9);

        assert_eq!(report.days.len(), 3);
        assert_eq!(report.unmoved.addresses_total, 48);
        assert_eq!(report.unmoved.addresses_covered, 3);
        assert_eq!(report.unmoved.balance_zat, 600 * ZAT);
        assert_eq!(report.unmoved.received_zat, 120_000 * ZAT);
        assert_eq!(report.unmoved.still_holding.len(), 2);
        // Sorted descending by balance_zat.
        assert_eq!(report.unmoved.still_holding[0].balance_zat, 500 * ZAT);
        assert_eq!(report.unmoved.still_holding[1].balance_zat, 100 * ZAT);

        let no_supply = build_founders_report(&daily, &[], None);
        assert!(no_supply.supply_zec.is_none());
        assert!(no_supply.pct_of_supply.is_none());
    }

    // --- 6. build_orchard_turnstile_report ---

    #[test]
    fn orchard_turnstile_report_healthy_and_breach_cases() {
        assert_eq!(
            build_orchard_turnstile_report(&[]),
            OrchardTurnstileReport::default()
        );

        let daily = vec![
            // Pre-NU5 day (all zeros) ignored.
            DailyStats {
                date: "2022-05-30".into(),
                ..Default::default()
            },
            DailyStats {
                date: "2022-05-31".into(),
                orchard_inflow_zat: 1_000 * ZAT,
                orchard_outflow_zat: 200 * ZAT,
                end_pools: PoolBalances {
                    orchard_zat: 800 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2022-06-01".into(),
                orchard_inflow_zat: 100 * ZAT,
                orchard_outflow_zat: 400 * ZAT,
                end_pools: PoolBalances {
                    orchard_zat: 510 * ZAT, // 10 ZEC reconcile gap
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let report = build_orchard_turnstile_report(&daily);
        assert_eq!(report.days, 2);
        assert_eq!(report.total_shield_zat, 1_100 * ZAT);
        assert_eq!(report.total_deshield_zat, 600 * ZAT);
        assert_eq!(report.net_flow_zat, 500 * ZAT);
        assert_eq!(report.latest_balance_zat, 510 * ZAT);
        assert_eq!(report.reconcile_gap_zat, 10 * ZAT);
        assert_eq!(report.min_balance_zat, 510 * ZAT);
        assert_eq!(report.min_reconstructed_zat, 500 * ZAT);
        assert!(!report.ever_negative);
        assert_eq!(report.days_deshield_gt_shield, 1);

        // Breach: outflows exceed cumulative inflows -> negative reconstructed balance.
        let mut breach_daily = daily;
        breach_daily.push(DailyStats {
            date: "2022-06-02".into(),
            orchard_inflow_zat: 0,
            orchard_outflow_zat: 600 * ZAT,
            end_pools: PoolBalances {
                orchard_zat: 0,
                ..Default::default()
            },
            ..Default::default()
        });
        let breach = build_orchard_turnstile_report(&breach_daily);
        assert!(breach.covers_activation);
        assert!(breach.ever_negative);
        assert_eq!(breach.min_reconstructed_zat, -100 * ZAT);
        assert_eq!(breach.days_deshield_gt_shield, 2);
    }

    #[test]
    fn orchard_turnstile_partial_post_nu5_window_ignores_negative_net_flow_drain() {
        // Post-Ironwood partial window (block_start > NU5_HEIGHT): Orchard drains cleanly
        // into Ironwood so window net flow is negative, while node-reported balance stays positive.
        let partial_drain = vec![
            DailyStats {
                date: "2026-07-28".into(),
                block_start: NU5_HEIGHT + 1_741_039,
                block_end: NU5_HEIGHT + 1_742_190,
                orchard_inflow_zat: 100 * ZAT,
                orchard_outflow_zat: 500 * ZAT,
                end_pools: PoolBalances {
                    orchard_zat: 1_500_000 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2026-07-29".into(),
                block_start: NU5_HEIGHT + 1_742_191,
                block_end: NU5_HEIGHT + 1_743_342,
                orchard_inflow_zat: 50 * ZAT,
                orchard_outflow_zat: 450 * ZAT,
                end_pools: PoolBalances {
                    orchard_zat: 1_499_600 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let rep = build_orchard_turnstile_report(&partial_drain);
        assert!(!rep.covers_activation);
        assert_eq!(rep.min_reconstructed_zat, -800 * ZAT);
        assert!(!rep.ever_negative);

        // Actual negative node balance on a partial window MUST still trip ever_negative.
        let mut negative_bal = partial_drain;
        negative_bal[1].end_pools.orchard_zat = -1;
        let bad = build_orchard_turnstile_report(&negative_bal);
        assert!(!bad.covers_activation);
        assert!(bad.ever_negative);
    }

    // --- 7. compute_pool_coin_ages ---

    #[test]
    fn pool_coin_ages_flow_and_balance_based_match_indexer() {
        let daily = vec![
            DailyStats {
                date: "2026-07-27".into(),
                orchard_inflow_zat: 100 * ZAT,
                orchard_outflow_zat: 0,
                end_pools: PoolBalances {
                    transparent_zat: 1_000 * ZAT,
                    ironwood_zat: 0, // pre-activation -> omitted
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2026-07-28".into(),
                orchard_inflow_zat: 0,
                orchard_outflow_zat: 0,
                end_pools: PoolBalances {
                    transparent_zat: 1_200 * ZAT, // grew by 200 -> aged_coin_days = 2000, avg = 2000/1200
                    ironwood_zat: 500 * ZAT,      // first activation day -> avg_age = 1.0
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2026-07-29".into(),
                orchard_inflow_zat: 100 * ZAT,
                orchard_outflow_zat: 50 * ZAT,
                end_pools: PoolBalances {
                    transparent_zat: 600 * ZAT, // shrank by half -> avg age stays 2000/1200 + 1
                    ironwood_zat: 250 * ZAT,    // shrank by half -> avg age stays 2.0
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let rows = compute_pool_coin_ages(&daily);

        // Day 1: Sprout, Sapling, Orchard, Transparent (4 rows; Ironwood skipped).
        let day1: Vec<_> = rows.iter().filter(|r| r.date == "2026-07-27").collect();
        assert_eq!(day1.len(), 4);
        assert!(day1.iter().all(|r| r.pool != Pool::Ironwood));

        // Orchard trajectory:
        // Day 1: inflow 100 -> pool=100, coin_days=0, avg=0
        // Day 2: inflow 0, out 0 -> pool=100, coin_days=100 ZAT, avg=1.0
        // Day 3: aged=200, before_out=200, avg=1.0, out=50 -> coin_days=150 ZAT, pool=150, avg=1.0
        let orchard: Vec<_> = rows.iter().filter(|r| r.pool == Pool::Orchard).collect();
        assert_eq!(orchard.len(), 3);
        assert_eq!(orchard[0].avg_age_days, 0.0);
        assert!((orchard[1].avg_age_days - 1.0).abs() < 1e-12);
        assert_eq!(orchard[2].pool_size_zat, 150 * ZAT);
        assert!((orchard[2].avg_age_days - 1.0).abs() < 1e-12);

        // Transparent trajectory:
        // Day 1: init (1000, 0) -> aged=1000, avg=1.0
        // Day 2: net +200 -> aged=2000, pool=1200, avg=2000/1200 = 5/3
        // Day 3: aged=2000+1200=3200, avg_before=3200/1200=8/3, net=-600 -> removed=1600 -> coin_days=1600, pool=600, avg=8/3
        let trans: Vec<_> = rows.iter().filter(|r| r.pool == Pool::Transparent).collect();
        assert_eq!(trans.len(), 3);
        assert!((trans[0].avg_age_days - 1.0).abs() < 1e-12);
        assert!((trans[1].avg_age_days - (5.0 / 3.0)).abs() < 1e-12);
        assert!((trans[2].avg_age_days - (8.0 / 3.0)).abs() < 1e-12);

        // Ironwood trajectory:
        // Day 1 skipped; Day 2 init (500, 0) -> aged=500, avg=1.0; Day 3 aged=1000, avg=2.0, shrank to 250 -> avg=2.0
        let iw: Vec<_> = rows.iter().filter(|r| r.pool == Pool::Ironwood).collect();
        assert_eq!(iw.len(), 2);
        assert_eq!(iw[0].date, "2026-07-28");
        assert!((iw[0].avg_age_days - 1.0).abs() < 1e-12);
        assert!((iw[1].avg_age_days - 2.0).abs() < 1e-12);
    }

    // --- 8. build_tx_by_pool_csv ---

    #[test]
    fn tx_by_pool_csv_header_and_rows() {
        assert_eq!(
            build_tx_by_pool_csv(&[]),
            "date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx\n"
        );
        let daily = vec![DailyStats {
            date: "2026-11-06".into(),
            tx_transparent_only: 100,
            tx_shielding: 20,
            tx_deshielding: 15,
            tx_fully_shielded: 50,
            tx_mixed: 5,
            tx_count: 190,
            ..Default::default()
        }];
        let csv = build_tx_by_pool_csv(&daily);
        assert_eq!(
            csv,
            "date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx\n\
             2026-11-06,100,20,15,50,5,190\n"
        );
    }

    // --- 9. build_metric_summary ---

    #[test]
    fn metric_summary_drops_edge_day_and_computes_all_metrics() {
        assert!(build_metric_summary(&[], &[], &[]).is_empty());

        let make_day = |date: &str, block_end: i64, tx_count: i64, block_count: i64| DailyStats {
            date: date.into(),
            block_start: block_end - block_count + 1,
            block_end,
            block_count,
            total_block_bytes: block_count * 20_480, // 20 KB avg block size
            avg_difficulty: 1_000.0,
            tx_count,
            shielded_tx_count: 200,
            transparent_volume_zat: 50_000 * ZAT,
            coinbase_zat: 1_800 * ZAT,
            sapling_outputs: 300,
            total_shielded_actions: 1_200,
            end_pools: PoolBalances {
                transparent_zat: 12_000_000 * ZAT,
                sprout_zat: 12_000 * ZAT,
                sapling_zat: 500_000 * ZAT,
                orchard_zat: 2_000_000 * ZAT,
                ironwood_zat: 1_488_000 * ZAT,
                lockbox_zat: 400_000 * ZAT,
                fdldf_zat: 100_000 * ZAT,
                total_supply_zat: 16_500_000 * ZAT,
            },
            end_nsm_zat: Some(INITIAL_NSM_BALANCE_ZAT + 5 * ZAT),
            ..Default::default()
        };

        // 2 complete days + 1 partial edge day that must be dropped.
        let daily = vec![
            make_day("2026-11-06", NU7_HEIGHT + 3_455, 4_456, 3_456),
            make_day("2026-11-07", NU7_HEIGHT + 6_911, 4_456, 3_456),
            // Edge day with tiny partial numbers — must be excluded!
            make_day("2026-11-08", NU7_HEIGHT + 7_000, 100, 89),
        ];

        // Without fees & addresses: exactly 23 pure on-chain metrics.
        let base = build_metric_summary(&daily, &[], &[]);
        assert_eq!(base.len(), 23);
        assert!(base.iter().all(|m| m.as_of == "2026-11-07"));

        fn find<'a>(list: &'a [MetricSnapshot], name: &str) -> &'a MetricSnapshot {
            list.iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("missing metric {name}"))
        }

        assert!((find(&base, "Total Supply").value - 16_500_000.0).abs() < 1e-9);
        assert!((find(&base, "Shielded Supply").value - 4_000_000.0).abs() < 1e-9);
        assert!(
            (find(&base, "Shielded % of Supply").value - (4_000_000.0 / 16_500_000.0 * 100.0))
                .abs()
                < 1e-9
        );
        // Transactions / Day excludes coinbase: 4_456 - 3_456 = 1_000.
        assert!((find(&base, "Transactions / Day").value - 1_000.0).abs() < 1e-9);
        // Shielded Tx Share: 200 / 1_000 = 20%.
        assert!((find(&base, "Shielded Tx Share").value - 20.0).abs() < 1e-9);
        // Emission / Day = 1_800 ZEC; Annualised Inflation = 1_800 * 365 / 16_500_000 * 100.
        assert!((find(&base, "Emission / Day").value - 1_800.0).abs() < 1e-9);
        assert!(
            (find(&base, "Annualised Inflation %").value
                - (1_800.0 * 365.0 / 16_500_000.0 * 100.0))
                .abs()
                < 1e-9
        );
        // Avg Block Size (KB) = 20_480 / 1024 = 20.0 KB.
        assert!((find(&base, "Avg Block Size (KB)").value - 20.0).abs() < 1e-9);
        // Post-NU7 (25s): 1000 * 8192 / 25 = 327_680 Sol/s.
        assert!((find(&base, "Network Hashrate (Sol/s)").value - 327_680.0).abs() < 1e-9);
        assert!(
            (find(&base, "NSM Balance").value - zat_to_zec(INITIAL_NSM_BALANCE_ZAT + 5 * ZAT))
                .abs()
                < 1e-9
        );

        // With fees and addresses: 25 metrics total.
        let fees = vec![
            DailyFeeStats {
                date: "2026-11-06".into(),
                tx_count: 1_000,
                total_fee_zat: 2 * ZAT,
                ..Default::default()
            },
            DailyFeeStats {
                date: "2026-11-07".into(),
                tx_count: 1_000,
                total_fee_zat: 4 * ZAT,
                ..Default::default()
            },
        ];
        let addrs = vec![
            DailyNewAddresses {
                date: "2026-11-06".into(),
                new_total: 500,
                ..Default::default()
            },
            DailyNewAddresses {
                date: "2026-11-07".into(),
                new_total: 700,
                ..Default::default()
            },
        ];
        let full = build_metric_summary(&daily, &fees, &addrs);
        assert_eq!(full.len(), 25);
        assert!((find(&full, "Total Fees Paid / Day (ZEC)").value - 3.0).abs() < 1e-9);
        assert!((find(&full, "New Transparent Addresses / Day").value - 600.0).abs() < 1e-9);

        // Single-day slice is NOT dropped (keeps its one day).
        let single = vec![make_day(BLOSSOM_DATE, BLOSSOM_HEIGHT, 2_152, 1_152)];
        let single_summary = build_metric_summary(&single, &[], &[]);
        assert_eq!(single_summary.len(), 23);
        assert_eq!(single_summary[0].as_of, BLOSSOM_DATE);
        // Blossom date (75s): 1000 * 8192 / 75.
        assert!(
            (find(&single_summary, "Network Hashrate (Sol/s)").value - (1_000.0 * 8192.0 / 75.0))
                .abs()
                < 1e-9
        );

        // Sanity: NU7_DATE constant matches post-NU7 spacing.
        let nu7_single = vec![make_day(NU7_DATE, NU7_HEIGHT, 4_456, 3_456)];
        let nu7_summary = build_metric_summary(&nu7_single, &[], &[]);
        assert!(
            (find(&nu7_summary, "Network Hashrate (Sol/s)").value - (1_000.0 * 8192.0 / 25.0))
                .abs()
                < 1e-9
        );
    }

    #[test]
    fn metric_summary_trailing_7d_window_and_optional_subsets() {
        // 10 days -> drop 10th (in-progress) -> 9 complete days -> 7d window covers days 3..=9.
        let mut daily = Vec::new();
        for i in 1..=10i64 {
            daily.push(DailyStats {
                date: format!("2018-01-{i:02}"), // pre-Blossom -> 150s spacing
                block_start: i * 100,
                block_end: i * 100 + 99,
                block_count: 100,
                total_block_bytes: 100 * 1_024,
                avg_difficulty: 150.0,
                tx_count: 100 + i * 10, // user tx = i * 10
                coinbase_zat: 1_000 * ZAT,
                end_pools: PoolBalances {
                    total_supply_zat: 5_000_000 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            });
        }

        // Trailing 7 complete days are i = 3..=9 -> avg user tx = (30+40+50+60+70+80+90)/7 = 60.
        // Incomplete fee/address coverage (only day 9 present out of days 3..=9) must be WITHHELD!
        let incomplete_fees = vec![DailyFeeStats {
            date: "2018-01-09".into(),
            tx_count: 10,
            total_fee_zat: 0,
            mean_fee_zat: 70_000_000.0,
            ..Default::default()
        }];
        let incomplete_addrs = vec![DailyNewAddresses {
            date: "2018-01-09".into(),
            new_total: 70,
            ..Default::default()
        }];
        let withheld = build_metric_summary(&daily, &incomplete_fees, &incomplete_addrs);
        assert_eq!(withheld.len(), 23);
        assert!(
            withheld
                .iter()
                .all(|m| m.name != "Total Fees Paid / Day (ZEC)"
                    && m.name != "New Transparent Addresses / Day")
        );

        // Complete 7-day fee coverage (days 3..=9) -> emits 24 metrics including mean_fee_zat fallback.
        let complete_fees: Vec<DailyFeeStats> = (3..=9)
            .map(|i| DailyFeeStats {
                date: format!("2018-01-{i:02}"),
                tx_count: 10,
                total_fee_zat: 0,
                mean_fee_zat: if i == 9 { 70_000_000.0 } else { 0.0 },
                ..Default::default()
            })
            .collect();
        let only_fees = build_metric_summary(&daily, &complete_fees, &[]);
        assert_eq!(only_fees.len(), 24);

        let find = |name: &str| {
            only_fees
                .iter()
                .find(|m| m.name == name)
                .expect("metric present")
                .value
        };
        assert!((find("Transactions / Day") - 60.0).abs() < 1e-9);
        assert!((find("Total Fees Paid / Day (ZEC)") - 1.0).abs() < 1e-9);
        // Pre-Blossom (150s): 150 * 8192 / 150 = 8192 Sol/s.
        assert!((find("Network Hashrate (Sol/s)") - 8_192.0).abs() < 1e-9);
        assert_eq!(only_fees[0].as_of, "2018-01-09");

        // Complete 7-day address coverage -> emits 24 metrics.
        let complete_addrs: Vec<DailyNewAddresses> = (3..=9)
            .map(|i| DailyNewAddresses {
                date: format!("2018-01-{i:02}"),
                new_total: 70,
                ..Default::default()
            })
            .collect();
        let only_addrs = build_metric_summary(&daily, &[], &complete_addrs);
        assert_eq!(only_addrs.len(), 24);
        assert!(
            (only_addrs
                .iter()
                .find(|m| m.name == "New Transparent Addresses / Day")
                .unwrap()
                .value
                - 70.0)
                .abs()
                < 1e-9
        );
    }

    #[test]
    fn ironwood_tx_sizes_single_and_all_equal_cdf_ends_at_one() {
        let one = build_ironwood_tx_sizes(&[42]);
        assert_eq!(one.count, 1);
        assert_eq!(one.total_zat, 42);
        assert_eq!(one.min_zat, 42);
        assert_eq!(one.p10_zat, 42);
        assert_eq!(one.median_zat, 42);
        assert_eq!(one.p99_zat, 42);
        assert_eq!(one.max_zat, 42);
        assert_eq!(one.points, vec![CdfPoint { zat: 42, cum: 1.0 }]);

        let equal = build_ironwood_tx_sizes(&vec![100; 500]);
        assert_eq!(equal.count, 500);
        assert_eq!(equal.points.last().unwrap(), &CdfPoint { zat: 100, cum: 1.0 });
    }

    #[test]
    fn pool_coin_ages_handles_empty_transparent_and_ironwood_drain_to_zero() {
        assert!(compute_pool_coin_ages(&[]).is_empty());

        let daily = vec![
            DailyStats {
                date: "2026-07-28".into(),
                sprout_inflow_zat: 10 * ZAT,
                sprout_outflow_zat: 20 * ZAT, // outflow > inflow -> clamped to 0
                end_pools: PoolBalances {
                    transparent_zat: 0, // skipped
                    ironwood_zat: 500 * ZAT,
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2026-07-29".into(),
                end_pools: PoolBalances {
                    transparent_zat: 0,
                    ironwood_zat: 0, // drained to 0, still emitted because has_history == true
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let rows = compute_pool_coin_ages(&daily);
        assert!(rows.iter().all(|r| r.pool != Pool::Transparent));
        let sprout: Vec<_> = rows.iter().filter(|r| r.pool == Pool::Sprout).collect();
        assert_eq!(sprout[0].pool_size_zat, 0);
        assert_eq!(sprout[0].avg_age_days, 0.0);

        let iw: Vec<_> = rows.iter().filter(|r| r.pool == Pool::Ironwood).collect();
        assert_eq!(iw.len(), 2);
        assert_eq!(iw[1].pool_size_zat, 0);
        assert_eq!(iw[1].avg_age_days, 0.0);
    }

    #[test]
    fn metric_catalog_has_unique_ids_and_both_pure_and_priced_entries() {
        let mut seen = std::collections::HashSet::new();
        let mut pure_count = 0usize;
        let mut priced_count = 0usize;

        for doc in METRIC_CATALOG {
            assert!(!doc.id.is_empty(), "metric id must be non-empty");
            assert!(!doc.name.is_empty(), "metric name must be non-empty");
            assert!(!doc.category.is_empty(), "metric category must be non-empty");
            assert!(!doc.summary.is_empty(), "metric summary must be non-empty");
            assert!(
                seen.insert(doc.id),
                "duplicate metric id in METRIC_CATALOG: {}",
                doc.id
            );
            if doc.requires_price {
                priced_count += 1;
            } else {
                pure_count += 1;
            }
        }

        assert!(pure_count >= 35, "expected comprehensive pure-node catalog");
        assert!(priced_count >= 15, "expected comprehensive ZEC/USD catalog");
    }
}
