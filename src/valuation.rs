//! Pure, zero-I/O ZEC/USD on-chain valuation and price-adjusted analytics.
//!
//! Provides exact mathematical parity with `zecstats`'s hybrid on-chain +
//! ZEC/USD analytics:
//! 1. Shared 5-pool cost-basis walk (`cost_basis_series`), realized cap/price,
//!    and per-pool average acquisition price (`INVARIANTS.md` §1.6).
//! 2. Valuation models: expanding-σ MVRV Z-Score, NUPL, Puell Multiple (built
//!    from Δsupply, never `coinbase_zat`), Thermocap, and ZEC-native 5th/95th
//!    percentile bands.
//! 3. Transparent UTXO P&L and 5-pool P&L distributions.
//! 4. Founders' Reward historical USD valuation with watermarked block-range
//!    deduplication and honest unpriced tracking.
//! 5. Price-adjusted adoption beta indexes (48-month log-change OLS elasticity
//!    against spot and realized prices across 8 complete quarters + QTD + 12
//!    complete months).
//! 6. ZEC/USD dollar-cost averaging (DCA) simulator with XIRR, Sharpe, Sortino,
//!    annualized volatility, downside deviation, and arithmetic annualized
//!    return.
//! 7. Transaction-value USD rebinning (quarter-decade histogram, sampled CDF,
//!    and nearest-rank pooled percentiles).
//! 8. Simple hybrid USD helpers (market cap, FDV, daily fees, Ironwood rate).
//!
//! Every report struct embeds a [`PriceDisclosure`] making explicit that an
//! external ZEC/USD price feed was combined with node-derived on-chain data.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use chrono::{Datelike, Duration, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::consensus::{FoundersDayInput, attribute_founders_days, zat_to_zec};
use crate::model::{DailyNewAddresses, DailyStats};
use crate::prices::{PriceDisclosure, price_at_or_before};

// ===========================================================================
// 1. Shared 5-Pool Cost-Basis Walk & Realized Cap/Price
// ===========================================================================

/// Running average-cost basis for a single Zcash value pool.
///
/// `cost_sum` accumulates `Σ(zec × price_at_entry)`, so `cost_sum / balance`
/// is the pool's average acquisition price. Outflows remove coins at the pool's
/// current average cost and reset dust balances below `0.01` ZEC to zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PoolBasis {
    pub balance: f64,
    pub cost_sum: f64,
}

impl PoolBasis {
    /// Record an inflow of `zec` entering the pool at `price` USD/ZEC.
    pub fn inflow(&mut self, zec: f64, price: f64) {
        if zec > 0.0 && price > 0.0 {
            self.cost_sum += zec * price;
            self.balance += zec;
        }
    }

    /// Remove `zec` from the pool at its current average cost basis.
    ///
    /// Dust balances strictly below `0.01` ZEC are reset to `(0.0, 0.0)`.
    pub fn outflow(&mut self, zec: f64) {
        if zec > 0.0 && self.balance > 0.0 {
            let avg = self.cost_sum / self.balance;
            let removed = zec.min(self.balance);
            self.cost_sum -= removed * avg;
            self.balance -= removed;
            if self.balance < 0.01 {
                *self = Self::default();
            }
        }
    }

    /// Average acquisition price in USD/ZEC, or `0.0` when balance is dust
    /// (`<= 0.01` ZEC).
    pub fn avg_price(&self) -> f64 {
        if self.balance > 0.01 {
            self.cost_sum / self.balance
        } else {
            0.0
        }
    }
}

/// One UTC day's on-chain pool flow inputs for the shared 5-pool cost-basis
/// walk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostBasisInput {
    pub date: String,
    pub end_supply_zat: i64,
    pub coinbase_zat: i64,
    pub sprout_inflow_zat: i64,
    pub sprout_outflow_zat: i64,
    pub sapling_inflow_zat: i64,
    pub sapling_outflow_zat: i64,
    pub orchard_inflow_zat: i64,
    pub orchard_outflow_zat: i64,
    pub ironwood_inflow_shielded_zat: i64,
    pub ironwood_inflow_transparent_zat: i64,
    #[serde(default)]
    pub ironwood_outflow_zat: i64,
    #[serde(default)]
    pub ironwood_outflow_shielded_zat: i64,
}

impl From<&DailyStats> for CostBasisInput {
    fn from(d: &DailyStats) -> Self {
        Self {
            date: d.date.clone(),
            end_supply_zat: d.end_pools.total_supply_zat,
            coinbase_zat: d.coinbase_zat,
            sprout_inflow_zat: d.sprout_inflow_zat,
            sprout_outflow_zat: d.sprout_outflow_zat,
            sapling_inflow_zat: d.sapling_inflow_zat,
            sapling_outflow_zat: d.sapling_outflow_zat,
            orchard_inflow_zat: d.orchard_inflow_zat,
            orchard_outflow_zat: d.orchard_outflow_zat,
            ironwood_inflow_shielded_zat: d.ironwood_inflow_shielded_zat,
            ironwood_inflow_transparent_zat: (d.ironwood_inflow_zat
                - d.ironwood_inflow_shielded_zat)
                .max(0),
            ironwood_outflow_zat: d.ironwood_outflow_zat,
            ironwood_outflow_shielded_zat: 0,
        }
    }
}

/// Build [`CostBasisInput`] rows from [`DailyStats`], enriching each day with
/// the per-date Ironwood outflow split `(shielded_dest_zat, transparent_dest_zat)`
/// from `pool_transfers` so intra-shielded Ironwood exits do not create spurious
/// transparent churn and databases whose `daily_stats.ironwood_outflow_zat` was
/// left 0 still deplete Ironwood.
pub fn cost_basis_inputs_with_ironwood_outflows(
    daily: &[DailyStats],
    iw_outflow_split: &HashMap<String, (i64, i64)>,
) -> Vec<CostBasisInput> {
    daily
        .iter()
        .map(|d| {
            let mut input = CostBasisInput::from(d);
            if let Some(&(sh_out, tr_out)) = iw_outflow_split.get(&d.date) {
                let sh_out = sh_out.max(0);
                let tr_out = tr_out.max(0);
                let total_out = sum_zat_i64(&[sh_out, tr_out]);
                if input.ironwood_outflow_zat <= 0 {
                    input.ironwood_outflow_zat = total_out;
                }
                input.ironwood_outflow_shielded_zat = sh_out.min(input.ironwood_outflow_zat.max(0));
            }
            input
        })
        .collect()
}

/// End-of-day cost basis across all five user-directed pools plus chain-wide
/// aggregates.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CostBasisDay {
    pub date: String,
    pub price: f64,
    pub supply: f64,
    pub transparent: PoolBasis,
    pub sprout: PoolBasis,
    pub sapling: PoolBasis,
    pub orchard: PoolBasis,
    pub ironwood: PoolBasis,
}

impl CostBasisDay {
    /// Chain-wide realized capitalization in USD: sum of `cost_sum` across all
    /// five tracked pools.
    pub fn realized_cap(&self) -> f64 {
        self.transparent.cost_sum
            + self.sprout.cost_sum
            + self.sapling.cost_sum
            + self.orchard.cost_sum
            + self.ironwood.cost_sum
    }

    /// Chain-wide realized price in USD/ZEC: `realized_cap() / supply`, using
    /// the node's consensus supply as denominator.
    pub fn realized_price(&self) -> f64 {
        if self.supply > 0.0 {
            self.realized_cap() / self.supply
        } else {
            0.0
        }
    }
}

fn sum_zat_i64(terms: &[i64]) -> i64 {
    terms
        .iter()
        .map(|&v| v as i128)
        .sum::<i128>()
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Walk daily pool flows chronologically and track every pool's average-cost
/// basis (`INVARIANTS.md` §1.6).
///
/// Exact update order per day:
/// 1. `sapling` inflow then outflow
/// 2. `orchard` inflow then outflow
/// 3. `sprout` inflow then outflow
/// 4. `ironwood` inflow (`ironwood_inflow_shielded_zat + ironwood_inflow_transparent_zat`)
///    then outflow (`ironwood_outflow_zat`)
/// 5. `transparent` inflow (`sap_out + orch_out + spr_out + iw_out_tr + coinbase - iw_sh`)
///    then outflow (`sap_in + orch_in + spr_in + iw_tr - iw_out_sh`)
///
/// Days without a positive price at or before `date` are skipped.
pub fn cost_basis_series(
    inputs: &[CostBasisInput],
    prices: &BTreeMap<String, f64>,
) -> Vec<CostBasisDay> {
    let mut state = CostBasisDay::default();
    let mut out = Vec::with_capacity(inputs.len());

    for row in inputs {
        let Some(price) =
            price_at_or_before(prices, &row.date).filter(|p| p.is_finite() && *p > 0.0)
        else {
            continue;
        };

        state.sapling.inflow(zat_to_zec(row.sapling_inflow_zat), price);
        state.sapling.outflow(zat_to_zec(row.sapling_outflow_zat));

        state.orchard.inflow(zat_to_zec(row.orchard_inflow_zat), price);
        state.orchard.outflow(zat_to_zec(row.orchard_outflow_zat));

        state.sprout.inflow(zat_to_zec(row.sprout_inflow_zat), price);
        state.sprout.outflow(zat_to_zec(row.sprout_outflow_zat));

        let iw_sh = row.ironwood_inflow_shielded_zat;
        let iw_tr = row.ironwood_inflow_transparent_zat;
        state
            .ironwood
            .inflow(zat_to_zec(sum_zat_i64(&[iw_sh, iw_tr])), price);

        let iw_out = row.ironwood_outflow_zat.max(0);
        let iw_out_sh = row.ironwood_outflow_shielded_zat.clamp(0, iw_out);
        let iw_out_tr = (iw_out - iw_out_sh).max(0);
        state.ironwood.outflow(zat_to_zec(iw_out));

        let tr_in = sum_zat_i64(&[
            row.sapling_outflow_zat,
            row.orchard_outflow_zat,
            row.sprout_outflow_zat,
            iw_out_tr,
            row.coinbase_zat,
            -iw_sh,
        ]);
        let tr_out = sum_zat_i64(&[
            row.sapling_inflow_zat,
            row.orchard_inflow_zat,
            row.sprout_inflow_zat,
            iw_tr,
            -iw_out_sh,
        ]);
        state.transparent.inflow(zat_to_zec(tr_in), price);
        state.transparent.outflow(zat_to_zec(tr_out));

        state.date = row.date.clone();
        state.price = price;
        state.supply = zat_to_zec(row.end_supply_zat);
        out.push(state.clone());
    }

    out
}

/// Most recent positive chain-wide realized price in `series`, walking
/// backwards from the end.
pub fn latest_realized_price(series: &[CostBasisDay]) -> Option<f64> {
    series
        .iter()
        .rev()
        .map(CostBasisDay::realized_price)
        .find(|rp| *rp > 0.0)
}

/// One row of the per-pool average acquisition price report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolCostBasisRow {
    pub date: String,
    pub pool: String,
    pub avg_acquisition_price: f64,
    pub pool_balance_zec: f64,
}

/// Per-pool average acquisition price report with external-price disclosure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolCostBasisReport {
    pub disclosure: PriceDisclosure,
    pub rows: Vec<PoolCostBasisRow>,
}

/// Build the per-pool average acquisition price series matching
/// `/api/pool-cost-basis`.
///
/// Emits pools in exact order `["sapling", "orchard", "sprout", "transparent", "ironwood"]`,
/// skipping entries whose `avg_price() <= 0.0`, and rounds both price and
/// balance to 2 decimal places.
pub fn build_pool_cost_basis(series: &[CostBasisDay], price_source: &str) -> PoolCostBasisReport {
    let mut rows = Vec::new();
    for d in series {
        for (name, pool) in [
            ("sapling", &d.sapling),
            ("orchard", &d.orchard),
            ("sprout", &d.sprout),
            ("transparent", &d.transparent),
            ("ironwood", &d.ironwood),
        ] {
            let avg = pool.avg_price();
            if avg > 0.0 {
                rows.push(PoolCostBasisRow {
                    date: d.date.clone(),
                    pool: name.to_string(),
                    avg_acquisition_price: (avg * 100.0).round() / 100.0,
                    pool_balance_zec: (pool.balance * 100.0).round() / 100.0,
                });
            }
        }
    }
    PoolCostBasisReport {
        disclosure: PriceDisclosure::new(price_source),
        rows,
    }
}

/// One day of the chain-wide realized cap / realized price / MVRV report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealizedPoint {
    pub date: String,
    pub supply: f64,
    pub realized_cap: f64,
    pub realized_price: f64,
    pub spot_price: f64,
    pub market_cap: f64,
    pub mvrv: f64,
    pub rp_transparent: f64,
    pub rp_sprout: f64,
    pub rp_sapling: f64,
    pub rp_orchard: f64,
    pub rp_ironwood: f64,
}

/// Chain-wide realized cap/price report matching `/api/realized`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealizedReport {
    pub disclosure: PriceDisclosure,
    pub days: Vec<RealizedPoint>,
}

/// Build the realized cap / realized price / MVRV report from the shared
/// cost-basis series, filtering to days with positive supply.
pub fn build_realized_report(series: &[CostBasisDay], price_source: &str) -> RealizedReport {
    let days = series
        .iter()
        .filter(|d| d.supply > 0.0)
        .map(|d| {
            let realized_price = d.realized_price();
            RealizedPoint {
                date: d.date.clone(),
                supply: d.supply,
                realized_cap: d.realized_cap(),
                realized_price,
                spot_price: d.price,
                market_cap: d.supply * d.price,
                mvrv: if realized_price > 0.0 {
                    d.price / realized_price
                } else {
                    0.0
                },
                rp_transparent: d.transparent.avg_price(),
                rp_sprout: d.sprout.avg_price(),
                rp_sapling: d.sapling.avg_price(),
                rp_orchard: d.orchard.avg_price(),
                rp_ironwood: d.ironwood.avg_price(),
            }
        })
        .collect();

    RealizedReport {
        disclosure: PriceDisclosure::new(price_source),
        days,
    }
}

// ===========================================================================
// 2. Valuation Models (MVRV Z-Score, NUPL, Puell, Thermocap)
// ===========================================================================

/// Minimum days of history required before publishing MVRV Z-Score readings or
/// computing ZEC-native 5th/95th percentile bands.
pub const MIN_OBS: usize = 365;

/// Priced daily inputs for the valuation suite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValuationDay {
    pub date: String,
    pub market_cap: f64,
    pub realized_cap: f64,
    /// Newly issued ZEC on this day, derived from `Δend_supply_zat` (never
    /// `coinbase_zat`, which steps down across NU6's dev-fund lockbox).
    pub issuance_zec: f64,
    pub price: f64,
}

/// Population standard deviation over an expanding causal window (`sd[i]` covers
/// `v[0..=i]`), computed via Welford's algorithm (`÷ n`).
///
/// Non-finite entries are skipped without corrupting the running state.
pub fn expanding_stddev(v: &[f64]) -> Vec<f64> {
    let mut out = Vec::with_capacity(v.len());
    let (mut mean, mut m2, mut count) = (0.0f64, 0.0f64, 0usize);
    for &x in v {
        if !x.is_finite() {
            out.push(if count > 0 {
                (m2 / count as f64).max(0.0).sqrt()
            } else {
                0.0
            });
            continue;
        }
        count += 1;
        let n = count as f64;
        let delta = x - mean;
        mean += delta / n;
        m2 += delta * (x - mean);
        out.push((m2 / n).max(0.0).sqrt());
    }
    out
}

/// MVRV Z-Score: `(market_cap - realized_cap) / σ_expanding(market_cap)`.
///
/// Emits `None` during warm-up (`i + 1 < min_obs`), when `σ <= 0.0`, or when
/// `realized_cap <= 0.0`. Values are intentionally unclamped.
pub fn mvrv_z(days: &[ValuationDay], min_obs: usize) -> Vec<Option<f64>> {
    let caps: Vec<f64> = days.iter().map(|d| d.market_cap).collect();
    let sd = expanding_stddev(&caps);
    days.iter()
        .enumerate()
        .map(|(i, d)| {
            if i + 1 < min_obs || sd[i] <= 0.0 || d.realized_cap <= 0.0 {
                return None;
            }
            Some((d.market_cap - d.realized_cap) / sd[i])
        })
        .collect()
}

/// Net Unrealized Profit/Loss: `(market_cap - realized_cap) / market_cap`,
/// identically equal to `1 - 1 / MVRV`.
pub fn nupl(days: &[ValuationDay]) -> Vec<Option<f64>> {
    days.iter()
        .map(|d| {
            if d.market_cap <= 0.0 || d.realized_cap <= 0.0 {
                return None;
            }
            Some((d.market_cap - d.realized_cap) / d.market_cap)
        })
        .collect()
}

/// Puell Multiple: daily issuance USD divided by its trailing `win`-day mean.
///
/// Emits `None` for the first `win - 1` observations, for non-finite inputs,
/// or when the trailing mean is non-positive.
pub fn puell(issuance_usd: &[f64], win: usize) -> Vec<Option<f64>> {
    if win == 0 {
        return vec![None; issuance_usd.len()];
    }
    let mut out = Vec::with_capacity(issuance_usd.len());
    let mut sum = 0.0f64;
    let mut valid = 0usize;
    for (i, &x) in issuance_usd.iter().enumerate() {
        if x.is_finite() {
            sum += x;
            valid += 1;
        }
        if i >= win && issuance_usd[i - win].is_finite() {
            sum -= issuance_usd[i - win];
            valid -= 1;
        }
        if i + 1 < win || !x.is_finite() || valid == 0 {
            out.push(None);
            continue;
        }
        let mean = sum / valid as f64;
        out.push(if mean > 0.0 { Some(x / mean) } else { None });
    }
    out
}

/// Thermocap: cumulative USD value of all ZEC issued from index 0.
pub fn thermocap(issuance_usd: &[f64]) -> Vec<f64> {
    let mut out = Vec::with_capacity(issuance_usd.len());
    let mut acc = 0.0f64;
    for &x in issuance_usd {
        if x.is_finite() {
            acc += x;
        }
        out.push(acc);
    }
    out
}

/// Linear-interpolated percentile over a non-decreasingly sorted slice.
pub fn linear_percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    if sorted.len() == 1 {
        return Some(sorted[0]);
    }
    let rank = p.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        return Some(sorted[lo]);
    }
    let w = rank - lo as f64;
    Some(sorted[lo] * (1.0 - w) + sorted[hi] * w)
}

/// ZEC-native 5th and 95th percentile band `(p05, p95)` over finite `Some`
/// values in `series`, requiring at least [`MIN_OBS`] observations.
pub fn native_bands(series: &[Option<f64>]) -> Option<(f64, f64)> {
    let mut v: Vec<f64> = series
        .iter()
        .filter_map(|x| *x)
        .filter(|x| x.is_finite())
        .collect();
    if v.len() < MIN_OBS {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    Some((linear_percentile(&v, 0.05)?, linear_percentile(&v, 0.95)?))
}

/// One day of the combined valuation suite matching `/api/valuation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValuationPoint {
    pub date: String,
    pub market_cap: f64,
    pub realized_cap: f64,
    pub mvrv: f64,
    pub mvrv_z: Option<f64>,
    pub sd_market_cap: f64,
    pub nupl: Option<f64>,
    pub issuance_zec: f64,
    pub issuance_usd: f64,
    pub puell: Option<f64>,
    pub thermocap: f64,
    pub mcap_thermocap: Option<f64>,
    pub price: f64,
}

/// Combined valuation suite payload matching `/api/valuation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValuationResponse {
    pub disclosure: PriceDisclosure,
    pub days: Vec<ValuationPoint>,
    pub mvrv_z_p05: Option<f64>,
    pub mvrv_z_p95: Option<f64>,
    pub nupl_p05: Option<f64>,
    pub nupl_p95: Option<f64>,
    pub puell_p05: Option<f64>,
    pub puell_p95: Option<f64>,
    pub sample_days: usize,
}

/// Build the full valuation report (MVRV Z-Score, NUPL, Puell, Thermocap, and
/// ZEC-native 5th/95th percentile bands) from the shared cost-basis series.
///
/// Drops the in-progress edge day when `series.len() > 1` so partial-day
/// issuance never causes a spurious Puell collapse, and derives daily issuance
/// strictly from `Δsupply.max(0.0)`.
pub fn build_valuation_report(series: &[CostBasisDay], price_source: &str) -> ValuationResponse {
    let disclosure = PriceDisclosure::new(price_source);
    let complete = if series.len() > 1 {
        &series[..series.len() - 1]
    } else {
        series
    };

    let usable: Vec<&CostBasisDay> = complete
        .iter()
        .filter(|d| d.supply > 0.0 && d.price > 0.0)
        .collect();
    if usable.is_empty() {
        return ValuationResponse {
            disclosure,
            days: Vec::new(),
            mvrv_z_p05: None,
            mvrv_z_p95: None,
            nupl_p05: None,
            nupl_p95: None,
            puell_p05: None,
            puell_p95: None,
            sample_days: 0,
        };
    }

    let mut days: Vec<ValuationDay> = Vec::with_capacity(usable.len());
    for (i, d) in usable.iter().enumerate() {
        let issuance_zec = if i == 0 {
            0.0
        } else {
            (d.supply - usable[i - 1].supply).max(0.0)
        };
        days.push(ValuationDay {
            date: d.date.clone(),
            market_cap: d.supply * d.price,
            realized_cap: d.realized_cap(),
            issuance_zec,
            price: d.price,
        });
    }

    let caps: Vec<f64> = days.iter().map(|d| d.market_cap).collect();
    let sd = expanding_stddev(&caps);
    let issuance_usd: Vec<f64> = days.iter().map(|d| d.issuance_zec * d.price).collect();

    let z = mvrv_z(&days, MIN_OBS);
    let n = nupl(&days);
    let p = puell(&issuance_usd, 365);
    let t = thermocap(&issuance_usd);

    let out: Vec<ValuationPoint> = days
        .iter()
        .enumerate()
        .map(|(i, d)| ValuationPoint {
            date: d.date.clone(),
            market_cap: d.market_cap,
            realized_cap: d.realized_cap,
            mvrv: if d.realized_cap > 0.0 {
                d.market_cap / d.realized_cap
            } else {
                0.0
            },
            mvrv_z: z[i],
            sd_market_cap: sd[i],
            nupl: n[i],
            issuance_zec: d.issuance_zec,
            issuance_usd: issuance_usd[i],
            puell: p[i],
            thermocap: t[i],
            mcap_thermocap: if t[i] > 0.0 {
                Some(d.market_cap / t[i])
            } else {
                None
            },
            price: d.price,
        })
        .collect();

    let z_band = native_bands(&z);
    let nupl_band = native_bands(&n);
    let puell_band = native_bands(&p);
    let sample_days = z.iter().filter(|x| x.is_some()).count();

    ValuationResponse {
        disclosure,
        days: out,
        mvrv_z_p05: z_band.map(|b| b.0),
        mvrv_z_p95: z_band.map(|b| b.1),
        nupl_p05: nupl_band.map(|b| b.0),
        nupl_p95: nupl_band.map(|b| b.1),
        puell_p05: puell_band.map(|b| b.0),
        puell_p95: puell_band.map(|b| b.1),
        sample_days,
    }
}

// ===========================================================================
// 3. Transparent UTXO & Pool P&L
// ===========================================================================

/// Log-price histogram resolution for per-pool P&L (`/api/pool-pnl`).
pub const PNL_BUCKETS_PER_DECADE: f64 = 50.0;

/// Log-price histogram resolution for transparent UTXO P&L (`/api/pnl`).
pub const TRANSPARENT_PNL_BUCKETS_PER_DECADE: f64 = 20.0;

/// Map a positive USD price to its 50-buckets-per-decade log-price bin index.
pub fn pnl_bucket(price: f64) -> i64 {
    (price.log10() * PNL_BUCKETS_PER_DECADE).round() as i64
}

/// One creation-date cohort of unspent transparent UTXOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoPnlCohortInput {
    pub date: String,
    pub value_zat: i64,
    pub utxo_count: i64,
}

/// One log-spaced cost-basis histogram bin (display-only; headline metrics are
/// always computed from exact per-cohort/per-deposit prices).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PnlHistogramBin {
    pub cost: f64,
    pub zec: f64,
    pub in_profit: bool,
}

/// Transparent UTXO profitability report matching `/api/pnl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransparentPnlReport {
    pub disclosure: PriceDisclosure,
    pub price_now: f64,
    pub transparent_zec: f64,
    pub utxo_count: i64,
    pub pct_value_in_profit: f64,
    pub pct_count_in_profit: f64,
    pub unrealized_pnl_usd: f64,
    pub avg_pnl_per_utxo: f64,
    pub realized_price: f64,
    pub market_value_usd: f64,
    pub cost_basis_usd: f64,
    pub mvrv: f64,
    pub histogram: Vec<PnlHistogramBin>,
}

/// Build the transparent UTXO profitability report matching `/api/pnl`.
///
/// Returns `None` if `price_now <= 0.0` (or non-finite) or if no cohorts have
/// a positive price at or before their creation date.
pub fn build_transparent_pnl(
    cohorts: &[UtxoPnlCohortInput],
    prices: &BTreeMap<String, f64>,
    price_now: f64,
    price_source: &str,
) -> Option<TransparentPnlReport> {
    if !price_now.is_finite() || price_now <= 0.0 {
        return None;
    }

    let priced: Vec<(i64, i64, f64)> = cohorts
        .iter()
        .filter_map(|c| {
            let cost =
                price_at_or_before(prices, &c.date).filter(|p| p.is_finite() && *p > 0.0)?;
            Some((c.value_zat, c.utxo_count, cost))
        })
        .collect();
    if priced.is_empty() {
        return None;
    }

    let mut total_zec = 0.0f64;
    let mut total_cnt = 0i64;
    let mut profit_zec = 0.0f64;
    let mut profit_cnt = 0i64;
    let mut pnl = 0.0f64;
    let mut cost_sum = 0.0f64;
    let mut hist: BTreeMap<i64, f64> = BTreeMap::new();

    for (vzat, cnt, cost) in priced {
        let zec = zat_to_zec(vzat);
        total_zec += zec;
        total_cnt += cnt;
        cost_sum += zec * cost;
        pnl += zec * (price_now - cost);
        if cost < price_now {
            profit_zec += zec;
            profit_cnt += cnt;
        }
        if cost > 0.0 {
            let b = (cost.log10() * TRANSPARENT_PNL_BUCKETS_PER_DECADE).round() as i64;
            *hist.entry(b).or_insert(0.0) += zec;
        }
    }

    let histogram: Vec<PnlHistogramBin> = hist
        .into_iter()
        .map(|(b, zec)| {
            let cost = 10f64.powf(b as f64 / TRANSPARENT_PNL_BUCKETS_PER_DECADE);
            PnlHistogramBin {
                cost,
                zec,
                in_profit: cost < price_now,
            }
        })
        .collect();

    let cost_basis_usd = cost_sum;
    let market_value_usd = total_zec * price_now;

    Some(TransparentPnlReport {
        disclosure: PriceDisclosure::new(price_source),
        price_now,
        transparent_zec: total_zec,
        utxo_count: total_cnt,
        pct_value_in_profit: if total_zec > 0.0 {
            profit_zec / total_zec * 100.0
        } else {
            0.0
        },
        pct_count_in_profit: if total_cnt > 0 {
            profit_cnt as f64 / total_cnt as f64 * 100.0
        } else {
            0.0
        },
        unrealized_pnl_usd: pnl,
        avg_pnl_per_utxo: if total_cnt > 0 {
            pnl / total_cnt as f64
        } else {
            0.0
        },
        realized_price: if total_zec > 0.0 {
            cost_sum / total_zec
        } else {
            0.0
        },
        market_value_usd,
        cost_basis_usd,
        mvrv: if cost_basis_usd > 0.0 {
            market_value_usd / cost_basis_usd
        } else {
            0.0
        },
        histogram,
    })
}

/// Profitability breakdown for a single Zcash value pool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolPnlEntry {
    pub pool: String,
    pub exact: bool,
    pub zec: f64,
    pub pct_in_profit: f64,
    pub realized_price: f64,
    pub mvrv: f64,
    pub histogram: Vec<PnlHistogramBin>,
}

/// Per-pool profitability report across all five pools matching `/api/pool-pnl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolPnlReport {
    pub disclosure: PriceDisclosure,
    pub price_now: f64,
    pub pools: Vec<PoolPnlEntry>,
}

fn pool_pnl_entry(
    name: &str,
    exact: bool,
    hist: &BTreeMap<i64, f64>,
    total: f64,
    cost_sum: f64,
    profit_zec: f64,
    price_now: f64,
) -> PoolPnlEntry {
    let histogram: Vec<PnlHistogramBin> = hist
        .iter()
        .map(|(&b, &zec)| {
            let cost = 10f64.powf(b as f64 / PNL_BUCKETS_PER_DECADE);
            PnlHistogramBin {
                cost,
                zec,
                in_profit: cost < price_now,
            }
        })
        .collect();
    let realized = if total > 0.0 { cost_sum / total } else { 0.0 };
    PoolPnlEntry {
        pool: name.to_string(),
        exact,
        zec: total,
        pct_in_profit: if total > 0.0 {
            profit_zec / total * 100.0
        } else {
            0.0
        },
        realized_price: realized,
        mvrv: if realized > 0.0 {
            price_now / realized
        } else {
            0.0
        },
        histogram,
    }
}

/// Build the 5-pool profitability report (`Transparent`, `Sprout`, `Sapling`,
/// `Orchard`, `Ironwood`) matching `/api/pool-pnl`.
///
/// Headline figures (`realized_price`, `pct_in_profit`, `mvrv`) are accumulated
/// from exact per-cohort / per-deposit prices rather than re-derived from the
/// display histogram.
pub fn build_pool_pnl(
    daily: &[DailyStats],
    utxo_cohorts: &[UtxoPnlCohortInput],
    prices: &BTreeMap<String, f64>,
    price_now: f64,
    price_source: &str,
) -> Option<PoolPnlReport> {
    if !price_now.is_finite() || price_now <= 0.0 {
        return None;
    }

    let rows: Vec<[f64; 9]> = daily
        .iter()
        .map(|d| {
            let price = price_at_or_before(prices, &d.date)
                .filter(|p| p.is_finite() && *p > 0.0)
                .unwrap_or(0.0);
            [
                zat_to_zec(d.sapling_inflow_zat),
                zat_to_zec(d.sapling_outflow_zat),
                zat_to_zec(d.orchard_inflow_zat),
                zat_to_zec(d.orchard_outflow_zat),
                zat_to_zec(d.sprout_inflow_zat),
                zat_to_zec(d.sprout_outflow_zat),
                zat_to_zec(d.ironwood_inflow_zat),
                zat_to_zec(d.ironwood_outflow_zat),
                price,
            ]
        })
        .collect();

    let build_shielded = |in_i: usize, out_i: usize, name: &str| -> PoolPnlEntry {
        let mut hist: BTreeMap<i64, f64> = BTreeMap::new();
        let (mut total, mut cost_sum, mut profit) = (0.0f64, 0.0f64, 0.0f64);
        for r in &rows {
            let (inf, outf, price) = (r[in_i], r[out_i], r[8]);
            if inf > 0.0 && price > 0.0 {
                *hist.entry(pnl_bucket(price)).or_insert(0.0) += inf;
                total += inf;
                cost_sum += inf * price;
                if price < price_now {
                    profit += inf;
                }
            }
            if outf > 0.0 && total > 0.0 {
                let factor = (total - outf).max(0.0) / total;
                for v in hist.values_mut() {
                    *v *= factor;
                }
                total *= factor;
                cost_sum *= factor;
                profit *= factor;
            }
        }
        pool_pnl_entry(name, false, &hist, total, cost_sum, profit, price_now)
    };

    let sapling = build_shielded(0, 1, "Sapling");
    let orchard = build_shielded(2, 3, "Orchard");
    let sprout = build_shielded(4, 5, "Sprout");
    let ironwood = build_shielded(6, 7, "Ironwood");

    let transparent = {
        let mut hist: BTreeMap<i64, f64> = BTreeMap::new();
        let (mut total, mut cost_sum, mut profit) = (0.0f64, 0.0f64, 0.0f64);
        for cohort in utxo_cohorts {
            if let Some(c) =
                price_at_or_before(prices, &cohort.date).filter(|p| p.is_finite() && *p > 0.0)
            {
                let zec = zat_to_zec(cohort.value_zat);
                *hist.entry(pnl_bucket(c)).or_insert(0.0) += zec;
                total += zec;
                cost_sum += zec * c;
                if c < price_now {
                    profit += zec;
                }
            }
        }
        pool_pnl_entry("Transparent", true, &hist, total, cost_sum, profit, price_now)
    };

    Some(PoolPnlReport {
        disclosure: PriceDisclosure::new(price_source),
        price_now,
        pools: vec![transparent, sprout, sapling, orchard, ironwood],
    })
}

// ===========================================================================
// 4. Founders' Reward Historical USD Valuation
// ===========================================================================

/// One UTC day's Founders' Reward issuance and historical USD valuation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoundersValuedDay {
    pub date: String,
    pub block_start: i64,
    pub block_end: i64,
    pub zec_zat: i64,
    pub zec: f64,
    pub zec_usd: Option<f64>,
    pub usd: Option<f64>,
    pub cum_zat: i64,
    pub cum_usd: f64,
}

/// Summary of the Founders' Reward valued at each issuance day's ZEC/USD close.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoundersValuationSummary {
    pub disclosure: PriceDisclosure,
    pub total_zat: i64,
    pub priced_zat: i64,
    pub unpriced_zat: i64,
    pub total_usd: f64,
    pub avg_price_usd: Option<f64>,
    pub days: Vec<FoundersValuedDay>,
}

/// Value watermark-deduplicated Founders' Reward issuance day by day against
/// exact-date ZEC/USD closes.
///
/// Missing, zero, negative, or non-finite prices are NEVER valued at `$0` and
/// are NOT forward-filled: those coins remain in `days` with `usd: None` and
/// are accounted for in `unpriced_zat`.
pub fn value_founders_reward(
    days: &[FoundersDayInput],
    prices: &BTreeMap<String, f64>,
    price_source: &str,
) -> FoundersValuationSummary {
    let attributed = attribute_founders_days(days);
    let mut valued_days = Vec::with_capacity(attributed.len());
    let mut total_zat = 0i64;
    let mut priced_zat = 0i64;
    let mut unpriced_zat = 0i64;
    let mut total_usd = 0.0f64;

    for day in attributed {
        let zec = zat_to_zec(day.zec_zat);
        total_zat += day.zec_zat;

        let zec_usd = prices
            .get(&day.date)
            .copied()
            .filter(|p| p.is_finite() && *p > 0.0);
        let usd = zec_usd.map(|p| zec * p);
        match usd {
            Some(u) => {
                priced_zat += day.zec_zat;
                total_usd += u;
            }
            None => {
                unpriced_zat += day.zec_zat;
            }
        }

        valued_days.push(FoundersValuedDay {
            date: day.date,
            block_start: day.block_start,
            block_end: day.block_end,
            zec_zat: day.zec_zat,
            zec,
            zec_usd,
            usd,
            cum_zat: day.cum_zat,
            cum_usd: total_usd,
        });
    }

    let avg_price_usd = if priced_zat > 0 {
        Some(total_usd / zat_to_zec(priced_zat))
    } else {
        None
    };

    FoundersValuationSummary {
        disclosure: PriceDisclosure::new(price_source),
        total_zat,
        priced_zat,
        unpriced_zat,
        total_usd,
        avg_price_usd,
        days: valued_days,
    }
}

// ===========================================================================
// 5. Price-Adjusted Adoption Beta Indexes
// ===========================================================================

/// Number of complete UTC quarters displayed in the adoption dashboard.
pub const ADOPTION_QUARTERS: usize = 8;

/// One complete UTC day's inputs to the price-adjusted adoption dashboard.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AdoptionDayInput {
    pub date: String,
    pub supply: f64,
    pub shielded_zec: f64,
    pub tx_count: f64,
    pub block_count: f64,
    pub shielded_tx: f64,
    pub new_addresses: f64,
    pub zec_usd: f64,
    pub realized_price: f64,
}

/// Build [`AdoptionDayInput`] rows from daily stats, new-address counts, and
/// ZEC/USD prices, dropping the latest (in-progress) edge day.
///
/// Mirrors `load_metric_days` in `zecstats`:
/// - Drops rows with `date == max_date` (partial edge day).
/// - Uses the shared [`cost_basis_series`] walk for `realized_price`, carrying
///   forward the last positive realized price across unpriced days.
/// - Forward-fills `zec_usd` via [`price_at_or_before`].
pub fn build_adoption_inputs(
    daily: &[DailyStats],
    addresses: &[DailyNewAddresses],
    prices: &BTreeMap<String, f64>,
) -> Vec<AdoptionDayInput> {
    let Some(max_date) = daily.iter().map(|d| d.date.as_str()).max() else {
        return Vec::new();
    };

    let cb_inputs: Vec<CostBasisInput> = daily.iter().map(CostBasisInput::from).collect();
    let basis: HashMap<String, f64> = cost_basis_series(&cb_inputs, prices)
        .into_iter()
        .map(|d| {
            let rp = d.realized_price();
            (d.date, rp)
        })
        .collect();

    let addr_map: HashMap<&str, f64> = addresses
        .iter()
        .map(|a| (a.date.as_str(), a.new_total as f64))
        .collect();

    let mut last_rp = 0.0f64;
    let mut out = Vec::with_capacity(daily.len().saturating_sub(1));
    for d in daily {
        if d.date.as_str() >= max_date {
            continue;
        }
        let zec_usd = price_at_or_before(prices, &d.date)
            .filter(|p| p.is_finite() && *p > 0.0)
            .unwrap_or(0.0);
        let realized_price = match basis.get(&d.date).copied() {
            Some(rp) if rp > 0.0 => {
                last_rp = rp;
                rp
            }
            _ => last_rp,
        };
        out.push(AdoptionDayInput {
            date: d.date.clone(),
            supply: zat_to_zec(d.end_pools.total_supply_zat),
            shielded_zec: zat_to_zec(d.end_pools.shielded_zat()),
            tx_count: d.tx_count as f64,
            block_count: d.block_count as f64,
            shielded_tx: d.shielded_tx_count as f64,
            new_addresses: addr_map.get(d.date.as_str()).copied().unwrap_or(0.0),
            zec_usd,
            realized_price,
        });
    }
    out
}

/// One UTC calendar period's daily averages for an adoption metric and both
/// price anchors (spot and realized).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdoptionPeriod {
    pub label: String,
    pub metric: Option<f64>,
    pub spot: Option<f64>,
    pub realized: Option<f64>,
}

/// OLS price-elasticity fit on monthly log-changes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AdoptionFit {
    pub beta: f64,
    pub r2: f64,
    pub n: usize,
}

/// Qualitative verdict on a price-adjusted adoption index (base quarter = 100):
/// `>= 110.0` is `Strong`, `<= 90.0` is `Weak`, otherwise `InLine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionVerdict {
    Strong,
    InLine,
    Weak,
}

impl AdoptionVerdict {
    /// Classify a price-adjusted index (base = 100) into `Strong`, `InLine`,
    /// or `Weak`.
    pub fn from_index(index: f64) -> Self {
        if index >= 110.0 {
            Self::Strong
        } else if index <= 90.0 {
            Self::Weak
        } else {
            Self::InLine
        }
    }
}

/// One metric row in the price-adjusted adoption report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdoptionMetricRow {
    pub name: String,
    pub unit: String,
    pub chart: String,
    pub quarters: Vec<AdoptionPeriod>,
    pub qtd: Option<AdoptionPeriod>,
    pub months: Vec<AdoptionPeriod>,
    pub spot_fit: Option<AdoptionFit>,
    pub realized_fit: Option<AdoptionFit>,
    pub spot_index_latest: Option<f64>,
    pub realized_index_latest: Option<f64>,
    pub spot_verdict: Option<AdoptionVerdict>,
    pub realized_verdict: Option<AdoptionVerdict>,
}

/// Full price-adjusted adoption report matching `/adoption`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdoptionReport {
    pub disclosure: PriceDisclosure,
    pub through: Option<String>,
    pub metrics: Vec<AdoptionMetricRow>,
}

struct AdoptionMetricDef {
    name: &'static str,
    unit: &'static str,
    chart: &'static str,
    f: fn(&AdoptionDayInput) -> Option<f64>,
}

fn adoption_user_tx(d: &AdoptionDayInput) -> f64 {
    (d.tx_count - d.block_count).max(0.0)
}

fn adoption_metric_defs() -> Vec<AdoptionMetricDef> {
    vec![
        AdoptionMetricDef {
            name: "Shielding rate",
            unit: "pct",
            chart: "shielding-rate",
            f: |d| (d.supply > 0.0).then(|| d.shielded_zec / d.supply * 100.0),
        },
        AdoptionMetricDef {
            name: "Shielded tx / day",
            unit: "count",
            chart: "shielded-tx",
            f: |d| (d.tx_count > 0.0).then_some(d.shielded_tx),
        },
        AdoptionMetricDef {
            name: "Transactions / day",
            unit: "count",
            chart: "tx",
            f: |d| (d.tx_count > 0.0).then(|| adoption_user_tx(d)),
        },
        AdoptionMetricDef {
            name: "Shielded ZEC",
            unit: "zec",
            chart: "pools",
            f: |d| (d.supply > 0.0).then_some(d.shielded_zec),
        },
        AdoptionMetricDef {
            name: "Shielded share of tx",
            unit: "pct",
            chart: "shielded-tx-share",
            f: |d| {
                let u = adoption_user_tx(d);
                (u > 0.0).then(|| d.shielded_tx / u * 100.0)
            },
        },
        AdoptionMetricDef {
            name: "New addresses / day",
            unit: "count",
            chart: "new-addresses",
            f: |d| (d.new_addresses > 0.0).then_some(d.new_addresses),
        },
    ]
}

fn adoption_month_key(date: &str) -> String {
    date.chars().take(7).collect()
}

fn adoption_quarter_key(date: &str) -> String {
    if date.len() < 7
        || !date.is_char_boundary(4)
        || !date.is_char_boundary(5)
        || !date.is_char_boundary(7)
    {
        return date.to_string();
    }
    let m: u32 = date[5..7].parse().unwrap_or(1).clamp(1, 12);
    format!("{} Q{}", &date[..4], (m - 1) / 3 + 1)
}

fn mean_slice(v: &[f64]) -> Option<f64> {
    (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
}

struct PeriodAccum {
    label: String,
    metrics: Vec<f64>,
    spots: Vec<f64>,
    realizeds: Vec<f64>,
}

fn adoption_periods(
    days: &[AdoptionDayInput],
    f: fn(&AdoptionDayInput) -> Option<f64>,
    key: fn(&str) -> String,
) -> Vec<AdoptionPeriod> {
    let mut out: Vec<PeriodAccum> = Vec::new();
    for d in days {
        let k = key(&d.date);
        if out.last().is_none_or(|o| o.label != k) {
            out.push(PeriodAccum {
                label: k,
                metrics: Vec::new(),
                spots: Vec::new(),
                realizeds: Vec::new(),
            });
        }
        let o = out.last_mut().expect("pushed above");
        if let Some(v) = f(d).filter(|v| v.is_finite()) {
            o.metrics.push(v);
            if d.zec_usd > 0.0 {
                o.spots.push(d.zec_usd);
            }
            if d.realized_price > 0.0 {
                o.realizeds.push(d.realized_price);
            }
        }
    }
    out.into_iter()
        .map(|a| AdoptionPeriod {
            label: a.label,
            metric: mean_slice(&a.metrics),
            spot: mean_slice(&a.spots),
            realized: mean_slice(&a.realizeds),
        })
        .collect()
}

fn adoption_fit(
    months: &[AdoptionPeriod],
    price: fn(&AdoptionPeriod) -> Option<f64>,
) -> Option<AdoptionFit> {
    let pts: Vec<(f64, f64)> = months
        .windows(2)
        .filter_map(|w| {
            let (m0, m1, p0, p1) = (w[0].metric?, w[1].metric?, price(&w[0])?, price(&w[1])?);
            (m0 > 0.0 && m1 > 0.0 && p0 > 0.0 && p1 > 0.0)
                .then(|| ((p1 / p0).ln(), (m1 / m0).ln()))
        })
        .collect();
    if pts.len() < 12 {
        return None;
    }
    let n = pts.len() as f64;
    let mx = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let my = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let sxx: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
    let syy: f64 = pts.iter().map(|p| (p.1 - my).powi(2)).sum();
    let sxy: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
    if sxx <= 0.0 {
        return None;
    }
    let r2 = if syy > 0.0 {
        sxy * sxy / (sxx * syy)
    } else {
        0.0
    };
    Some(AdoptionFit {
        beta: sxy / sxx,
        r2,
        n: pts.len(),
    })
}

/// Compute the price-adjusted adoption index for `period` relative to `base`:
/// `100 * (m / m_base) * (p_base / p)^beta`.
pub fn adoption_index(
    period: &AdoptionPeriod,
    base: &AdoptionPeriod,
    use_realized: bool,
    beta: f64,
) -> Option<f64> {
    let price = if use_realized {
        |p: &AdoptionPeriod| p.realized
    } else {
        |p: &AdoptionPeriod| p.spot
    };
    let (m, mb, pp, pb) = (period.metric?, base.metric?, price(period)?, price(base)?);
    (mb > 0.0 && pp > 0.0).then(|| 100.0 * (m / mb) * (pb / pp).powf(beta))
}

/// Build the price-adjusted adoption report across up to six metrics matching
/// `/adoption`.
///
/// Fits OLS price elasticity `β` on up to the last 48 complete calendar months
/// (requiring at least 12 consecutive valid month-over-month log-change pairs),
/// keeps the latest [`ADOPTION_QUARTERS`] (8) complete quarters plus optional
/// open quarter-to-date (`qtd`), and keeps the latest 12 complete months.
pub fn build_adoption_report(
    days: &[AdoptionDayInput],
    include_new_addresses: bool,
    price_source: &str,
) -> AdoptionReport {
    let disclosure = PriceDisclosure::new(price_source);
    let Some(last) = days.last() else {
        return AdoptionReport {
            disclosure,
            through: None,
            metrics: Vec::new(),
        };
    };
    let through = last.date.clone();
    let Ok(through_date) = NaiveDate::parse_from_str(&through, "%Y-%m-%d") else {
        return AdoptionReport {
            disclosure,
            through: None,
            metrics: Vec::new(),
        };
    };
    let next = (through_date + Duration::days(1))
        .format("%Y-%m-%d")
        .to_string();
    let open_month = (adoption_month_key(&next) == adoption_month_key(&through))
        .then(|| adoption_month_key(&through));
    let open_quarter = (adoption_quarter_key(&next) == adoption_quarter_key(&through))
        .then(|| adoption_quarter_key(&through));

    let take_last = |v: Vec<AdoptionPeriod>, n: usize| -> Vec<AdoptionPeriod> {
        let k = v.len().saturating_sub(n);
        v.into_iter().skip(k).collect()
    };

    let metrics = adoption_metric_defs()
        .into_iter()
        .filter(|def| include_new_addresses || def.name != "New addresses / day")
        .map(|def| {
            let mut months = adoption_periods(days, def.f, adoption_month_key);
            if open_month.is_some()
                && months
                    .last()
                    .is_some_and(|p| Some(&p.label) == open_month.as_ref())
            {
                months.pop();
            }
            let mut quarters = adoption_periods(days, def.f, adoption_quarter_key);
            let qtd = if open_quarter.is_some()
                && quarters
                    .last()
                    .is_some_and(|p| Some(&p.label) == open_quarter.as_ref())
            {
                quarters.pop()
            } else {
                None
            };

            let fit_window: Vec<AdoptionPeriod> =
                months.iter().rev().take(48).rev().cloned().collect();
            let spot_fit = adoption_fit(&fit_window, |p| p.spot);
            let realized_fit = adoption_fit(&fit_window, |p| p.realized);

            let quarters = take_last(quarters, ADOPTION_QUARTERS);
            let months = take_last(months, 12);

            let spot_index_latest = quarters
                .first()
                .zip(quarters.last())
                .zip(spot_fit)
                .and_then(|((base, latest), fit)| adoption_index(latest, base, false, fit.beta));
            let realized_index_latest = quarters
                .first()
                .zip(quarters.last())
                .zip(realized_fit)
                .and_then(|((base, latest), fit)| adoption_index(latest, base, true, fit.beta));

            AdoptionMetricRow {
                name: def.name.to_string(),
                unit: def.unit.to_string(),
                chart: def.chart.to_string(),
                quarters,
                qtd,
                months,
                spot_fit,
                realized_fit,
                spot_index_latest,
                realized_index_latest,
                spot_verdict: spot_index_latest.map(AdoptionVerdict::from_index),
                realized_verdict: realized_index_latest.map(AdoptionVerdict::from_index),
            }
        })
        .collect();

    AdoptionReport {
        disclosure,
        through: Some(through),
        metrics,
    }
}

// ===========================================================================
// 6. ZEC DCA Simulator (ZEC/USD Only)
// ===========================================================================

/// Five-year lookback length in calendar days (`5 * 365`), matching `zecstats`.
pub const FIVE_YEAR_DAYS: i64 = 5 * 365;

/// ZEC's launch-weekend anchor date (`2016-10-29`), matching `src/dca.rs`.
pub fn zec_launch_date() -> NaiveDate {
    NaiveDate::from_ymd_opt(2016, 10, 29).expect("valid constant date")
}

/// DCA purchase cadence.
///
/// The first purchase always lands on `start`; every subsequent purchase lands
/// on the canonical start of its period (each day for `Daily`, Monday for
/// `Weekly`, 1st of month for `Monthly`, 1st of quarter for `Quarterly`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DcaFrequency {
    Daily,
    Weekly,
    Monthly,
    Quarterly,
}

impl DcaFrequency {
    /// Parse a lowercase cadence label, defaulting to [`DcaFrequency::Monthly`].
    pub fn parse(s: &str) -> Self {
        match s {
            "daily" => Self::Daily,
            "weekly" => Self::Weekly,
            "quarterly" => Self::Quarterly,
            _ => Self::Monthly,
        }
    }

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
            Self::Quarterly => "quarterly",
        }
    }
}

/// One simulated ZEC purchase.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DcaPurchase {
    pub date: NaiveDate,
    pub price_usd: f64,
    pub usd: f64,
    pub coins: f64,
}

/// One point on a USD portfolio value or cumulative-invested time series.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DcaValuePoint {
    pub date: NaiveDate,
    pub value_usd: f64,
}

/// Output of a simulated dollar-cost-averaging walk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DcaResult {
    pub purchases: Vec<DcaPurchase>,
    pub series: Vec<DcaValuePoint>,
    pub invested_series: Vec<DcaValuePoint>,
    pub invested_usd: f64,
    pub final_coins: f64,
    pub final_value_usd: f64,
}

/// Annualized risk/return statistics of ZEC's own daily-close price series
/// over a window (using `365.25` days/year actual observation density).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct DcaRiskStats {
    pub sharpe: Option<f64>,
    pub sortino: Option<f64>,
    pub volatility: Option<f64>,
    pub downside_deviation: Option<f64>,
    pub ann_return: Option<f64>,
}

/// Full ZEC/USD DCA report matching `/api/dca` (ZEC leg).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZecDcaReport {
    pub disclosure: PriceDisclosure,
    pub start: NaiveDate,
    pub end: NaiveDate,
    pub amount_usd: f64,
    pub freq: DcaFrequency,
    pub result: DcaResult,
    pub multiple: Option<f64>,
    pub cagr_inception: Option<f64>,
    pub cagr_five_year: Option<f64>,
    pub cagr_one_year: Option<f64>,
    pub cagr_selected: Option<f64>,
    pub risk_inception: DcaRiskStats,
    pub risk_selected: DcaRiskStats,
}

fn dca_next_month(d: NaiveDate) -> NaiveDate {
    let (y, m) = if d.month() == 12 {
        (d.year() + 1, 1)
    } else {
        (d.year(), d.month() + 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).expect("day=1 is always valid")
}

fn dca_period_start(d: NaiveDate, freq: DcaFrequency) -> NaiveDate {
    match freq {
        DcaFrequency::Daily => d,
        DcaFrequency::Weekly => {
            d - Duration::days(d.weekday().num_days_from_monday() as i64)
        }
        DcaFrequency::Monthly => {
            NaiveDate::from_ymd_opt(d.year(), d.month(), 1).expect("day=1 is always valid")
        }
        DcaFrequency::Quarterly => {
            let qmonth = (d.month() - 1) / 3 * 3 + 1;
            NaiveDate::from_ymd_opt(d.year(), qmonth, 1).expect("day=1 is always valid")
        }
    }
}

fn dca_next_period(d: NaiveDate, freq: DcaFrequency) -> NaiveDate {
    match freq {
        DcaFrequency::Daily => d + Duration::days(1),
        DcaFrequency::Weekly => d + Duration::days(7),
        DcaFrequency::Monthly => dca_next_month(d),
        DcaFrequency::Quarterly => dca_next_month(dca_next_month(dca_next_month(d))),
    }
}

fn dca_price_on_or_after(
    prices: &[(NaiveDate, f64)],
    target: NaiveDate,
    end: NaiveDate,
) -> Option<(NaiveDate, f64)> {
    let idx = prices.partition_point(|(d, _)| *d < target);
    prices.get(idx).copied().filter(|(d, _)| *d <= end)
}

/// Simulate buying `amount_usd` of ZEC every `freq` from `start` through `end`
/// (inclusive) over an ascending `(NaiveDate, f64)` price slice.
pub fn dca_series(
    prices: &[(NaiveDate, f64)],
    start: NaiveDate,
    amount_usd: f64,
    end: NaiveDate,
    freq: DcaFrequency,
) -> DcaResult {
    let empty = || DcaResult {
        purchases: Vec::new(),
        series: Vec::new(),
        invested_series: Vec::new(),
        invested_usd: 0.0,
        final_coins: 0.0,
        final_value_usd: 0.0,
    };
    if prices.is_empty() || !amount_usd.is_finite() || amount_usd <= 0.0 || start > end {
        return empty();
    }

    let mut targets = vec![start];
    let mut cur = dca_next_period(dca_period_start(start, freq), freq);
    while cur <= end {
        targets.push(cur);
        cur = dca_next_period(cur, freq);
    }

    let mut purchases: Vec<DcaPurchase> = Vec::new();
    let mut last_used: Option<NaiveDate> = None;
    for t in targets {
        let Some((d, p)) = dca_price_on_or_after(prices, t, end) else {
            continue;
        };
        if Some(d) == last_used || !p.is_finite() || p <= 0.0 {
            continue;
        }
        purchases.push(DcaPurchase {
            date: d,
            price_usd: p,
            usd: amount_usd,
            coins: amount_usd / p,
        });
        last_used = Some(d);
    }

    if purchases.is_empty() {
        return empty();
    }

    let invested_usd: f64 = purchases.iter().map(|p| p.usd).sum();
    let first_date = purchases[0].date;

    let mut series = Vec::new();
    let mut invested_series = Vec::new();
    let mut coins = 0.0f64;
    let mut invested_so_far = 0.0f64;
    let mut pi = 0usize;
    for &(date, price) in prices {
        if date < first_date {
            continue;
        }
        if date > end {
            break;
        }
        while pi < purchases.len() && purchases[pi].date <= date {
            coins += purchases[pi].coins;
            invested_so_far += purchases[pi].usd;
            pi += 1;
        }
        series.push(DcaValuePoint {
            date,
            value_usd: coins * price,
        });
        invested_series.push(DcaValuePoint {
            date,
            value_usd: invested_so_far,
        });
    }

    let final_value_usd = series.last().map(|v| v.value_usd).unwrap_or(0.0);
    DcaResult {
        purchases,
        series,
        invested_series,
        invested_usd,
        final_coins: coins,
        final_value_usd,
    }
}

/// Annualized Sharpe, Sortino, volatility, downside deviation, and arithmetic
/// annualized return from ZEC's own daily-close price series over `[start, end]`.
///
/// Annualization uses the asset's actual observation density over its spanned
/// dates (`years = actual_days / 365.25`, `periods_per_year = n / years`),
/// with zero risk-free rate and near-zero denominator guard `EPS = 1e-9`.
pub fn risk_stats(prices: &[(NaiveDate, f64)], start: NaiveDate, end: NaiveDate) -> DcaRiskStats {
    let window: Vec<(NaiveDate, f64)> = prices
        .iter()
        .filter(|(d, p)| *d >= start && *d <= end && p.is_finite() && *p > 0.0)
        .copied()
        .collect();
    if window.len() < 3 {
        return DcaRiskStats::default();
    }

    let returns: Vec<f64> = window.windows(2).map(|w| w[1].1 / w[0].1 - 1.0).collect();
    let n = returns.len() as f64;
    let mean = returns.iter().sum::<f64>() / n;
    let variance = returns.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    let std = variance.sqrt();
    let downside_variance =
        returns.iter().map(|r| r.min(0.0).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    let downside_std = downside_variance.sqrt();

    let actual_days = (window.last().expect("len>=3").0 - window[0].0).num_days();
    let years = actual_days as f64 / 365.25;
    let periods_per_year = if years > 0.0 { n / years } else { 365.0 };
    let ann_factor = periods_per_year.sqrt();

    const EPS: f64 = 1e-9;
    DcaRiskStats {
        sharpe: if std > EPS {
            Some(mean / std * ann_factor)
        } else {
            None
        },
        sortino: if downside_std > EPS {
            Some(mean / downside_std * ann_factor)
        } else {
            None
        },
        volatility: if std > EPS {
            Some(std * ann_factor)
        } else {
            None
        },
        downside_deviation: if downside_std > EPS {
            Some(downside_std * ann_factor)
        } else {
            None
        },
        ann_return: Some(mean * periods_per_year),
    }
}

/// Money-weighted annualized return (XIRR) solved by bisection on actual/365.0
/// day counts.
///
/// Returns `None` if fewer than 2 cashflows are provided, all cashflows fall
/// on the same date, or a root cannot be bracketed in `[-0.999_999, 1_000_000]`.
pub fn xirr(cashflows: &[(NaiveDate, f64)]) -> Option<f64> {
    if cashflows.len() < 2 {
        return None;
    }
    let t0 = cashflows[0].0;
    if cashflows.iter().all(|(d, _)| *d == t0) {
        return None;
    }

    let npv = |rate: f64| -> f64 {
        cashflows
            .iter()
            .map(|(d, cf)| {
                let years = (*d - t0).num_days() as f64 / 365.0;
                cf / (1.0 + rate).powf(years)
            })
            .sum()
    };

    let mut lo = -0.999_999_f64;
    let mut hi = 1_000_000.0_f64;
    let f_lo = npv(lo);
    let f_hi = npv(hi);
    if f_lo == 0.0 {
        return Some(lo);
    }
    if f_lo.signum() == f_hi.signum() {
        return None;
    }
    let f_lo_sign = f_lo.signum();
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        let f_mid = npv(mid);
        if f_mid.abs() < 1e-6 || (hi - lo) < 1e-9 {
            return Some(mid);
        }
        if f_mid.signum() == f_lo_sign {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some((lo + hi) / 2.0)
}

/// Convert a [`DcaResult`] into the signed cash-flow vector expected by
/// [`xirr`]: one negative flow per purchase plus one positive terminal flow
/// (`final_value_usd`) on `as_of`.
pub fn dca_cashflows(result: &DcaResult, as_of: NaiveDate) -> Vec<(NaiveDate, f64)> {
    if result.purchases.is_empty() {
        return Vec::new();
    }
    let mut flows: Vec<(NaiveDate, f64)> = result
        .purchases
        .iter()
        .map(|p| (p.date, -p.usd))
        .collect();
    flows.push((as_of, result.final_value_usd));
    flows
}

/// Build the full ZEC/USD DCA report matching `/api/dca` (ZEC leg).
///
/// Clamps `start` to `>= zec_launch_date()` (`2016-10-29`) and computes
/// inception, 5-year (`5 * 365` days), 1-year (`365` days), and selected-window
/// XIRRs alongside inception and selected-window risk statistics.
pub fn build_zec_dca_report(
    prices: &BTreeMap<String, f64>,
    start: NaiveDate,
    end: NaiveDate,
    amount_usd: f64,
    freq: DcaFrequency,
    price_source: &str,
) -> ZecDcaReport {
    let inception_start = zec_launch_date();
    let start = start.max(inception_start);
    let five_year_start = end - Duration::days(FIVE_YEAR_DAYS);
    let one_year_start = end - Duration::days(365);

    let dated: Vec<(NaiveDate, f64)> = prices
        .iter()
        .filter_map(|(d, &p)| {
            if !p.is_finite() || p <= 0.0 {
                return None;
            }
            let date = NaiveDate::parse_from_str(d, "%Y-%m-%d").ok()?;
            (date <= end).then_some((date, p))
        })
        .collect();

    let result = dca_series(&dated, start, amount_usd, end, freq);
    let multiple = if result.invested_usd > 0.0 {
        Some(result.final_value_usd / result.invested_usd)
    } else {
        None
    };

    let cagr_for = |from: NaiveDate| -> Option<f64> {
        let rr = dca_series(&dated, from, amount_usd, end, freq);
        if rr.purchases.is_empty() {
            return None;
        }
        xirr(&dca_cashflows(&rr, end))
    };

    let first_date = dated.first().map(|(d, _)| *d);
    let has_inception = first_date.is_some_and(|fd| fd <= inception_start + Duration::days(7));
    let has_five_year = first_date.is_some_and(|fd| fd <= five_year_start + Duration::days(7));
    let has_one_year = first_date.is_some_and(|fd| fd <= one_year_start + Duration::days(7));

    let cagr_inception = if has_inception {
        cagr_for(inception_start)
    } else {
        None
    };
    let cagr_five_year = if has_five_year {
        cagr_for(five_year_start)
    } else {
        None
    };
    let cagr_one_year = if has_one_year {
        cagr_for(one_year_start)
    } else {
        None
    };
    let cagr_selected = if result.purchases.is_empty() {
        None
    } else {
        xirr(&dca_cashflows(&result, end))
    };

    let risk_inception = if has_inception {
        risk_stats(&dated, inception_start, end)
    } else {
        DcaRiskStats::default()
    };
    let risk_selected = if start == inception_start && has_inception {
        risk_inception
    } else {
        risk_stats(&dated, start, end)
    };

    ZecDcaReport {
        disclosure: PriceDisclosure::new(price_source),
        start,
        end,
        amount_usd,
        freq,
        result,
        multiple,
        cagr_inception,
        cagr_five_year,
        cagr_one_year,
        cagr_selected,
        risk_inception,
        risk_selected,
    }
}

// ===========================================================================
// 7. USD Rebinning for `/api/tx-values`
// ===========================================================================

/// Stored ZAT-bucket log resolution for `tx_value_hist` (20 buckets/decade).
pub const TX_VALUE_BUCKETS_PER_DECADE: f64 = 20.0;

/// One `(date, log-zat bucket)` histogram row from `tx_value_hist`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxValueHistInput {
    pub date: String,
    pub bucket: i64,
    pub tx_count: i64,
    pub total_zat: i64,
}

/// One quarter-decade USD histogram bin (`10^(b/4)..10^((b+1)/4)`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UsdHistBin {
    pub lo_usd: f64,
    pub hi_usd: f64,
    pub count: i64,
    pub usd: f64,
}

/// One sampled point on the USD transaction-value CDF.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UsdCdfPoint {
    pub usd: f64,
    pub tx: f64,
    pub value: f64,
}

/// Pooled nearest-rank USD percentiles across the rebinned distribution.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UsdPooledPercentiles {
    pub p10: f64,
    pub p25: f64,
    pub p50: f64,
    pub p75: f64,
    pub p90: f64,
    pub p95: f64,
    pub p99: f64,
    pub p999: f64,
}

/// Rebinned USD transaction-value distribution matching `/api/tx-values`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxValueUsdDistribution {
    pub disclosure: PriceDisclosure,
    pub hist: Vec<UsdHistBin>,
    pub cdf: Vec<UsdCdfPoint>,
    pub pooled: Option<UsdPooledPercentiles>,
    pub total_tx: i64,
    pub total_usd: f64,
}

/// Price each `(date, zat-bucket)` histogram entry at its own day's ZEC/USD
/// close and rebin into quarter-decade USD bars, a 20-per-decade sampled CDF,
/// and nearest-rank pooled percentiles (`src/web.rs:5279-5342`).
pub fn rebin_tx_values_usd(
    rows: &[TxValueHistInput],
    prices: &BTreeMap<String, f64>,
    price_source: &str,
) -> TxValueUsdDistribution {
    let per_decade = TX_VALUE_BUCKETS_PER_DECADE;
    let mut entries: Vec<(f64, i64, f64)> = Vec::with_capacity(rows.len());

    for row in rows {
        if row.tx_count <= 0 || row.total_zat <= 0 || !(-200..=600).contains(&row.bucket) {
            continue;
        }
        let Some(&price) = prices
            .get(&row.date)
            .filter(|p| p.is_finite() && **p > 0.0)
        else {
            continue;
        };
        let mid_usd = 10f64.powf((row.bucket as f64 + 0.5) / per_decade) / 1e8 * price;
        let usd_vol = zat_to_zec(row.total_zat) * price;
        if !mid_usd.is_finite() || mid_usd <= 0.0 || !usd_vol.is_finite() {
            continue;
        }
        entries.push((mid_usd, row.tx_count, usd_vol));
    }

    entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
    let total_tx: i64 = entries.iter().map(|e| e.1).sum();
    let total_usd: f64 = entries.iter().map(|e| e.2).sum();

    let mut hist_map: BTreeMap<i64, (i64, f64)> = BTreeMap::new();
    for &(usd, n, v) in &entries {
        let e = hist_map
            .entry((usd.log10() * 4.0).floor() as i64)
            .or_insert((0, 0.0));
        e.0 += n;
        e.1 += v;
    }
    let hist: Vec<UsdHistBin> = hist_map
        .into_iter()
        .map(|(b, (count, usd))| UsdHistBin {
            lo_usd: 10f64.powf(b as f64 / 4.0),
            hi_usd: 10f64.powf((b + 1) as f64 / 4.0),
            count,
            usd,
        })
        .collect();

    let mut cdf = Vec::new();
    let mut pooled = None;

    if total_tx > 0 && total_usd > 0.0 {
        let lo = entries.first().map(|e| e.0).unwrap_or(1.0).log10();
        let hi = entries.last().map(|e| e.0).unwrap_or(1.0).log10();
        let g0 = (lo * per_decade).floor() as i64;
        let g1 = (hi * per_decade).ceil() as i64 + 1;
        let (mut i, mut cn, mut cv) = (0usize, 0i64, 0.0f64);
        for g in g0..=g1 {
            let edge = 10f64.powf(g as f64 / per_decade);
            while i < entries.len() && entries[i].0 <= edge {
                cn += entries[i].1;
                cv += entries[i].2;
                i += 1;
            }
            cdf.push(UsdCdfPoint {
                usd: edge,
                tx: cn as f64 / total_tx as f64,
                value: cv / total_usd,
            });
        }

        let pct = |q: f64| -> f64 {
            let want = (q * total_tx as f64).ceil().max(1.0) as i64;
            let mut c = 0i64;
            for &(usd, n, _) in &entries {
                c += n;
                if c >= want {
                    return usd;
                }
            }
            entries.last().map(|e| e.0).unwrap_or(0.0)
        };
        pooled = Some(UsdPooledPercentiles {
            p10: pct(0.10),
            p25: pct(0.25),
            p50: pct(0.50),
            p75: pct(0.75),
            p90: pct(0.90),
            p95: pct(0.95),
            p99: pct(0.99),
            p999: pct(0.999),
        });
    }

    TxValueUsdDistribution {
        disclosure: PriceDisclosure::new(price_source),
        hist,
        cdf,
        pooled,
        total_tx,
        total_usd,
    }
}

// ===========================================================================
// 8. Simple Hybrid USD Helpers
// ===========================================================================

/// Circulating market capitalization in USD: `(supply_zat / 1e8) * zec_usd`.
pub fn market_cap_usd(supply_zat: i64, zec_usd: f64) -> f64 {
    zat_to_zec(supply_zat) * zec_usd
}

/// Fully diluted valuation at the 21,000,000 ZEC protocol cap in USD.
pub fn fdv_usd(zec_usd: f64) -> f64 {
    21_000_000.0 * zec_usd
}

/// Daily transaction fees paid in USD: `(total_fee_zat / 1e8) * zec_usd`.
pub fn daily_fees_usd(total_fee_zat: i64, zec_usd: f64) -> f64 {
    zat_to_zec(total_fee_zat) * zec_usd
}

/// Daily Ironwood migration inflow in USD:
/// `(ironwood_zat_per_day / 1e8) * zec_usd`.
pub fn ironwood_usd_per_day(ironwood_zat_per_day: i64, zec_usd: f64) -> f64 {
    zat_to_zec(ironwood_zat_per_day) * zec_usd
}

// ===========================================================================
// Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{
        FIRST_HALVING_HEIGHT, LAST_FR_HEIGHT, ZATOSHIS_PER_ZEC, fr_zat_in_range,
    };
    use crate::model::PoolBalances;

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn zec(amount: i64) -> i64 {
        amount * ZATOSHIS_PER_ZEC
    }

    // --- 1. Cost-Basis Walk & Realized Cap/Price ---

    #[test]
    fn pool_basis_inflow_outflow_and_dust_reset() {
        let mut p = PoolBasis::default();
        assert_eq!(p.avg_price(), 0.0);

        p.inflow(10.0, 100.0);
        p.inflow(10.0, 200.0);
        assert!((p.balance - 20.0).abs() < 1e-12);
        assert!((p.cost_sum - 3000.0).abs() < 1e-12);
        assert!((p.avg_price() - 150.0).abs() < 1e-12);

        // Outflow removes at average cost, preserving avg_price.
        p.outflow(10.0);
        assert!((p.balance - 10.0).abs() < 1e-12);
        assert!((p.avg_price() - 150.0).abs() < 1e-12);

        // Dust boundary: leaving 0.009 ZEC (< 0.01) resets to zero.
        p.outflow(9.991);
        assert_eq!(p.balance, 0.0);
        assert_eq!(p.cost_sum, 0.0);
        assert_eq!(p.avg_price(), 0.0);

        // Balance of exactly 0.01 returns avg_price == 0.0 (`> 0.01` strict).
        let p_edge = PoolBasis {
            balance: 0.01,
            cost_sum: 1.0,
        };
        assert_eq!(p_edge.avg_price(), 0.0);
    }

    #[test]
    fn cost_basis_walk_tracks_all_five_pools_and_ironwood_split() {
        let mut prices = BTreeMap::new();
        prices.insert("2026-07-28".to_string(), 100.0);
        prices.insert("2026-07-30".to_string(), 200.0);

        let inputs = vec![
            // Day before any price: skipped.
            CostBasisInput {
                date: "2026-07-27".to_string(),
                end_supply_zat: zec(50),
                coinbase_zat: zec(50),
                ..Default::default()
            },
            // Day 1: 100 ZEC mined, 40 shielded to Orchard, 10 to Sapling.
            CostBasisInput {
                date: "2026-07-28".to_string(),
                end_supply_zat: zec(100),
                coinbase_zat: zec(100),
                sapling_inflow_zat: zec(10),
                orchard_inflow_zat: zec(40),
                ..Default::default()
            },
            // Day 2 (gap day: carries forward $100 via price_at_or_before):
            // 20 ZEC migrates Orchard -> Ironwood (`iw_sh`), 5 ZEC Transparent -> Ironwood (`iw_tr`).
            // Orchard outflow includes the 20 ZEC migrated to Ironwood; transparent must NOT
            // receive that 20 ZEC as inflow, and MUST deduct the 5 ZEC `iw_tr` as outflow.
            CostBasisInput {
                date: "2026-07-29".to_string(),
                end_supply_zat: zec(100),
                orchard_outflow_zat: zec(20),
                ironwood_inflow_shielded_zat: zec(20),
                ironwood_inflow_transparent_zat: zec(5),
                ..Default::default()
            },
            // Day 3 at $200: 10 ZEC mined, 10 ZEC Sapling -> Transparent.
            CostBasisInput {
                date: "2026-07-30".to_string(),
                end_supply_zat: zec(110),
                coinbase_zat: zec(10),
                sapling_outflow_zat: zec(10),
                ..Default::default()
            },
        ];

        let series = cost_basis_series(&inputs, &prices);
        assert_eq!(series.len(), 3, "unpriced day 0 is skipped");

        // Day 1 checks: transparent=50@$100, orchard=40@$100, sapling=10@$100.
        assert!((series[0].transparent.balance - 50.0).abs() < 1e-9);
        assert!((series[0].orchard.balance - 40.0).abs() < 1e-9);
        assert!((series[0].sapling.balance - 10.0).abs() < 1e-9);
        assert!((series[0].realized_cap() - 10_000.0).abs() < 1e-9);
        assert!((series[0].realized_price() - 100.0).abs() < 1e-9);

        // Day 2 checks: transparent=45, orchard=20, sapling=10, ironwood=25, sum=100.
        assert_eq!(series[1].price, 100.0, "gap day uses price_at_or_before");
        assert!((series[1].transparent.balance - 45.0).abs() < 1e-9);
        assert!((series[1].orchard.balance - 20.0).abs() < 1e-9);
        assert!((series[1].ironwood.balance - 25.0).abs() < 1e-9);
        assert!((series[1].realized_cap() - 10_000.0).abs() < 1e-9);

        // Day 3 checks: sapling emptied to 0, transparent gains 20@$200 (45*100 + 20*200 = 8500).
        assert_eq!(series[2].sapling.balance, 0.0);
        assert!((series[2].transparent.balance - 65.0).abs() < 1e-9);
        assert!((series[2].transparent.cost_sum - 8_500.0).abs() < 1e-9);
        // Total realized cap: 8500 (tr) + 2000 (orch) + 2500 (iw) = 13_000.
        assert!((series[2].realized_cap() - 13_000.0).abs() < 1e-9);
        assert!((series[2].realized_price() - 13_000.0 / 110.0).abs() < 1e-9);
        assert_eq!(
            latest_realized_price(&series),
            Some(series[2].realized_price())
        );

        // Pool cost-basis report order & rounding.
        let pcb = build_pool_cost_basis(&series[2..], "test-feed");
        assert!(pcb.disclosure.requires_external_price);
        let pool_names: Vec<&str> = pcb.rows.iter().map(|r| r.pool.as_str()).collect();
        assert_eq!(pool_names, vec!["orchard", "transparent", "ironwood"]);
        assert_eq!(pcb.rows[1].avg_acquisition_price, 130.77);

        // Realized report.
        let real = build_realized_report(&series, "test-feed");
        assert_eq!(real.days.len(), 3);
        let last = real.days.last().unwrap();
        assert!((last.market_cap - 22_000.0).abs() < 1e-9);
        assert!((last.mvrv - 200.0 / (13_000.0 / 110.0)).abs() < 1e-9);
    }

    #[test]
    fn cost_basis_input_from_daily_stats_clamps_transparent_ironwood_nonnegative() {
        let ds = DailyStats {
            date: "2026-08-01".to_string(),
            ironwood_inflow_zat: zec(10),
            ironwood_inflow_shielded_zat: zec(12),
            ironwood_outflow_zat: zec(3),
            ..Default::default()
        };
        let input = CostBasisInput::from(&ds);
        assert_eq!(input.ironwood_inflow_shielded_zat, zec(12));
        assert_eq!(input.ironwood_inflow_transparent_zat, 0);
        assert_eq!(input.ironwood_outflow_zat, zec(3));
        assert_eq!(input.ironwood_outflow_shielded_zat, 0);
    }

    #[test]
    fn cost_basis_and_pool_pnl_subtract_ironwood_outflows_and_preserve_conservation() {
        let mut prices = BTreeMap::new();
        prices.insert("2026-07-28".to_string(), 100.0);
        prices.insert("2026-08-01".to_string(), 200.0);
        prices.insert("2026-08-02".to_string(), 250.0);

        // Day 1: 6,310,000 ZEC enters Ironwood (4,000,000 from Orchard, 2,310,000 from Transparent).
        // Day 2: 1,880,000 ZEC leaves Ironwood to Transparent at $200.
        // Day 3: 2,000 ZEC leaves Ironwood to Sapling (intra-shielded) at $250 — transparent must NOT churn.
        let daily = vec![
            DailyStats {
                date: "2026-07-28".to_string(),
                coinbase_zat: zec(6_310_000),
                orchard_inflow_zat: zec(4_000_000),
                orchard_outflow_zat: zec(4_000_000),
                ironwood_inflow_zat: zec(6_310_000),
                ironwood_inflow_shielded_zat: zec(4_000_000),
                end_pools: crate::model::PoolBalances {
                    total_supply_zat: zec(6_310_000),
                    ironwood_zat: zec(6_310_000),
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2026-08-01".to_string(),
                ironwood_outflow_zat: zec(1_880_000),
                end_pools: crate::model::PoolBalances {
                    total_supply_zat: zec(6_310_000),
                    transparent_zat: zec(1_880_000),
                    ironwood_zat: zec(4_430_000),
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2026-08-02".to_string(),
                sapling_inflow_zat: zec(2_000),
                ironwood_outflow_zat: zec(2_000),
                end_pools: crate::model::PoolBalances {
                    total_supply_zat: zec(6_310_000),
                    transparent_zat: zec(1_880_000),
                    sapling_zat: zec(2_000),
                    ironwood_zat: zec(4_428_000),
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let mut iw_out_split = HashMap::new();
        iw_out_split.insert("2026-08-01".to_string(), (0, zec(1_880_000)));
        iw_out_split.insert("2026-08-02".to_string(), (zec(2_000), 0));

        let inputs = cost_basis_inputs_with_ironwood_outflows(&daily, &iw_out_split);
        let series = cost_basis_series(&inputs, &prices);
        assert_eq!(series.len(), 3);

        // After Day 2: Ironwood holds 4,430,000 ZEC @ $100 (NOT 6,310,000),
        // Transparent holds 1,880,000 ZEC @ $200.
        assert!((series[1].ironwood.balance - 4_430_000.0).abs() < 1e-6);
        assert!((series[1].ironwood.avg_price() - 100.0).abs() < 1e-9);
        assert!((series[1].transparent.balance - 1_880_000.0).abs() < 1e-6);
        assert!((series[1].transparent.avg_price() - 200.0).abs() < 1e-9);

        // After Day 3: Ironwood holds 4,428,000 @ $100, Sapling holds 2,000 @ $250,
        // Transparent stays untouched at 1,880,000 @ $200.
        assert!((series[2].ironwood.balance - 4_428_000.0).abs() < 1e-6);
        assert!((series[2].sapling.balance - 2_000.0).abs() < 1e-6);
        assert!((series[2].transparent.balance - 1_880_000.0).abs() < 1e-6);
        assert!((series[2].transparent.avg_price() - 200.0).abs() < 1e-9);
        let total_bal = series[2].ironwood.balance
            + series[2].sapling.balance
            + series[2].transparent.balance
            + series[2].orchard.balance
            + series[2].sprout.balance;
        assert!((total_bal - 6_310_000.0).abs() < 1e-6);

        // Pool P&L also depletes Ironwood proportionally to 4,428,000 ZEC @ $100.
        let ppnl = build_pool_pnl(&daily, &[], &prices, 250.0, "test").unwrap();
        let iw = ppnl.pools.iter().find(|p| p.pool == "Ironwood").unwrap();
        assert!((iw.zec - 4_428_000.0).abs() < 1e-6);
        assert!((iw.realized_price - 100.0).abs() < 1e-9);
        assert!((iw.pct_in_profit - 100.0).abs() < 1e-9);
    }

    // --- 2. Valuation Models ---

    #[test]
    fn expanding_stddev_welford_causal_and_skips_nonfinite() {
        let sd = expanding_stddev(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]);
        assert_eq!(sd[0], 0.0);
        assert!((sd[1] - 1.0).abs() < 1e-12);
        assert!((sd[7] - 2.0).abs() < 1e-12);

        // Causal: appending an outlier never repaints earlier elements.
        let sd2 = expanding_stddev(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0, 1e9]);
        assert_eq!(&sd[..], &sd2[..8]);

        // Non-finite skipped gracefully.
        let sd_nan = expanding_stddev(&[f64::NAN, 2.0, f64::INFINITY, 4.0]);
        assert_eq!(sd_nan[0], 0.0);
        assert_eq!(sd_nan[1], 0.0);
        assert_eq!(sd_nan[2], 0.0);
        assert!((sd_nan[3] - 1.0).abs() < 1e-12);
    }

    #[test]
    fn mvrv_z_nupl_puell_thermocap_and_native_bands() {
        let days: Vec<ValuationDay> = (0..400)
            .map(|i| ValuationDay {
                date: format!("d{i}"),
                market_cap: 1e9 + (i as f64) * 5e7,
                realized_cap: 8e8 + (i as f64) * 1e6,
                issuance_zec: 1789.0,
                price: 50.0,
            })
            .collect();

        let z = mvrv_z(&days, MIN_OBS);
        assert!(z[..MIN_OBS - 1].iter().all(|x| x.is_none()));
        assert!(z[MIN_OBS - 1].is_some());
        // Unclamped: verify readings above 3.0 are not clamped.
        let last_z = z[399].unwrap();
        assert!(last_z > 3.0, "MVRV-Z must not be clamped, got {last_z}");

        // NUPL == 1 - 1/MVRV identically.
        let n = nupl(&days);
        for (day, nv) in days.iter().zip(&n) {
            let mvrv = day.market_cap / day.realized_cap;
            assert!((nv.unwrap() - (1.0 - 1.0 / mvrv)).abs() < 1e-12);
        }

        // Puell constant issuance -> pinned at 1.0 after 365-day warm-up.
        let iss: Vec<f64> = vec![1789.0 * 50.0; 500];
        let p = puell(&iss, 365);
        assert!(p[..364].iter().all(|x| x.is_none()));
        assert!((p[364].unwrap() - 1.0).abs() < 1e-12);
        assert!((p[499].unwrap() - 1.0).abs() < 1e-12);

        // Thermocap accumulates from index 0.
        let t = thermocap(&[10.0, 20.0, f64::NAN, 30.0]);
        assert_eq!(t, vec![10.0, 30.0, 30.0, 60.0]);

        // Linear percentile & native bands gate at MIN_OBS.
        assert_eq!(linear_percentile(&[1.0, 2.0, 3.0, 4.0, 5.0], 0.25), Some(2.0));
        let thin: Vec<Option<f64>> = (0..100).map(|i| Some(i as f64)).collect();
        assert_eq!(native_bands(&thin), None);
        let fat: Vec<Option<f64>> = (0..1000).map(|i| Some(i as f64)).collect();
        let (lo, hi) = native_bands(&fat).unwrap();
        assert!((lo - 49.95).abs() < 1e-9);
        assert!((hi - 949.05).abs() < 1e-9);
    }

    #[test]
    fn build_valuation_report_drops_in_progress_edge_day() {
        let mut series = Vec::new();
        for i in 0..5 {
            series.push(CostBasisDay {
                date: format!("2025-01-0{}", i + 1),
                price: 50.0 + i as f64,
                supply: 1000.0 + (i as f64) * 100.0,
                transparent: PoolBasis {
                    balance: 1000.0 + (i as f64) * 100.0,
                    cost_sum: 40_000.0,
                },
                ..Default::default()
            });
        }
        let report = build_valuation_report(&series, "coingecko");
        assert_eq!(report.days.len(), 4, "in-progress edge day dropped");
        assert_eq!(report.days[0].issuance_zec, 0.0);
        assert!((report.days[1].issuance_zec - 100.0).abs() < 1e-12);
        assert!((report.days[1].issuance_usd - 5100.0).abs() < 1e-12);
        assert_eq!(report.sample_days, 0);
    }

    // --- 3. Transparent UTXO & Pool P&L ---

    #[test]
    fn transparent_and_pool_pnl_exact_headlines() {
        let mut prices = BTreeMap::new();
        prices.insert("2025-01-01".to_string(), 40.0);
        prices.insert("2025-01-02".to_string(), 100.0);
        prices.insert("2026-07-28".to_string(), 475.0);

        let cohorts = vec![
            UtxoPnlCohortInput {
                date: "2025-01-01".to_string(),
                value_zat: zec(10),
                utxo_count: 2,
            },
            UtxoPnlCohortInput {
                date: "2025-01-02".to_string(),
                value_zat: zec(10),
                utxo_count: 8,
            },
        ];

        let tpnl = build_transparent_pnl(&cohorts, &prices, 80.0, "test").unwrap();
        assert!((tpnl.transparent_zec - 20.0).abs() < 1e-9);
        assert_eq!(tpnl.utxo_count, 10);
        assert!((tpnl.pct_value_in_profit - 50.0).abs() < 1e-9);
        assert!((tpnl.pct_count_in_profit - 20.0).abs() < 1e-9);
        // Cost basis: 10*40 + 10*100 = 1400; market value: 20*80 = 1600; PnL = +200.
        assert!((tpnl.cost_basis_usd - 1400.0).abs() < 1e-9);
        assert!((tpnl.unrealized_pnl_usd - 200.0).abs() < 1e-9);
        assert!((tpnl.realized_price - 70.0).abs() < 1e-9);
        assert!((tpnl.mvrv - 1600.0 / 1400.0).abs() < 1e-9);

        let daily = vec![
            DailyStats {
                date: "2025-01-01".to_string(),
                orchard_inflow_zat: zec(100),
                ..Default::default()
            },
            DailyStats {
                date: "2025-01-02".to_string(),
                orchard_outflow_zat: zec(50),
                sapling_inflow_zat: zec(20),
                ..Default::default()
            },
            DailyStats {
                date: "2026-07-28".to_string(),
                ironwood_inflow_zat: zec(30),
                ..Default::default()
            },
        ];

        let ppnl = build_pool_pnl(&daily, &cohorts, &prices, 80.0, "test").unwrap();
        let names: Vec<&str> = ppnl.pools.iter().map(|p| p.pool.as_str()).collect();
        assert_eq!(
            names,
            vec!["Transparent", "Sprout", "Sapling", "Orchard", "Ironwood"]
        );
        assert!(ppnl.pools[0].exact);
        assert!(!ppnl.pools[3].exact);
        // Orchard had 100 @ $40, 50 left proportionally -> 50 @ $40, 100% in profit at $80.
        assert!((ppnl.pools[3].zec - 50.0).abs() < 1e-9);
        assert!((ppnl.pools[3].realized_price - 40.0).abs() < 1e-9);
        assert!((ppnl.pools[3].pct_in_profit - 100.0).abs() < 1e-9);
        // Ironwood single-day deposit at $475 must report exact $475, NOT snapped bucket center.
        assert!((ppnl.pools[4].realized_price - 475.0).abs() < 1e-9);
        assert!((ppnl.pools[4].pct_in_profit - 0.0).abs() < 1e-9);

        assert!(build_transparent_pnl(&cohorts, &prices, 0.0, "test").is_none());
        assert!(build_pool_pnl(&daily, &cohorts, &prices, -1.0, "test").is_none());
    }

    // --- 4. Founders' Reward USD Valuation ---

    #[test]
    fn founders_valuation_watermark_and_unpriced_tracking() {
        let days = vec![
            FoundersDayInput {
                date: "2018-01-01".to_string(),
                block_start: 100_000,
                block_end: 100_009, // 10 blocks @ 2.5 ZEC = 25 ZEC
            },
            // Overlapping range (100_008..=100_019) must not double-count 100_008..=100_009!
            FoundersDayInput {
                date: "2018-01-02".to_string(),
                block_start: 100_008,
                block_end: 100_019, // 10 new blocks @ 2.5 ZEC = 25 ZEC
            },
            FoundersDayInput {
                date: "2018-01-03".to_string(),
                block_start: 100_020,
                block_end: 100_029, // 10 blocks @ 2.5 ZEC = 25 ZEC (zero price -> unpriced)
            },
            // Post-halving day dropped.
            FoundersDayInput {
                date: "2020-11-19".to_string(),
                block_start: FIRST_HALVING_HEIGHT,
                block_end: FIRST_HALVING_HEIGHT + 100,
            },
        ];

        let mut prices = BTreeMap::new();
        prices.insert("2018-01-01".to_string(), 10.0);
        // 2018-01-02 intentionally missing: must NOT forward-fill $10!
        prices.insert("2018-01-03".to_string(), 0.0);

        let v = value_founders_reward(&days, &prices, "test");
        assert_eq!(v.days.len(), 3);
        assert_eq!(v.total_zat, fr_zat_in_range(100_000, 100_029));
        assert_eq!(v.priced_zat, zec(25));
        assert_eq!(v.unpriced_zat, zec(50));
        assert!((v.total_usd - 250.0).abs() < 1e-9);
        assert_eq!(v.avg_price_usd, Some(10.0));
        assert_eq!(v.days[1].block_start, 100_010);
        assert_eq!(v.days[1].usd, None);
        assert_eq!(v.days[2].usd, None);
        assert!(v.days.last().unwrap().block_end <= LAST_FR_HEIGHT);
    }

    // --- 5. Price-Adjusted Adoption Beta Indexes ---

    #[test]
    fn adoption_beta_removes_exact_price_elasticity_and_splits_qtd() {
        let mut days = Vec::new();
        let mut cur = d("2022-01-01");
        while cur <= d("2025-11-07") {
            let m = ((cur.year() - 2022) * 12 + cur.month0() as i32) as usize;
            let p = 50.0 * (1.0 + 0.3 * ((m as f64) * 0.9).sin()) * (1.0 + m as f64 * 0.02);
            let tx = 1000.0 * p.powf(0.8);
            days.push(AdoptionDayInput {
                date: cur.format("%Y-%m-%d").to_string(),
                supply: 16_000_000.0,
                shielded_zec: 2_000_000.0,
                tx_count: tx + 100.0,
                block_count: 100.0,
                shielded_tx: tx / 2.0,
                new_addresses: 500.0,
                zec_usd: p,
                realized_price: p / 2.0,
            });
            cur += Duration::days(1);
        }

        let report = build_adoption_report(&days, false, "test");
        assert_eq!(report.through.as_deref(), Some("2025-11-07"));
        assert_eq!(report.metrics.len(), 5, "new addresses excluded");

        let tx_row = report
            .metrics
            .iter()
            .find(|r| r.name == "Transactions / day")
            .unwrap();
        assert_eq!(tx_row.quarters.len(), ADOPTION_QUARTERS);
        assert_eq!(tx_row.quarters.last().unwrap().label, "2025 Q3");
        assert_eq!(tx_row.qtd.as_ref().unwrap().label, "2025 Q4");
        assert_eq!(tx_row.months.len(), 12);
        assert_eq!(tx_row.months.last().unwrap().label, "2025-10");

        let fit = tx_row.spot_fit.expect("45 complete months >= 12 pairs");
        assert!((fit.beta - 0.8).abs() < 0.01, "got beta {}", fit.beta);
        assert!(fit.r2 > 0.99);
        let latest_idx = tx_row.spot_index_latest.unwrap();
        assert!((latest_idx - 100.0).abs() < 3.0, "got index {latest_idx}");
        assert_eq!(tx_row.spot_verdict, Some(AdoptionVerdict::InLine));

        // Verdict boundary checks.
        assert_eq!(AdoptionVerdict::from_index(110.0), AdoptionVerdict::Strong);
        assert_eq!(AdoptionVerdict::from_index(109.9), AdoptionVerdict::InLine);
        assert_eq!(AdoptionVerdict::from_index(90.1), AdoptionVerdict::InLine);
        assert_eq!(AdoptionVerdict::from_index(90.0), AdoptionVerdict::Weak);

        // Including new addresses yields all 6 rows.
        let full = build_adoption_report(&days, true, "test");
        assert_eq!(full.metrics.len(), 6);
    }

    #[test]
    fn build_adoption_inputs_drops_latest_edge_day() {
        let daily = vec![
            DailyStats {
                date: "2025-01-01".to_string(),
                coinbase_zat: zec(100),
                end_pools: PoolBalances {
                    total_supply_zat: zec(100),
                    orchard_zat: zec(20),
                    ..Default::default()
                },
                ..Default::default()
            },
            DailyStats {
                date: "2025-01-02".to_string(),
                coinbase_zat: zec(50),
                end_pools: PoolBalances {
                    total_supply_zat: zec(150),
                    orchard_zat: zec(30),
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        let addrs = vec![DailyNewAddresses {
            date: "2025-01-01".to_string(),
            new_total: 42,
            ..Default::default()
        }];
        let mut prices = BTreeMap::new();
        prices.insert("2025-01-01".to_string(), 50.0);

        let inputs = build_adoption_inputs(&daily, &addrs, &prices);
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].date, "2025-01-01");
        assert_eq!(inputs[0].new_addresses, 42.0);
        assert!((inputs[0].realized_price - 50.0).abs() < 1e-9);
    }

    // --- 6. ZEC DCA Simulator ---

    #[test]
    fn dca_xirr_and_risk_stats_exact_conventions() {
        // Monthly DCA hand-computed.
        let prices = vec![
            (d("2020-01-01"), 10.0),
            (d("2020-02-01"), 20.0),
            (d("2020-03-01"), 40.0),
        ];
        let r = dca_series(&prices, d("2020-01-01"), 100.0, d("2020-03-01"), DcaFrequency::Monthly);
        assert_eq!(r.purchases.len(), 3);
        assert!((r.invested_usd - 300.0).abs() < 1e-12);
        assert!((r.final_coins - 17.5).abs() < 1e-12);
        assert!((r.final_value_usd - 700.0).abs() < 1e-12);

        // XIRR uses actual/365.0: doubling over 365 days -> 100%.
        let irr = xirr(&[(d("2021-01-01"), -100.0), (d("2022-01-01"), 200.0)]).unwrap();
        assert!((irr - 1.0).abs() < 1e-4, "got {irr}");
        assert_eq!(xirr(&[(d("2021-01-01"), -100.0), (d("2021-01-01"), 100.0)]), None);

        // Sharpe == ann_return / volatility, Sortino == ann_return / downside_deviation.
        let base = d("2024-01-01");
        let seq = [
            100.0, 108.0, 102.0, 115.0, 109.0, 121.0, 114.0, 128.0, 119.0, 133.0, 126.0, 141.0,
        ];
        let dated: Vec<(NaiveDate, f64)> = seq
            .iter()
            .enumerate()
            .map(|(i, &p)| (base + Duration::days(i as i64), p))
            .collect();
        let rs = risk_stats(&dated, base, base + Duration::days(11));
        assert!(
            (rs.ann_return.unwrap() / rs.volatility.unwrap() - rs.sharpe.unwrap()).abs() < 1e-9
        );
        assert!(
            (rs.ann_return.unwrap() / rs.downside_deviation.unwrap() - rs.sortino.unwrap()).abs()
                < 1e-9
        );

        // Full report clamps start to zec_launch_date().
        let mut price_map = BTreeMap::new();
        for (dt, p) in &dated {
            price_map.insert(dt.format("%Y-%m-%d").to_string(), *p);
        }
        let rep = build_zec_dca_report(
            &price_map,
            d("2015-01-01"),
            base + Duration::days(11),
            100.0,
            DcaFrequency::Daily,
            "test",
        );
        assert_eq!(rep.start, zec_launch_date());
        assert_eq!(rep.result.purchases.len(), 12);
        assert!(rep.multiple.unwrap() > 1.0);
    }

    // --- 7. USD Tx-Value Rebinning ---

    #[test]
    fn rebin_tx_values_usd_histogram_cdf_and_percentiles() {
        let mut prices = BTreeMap::new();
        prices.insert("2025-01-01".to_string(), 50.0);
        prices.insert("2025-01-02".to_string(), 100.0);

        // Bucket 160 -> 10^(160.5/20) zat ≈ 1.05925 ZEC -> ~$52.96 on day 1, ~$105.93 on day 2.
        // Bucket 180 -> 10^(180.5/20) zat ≈ 10.5925 ZEC -> ~$529.63 on day 1.
        let rows = vec![
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: 160,
                tx_count: 6,
                total_zat: zec(6),
            },
            TxValueHistInput {
                date: "2025-01-02".to_string(),
                bucket: 160,
                tx_count: 2,
                total_zat: zec(2),
            },
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: 180,
                tx_count: 2,
                total_zat: zec(20),
            },
            // Unpriced day ignored.
            TxValueHistInput {
                date: "2025-01-03".to_string(),
                bucket: 160,
                tx_count: 100,
                total_zat: zec(100),
            },
        ];

        let dist = rebin_tx_values_usd(&rows, &prices, "test");
        assert_eq!(dist.total_tx, 10);
        // 6*50 + 2*100 + 20*50 = 1500 USD.
        assert!((dist.total_usd - 1500.0).abs() < 1e-9);
        assert_eq!(dist.hist.iter().map(|b| b.count).sum::<i64>(), 10);
        assert!(!dist.cdf.is_empty());
        let last_cdf = dist.cdf.last().unwrap();
        assert!((last_cdf.tx - 1.0).abs() < 1e-12);
        assert!((last_cdf.value - 1.0).abs() < 1e-12);

        let p = dist.pooled.expect("pooled percentiles");
        assert!(p.p10 <= p.p50 && p.p50 <= p.p90 && p.p90 <= p.p999);
        // 50th percentile (rank 5 of 10) lands in the first entry (~$52.96).
        let mid1 = 10f64.powf(160.5 / 20.0) / 1e8 * 50.0;
        assert!((p.p50 - mid1).abs() < 1e-9);
    }

    // --- 8. Simple Hybrid USD Helpers ---

    #[test]
    fn simple_hybrid_usd_helpers() {
        assert!((market_cap_usd(zec(16_000_000), 50.0) - 800_000_000.0).abs() < 1e-6);
        assert!((fdv_usd(50.0) - 1_050_000_000.0).abs() < 1e-6);
        assert!((daily_fees_usd(150_000_000, 40.0) - 60.0).abs() < 1e-9);
        assert!((ironwood_usd_per_day(zec(1_000), 475.0) - 475_000.0).abs() < 1e-6);
    }

    // --- Additional Edge-Case Parity Tests ---

    #[test]
    fn mvrv_z_missing_realized_cap_is_gap_not_record_high() {
        let mut days: Vec<ValuationDay> = (0..400)
            .map(|i| ValuationDay {
                date: format!("d{i}"),
                market_cap: 1e9 + i as f64 * 1e6,
                realized_cap: 5e8,
                issuance_zec: 0.0,
                price: 1.0,
            })
            .collect();
        days[380].realized_cap = 0.0;
        let z = mvrv_z(&days, MIN_OBS);
        assert!(z[380].is_none());
        assert!(z[381].is_some());
    }

    #[test]
    fn puell_nu6_lockbox_continuity_and_zero_window_guard() {
        let d_supply = vec![1789.0; 800];
        let coinbase: Vec<f64> = (0..800).map(|i| if i < 500 { 1789.0 } else { 1574.0 }).collect();
        let p_sup = puell(&d_supply, 365);
        let p_cb = puell(&coinbase, 365);
        for item in &p_sup[364..800] {
            assert!((item.unwrap() - 1.0).abs() < 1e-9);
        }
        let max_drift = p_cb[500..800]
            .iter()
            .filter_map(|x| *x)
            .map(|v| (v - 1.0).abs())
            .fold(0.0, f64::max);
        assert!(max_drift > 0.05);
        assert!(puell(&d_supply, 0).iter().all(Option::is_none));
    }

    #[test]
    fn dca_frequencies_pre_listing_collapse_and_zero_volatility_guard() {
        // Weekly anchors subsequent buys to Monday (2020-01-01 is Wednesday).
        let wk_prices = vec![
            (d("2020-01-01"), 10.0),
            (d("2020-01-06"), 11.0),
            (d("2020-01-13"), 12.0),
        ];
        let wk = dca_series(&wk_prices, d("2020-01-01"), 10.0, d("2020-01-13"), DcaFrequency::Weekly);
        assert_eq!(
            wk.purchases.iter().map(|p| p.date).collect::<Vec<_>>(),
            vec![d("2020-01-01"), d("2020-01-06"), d("2020-01-13")]
        );

        // Quarterly anchors subsequent buys to Q2 (Apr 1) and Q3 (Jul 1).
        let qt_prices = vec![
            (d("2020-02-15"), 10.0),
            (d("2020-04-01"), 11.0),
            (d("2020-07-01"), 12.0),
        ];
        let qt = dca_series(
            &qt_prices,
            d("2020-02-15"),
            10.0,
            d("2020-07-01"),
            DcaFrequency::Quarterly,
        );
        assert_eq!(
            qt.purchases.iter().map(|p| p.date).collect::<Vec<_>>(),
            vec![d("2020-02-15"), d("2020-04-01"), d("2020-07-01")]
        );

        // Pre-listing gap collapses into one purchase at the first real date.
        let pre = vec![(d("2020-04-10"), 1.0), (d("2020-05-01"), 2.0)];
        let collapsed =
            dca_series(&pre, d("2018-01-01"), 100.0, d("2020-05-01"), DcaFrequency::Monthly);
        assert_eq!(collapsed.purchases.len(), 2);
        assert_eq!(collapsed.purchases[0].date, d("2020-04-10"));

        // Constant daily growth => std ≈ 0 => Sharpe & Sortino are None, never inf.
        let flat = vec![
            (d("2020-01-01"), 100.0),
            (d("2020-01-02"), 110.0),
            (d("2020-01-03"), 121.0),
            (d("2020-01-04"), 133.1),
        ];
        let rs = risk_stats(&flat, d("2020-01-01"), d("2020-01-04"));
        assert_eq!(rs.sharpe, None);
        assert_eq!(rs.sortino, None);
        assert_eq!(rs.volatility, None);
        assert!(rs.ann_return.is_some());

        // Frequency parser & round-trip.
        assert_eq!(DcaFrequency::parse("daily").as_str(), "daily");
        assert_eq!(DcaFrequency::parse("weekly").as_str(), "weekly");
        assert_eq!(DcaFrequency::parse("quarterly").as_str(), "quarterly");
        assert_eq!(DcaFrequency::parse("unknown").as_str(), "monthly");
    }

    #[test]
    fn founders_empty_and_swallowed_day_and_adoption_short_history() {
        let empty_fr = value_founders_reward(&[], &BTreeMap::new(), "test");
        assert!(empty_fr.days.is_empty());
        assert_eq!(empty_fr.total_zat, 0);
        assert_eq!(empty_fr.avg_price_usd, None);

        // Swallowed day inside earlier range emits no row.
        let swallowed = vec![
            FoundersDayInput {
                date: "2020-07-10".to_string(),
                block_start: 700_000,
                block_end: 700_019,
            },
            FoundersDayInput {
                date: "2020-07-11".to_string(),
                block_start: 700_005,
                block_end: 700_015,
            },
            FoundersDayInput {
                date: "2020-07-12".to_string(),
                block_start: 700_020,
                block_end: 700_029,
            },
        ];
        let mut p = BTreeMap::new();
        p.insert("2020-07-10".to_string(), 50.0);
        p.insert("2020-07-12".to_string(), 50.0);
        let fr = value_founders_reward(&swallowed, &p, "test");
        assert_eq!(fr.days.len(), 2);
        assert_eq!(fr.total_zat, fr_zat_in_range(700_000, 700_029));

        // Short adoption history (< 12 month pairs) yields None fits without panicking.
        let short_days = vec![
            AdoptionDayInput {
                date: "2025-01-31".to_string(),
                supply: 16_000_000.0,
                shielded_zec: 1_000_000.0,
                tx_count: 1000.0,
                block_count: 100.0,
                shielded_tx: 500.0,
                new_addresses: 50.0,
                zec_usd: 40.0,
                realized_price: 35.0,
            },
            AdoptionDayInput {
                date: "2025-02-28".to_string(),
                supply: 16_000_000.0,
                shielded_zec: 1_100_000.0,
                tx_count: 1100.0,
                block_count: 100.0,
                shielded_tx: 550.0,
                new_addresses: 60.0,
                zec_usd: 45.0,
                realized_price: 36.0,
            },
        ];
        let ad = build_adoption_report(&short_days, true, "test");
        assert_eq!(ad.metrics.len(), 6);
        assert!(ad.metrics.iter().all(|m| m.spot_fit.is_none()));
        assert!(build_adoption_report(&[], true, "test").metrics.is_empty());

        // Empty tx-value USD rebinning returns clean empty distribution.
        let empty_dist = rebin_tx_values_usd(&[], &BTreeMap::new(), "test");
        assert_eq!(empty_dist.total_tx, 0);
        assert_eq!(empty_dist.total_usd, 0.0);
        assert!(empty_dist.pooled.is_none());
        assert!(empty_dist.hist.is_empty());
        assert!(empty_dist.cdf.is_empty());
    }

    #[test]
    fn dca_truncated_one_year_history_omits_inception_and_five_year_cagr() {
        let end = d("2025-12-31");
        let start = end - Duration::days(365);
        let mut prices = BTreeMap::new();
        let mut cur = start;
        let mut i = 0;
        while cur <= end {
            // Smooth upward drift from $30 to $60 over 1 year.
            let p = 30.0 + (i as f64 / 365.0) * 30.0;
            prices.insert(cur.format("%Y-%m-%d").to_string(), p);
            cur += Duration::days(1);
            i += 1;
        }

        let rep = build_zec_dca_report(&prices, start, end, 100.0, DcaFrequency::Monthly, "test");
        assert_eq!(
            rep.cagr_inception, None,
            "1-year price history must not fabricate inception CAGR"
        );
        assert_eq!(
            rep.risk_inception,
            DcaRiskStats::default(),
            "1-year price history must not fabricate inception risk stats"
        );
        assert_eq!(
            rep.cagr_five_year, None,
            "1-year price history must not fabricate 5-year CAGR"
        );
        assert!(
            rep.cagr_one_year.is_some(),
            "1-year price history covers 1-year window"
        );
        assert!(rep.cagr_selected.is_some());
        assert!(rep.risk_selected.ann_return.is_some());
    }

    #[test]
    fn rebin_tx_values_usd_guards_extreme_buckets_and_non_positive_amounts() {
        let mut prices = BTreeMap::new();
        prices.insert("2025-01-01".to_string(), 50.0);

        let rows = vec![
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: i64::MAX,
                tx_count: 1,
                total_zat: zec(1),
            },
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: 6400,
                tx_count: 1,
                total_zat: zec(1),
            },
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: -7000,
                tx_count: 1,
                total_zat: zec(1),
            },
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: 160,
                tx_count: 2,
                total_zat: 0, // non-positive total_zat skipped
            },
            TxValueHistInput {
                date: "2025-01-01".to_string(),
                bucket: 160,
                tx_count: 2,
                total_zat: zec(2),
            },
        ];

        let dist = rebin_tx_values_usd(&rows, &prices, "test");
        assert_eq!(dist.total_tx, 2);
        assert!((dist.total_usd - 100.0).abs() < 1e-9);
        assert!(dist.pooled.is_some());
        assert!(!dist.cdf.is_empty());
    }
}
