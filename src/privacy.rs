//! Pure, I/O-free Zcash privacy forensics, anonymity-set heuristics, block
//! pace analytics, Wall of Shame round-trip detection, and on-chain news /
//! anomaly detection.
//!
//! Every algorithm in this module maintains 100% numerical and semantic parity
//! with `zecstats` while remaining completely decoupled from SQLite, HTTP, or
//! external price feeds (price-dependent features activate cleanly when
//! `zec_usd` is supplied and degrade to pure on-chain ZEC mode when omitted).

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;

use anyhow::{Result, bail};
use chrono::{Datelike, Duration, NaiveDate, Weekday};
use serde::{Deserialize, Serialize};

use crate::consensus::{
    FEE_THRESHOLD_ZAT, NU7_HEIGHT, Pool, ZATOSHIS_PER_ZEC, blocks_per_day_at, hashrate_on_date,
    zat_to_zec, zec_to_zat,
};
use crate::model::FlowDirection;

// ---------------------------------------------------------------------------
// 1. 24h Block Pace
// ---------------------------------------------------------------------------

/// Summary of recent block arrival pace over a 24-hour window.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockPace {
    pub blocks_24h: usize,
    pub median_gap_secs: i64,
}

/// Compute the 24-hour block count and median inter-block gap (in seconds) from
/// block timestamps ordered by ascending height.
///
/// Negative timestamp differences (caused by out-of-order miner clocks) are
/// clamped to `0`. Returns `None` when fewer than 2 blocks are provided.
pub fn compute_block_pace(ordered_block_times: &[i64]) -> Option<BlockPace> {
    if ordered_block_times.len() < 2 {
        return None;
    }
    let mut gaps: Vec<i64> = ordered_block_times
        .windows(2)
        .map(|w| (w[1] - w[0]).max(0))
        .collect();
    gaps.sort_unstable();
    Some(BlockPace {
        blocks_24h: ordered_block_times.len(),
        median_gap_secs: gaps[gaps.len() / 2],
    })
}

// ---------------------------------------------------------------------------
// 2. Orchard Turnstile Forensics (`/api/inflation`)
// ---------------------------------------------------------------------------

/// UTC date the Orchard counterfeiting bug was publicly disclosed.
pub const ORCHARD_DISCLOSURE_DATE: &str = "2026-06-05";

/// UTC date the Orchard counterfeiting patch was released.
pub const ORCHARD_PATCH_DATE: &str = "2026-06-01";

/// UTC date the Orchard counterfeiting bug was initially discovered.
pub const ORCHARD_FOUND_DATE: &str = "2026-05-29";

/// First significant (decimal) digit of `v` (`1..=9`), or `0` when `v == 0`.
pub fn leading_digit(v: i64) -> u8 {
    let mut u = v.unsigned_abs();
    if u == 0 {
        return 0;
    }
    while u >= 10 {
        u /= 10;
    }
    u as u8
}

/// Pearson correlation of `shield[t]` with `deshield[t + lag]` over the
/// overlapping indices.
///
/// Returns `None` when fewer than 3 overlapping pairs exist or either series
/// has zero variance over the overlap.
pub fn lagged_corr(shield: &[f64], deshield: &[f64], lag: i64) -> Option<f64> {
    let n = shield.len().min(deshield.len()) as i64;
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    for t in 0..n {
        let u = t + lag;
        if u >= 0 && u < n {
            xs.push(shield[t as usize]);
            ys.push(deshield[u as usize]);
        }
    }
    if xs.len() < 3 {
        return None;
    }
    let m = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / m;
    let my = ys.iter().sum::<f64>() / m;
    let mut num = 0.0;
    let mut dx = 0.0;
    let mut dy = 0.0;
    for i in 0..xs.len() {
        let a = xs[i] - mx;
        let b = ys[i] - my;
        num += a * b;
        dx += a * a;
        dy += b * b;
    }
    if dx <= 0.0 || dy <= 0.0 {
        return None;
    }
    let r = num / (dx.sqrt() * dy.sqrt());
    r.is_finite().then_some(r)
}

/// Per-UTC-day Orchard value-flow summary fed into [`build_orchard_forensics`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrchardDayFlowInput {
    pub date: String,
    pub transparent_in_zat: i64,
    pub transparent_out_zat: i64,
    pub all_in_zat: i64,
    pub all_out_zat: i64,
    pub end_orchard_zat: i64,
}

/// Full input bundle for [`build_orchard_forensics`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrchardForensicsParams {
    pub daily: Vec<OrchardDayFlowInput>,
    pub raw_all_in_zat: i64,
    pub raw_all_out_zat: i64,
    pub raw_tot_shield_zat: i64,
    pub raw_tot_deshield_zat: i64,
    pub latest_orchard_zat: i64,
    pub orchard_deshield_amounts_zat: Vec<i64>,
    pub bal_at_disclosure_zat: i64,
    pub deshield_since_zat: i64,
    pub migrate_since_zat: i64,
    pub post_disclosure_days: i64,
    pub pre_disclosure_365d_deshield_zat: i64,
}

/// Single day entry in `OrchardForensicsReport::series`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardSeriesPoint {
    pub date: String,
    pub shield: f64,
    pub deshield: f64,
    #[serde(rename = "in")]
    pub in_zec: f64,
    #[serde(rename = "out")]
    pub out_zec: f64,
    pub balance: f64,
}

/// Post-disclosure extraction and retention summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardDisclosureSummary {
    pub date: String,
    pub patch_date: String,
    pub found_date: String,
    pub balance_at_disclosure_zec: f64,
    pub current_balance_zec: f64,
    pub deshielded_since_zec: f64,
    pub migrated_since_zec: f64,
    pub extraction_fraction: f64,
    pub net_drain_fraction: f64,
    pub retained_fraction: f64,
    pub pre_deshield_rate_zec_day: f64,
    pub post_deshield_rate_zec_day: f64,
    pub deshield_acceleration: f64,
    pub max_daily_deshield_zec: f64,
    pub drain_days_at_peak_rate: f64,
}

/// Weight of an Inflation Suspicion Index component: either a numeric share or
/// `"override"` for a hard turnstile breach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum IndexWeight {
    Numeric(f64),
    Label(String),
}

/// One scored component of the composite Inflation Suspicion Index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardIndexComponent {
    pub key: String,
    pub label: String,
    pub score: f64,
    pub weight: IndexWeight,
}

/// Composite Inflation Suspicion Index (0..100) and its 4 sub-components.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardSuspicionIndex {
    pub isi: f64,
    pub components: Vec<OrchardIndexComponent>,
}

/// Hard turnstile conservation and balance-floor audit metrics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardTurnstileSummary {
    pub min_balance_zec: f64,
    pub min_reconstructed_zec: f64,
    pub ever_negative: bool,
    pub reconcile_gap_zec: f64,
    pub total_shield_zec: f64,
    pub total_deshield_zec: f64,
    pub deshield_shield_ratio: f64,
    pub days: usize,
    pub days_deshield_gt_shield: i64,
}

/// Single lag correlation entry in `OrchardMaskingSummary::lag_profile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LagCorrelation {
    pub lag: i64,
    pub r: Option<f64>,
}

/// Lagged shield/deshield correlation profile (`-7..=7` days).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardMaskingSummary {
    pub same_day_r: Option<f64>,
    pub peak_lag: i64,
    pub lag_profile: Vec<LagCorrelation>,
}

/// Observed vs. Benford-expected frequency for a single leading digit (`1..=9`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenfordDigit {
    pub digit: u8,
    pub observed: f64,
    pub expected: f64,
}

/// First-digit Benford's Law conformity summary for Orchard deshields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardBenfordSummary {
    pub n: u64,
    pub mad: f64,
    pub digits: Vec<BenfordDigit>,
}

/// Complete Orchard turnstile forensic report with exact `/api/inflation` JSON
/// schema parity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OrchardForensicsReport {
    pub series: Vec<OrchardSeriesPoint>,
    pub disclosure: OrchardDisclosureSummary,
    pub index: OrchardSuspicionIndex,
    pub turnstile: OrchardTurnstileSummary,
    pub masking: OrchardMaskingSummary,
    pub benford: OrchardBenfordSummary,
}

/// Compute the full Orchard turnstile forensic audit matching `/api/inflation`.
pub fn build_orchard_forensics(params: &OrchardForensicsParams) -> OrchardForensicsReport {
    let z = ZATOSHIS_PER_ZEC as f64;
    let mut series = Vec::with_capacity(params.daily.len());
    let mut cum_in: i128 = 0;
    let mut cum_out: i128 = 0;
    let mut min_balance = i64::MAX;
    let mut min_recon = i64::MAX;
    let mut shields = Vec::with_capacity(params.daily.len());
    let mut deshields = Vec::with_capacity(params.daily.len());
    let mut days_out_gt_in = 0i64;
    let mut last_bal = 0i64;

    for day in &params.daily {
        cum_in += day.all_in_zat as i128;
        cum_out += day.all_out_zat as i128;
        let recon = (cum_in - cum_out).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        if recon < min_recon {
            min_recon = recon;
        }
        // Carry forward the previous positive node balance when a day lacks a
        // daily_stats snapshot (0), while still preserving negative values so a
        // real turnstile breach surfaces immediately.
        let node_bal = if day.end_orchard_zat != 0 {
            last_bal = day.end_orchard_zat;
            day.end_orchard_zat
        } else {
            last_bal
        };
        if node_bal < min_balance {
            min_balance = node_bal;
        }
        let shield_zec = day.transparent_in_zat as f64 / z;
        let deshield_zec = day.transparent_out_zat as f64 / z;
        shields.push(shield_zec);
        deshields.push(deshield_zec);
        if day.transparent_out_zat > day.transparent_in_zat {
            days_out_gt_in += 1;
        }
        series.push(OrchardSeriesPoint {
            date: day.date.clone(),
            shield: shield_zec,
            deshield: deshield_zec,
            in_zec: day.all_in_zat as f64 / z,
            out_zec: day.all_out_zat as f64 / z,
            balance: node_bal as f64 / z,
        });
    }

    let reconcile_gap = ((params.raw_all_in_zat as i128 - params.raw_all_out_zat as i128)
        - params.latest_orchard_zat as i128)
        .unsigned_abs()
        .min(i64::MAX as u128) as i64;

    // Masking test: lagged correlations over -7..=7 days.
    let lag_profile: Vec<LagCorrelation> = (-7..=7)
        .map(|lag| LagCorrelation {
            lag,
            r: lagged_corr(&shields, &deshields, lag),
        })
        .collect();
    let peak_lag = lag_profile
        .iter()
        .filter_map(|p| p.r.map(|r| (p.lag, r)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(lag, _)| lag)
        .unwrap_or(0);
    let same_day_r = lagged_corr(&shields, &deshields, 0);

    // Benford's-law first-digit distribution of Orchard->transparent deshields
    // >= 0.001 ZEC (100,000 zat, excluding fee dust).
    let mut bf = [0u64; 10];
    let mut nb = 0u64;
    for &amt in &params.orchard_deshield_amounts_zat {
        if amt >= FEE_THRESHOLD_ZAT {
            let dgt = leading_digit(amt);
            if (1..=9).contains(&dgt) {
                bf[dgt as usize] += 1;
                nb += 1;
            }
        }
    }
    let mut mad = 0.0f64;
    let digits: Vec<BenfordDigit> = (1u8..=9)
        .map(|d| {
            let expected = (1.0 + 1.0 / d as f64).log10();
            let observed = if nb > 0 {
                bf[d as usize] as f64 / nb as f64
            } else {
                0.0
            };
            mad += (observed - expected).abs();
            BenfordDigit {
                digit: d,
                observed,
                expected,
            }
        })
        .collect();
    mad /= 9.0;

    // Post-disclosure extraction & retention.
    let post_days = params.post_disclosure_days.max(1);
    let pre_rate = params.pre_disclosure_365d_deshield_zat as f64 / 365.0 / z;
    let post_rate = params.deshield_since_zat as f64 / post_days as f64 / z;
    let current_orchard = params.latest_orchard_zat as f64 / z;
    let extraction_fraction = if params.bal_at_disclosure_zat > 0 {
        params.deshield_since_zat as f64 / params.bal_at_disclosure_zat as f64
    } else {
        0.0
    };
    let net_drain = (params.bal_at_disclosure_zat as i128
        - params.latest_orchard_zat as i128
        - params.migrate_since_zat as i128)
        .max(0) as f64;
    let net_drain_fraction = if params.bal_at_disclosure_zat > 0 {
        net_drain / params.bal_at_disclosure_zat as f64
    } else {
        0.0
    };
    let retained_fraction = 1.0 - net_drain_fraction;
    let sustain_rate = post_rate.max(pre_rate).max(1e-9);
    let drain_days = current_orchard / sustain_rate;
    let max_daily_deshield = deshields.iter().copied().fold(0.0_f64, f64::max);

    // Composite Inflation Suspicion Index (0..100).
    let clamp01 = |x: f64| x.clamp(0.0, 1.0);
    let mean = |v: &[f64]| {
        if v.is_empty() {
            0.0
        } else {
            v.iter().sum::<f64>() / v.len() as f64
        }
    };
    let pos_vals: Vec<f64> = [1, 2, 3]
        .into_iter()
        .filter_map(|l| lagged_corr(&shields, &deshields, l))
        .collect();
    let neg_vals: Vec<f64> = [-1, -2, -3]
        .into_iter()
        .filter_map(|l| lagged_corr(&shields, &deshields, l))
        .collect();
    let pos = mean(&pos_vals);
    let neg = mean(&neg_vals);
    let c_masking = clamp01((pos - neg) / 0.15);
    let accel = if pre_rate > 1e-9 {
        post_rate / pre_rate
    } else {
        1.0
    };
    let c_extract = clamp01(net_drain_fraction / 0.50).max(clamp01((accel - 1.0) / 4.0));
    let c_benford = clamp01((mad - 0.008) / 0.020);
    let breach: f64 = if min_balance < 0 || min_recon < 0 || reconcile_gap as f64 / z > 100.0 {
        1.0
    } else {
        0.0
    };
    let isi = 100.0 * breach.max(0.50 * c_masking + 0.35 * c_extract + 0.15 * c_benford);

    OrchardForensicsReport {
        disclosure: OrchardDisclosureSummary {
            date: ORCHARD_DISCLOSURE_DATE.to_string(),
            patch_date: ORCHARD_PATCH_DATE.to_string(),
            found_date: ORCHARD_FOUND_DATE.to_string(),
            balance_at_disclosure_zec: params.bal_at_disclosure_zat as f64 / z,
            current_balance_zec: current_orchard,
            deshielded_since_zec: params.deshield_since_zat as f64 / z,
            migrated_since_zec: params.migrate_since_zat as f64 / z,
            extraction_fraction,
            net_drain_fraction,
            retained_fraction,
            pre_deshield_rate_zec_day: pre_rate,
            post_deshield_rate_zec_day: post_rate,
            deshield_acceleration: accel,
            max_daily_deshield_zec: max_daily_deshield,
            drain_days_at_peak_rate: drain_days,
        },
        index: OrchardSuspicionIndex {
            isi,
            components: vec![
                OrchardIndexComponent {
                    key: "turnstile_breach".to_string(),
                    label: "Turnstile breach (hard proof)".to_string(),
                    score: breach,
                    weight: IndexWeight::Label("override".to_string()),
                },
                OrchardIndexComponent {
                    key: "masking".to_string(),
                    label: "Masked-deshield signature".to_string(),
                    score: c_masking,
                    weight: IndexWeight::Numeric(0.50),
                },
                OrchardIndexComponent {
                    key: "extraction".to_string(),
                    label: "Post-disclosure net drain".to_string(),
                    score: c_extract,
                    weight: IndexWeight::Numeric(0.35),
                },
                OrchardIndexComponent {
                    key: "benford".to_string(),
                    label: "Amount anomaly (Benford)".to_string(),
                    score: c_benford,
                    weight: IndexWeight::Numeric(0.15),
                },
            ],
        },
        turnstile: OrchardTurnstileSummary {
            min_balance_zec: if min_balance == i64::MAX {
                0.0
            } else {
                min_balance as f64 / z
            },
            min_reconstructed_zec: if min_recon == i64::MAX {
                0.0
            } else {
                min_recon as f64 / z
            },
            ever_negative: min_balance < 0 || min_recon < 0,
            reconcile_gap_zec: reconcile_gap as f64 / z,
            total_shield_zec: params.raw_tot_shield_zat as f64 / z,
            total_deshield_zec: params.raw_tot_deshield_zat as f64 / z,
            deshield_shield_ratio: if params.raw_tot_shield_zat > 0 {
                params.raw_tot_deshield_zat as f64 / params.raw_tot_shield_zat as f64
            } else {
                0.0
            },
            days: series.len(),
            days_deshield_gt_shield: days_out_gt_in,
        },
        masking: OrchardMaskingSummary {
            same_day_r,
            peak_lag,
            lag_profile,
        },
        benford: OrchardBenfordSummary {
            n: nb,
            mad,
            digits,
        },
        series,
    }
}

// ---------------------------------------------------------------------------
// 3. Amount Usage & Suggest (`src/sync/amounts.rs` + `/api/amount-suggest`)
// ---------------------------------------------------------------------------

/// Default recent calendar-day lookback window for the amount-usage index.
pub const AMOUNT_RECENT_DAYS: i64 = 365;

/// Number of significant figures used to bucket ZEC amounts in `amount_usage`.
pub const AMOUNT_SIG_FIGS: i32 = 4;

/// Number of blocks spanning approximately `days` ending at `tip`, accounting
/// for Blossom's 150s -> 75s spacing and NU7's 75s -> 25s spacing change.
pub fn recent_window_blocks(tip: i64, days: i64) -> i64 {
    let bpd = blocks_per_day_at(tip.max(0) as u64) as i64;
    if tip < NU7_HEIGHT {
        return bpd * days;
    }
    let post = tip - NU7_HEIGHT;
    let post_bpd = blocks_per_day_at(NU7_HEIGHT as u64) as i64;
    let max_post = post_bpd * days;
    if post >= max_post {
        max_post
    } else {
        let rem_days = days - post / post_bpd;
        let pre_nu7_bpd = blocks_per_day_at((NU7_HEIGHT - 1) as u64) as i64;
        post + rem_days * pre_nu7_bpd
    }
}

/// Round a positive zatoshi amount to [`AMOUNT_SIG_FIGS`] (4) significant
/// figures in zatoshi space. Non-positive inputs pass through unchanged.
pub fn round_sig_zat(zat: i64) -> i64 {
    if zat <= 0 {
        return zat;
    }
    let v = zat as f64;
    let d = (AMOUNT_SIG_FIGS as f64 - 1.0) - v.log10().floor();
    let f = 10f64.powf(d);
    ((v * f).round() / f).round() as i64
}

/// Aggregated shield/deshield counts for one 4-sig-fig rounded amount bucket.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmountUsageRow {
    pub rounded_zat: i64,
    pub shield_count: i64,
    pub deshield_count: i64,
}

/// Aggregate raw `(direction, amount_zat)` flows into sorted 4-sig-fig
/// [`AmountUsageRow`] buckets. Non-positive amounts are ignored.
pub fn aggregate_amount_usage(flows: &[(FlowDirection, i64)]) -> Vec<AmountUsageRow> {
    let mut map: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for &(dir, zat) in flows {
        if zat <= 0 {
            continue;
        }
        let rz = round_sig_zat(zat);
        let entry = map.entry(rz).or_insert((0, 0));
        match dir {
            FlowDirection::Shield => entry.0 += 1,
            FlowDirection::Deshield => entry.1 += 1,
        }
    }
    map.into_iter()
        .map(|(rounded_zat, (shield_count, deshield_count))| AmountUsageRow {
            rounded_zat,
            shield_count,
            deshield_count,
        })
        .collect()
}

/// One candidate blend-in amount returned by [`suggest_amounts`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct AmountSuggestOption {
    pub amount: f64,
    pub count: i64,
    pub matched: bool,
    pub delta_pct: f64,
}

/// Response report for `/api/amount-suggest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AmountSuggestReport {
    pub query_amount: f64,
    pub direction: FlowDirection,
    pub rounded_to: f64,
    pub yours: Option<AmountSuggestOption>,
    pub options: Vec<AmountSuggestOption>,
}

/// Find the 50 nearest actively-used rounded amounts to `amount_zec` for the
/// requested `direction`, matching `/api/amount-suggest`.
///
/// Validates `0 < amount_zec <= 1e9` and rejects sub-half-zatoshi values that
/// round to `0` zatoshis.
pub fn suggest_amounts(
    usage: &[AmountUsageRow],
    amount_zec: f64,
    direction: FlowDirection,
) -> Result<AmountSuggestReport> {
    if !amount_zec.is_finite() || amount_zec <= 0.0 || amount_zec > 1e9 {
        bail!("enter an amount between 0 and 1,000,000,000 ZEC");
    }
    let target = round_sig_zat(zec_to_zat(amount_zec));
    if target <= 0 {
        bail!("enter an amount between 0 and 1,000,000,000 ZEC");
    }

    let dir_count = |r: &AmountUsageRow| match direction {
        FlowDirection::Shield => r.shield_count,
        FlowDirection::Deshield => r.deshield_count,
    };

    let yours = usage
        .iter()
        .find(|r| r.rounded_zat == target)
        .map(|r| AmountSuggestOption {
            amount: zat_to_zec(r.rounded_zat),
            count: dir_count(r),
            matched: r.shield_count > 0 && r.deshield_count > 0,
            delta_pct: 0.0,
        });

    let mut candidates: Vec<&AmountUsageRow> =
        usage.iter().filter(|r| dir_count(r) > 0).collect();
    candidates.sort_by_key(|r| ((r.rounded_zat - target).abs(), r.rounded_zat));
    candidates.truncate(50);

    let options = candidates
        .into_iter()
        .map(|r| AmountSuggestOption {
            amount: zat_to_zec(r.rounded_zat),
            count: dir_count(r),
            matched: r.shield_count > 0 && r.deshield_count > 0,
            delta_pct: ((r.rounded_zat as f64 - target as f64) / target as f64 * 1e4).round()
                / 100.0,
        })
        .collect();

    Ok(AmountSuggestReport {
        query_amount: amount_zec,
        direction,
        rounded_to: zat_to_zec(target),
        yours,
        options,
    })
}

// ---------------------------------------------------------------------------
// 4. Privacy Suggestions (`src/sync/suggest.rs`)
// ---------------------------------------------------------------------------

/// Lower bound (ZEC) below which dust flows are excluded from candidate counts.
pub const SUGGEST_MIN_ZEC: f64 = 0.025;

/// Upper bound (ZEC) for round privacy-suggestion candidates.
pub const SUGGEST_MAX_ZEC: f64 = 10_000.0;

/// The 21 canonical round ZEC amounts (`1, 2, 2.5, 5 × 10^-1..=4` <= 10,000),
/// ascending and deduplicated.
pub fn privacy_candidates() -> Vec<f64> {
    let bases = [1.0, 2.0, 2.5, 5.0];
    let mut c = Vec::new();
    for k in -1..=4 {
        let scale = 10f64.powi(k);
        for &b in &bases {
            let v = b * scale;
            if v > 0.0 && v <= SUGGEST_MAX_ZEC {
                c.push(v);
            }
        }
    }
    c.sort_by(|a, b| a.total_cmp(b));
    c.dedup_by(|a, b| (*a - *b).abs() < 1e-9);
    c
}

/// Index of the candidate closest to `amount_zec` in ratio (log) space, breaking
/// exact ties strictly in favor of the smaller candidate (`d < bd`).
pub fn nearest_candidate(cands: &[f64], amount_zec: f64) -> usize {
    let mut best = 0usize;
    let mut bd = f64::MAX;
    for (i, &v) in cands.iter().enumerate() {
        let d = if amount_zec > v {
            amount_zec / v
        } else {
            v / amount_zec
        };
        if d < bd {
            bd = d;
            best = i;
        }
    }
    best
}

fn suggest_bucket_of(v: f64) -> usize {
    if v < 1.0 {
        0
    } else if v < 10.0 {
        1
    } else if v < 100.0 {
        2
    } else if v < 1_000.0 {
        3
    } else {
        4
    }
}

/// One historical shield or deshield flow fed into [`build_privacy_suggestions`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyFlowEvent {
    pub height: i64,
    pub time: i64,
    pub direction: FlowDirection,
    pub amount_zat: i64,
}

/// One ranked round-amount suggestion within a magnitude bucket.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct PrivacySuggestionItem {
    pub amount: f64,
    pub count: i64,
    pub share_pct: f64,
    pub rank: usize,
    pub best_in_range: bool,
}

/// Magnitude bucket grouping shield and deshield anonymity-set leaders.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivacyBucket {
    pub label: String,
    pub shield: Vec<PrivacySuggestionItem>,
    pub deshield: Vec<PrivacySuggestionItem>,
}

/// A real recent shield/deshield amount paired with its nearest round candidate.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct RecentPrivacyFlow {
    pub height: i64,
    pub time: i64,
    pub amount: f64,
    pub round: Option<f64>,
}

/// Full privacy suggestions report matching `src/sync/suggest.rs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivacySuggestionsReport {
    pub buckets: Vec<PrivacyBucket>,
    pub shield_total: i64,
    pub deshield_total: i64,
    pub recent_shield: Vec<RecentPrivacyFlow>,
    pub recent_deshield: Vec<RecentPrivacyFlow>,
}

/// Build ranked round-amount anonymity-set suggestions and recent flow samples.
pub fn build_privacy_suggestions(
    all_flows: &[PrivacyFlowEvent],
    recent_limit: usize,
) -> PrivacySuggestionsReport {
    let cands = privacy_candidates();
    let mut shield_counts = vec![0i64; cands.len()];
    let mut deshield_counts = vec![0i64; cands.len()];
    let mut shield_total = 0i64;
    let mut deshield_total = 0i64;

    let mut recent_shield: Vec<RecentPrivacyFlow> = Vec::new();
    let mut recent_deshield: Vec<RecentPrivacyFlow> = Vec::new();

    for f in all_flows {
        if f.amount_zat <= 0 {
            continue;
        }
        let amt = zat_to_zec(f.amount_zat);
        let in_range = (SUGGEST_MIN_ZEC..=SUGGEST_MAX_ZEC).contains(&amt);
        let round = if in_range {
            let idx = nearest_candidate(&cands, amt);
            match f.direction {
                FlowDirection::Shield => {
                    shield_counts[idx] += 1;
                    shield_total += 1;
                }
                FlowDirection::Deshield => {
                    deshield_counts[idx] += 1;
                    deshield_total += 1;
                }
            }
            Some(cands[idx])
        } else {
            None
        };
        let entry = RecentPrivacyFlow {
            height: f.height,
            time: f.time,
            amount: amt,
            round,
        };
        match f.direction {
            FlowDirection::Shield => recent_shield.push(entry),
            FlowDirection::Deshield => recent_deshield.push(entry),
        }
    }

    recent_shield.sort_by(|a, b| b.height.cmp(&a.height).then_with(|| b.time.cmp(&a.time)));
    recent_shield.truncate(recent_limit);
    recent_deshield.sort_by(|a, b| b.height.cmp(&a.height).then_with(|| b.time.cmp(&a.time)));
    recent_deshield.truncate(recent_limit);

    finalize_privacy_suggestions(
        &cands,
        &shield_counts,
        &deshield_counts,
        shield_total,
        deshield_total,
        recent_shield,
        recent_deshield,
    )
}

/// Shared ranking and magnitude-bucketing finalizer used by both in-memory
/// [`build_privacy_suggestions`] and streaming [`crate::store::Store::load_privacy_suggestions`].
pub(crate) fn finalize_privacy_suggestions(
    cands: &[f64],
    shield_counts: &[i64],
    deshield_counts: &[i64],
    shield_total: i64,
    deshield_total: i64,
    recent_shield: Vec<RecentPrivacyFlow>,
    recent_deshield: Vec<RecentPrivacyFlow>,
) -> PrivacySuggestionsReport {
    let labels = [
        "0\u{2013}1 ZEC",
        "1\u{2013}10 ZEC",
        "10\u{2013}100 ZEC",
        "100\u{2013}1000 ZEC",
        "1000\u{2013}10000 ZEC",
    ];
    let mut bucket_raw_shield: Vec<Vec<(f64, i64)>> = vec![Vec::new(); labels.len()];
    let mut bucket_raw_deshield: Vec<Vec<(f64, i64)>> = vec![Vec::new(); labels.len()];

    for (i, &v) in cands.iter().enumerate() {
        let b = suggest_bucket_of(v);
        if shield_counts[i] > 0 {
            bucket_raw_shield[b].push((v, shield_counts[i]));
        }
        if deshield_counts[i] > 0 {
            bucket_raw_deshield[b].push((v, deshield_counts[i]));
        }
    }

    let finalize = |mut list: Vec<(f64, i64)>, total: i64| -> Vec<PrivacySuggestionItem> {
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.total_cmp(&b.0)));
        list.into_iter()
            .enumerate()
            .map(|(i, (amount, count))| PrivacySuggestionItem {
                amount,
                count,
                share_pct: ((count as f64 / total.max(1) as f64) * 1e4).round() / 100.0,
                rank: i + 1,
                best_in_range: i == 0,
            })
            .collect()
    };

    let buckets = labels
        .iter()
        .enumerate()
        .map(|(b, label)| PrivacyBucket {
            label: (*label).to_string(),
            shield: finalize(std::mem::take(&mut bucket_raw_shield[b]), shield_total),
            deshield: finalize(std::mem::take(&mut bucket_raw_deshield[b]), deshield_total),
        })
        .collect();

    PrivacySuggestionsReport {
        buckets,
        shield_total,
        deshield_total,
        recent_shield,
        recent_deshield,
    }
}

// ---------------------------------------------------------------------------
// 5. Wall of Shame (`src/sync/shame.rs` + pure-ZEC mode)
// ---------------------------------------------------------------------------

/// Maximum time gap (7 days) between a shield and a matching deshield.
pub const SHAME_WINDOW_SECS: i64 = 7 * 24 * 3600;

/// Maximum relative difference (0.5%) between shield and deshield amounts.
pub const SHAME_MATCH_TOL: f64 = 0.005;

/// Default minimum USD notional floor ($1,000) when pricing is enabled.
pub const SHAME_MIN_USD: f64 = 1_000.0;

/// Number of significant figures defining a "boring" round amount.
pub const SHAME_ROUND_SIG_FIGS: i32 = 2;

/// Tolerance (0.05%) around a 2-sig-fig value considered round / non-distinctive.
pub const SHAME_ROUND_TOL: f64 = 0.0005;

/// Default maximum number of incidents kept on the Wall of Shame.
pub const SHAME_MAX_INCIDENTS: usize = 500;

fn round_sig_f64(x: f64, sig: i32) -> f64 {
    if x <= 0.0 {
        return x;
    }
    let d = (sig as f64 - 1.0) - x.abs().log10().floor();
    let factor = 10f64.powf(d);
    (x * factor).round() / factor
}

/// Returns `true` when `x` sits within [`SHAME_ROUND_TOL`] (0.05%) of a
/// 2-significant-figure number (e.g., 100, 2500, $50k), or is non-positive.
pub fn is_shame_round(x: f64) -> bool {
    if x <= 0.0 || !x.is_finite() {
        return true;
    }
    let r = round_sig_f64(x, SHAME_ROUND_SIG_FIGS);
    (x - r).abs() / x <= SHAME_ROUND_TOL
}

/// Input flow leg for [`compute_wall_of_shame`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ShameFlowInput {
    pub height: i64,
    pub time: i64,
    pub pool: Pool,
    pub direction: FlowDirection,
    pub amount_zat: i64,
    pub usd_price: Option<f64>,
}

/// A detected distinctive shield -> deshield round-trip incident.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShameIncident {
    pub shield_height: i64,
    pub shield_time: i64,
    pub shield_pool: Pool,
    pub deshield_height: i64,
    pub deshield_time: i64,
    pub deshield_pool: Pool,
    pub amount_zat: i64,
    pub deshield_zat: i64,
    pub shield_usd: Option<f64>,
    pub deshield_usd: Option<f64>,
    pub mode: String,
    pub match_pct: f64,
    pub gap_seconds: i64,
}

/// Detect distinctive shield -> deshield round-trips within [`SHAME_WINDOW_SECS`].
///
/// - **Priced mode** (`min_usd = Some(floor)`): exact parity with
///   `src/sync/shame.rs` — requires `usd_price`, filters flows below `floor`
///   USD, matches unusual ZEC and/or USD amounts (`mode` in `"zec" | "usd" |
///   "both"`), and sorts by `shield_usd` descending.
/// - **Pure-ZEC node mode** (`min_usd = None`): requires no price feed, matches
///   strictly in ZEC (`mode = "zec"`), applies optional `min_zec` floor, and
///   sorts by `amount_zat` descending.
pub fn compute_wall_of_shame(
    flows: &[ShameFlowInput],
    min_usd: Option<f64>,
    min_zec: Option<f64>,
    max_incidents: usize,
) -> Vec<ShameIncident> {
    #[derive(Clone, Copy)]
    struct Prepared {
        height: i64,
        time: i64,
        pool: Pool,
        amount_zat: i64,
        zec: f64,
        usd: Option<f64>,
    }

    let priced_mode = min_usd.is_some();
    let mut shields: Vec<Prepared> = Vec::new();
    let mut deshields: Vec<Prepared> = Vec::new();

    for f in flows {
        if f.amount_zat <= 0 {
            continue;
        }
        let zec = zat_to_zec(f.amount_zat);
        if let Some(floor_zec) = min_zec
            && zec < floor_zec
        {
            continue;
        }
        let usd = f
            .usd_price
            .filter(|&p| p > 0.0 && p.is_finite())
            .map(|p| zec * p);
        if let Some(floor_usd) = min_usd {
            let Some(u) = usd else {
                continue;
            };
            if u < floor_usd {
                continue;
            }
        }
        let p = Prepared {
            height: f.height,
            time: f.time,
            pool: f.pool,
            amount_zat: f.amount_zat,
            zec,
            usd,
        };
        match f.direction {
            FlowDirection::Shield => shields.push(p),
            FlowDirection::Deshield => deshields.push(p),
        }
    }

    shields.sort_by_key(|f| (f.time, f.height));
    deshields.sort_by_key(|f| (f.time, f.height));
    let de_times: Vec<i64> = deshields.iter().map(|f| f.time).collect();

    let mut incidents: Vec<ShameIncident> = Vec::new();
    for s in &shields {
        let s_unusual_zec = !is_shame_round(s.zec);
        let s_unusual_usd = priced_mode && s.usd.is_some_and(|u| !is_shame_round(u));
        if !s_unusual_zec && !s_unusual_usd {
            continue;
        }

        let start = de_times.partition_point(|&t| t <= s.time);
        let mut best: Option<(Prepared, &'static str, f64)> = None;

        for d in &deshields[start..] {
            if d.time > s.time + SHAME_WINDOW_SECS {
                break;
            }
            let zec_diff = (d.zec - s.zec).abs() / s.zec;
            let zec_ok = s_unusual_zec && zec_diff <= SHAME_MATCH_TOL;

            let usd_diff = if priced_mode {
                match (s.usd, d.usd) {
                    (Some(su), Some(du)) if su > 0.0 => Some((du - su).abs() / su),
                    _ => None,
                }
            } else {
                None
            };
            let usd_ok = s_unusual_usd && usd_diff.is_some_and(|ud| ud <= SHAME_MATCH_TOL);

            if !zec_ok && !usd_ok {
                continue;
            }
            let (mode, diff): (&'static str, f64) = if zec_ok && usd_ok {
                ("both", zec_diff.min(usd_diff.unwrap()))
            } else if zec_ok {
                ("zec", zec_diff)
            } else {
                ("usd", usd_diff.unwrap())
            };
            if best.as_ref().is_none_or(|b| diff < b.2) {
                best = Some((*d, mode, diff));
            }
        }

        if let Some((d, mode, diff)) = best {
            incidents.push(ShameIncident {
                shield_height: s.height,
                shield_time: s.time,
                shield_pool: s.pool,
                deshield_height: d.height,
                deshield_time: d.time,
                deshield_pool: d.pool,
                amount_zat: s.amount_zat,
                deshield_zat: d.amount_zat,
                shield_usd: s.usd,
                deshield_usd: d.usd,
                mode: mode.to_string(),
                match_pct: diff * 100.0,
                gap_seconds: d.time - s.time,
            });
        }
    }

    if priced_mode {
        incidents.sort_by(|a, b| {
            b.shield_usd
                .unwrap_or(0.0)
                .total_cmp(&a.shield_usd.unwrap_or(0.0))
                .then_with(|| b.amount_zat.cmp(&a.amount_zat))
        });
    } else {
        incidents.sort_by(|a, b| {
            b.amount_zat
                .cmp(&a.amount_zat)
                .then_with(|| a.gap_seconds.cmp(&b.gap_seconds))
        });
    }
    incidents.truncate(max_incidents);
    incidents
}

// ---------------------------------------------------------------------------
// 6. On-Chain + Optional ZEC-Price News / Anomaly Detection (`src/sync/news.rs`)
// ---------------------------------------------------------------------------

const NEWS_COOLDOWN_DAYS: i64 = 14;
const NEWS_MOVER_COOLDOWN: i64 = 3;

/// Per-UTC-day metrics input for [`detect_news_history`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewsDayInput {
    pub date: String,
    pub tx_count: i64,
    pub tx_fully_shielded: i64,
    pub sapling_inflow_zat: i64,
    pub sapling_outflow_zat: i64,
    pub orchard_inflow_zat: i64,
    pub orchard_outflow_zat: i64,
    pub avg_difficulty: f64,
    pub end_supply_zat: i64,
    pub shielded_pool_zat: i64,
    pub zec_usd: Option<f64>,
    pub largest_cross_pool_migration: Option<(Pool, Pool, i64)>,
}

/// A detected on-chain or optional-price anomaly, mover, milestone, or record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewsEvent {
    pub date: String,
    pub event_type: String,
    pub theme: String,
    pub severity: String,
    pub importance: f64,
    pub headline: String,
    pub body: String,
    pub chart_id: String,
    pub metric_value: f64,
    pub z_score: f64,
}

fn commas(n: i64) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 && c != '-' {
            result.push(',');
        }
        result.push(c);
    }
    result.chars().rev().collect()
}

fn commas_f0(n: f64) -> String {
    commas(n.round() as i64)
}

fn fmt_count(n: f64) -> String {
    commas_f0(n)
}

fn fmt_zec(zec: f64) -> String {
    if zec.abs() >= 1e6 {
        format!("{:.2}M ZEC", zec / 1e6)
    } else {
        format!("{} ZEC", commas_f0(zec))
    }
}

fn fmt_usd(v: f64) -> String {
    if !v.is_finite() {
        return "\u{2014}".to_string();
    }
    let cents = (v * 100.0).round() as i64;
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!("{sign}${}.{:02}", commas((abs / 100) as i64), abs % 100)
}

fn fmt_pct(pct: f64) -> String {
    format!("{:.1}%", pct.abs())
}

fn fmt_hashrate_value(h: f64) -> String {
    if h >= 1e12 {
        format!("{:.2} TH/s", h / 1e12)
    } else if h >= 1e9 {
        format!("{:.2} GH/s", h / 1e9)
    } else if h >= 1e6 {
        format!("{:.2} MH/s", h / 1e6)
    } else if h >= 1e3 {
        format!("{:.2} kH/s", h / 1e3)
    } else {
        format!("{:.0} H/s", h)
    }
}

fn cap_first(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

/// Detect notable on-chain anomalies, 7-day movers, Monday weekly digests,
/// cross-pool migrations, all-time highs, 5% shielding milestones, and (when
/// `zec_usd` is provided) ZEC/USD price moves and price ATHs across a daily
/// history.
///
/// Zero BTC dependency: operates purely on Zcash chain metrics and optional
/// ZEC/USD prices. If `provisional_date` matches a day's date, downward
/// transaction/shielded-tx drops and all-time highs are suppressed for that day
/// and a provisional disclaimer is appended to its event bodies.
pub fn detect_news_history(
    days: &[NewsDayInput],
    provisional_date: Option<&str>,
) -> Vec<NewsEvent> {
    detect_news_history_with_prices(days, provisional_date, None)
}

/// Same as [`detect_news_history`], with an optional `full_price_map` covering
/// historical ZEC/USD daily closes beyond the synced `days` window.
///
/// When `full_price_map` is `Some(pm)`, `ath_price` checks against all prior
/// positive finite prices in `pm.range(..day.date.as_str())` and requires at
/// least 30 prior priced days in `pm`, preventing false price ATHs on partial
/// syncs.
pub fn detect_news_history_with_prices(
    days: &[NewsDayInput],
    provisional_date: Option<&str>,
    full_price_map: Option<&BTreeMap<String, f64>>,
) -> Vec<NewsEvent> {
    struct DayRecord<'a> {
        input: &'a NewsDayInput,
        parsed: Option<NaiveDate>,
        hashrate: f64,
        shield_zat: i64,
        deshield_zat: i64,
    }

    let mut ordered: Vec<DayRecord<'_>> = days
        .iter()
        .filter(|d| d.end_supply_zat > 0)
        .map(|d| DayRecord {
            input: d,
            parsed: NaiveDate::parse_from_str(&d.date, "%Y-%m-%d").ok(),
            hashrate: hashrate_on_date(d.avg_difficulty, &d.date),
            shield_zat: d.sapling_inflow_zat + d.orchard_inflow_zat,
            deshield_zat: d.sapling_outflow_zat + d.orchard_outflow_zat,
        })
        .collect();
    ordered.sort_by(|a, b| a.input.date.cmp(&b.input.date));

    let mut events: Vec<NewsEvent> = Vec::new();
    let mut last_emitted: HashMap<String, Option<NaiveDate>> = HashMap::new();
    let mut last_emitted_str: HashMap<String, String> = HashMap::new();

    let mean_std = |vals: &[f64]| -> (f64, f64) {
        let mean = vals.iter().sum::<f64>() / vals.len() as f64;
        let var = vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / vals.len() as f64;
        (mean, var.sqrt().max(1.0))
    };
    let imp_z = |z: f64| (z.abs() * 22.0).min(100.0);

    for (idx, cur) in ordered.iter().enumerate() {
        let date = &cur.input.date;
        let provisional = provisional_date.is_some_and(|p| p == date.as_str());
        let prior = &ordered[..idx];

        // Trailing 30-day window: strictly before `date`, >= date - 30 days.
        let window: Vec<&DayRecord<'_>> = match cur.parsed {
            Some(cur_d) => {
                let lo = cur_d - Duration::days(30);
                prior
                    .iter()
                    .rev()
                    .take_while(|p| p.parsed.is_none_or(|pd| pd >= lo))
                    .filter(|p| p.input.date < *date)
                    .collect()
            }
            None => prior
                .iter()
                .rev()
                .take(30)
                .filter(|p| p.input.date < *date)
                .collect(),
        };

        if window.len() < 7 {
            continue;
        }

        let mut emit = |event_type: &str,
                        theme: &str,
                        severity: &str,
                        importance: f64,
                        cooldown: i64,
                        headline: String,
                        mut body: String,
                        chart_id: &str,
                        metric_value: f64,
                        z_score: f64| {
            // Cooldown check: match SQL `date >= date(?2, '-{cooldown} days') AND date < ?2`.
            if let Some(prev_opt) = last_emitted.get(event_type) {
                let blocked = match (cur.parsed, *prev_opt) {
                    (Some(cur_d), Some(prev_d)) => {
                        prev_d < cur_d && prev_d >= cur_d - Duration::days(cooldown)
                    }
                    _ => last_emitted_str
                        .get(event_type)
                        .is_some_and(|ps| ps == date),
                };
                if blocked {
                    return;
                }
            }

            let hl = if headline.chars().count() > 256 {
                headline.chars().take(253).collect::<String>() + "\u{2026}"
            } else {
                headline
            };
            if provisional {
                body.push_str(
                    " Today's figures are provisional \u{2014} they update as blocks land.",
                );
            }

            last_emitted.insert(event_type.to_string(), cur.parsed);
            last_emitted_str.insert(event_type.to_string(), date.clone());

            events.push(NewsEvent {
                date: date.clone(),
                event_type: event_type.to_string(),
                theme: theme.to_string(),
                severity: severity.to_string(),
                importance,
                headline: hl,
                body,
                chart_id: chart_id.to_string(),
                metric_value,
                z_score,
            });
        };

        // --- Z-score anomalies -------------------------------------------------
        let tx_vals: Vec<f64> = window.iter().map(|s| s.input.tx_count as f64).collect();
        let (tx_mean, tx_std) = mean_std(&tx_vals);
        let tx_z = (cur.input.tx_count as f64 - tx_mean) / tx_std;
        if tx_z.abs() > 2.5 && !(provisional && tx_z < 0.0) {
            let dir = if tx_z > 0.0 { "spike" } else { "drop" };
            let sev = if tx_z.abs() > 3.5 { "major" } else { "notable" };
            emit(
                &format!("tx_volume_{dir}"),
                "tx",
                sev,
                imp_z(tx_z),
                NEWS_COOLDOWN_DAYS,
                format!(
                    "Transaction {dir} \u{2014} {} txs on-chain, {:+.1}\u{03c3} vs the 30-day norm of {}/day.",
                    fmt_count(cur.input.tx_count as f64),
                    tx_z,
                    fmt_count(tx_mean)
                ),
                format!(
                    "Daily transaction count moved {:+.1} standard deviations from its trailing-month average.",
                    tx_z
                ),
                "tx",
                cur.input.tx_count as f64,
                tx_z,
            );
        }

        let shield_vals: Vec<f64> = window.iter().map(|s| zat_to_zec(s.shield_zat)).collect();
        let (shield_mean, shield_std) = mean_std(&shield_vals);
        let shield_zec = zat_to_zec(cur.shield_zat);
        let shield_z = (shield_zec - shield_mean) / shield_std;
        if shield_z > 2.0 && shield_zec > 100.0 {
            let sev = if shield_z > 3.0 { "major" } else { "notable" };
            emit(
                "shielding_spike",
                "flows",
                sev,
                imp_z(shield_z),
                NEWS_COOLDOWN_DAYS,
                format!(
                    "{} shielded today ({:+.1}\u{03c3}) \u{2014} vs a 30-day average of {}/day.",
                    fmt_zec(shield_zec),
                    shield_z,
                    fmt_zec(shield_mean)
                ),
                "A surge of value moving from transparent into the shielded pools.".to_string(),
                "flow-orchard",
                shield_zec,
                shield_z,
            );
        }

        let deshield_vals: Vec<f64> = window.iter().map(|s| zat_to_zec(s.deshield_zat)).collect();
        let (deshield_mean, deshield_std) = mean_std(&deshield_vals);
        let deshield_zec = zat_to_zec(cur.deshield_zat);
        let deshield_z = (deshield_zec - deshield_mean) / deshield_std;
        if deshield_z > 2.0 && deshield_zec > 100.0 {
            let sev = if deshield_z > 3.0 { "major" } else { "notable" };
            emit(
                "deshielding_spike",
                "flows",
                sev,
                imp_z(deshield_z),
                NEWS_COOLDOWN_DAYS,
                format!(
                    "{} deshielded today ({:+.1}\u{03c3}) \u{2014} vs a 30-day average of {}/day.",
                    fmt_zec(deshield_zec),
                    deshield_z,
                    fmt_zec(deshield_mean)
                ),
                "A surge of value leaving the shielded pools back to transparent addresses."
                    .to_string(),
                "flow-orchard",
                deshield_zec,
                deshield_z,
            );
        }

        let fs_vals: Vec<f64> = window
            .iter()
            .map(|s| s.input.tx_fully_shielded as f64)
            .collect();
        let (fs_mean, fs_std) = mean_std(&fs_vals);
        let fs_z = (cur.input.tx_fully_shielded as f64 - fs_mean) / fs_std;
        if fs_z.abs() > 2.5 && !(provisional && fs_z < 0.0) {
            let dir = if fs_z > 0.0 { "surge" } else { "decline" };
            let sev = if fs_z.abs() > 3.5 { "major" } else { "notable" };
            emit(
                &format!("shielded_tx_{dir}"),
                "tx",
                sev,
                imp_z(fs_z),
                NEWS_COOLDOWN_DAYS,
                format!(
                    "Fully-shielded transactions {dir} to {} today ({:+.1}\u{03c3} vs ~{}/day).",
                    fmt_count(cur.input.tx_fully_shielded as f64),
                    fs_z,
                    fmt_count(fs_mean)
                ),
                "Fully-shielded txs have no transparent inputs or outputs \u{2014} pure private activity."
                    .to_string(),
                "shielded-tx",
                cur.input.tx_fully_shielded as f64,
                fs_z,
            );
        }

        let hash_vals: Vec<f64> = window.iter().map(|s| s.hashrate).collect();
        let (hash_mean, hash_std) = mean_std(&hash_vals);
        let hash_z = (cur.hashrate - hash_mean) / hash_std;
        if hash_z.abs() > 2.0 {
            let dir = if hash_z > 0.0 { "jumps" } else { "drops" };
            let kind = if hash_z > 0.0 { "increase" } else { "decrease" };
            let sev = if hash_z.abs() > 3.0 { "major" } else { "notable" };
            emit(
                &format!("hashrate_{kind}"),
                "hashrate",
                sev,
                imp_z(hash_z),
                NEWS_COOLDOWN_DAYS,
                format!(
                    "Zcash hashrate {dir} to {} ({:+.1}\u{03c3} vs the 30-day norm of {}).",
                    fmt_hashrate_value(cur.hashrate),
                    hash_z,
                    fmt_hashrate_value(hash_mean)
                ),
                "Estimated from difficulty (difficulty \u{00b7} 2\u{00b9}\u{00b3} / target spacing: 75s before NU7, 25s after)."
                    .to_string(),
                "hashrate",
                cur.hashrate,
                hash_z,
            );
        }

        // Helper: latest prior day at or before `cur_date - days_ago`.
        let prior_at_or_before = |days_ago: i64| -> Option<&DayRecord<'_>> {
            match cur.parsed {
                Some(cur_d) => {
                    let cutoff = cur_d - Duration::days(days_ago);
                    prior
                        .iter()
                        .rev()
                        .find(|p| p.parsed.is_some_and(|pd| pd <= cutoff))
                }
                None => {
                    let back = days_ago as usize;
                    if prior.len() >= back {
                        Some(&prior[prior.len() - back])
                    } else {
                        None
                    }
                }
            }
        };

        // --- Optional ZEC/USD price movers (zero BTC dependency) ---------------
        if let Some(zt) = cur.input.zec_usd.filter(|&p| p > 0.0 && p.is_finite()) {
            let price_at = |days_ago: i64| -> Option<f64> {
                match cur.parsed {
                    Some(cur_d) => {
                        let cutoff = cur_d - Duration::days(days_ago);
                        prior
                            .iter()
                            .rev()
                            .filter(|p| p.parsed.is_some_and(|pd| pd <= cutoff))
                            .find_map(|p| p.input.zec_usd.filter(|&v| v > 0.0 && v.is_finite()))
                    }
                    None => prior_at_or_before(days_ago)
                        .and_then(|p| p.input.zec_usd.filter(|&v| v > 0.0 && v.is_finite())),
                }
            };

            // 1-day price move (>= 7%, 3d cooldown).
            if let Some(zy) = price_at(1) {
                let pct = (zt - zy) / zy * 100.0;
                if pct.abs() >= 7.0 {
                    let up = pct > 0.0;
                    let sev = if pct.abs() >= 15.0 {
                        "major"
                    } else {
                        "notable"
                    };
                    emit(
                        &format!("price_move_{}", if up { "up" } else { "down" }),
                        "price",
                        sev,
                        (pct.abs() * 5.0).min(100.0),
                        NEWS_MOVER_COOLDOWN,
                        format!(
                            "ZEC {} {} today to {} (from {}).",
                            if up { "\u{25b2}" } else { "\u{25bc}" },
                            fmt_pct(pct),
                            fmt_usd(zt),
                            fmt_usd(zy)
                        ),
                        format!("Daily close-to-close move of {:+.1}%.", pct),
                        "price",
                        zt,
                        0.0,
                    );
                }
            }

            // 7-day price move (>= 18%, 6d cooldown).
            if let Some(z7) = price_at(7) {
                let p7 = (zt - z7) / z7 * 100.0;
                if p7.abs() >= 18.0 {
                    let up = p7 > 0.0;
                    emit(
                        &format!("price_week_{}", if up { "up" } else { "down" }),
                        "price",
                        "notable",
                        (p7.abs() * 3.0).min(95.0),
                        6,
                        format!(
                            "ZEC is {} {} over the past week, now {} (was {}).",
                            if up { "up" } else { "down" },
                            fmt_pct(p7),
                            fmt_usd(zt),
                            fmt_usd(z7)
                        ),
                        "Seven-day trend in the ZEC/USD price.".to_string(),
                        "price",
                        zt,
                        0.0,
                    );
                }
            }
        }

        // --- 7-day hashrate trend (6d cooldown) --------------------------------
        if cur.hashrate > 0.0 {
            let d7 = match cur.parsed {
                Some(cur_d) => {
                    let cutoff = cur_d - Duration::days(7);
                    prior
                        .iter()
                        .rev()
                        .filter(|p| p.parsed.is_some_and(|pd| pd <= cutoff))
                        .find(|p| p.input.avg_difficulty > 0.0)
                        .map(|p| p.hashrate)
                }
                None => prior_at_or_before(7)
                    .filter(|p| p.input.avg_difficulty > 0.0)
                    .map(|p| p.hashrate),
            };
            if let Some(d7) = d7
                && d7 > 0.0
            {
                let hp = (cur.hashrate - d7) / d7 * 100.0;
                if hp.abs() >= 12.0 {
                    let up = hp > 0.0;
                    emit(
                        &format!("hashrate_week_{}", if up { "up" } else { "down" }),
                        "hashrate",
                        "notable",
                        (hp.abs() * 3.0).min(90.0),
                        6,
                        format!(
                            "Zcash hashrate is {} {} this week to {} (from {}).",
                            if up { "up" } else { "down" },
                            fmt_pct(hp),
                            fmt_hashrate_value(cur.hashrate),
                            fmt_hashrate_value(d7)
                        ),
                        "Seven-day change in estimated network hashrate (from difficulty)."
                            .to_string(),
                        "hashrate",
                        cur.hashrate,
                        0.0,
                    );
                }
            }
        }

        // --- 7-day shielded pool mover (6d cooldown) ---------------------------
        if let Some(p7_rec) = prior_at_or_before(7) {
            let p7 = p7_rec.input.shielded_pool_zat;
            let cur_pool = cur.input.shielded_pool_zat;
            let dz = zat_to_zec(cur_pool) - zat_to_zec(p7);
            let dpct = if p7 > 0 {
                (cur_pool - p7) as f64 / p7 as f64 * 100.0
            } else {
                0.0
            };
            let share = cur_pool as f64 / cur.input.end_supply_zat as f64 * 100.0;
            if dz.abs() >= 40_000.0 || dpct.abs() >= 5.0 {
                let up = dz > 0.0;
                emit(
                    &format!(
                        "shielded_pool_week_{}",
                        if up { "grew" } else { "shrank" }
                    ),
                    "shielded",
                    "notable",
                    (dpct.abs() * 6.0).min(90.0),
                    6,
                    format!(
                        "Shielded pool {} {} this week to {} ({} of supply).",
                        if up { "grew" } else { "shrank" },
                        fmt_zec(dz.abs()),
                        fmt_zec(zat_to_zec(cur_pool)),
                        fmt_pct(share)
                    ),
                    "Total value held across Sprout + Sapling + Orchard + Ironwood.".to_string(),
                    "shielding-rate",
                    zat_to_zec(cur_pool),
                    0.0,
                );
            }
        }

        // --- Cross-pool migration (>= 4,000 ZEC, 3d cooldown) ------------------
        if let Some((from, to, amt)) = cur.input.largest_cross_pool_migration
            && from != Pool::Transparent
            && to != Pool::Transparent
            && zat_to_zec(amt) >= 4_000.0
        {
            let amt_zec = zat_to_zec(amt);
            emit(
                &format!("migration_{}_{}", from.as_str(), to.as_str()),
                "flows",
                "notable",
                (amt_zec / 1000.0).min(95.0),
                NEWS_MOVER_COOLDOWN,
                format!(
                    "{} migrated {} \u{2192} {} today (pool-to-pool, no deshield).",
                    fmt_zec(amt_zec),
                    cap_first(from.as_str()),
                    cap_first(to.as_str())
                ),
                "Value moving directly between shielded pools \u{2014} e.g. the Orchard\u{2192}Ironwood turnstile migration."
                    .to_string(),
                &format!("flow-{}", to.as_str()),
                amt_zec,
                0.0,
            );
        }

        // --- Monday weekly digest (6d cooldown) --------------------------------
        if let Some(cur_d) = cur.parsed
            && cur_d.weekday() == Weekday::Mon
            && prior.len() >= 7
            && let Some(zt) = cur.input.zec_usd.filter(|&p| p > 0.0 && p.is_finite())
        {
            let cutoff_7d = cur_d - Duration::days(7);
            let z7 = prior
                .iter()
                .rev()
                .filter(|p| p.parsed.is_some_and(|pd| pd <= cutoff_7d))
                .find_map(|p| p.input.zec_usd.filter(|&v| v > 0.0 && v.is_finite()));
            let price_part = match z7 {
                Some(p7) => {
                    let pct = (zt - p7) / p7 * 100.0;
                    format!("ZEC {} ({:+.1}% 7d)", fmt_usd(zt), pct)
                }
                None => format!("ZEC {}", fmt_usd(zt)),
            };

            let d7 = prior
                .iter()
                .rev()
                .filter(|p| p.parsed.is_some_and(|pd| pd <= cutoff_7d))
                .find(|p| p.input.avg_difficulty > 0.0)
                .map(|p| p.hashrate);
            let hash_part = match d7 {
                Some(h7) if h7 > 0.0 && cur.hashrate > 0.0 => {
                    let hp = (cur.hashrate - h7) / h7 * 100.0;
                    format!("hashrate {} ({:+.1}%)", fmt_hashrate_value(cur.hashrate), hp)
                }
                _ => format!("hashrate {}", fmt_hashrate_value(cur.hashrate)),
            };

            let pool_zec = zat_to_zec(cur.input.shielded_pool_zat);
            let pool_part = match prior_at_or_before(7) {
                Some(p7_rec) => {
                    let dz = pool_zec - zat_to_zec(p7_rec.input.shielded_pool_zat);
                    let sign = if dz >= 0.0 { "+" } else { "-" };
                    format!("shielded pool {} ({sign}{})", fmt_zec(pool_zec), fmt_zec(dz.abs()))
                }
                None => format!("shielded pool {}", fmt_zec(pool_zec)),
            };

            emit(
                "week_digest",
                "network",
                "notable",
                78.0,
                6,
                format!("Weekly digest: {price_part}, {hash_part}, {pool_part}."),
                "Seven-day Monday recap across ZEC/USD price, estimated network hashrate, and shielded pool balance."
                    .to_string(),
                "price",
                zt,
                0.0,
            );
        }

        // --- All-time highs (>= 30d window, non-provisional, 14d cooldown) -----
        if window.len() >= 30 && !provisional {
            let prev_max_of = |f: fn(&DayRecord<'_>) -> f64| -> f64 {
                prior
                    .iter()
                    .filter(|p| p.input.date < *date)
                    .map(f)
                    .fold(0.0_f64, f64::max)
            };

            let as_count = |v: f64| fmt_count(v);
            let as_zec_zat = |v: f64| fmt_zec(v / 1e8);
            let as_hashrate = |v: f64| fmt_hashrate_value(v);

            struct AthCheck<'a> {
                metric: &'a str,
                theme: &'a str,
                chart_id: &'a str,
                current_val: f64,
                prev_max: f64,
                fmt_fn: fn(f64) -> String,
                noun: &'a str,
            }

            let ath_checks = [
                AthCheck {
                    metric: "tx_count",
                    theme: "tx",
                    chart_id: "tx",
                    current_val: cur.input.tx_count as f64,
                    prev_max: prev_max_of(|p| p.input.tx_count as f64),
                    fmt_fn: as_count,
                    noun: "transactions in a day",
                },
                AthCheck {
                    metric: "shielded_tx",
                    theme: "tx",
                    chart_id: "shielded-tx",
                    current_val: cur.input.tx_fully_shielded as f64,
                    prev_max: prev_max_of(|p| p.input.tx_fully_shielded as f64),
                    fmt_fn: as_count,
                    noun: "fully-shielded transactions in a day",
                },
                AthCheck {
                    metric: "shielding_volume",
                    theme: "flows",
                    chart_id: "flow-orchard",
                    current_val: cur.shield_zat as f64,
                    prev_max: prev_max_of(|p| p.shield_zat as f64),
                    fmt_fn: as_zec_zat,
                    noun: "shielded in a day",
                },
                AthCheck {
                    metric: "deshielding_volume",
                    theme: "flows",
                    chart_id: "flow-orchard",
                    current_val: cur.deshield_zat as f64,
                    prev_max: prev_max_of(|p| p.deshield_zat as f64),
                    fmt_fn: as_zec_zat,
                    noun: "deshielded in a day",
                },
                AthCheck {
                    metric: "hashrate",
                    theme: "hashrate",
                    chart_id: "hashrate",
                    current_val: cur.hashrate,
                    prev_max: prev_max_of(|p| p.hashrate),
                    fmt_fn: as_hashrate,
                    noun: "network hashrate",
                },
                AthCheck {
                    metric: "shielded_pool",
                    theme: "shielded",
                    chart_id: "shielding-rate",
                    current_val: cur.input.shielded_pool_zat as f64,
                    prev_max: prev_max_of(|p| p.input.shielded_pool_zat as f64),
                    fmt_fn: as_zec_zat,
                    noun: "in the shielded pools",
                },
            ];

            for check in ath_checks {
                if check.current_val > check.prev_max && check.prev_max > 0.0 {
                    emit(
                        &format!("ath_{}", check.metric),
                        check.theme,
                        "major",
                        90.0,
                        NEWS_COOLDOWN_DAYS,
                        format!(
                            "All-time high: {} {} \u{2014} previous record {}.",
                            (check.fmt_fn)(check.current_val),
                            check.noun,
                            (check.fmt_fn)(check.prev_max)
                        ),
                        "A new record versus every prior day on the Zcash chain.".to_string(),
                        check.chart_id,
                        check.current_val,
                        0.0,
                    );
                }
            }

            if let Some(zt) = cur.input.zec_usd.filter(|&p| p > 0.0 && p.is_finite()) {
                let (prev_price, enough_price_history) = match full_price_map {
                    Some(pm) => {
                        let mut count = 0usize;
                        let mut max_p = 0.0_f64;
                        for (_, &p) in pm.range::<str, _>((
                            Bound::Unbounded,
                            Bound::Excluded(date.as_str()),
                        )) {
                            if p.is_finite() && p > 0.0 {
                                count += 1;
                                if p > max_p {
                                    max_p = p;
                                }
                            }
                        }
                        (max_p, count >= 30)
                    }
                    None => {
                        let max_p = prior
                            .iter()
                            .filter(|p| p.input.date < *date)
                            .filter_map(|p| p.input.zec_usd.filter(|&v| v > 0.0 && v.is_finite()))
                            .fold(0.0_f64, f64::max);
                        (max_p, true)
                    }
                };
                if enough_price_history && zt > prev_price && prev_price > 0.0 {
                    emit(
                        "ath_price",
                        "price",
                        "major",
                        95.0,
                        NEWS_COOLDOWN_DAYS,
                        format!(
                            "All-time high: ZEC at {} \u{2014} previous record {}.",
                            fmt_usd(zt),
                            fmt_usd(prev_price)
                        ),
                        "Highest daily close in ZEC/USD history.".to_string(),
                        "price",
                        zt,
                        0.0,
                    );
                }
            }

            let pct = cur.input.shielded_pool_zat as f64 / cur.input.end_supply_zat as f64 * 100.0;
            let prev_pct = prior
                .iter()
                .filter(|p| p.input.date < *date)
                .map(|p| p.input.shielded_pool_zat as f64 / p.input.end_supply_zat as f64 * 100.0)
                .fold(0.0_f64, f64::max);
            if pct > prev_pct && prev_pct > 0.0 {
                emit(
                    "ath_shielding_pct",
                    "shielded",
                    "major",
                    90.0,
                    NEWS_COOLDOWN_DAYS,
                    format!(
                        "All-time high: {} of the ZEC supply is now shielded \u{2014} previous record {}.",
                        fmt_pct(pct),
                        fmt_pct(prev_pct)
                    ),
                    "Share of circulating ZEC held in the shielded pools.".to_string(),
                    "shielding-rate",
                    pct,
                    0.0,
                );
            }
        }

        // --- Shielding-share milestones (every 5%, 14d cooldown) ---------------
        let pct = cur.input.shielded_pool_zat as f64 / cur.input.end_supply_zat as f64 * 100.0;
        let milestone = (pct / 5.0).floor() as i64 * 5;
        if milestone > 0
            && let Some(prev_day) = prior.iter().rev().find(|p| p.input.date < *date)
        {
            let yp = prev_day.input.shielded_pool_zat as f64
                / prev_day.input.end_supply_zat as f64
                * 100.0;
            if (yp / 5.0).floor() as i64 * 5 < milestone {
                emit(
                    "shielding_milestone",
                    "shielded",
                    "major",
                    85.0,
                    NEWS_COOLDOWN_DAYS,
                    format!(
                        "Milestone: {} of the ZEC supply is now shielded \u{2014} past the {}% mark.",
                        fmt_pct(pct),
                        milestone
                    ),
                    "Privacy adoption crossing a round threshold.".to_string(),
                    "shielding-rate",
                    pct,
                    0.0,
                );
            }
        }
    }

    events
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // --- Block pace ---

    #[test]
    fn block_pace_none_for_fewer_than_two_blocks() {
        assert_eq!(compute_block_pace(&[]), None);
        assert_eq!(compute_block_pace(&[1_700_000_000]), None);
    }

    #[test]
    fn block_pace_median_and_negative_clamp() {
        // Gaps: 25, max(0, -10)=0, 30, 20 -> sorted: [0, 20, 25, 30] -> idx 2 = 25
        let times = [100, 125, 115, 145, 165];
        let pace = compute_block_pace(&times).unwrap();
        assert_eq!(
            pace,
            BlockPace {
                blocks_24h: 5,
                median_gap_secs: 25,
            }
        );
    }

    // --- Orchard turnstile forensics ---

    #[test]
    fn leading_digit_handles_positive_negative_zero_and_min() {
        assert_eq!(leading_digit(0), 0);
        assert_eq!(leading_digit(5), 5);
        assert_eq!(leading_digit(123_456), 1);
        assert_eq!(leading_digit(-987_654), 9);
        assert_eq!(leading_digit(i64::MIN), 9);
    }

    #[test]
    fn lagged_corr_detects_perfect_lag_and_rejects_degenerate() {
        assert_eq!(lagged_corr(&[1.0, 2.0], &[1.0, 2.0], 0), None);
        assert_eq!(lagged_corr(&[5.0, 5.0, 5.0, 5.0], &[1.0, 2.0, 3.0, 4.0], 0), None);

        let shield = vec![1.0, 2.0, 5.0, 3.0, 8.0, 4.0, 9.0, 2.0];
        let mut deshield = vec![0.0];
        deshield.extend_from_slice(&shield[..shield.len() - 1]);
        let r1 = lagged_corr(&shield, &deshield, 1).unwrap();
        assert!((r1 - 1.0).abs() < 1e-12, "exact +1 lag correlation: {r1}");
    }

    #[test]
    fn orchard_forensics_clean_turnstile_and_json_shape() {
        let z = ZATOSHIS_PER_ZEC;
        let daily: Vec<OrchardDayFlowInput> = (0..10)
            .map(|i| OrchardDayFlowInput {
                date: format!("2026-06-{:02}", i + 1),
                transparent_in_zat: (100 + i * 10) * z,
                transparent_out_zat: (20 + i * 2) * z,
                all_in_zat: (100 + i * 10) * z,
                all_out_zat: (20 + i * 2) * z,
                end_orchard_zat: (1_000 + i * 100) * z,
            })
            .collect();
        let raw_in: i64 = daily.iter().map(|d| d.all_in_zat).sum();
        let raw_out: i64 = daily.iter().map(|d| d.all_out_zat).sum();
        let latest = raw_in - raw_out;

        // Include fee dust (< 100_000 zat) to ensure it is filtered out of Benford.
        let deshields = vec![50_000, 100_000, 250_000, 300_000, 1_500_000];

        let report = build_orchard_forensics(&OrchardForensicsParams {
            daily,
            raw_all_in_zat: raw_in,
            raw_all_out_zat: raw_out,
            raw_tot_shield_zat: raw_in,
            raw_tot_deshield_zat: raw_out,
            latest_orchard_zat: latest,
            orchard_deshield_amounts_zat: deshields,
            bal_at_disclosure_zat: 1_500 * z,
            deshield_since_zat: 100 * z,
            migrate_since_zat: 200 * z,
            post_disclosure_days: 5,
            pre_disclosure_365d_deshield_zat: 3_650 * z,
        });

        assert!(!report.turnstile.ever_negative);
        assert_eq!(report.turnstile.reconcile_gap_zec, 0.0);
        assert_eq!(report.benford.n, 4, "dust < 100_000 zat excluded from Benford");
        assert_eq!(report.benford.digits.len(), 9);
        assert_eq!(report.masking.lag_profile.len(), 15);
        assert_eq!(report.index.components.len(), 4);
        assert_eq!(report.index.components[0].score, 0.0);

        // Verify exact JSON keys matching /api/inflation.
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["disclosure"]["date"], ORCHARD_DISCLOSURE_DATE);
        assert_eq!(v["disclosure"]["patch_date"], ORCHARD_PATCH_DATE);
        assert_eq!(v["disclosure"]["found_date"], ORCHARD_FOUND_DATE);
        assert_eq!(v["index"]["components"][0]["weight"], "override");
        assert_eq!(v["index"]["components"][1]["weight"], 0.5);
        assert!(v["series"][0].get("in").is_some());
        assert!(v["series"][0].get("out").is_some());
    }

    #[test]
    fn orchard_forensics_breach_overrides_isi_to_100() {
        let z = ZATOSHIS_PER_ZEC;
        let report = build_orchard_forensics(&OrchardForensicsParams {
            daily: vec![OrchardDayFlowInput {
                date: "2026-06-06".to_string(),
                transparent_in_zat: 10 * z,
                transparent_out_zat: 500 * z,
                all_in_zat: 10 * z,
                all_out_zat: 500 * z,
                end_orchard_zat: -z,
            }],
            raw_all_in_zat: 10 * z,
            raw_all_out_zat: 500 * z,
            raw_tot_shield_zat: 10 * z,
            raw_tot_deshield_zat: 500 * z,
            latest_orchard_zat: -z,
            orchard_deshield_amounts_zat: vec![],
            bal_at_disclosure_zat: 100 * z,
            deshield_since_zat: 500 * z,
            migrate_since_zat: 0,
            post_disclosure_days: 1,
            pre_disclosure_365d_deshield_zat: 100 * z,
        });

        assert!(report.turnstile.ever_negative);
        assert_eq!(report.index.components[0].score, 1.0);
        assert_eq!(report.index.isi, 100.0);
    }

    // --- Amount usage & suggest ---

    #[test]
    fn recent_window_blocks_handles_pre_and_post_nu7_split() {
        // Pre-Blossom (576/day)
        assert_eq!(recent_window_blocks(100_000, 10), 5_760);
        // Post-Blossom, pre-NU7 (1,152/day)
        assert_eq!(recent_window_blocks(2_000_000, 365), 1_152 * 365);
        // Exactly 10 days after NU7: 34,560 post-NU7 blocks + 355 * 1,152 pre-NU7 blocks
        let tip = NU7_HEIGHT + 10 * 3_456;
        assert_eq!(recent_window_blocks(tip, 365), 10 * 3_456 + 355 * 1_152);
        // More than 365 days after NU7: pure 3,456/day
        assert_eq!(recent_window_blocks(NU7_HEIGHT + 400 * 3_456, 365), 365 * 3_456);
    }

    #[test]
    fn round_sig_zat_and_suggest_amounts_work_and_validate() {
        assert_eq!(round_sig_zat(4_9701_0000), 4_9700_0000);
        assert_eq!(round_sig_zat(1_0000_0000), 1_0000_0000);
        assert_eq!(round_sig_zat(1_2345_6789), 1_2350_0000);
        assert_eq!(round_sig_zat(0), 0);
        assert_eq!(round_sig_zat(-5), -5);

        let flows = vec![
            (FlowDirection::Shield, 5_0000_0000),
            (FlowDirection::Shield, 5_0000_5000),
            (FlowDirection::Deshield, 5_0000_0000),
            (FlowDirection::Shield, 4_5000_0000),
            (FlowDirection::Shield, 6_0000_0000),
        ];
        let usage = aggregate_amount_usage(&flows);
        assert_eq!(usage.len(), 3);

        let rep = suggest_amounts(&usage, 5.0, FlowDirection::Shield).unwrap();
        assert_eq!(rep.rounded_to, 5.0);
        let yours = rep.yours.unwrap();
        assert_eq!(yours.count, 2);
        assert!(yours.matched);
        assert_eq!(rep.options[0].amount, 5.0);
        assert_eq!(rep.options[0].delta_pct, 0.0);
        assert_eq!(rep.options[1].amount, 4.5);
        assert_eq!(rep.options[1].delta_pct, -10.0);

        assert!(suggest_amounts(&usage, 0.0, FlowDirection::Shield).is_err());
        assert!(suggest_amounts(&usage, -1.0, FlowDirection::Shield).is_err());
        assert!(suggest_amounts(&usage, 1e-12, FlowDirection::Shield).is_err());
        assert!(suggest_amounts(&usage, 2e9, FlowDirection::Shield).is_err());
    }

    // --- Privacy suggestions ---

    #[test]
    fn privacy_candidates_and_suggestions_match_reference() {
        let cands = privacy_candidates();
        assert_eq!(cands.len(), 21);
        assert_eq!(cands[nearest_candidate(&cands, 3.0)], 2.5);
        assert_eq!(cands[nearest_candidate(&cands, 4.0)], 5.0);
        assert_eq!(cands[nearest_candidate(&cands, 100.0)], 100.0);
        assert_eq!(cands[nearest_candidate(&cands, 9999.0)], 10_000.0);
        // Exact ratio tie: 2.0 is ratio 2.0 from both 1.0 and 4.0; strict `<` keeps smaller (1.0).
        assert_eq!(nearest_candidate(&[1.0, 4.0], 2.0), 0);

        let flows = vec![
            PrivacyFlowEvent {
                height: 1,
                time: 1_700_000_001,
                direction: FlowDirection::Shield,
                amount_zat: 5_0000_0000,
            },
            PrivacyFlowEvent {
                height: 2,
                time: 1_700_000_002,
                direction: FlowDirection::Shield,
                amount_zat: 5_0100_0000,
            },
            PrivacyFlowEvent {
                height: 3,
                time: 1_700_000_003,
                direction: FlowDirection::Shield,
                amount_zat: 4_9000_0000,
            },
            PrivacyFlowEvent {
                height: 4,
                time: 1_700_000_004,
                direction: FlowDirection::Deshield,
                amount_zat: 100_0000_0000,
            },
            PrivacyFlowEvent {
                height: 5,
                time: 1_700_000_005,
                direction: FlowDirection::Shield,
                amount_zat: 1_000, // dust < 0.025 ZEC
            },
        ];

        let rep = build_privacy_suggestions(&flows, 10);
        assert_eq!(rep.shield_total, 3);
        assert_eq!(rep.deshield_total, 1);
        let b = rep
            .buckets
            .iter()
            .find(|b| b.label == "1\u{2013}10 ZEC")
            .unwrap();
        assert_eq!(b.shield[0].amount, 5.0);
        assert_eq!(b.shield[0].count, 3);
        assert!(b.shield[0].best_in_range);
        assert_eq!(rep.recent_shield.len(), 4);
        assert_eq!(rep.recent_shield[0].height, 5);
        assert_eq!(rep.recent_shield[0].round, None);
    }

    // --- Wall of Shame ---

    #[test]
    fn wall_of_shame_priced_and_pure_zec_modes() {
        for x in [100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 50_000.0, 1_500.0] {
            assert!(is_shame_round(x), "{x} should be round");
        }
        for x in [1337.42, 1234.5678, 48_213.77, 9871.33] {
            assert!(!is_shame_round(x), "{x} should be unusual");
        }

        let t0 = 1_748_800_000i64;
        let flows = vec![
            // Unusual ~1337.42 ZEC round-trip within 3 days
            ShameFlowInput {
                height: 10,
                time: t0,
                pool: Pool::Orchard,
                direction: FlowDirection::Shield,
                amount_zat: zec_to_zat(1337.42),
                usd_price: Some(50.0),
            },
            ShameFlowInput {
                height: 5000,
                time: t0 + 3 * 86_400,
                pool: Pool::Orchard,
                direction: FlowDirection::Deshield,
                amount_zat: zec_to_zat(1337.40),
                usd_price: Some(50.0),
            },
            // Round 1000 ZEC round-trip -> must be ignored
            ShameFlowInput {
                height: 20,
                time: t0,
                pool: Pool::Sapling,
                direction: FlowDirection::Shield,
                amount_zat: zec_to_zat(1000.0),
                usd_price: Some(50.0),
            },
            ShameFlowInput {
                height: 6000,
                time: t0 + 86_400,
                pool: Pool::Sapling,
                direction: FlowDirection::Deshield,
                amount_zat: zec_to_zat(1000.0),
                usd_price: Some(50.0),
            },
            // Outside 7-day window -> must be ignored
            ShameFlowInput {
                height: 30,
                time: t0,
                pool: Pool::Orchard,
                direction: FlowDirection::Shield,
                amount_zat: zec_to_zat(4321.19),
                usd_price: Some(50.0),
            },
            ShameFlowInput {
                height: 9000,
                time: t0 + 8 * 86_400,
                pool: Pool::Orchard,
                direction: FlowDirection::Deshield,
                amount_zat: zec_to_zat(4321.19),
                usd_price: Some(50.0),
            },
        ];

        // Priced mode
        let priced = compute_wall_of_shame(&flows, Some(SHAME_MIN_USD), None, SHAME_MAX_INCIDENTS);
        assert_eq!(priced.len(), 1);
        assert_eq!(priced[0].mode, "both");
        assert_eq!(priced[0].gap_seconds, 3 * 86_400);
        assert!(priced[0].shield_usd.is_some());

        // Pure-ZEC mode (no price feed needed)
        let unpriced_flows: Vec<ShameFlowInput> = flows
            .iter()
            .map(|f| ShameFlowInput {
                usd_price: None,
                ..*f
            })
            .collect();
        let pure_zec = compute_wall_of_shame(&unpriced_flows, None, Some(10.0), SHAME_MAX_INCIDENTS);
        assert_eq!(pure_zec.len(), 1);
        assert_eq!(pure_zec[0].mode, "zec");
        assert_eq!(pure_zec[0].shield_usd, None);
        assert_eq!(pure_zec[0].amount_zat, zec_to_zat(1337.42));
    }

    // --- News / anomaly detection ---

    fn make_baseline_days(count: usize) -> Vec<NewsDayInput> {
        let start = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let z = ZATOSHIS_PER_ZEC;
        (0..count)
            .map(|i| {
                let d = (start + Duration::days(i as i64))
                    .format("%Y-%m-%d")
                    .to_string();
                NewsDayInput {
                    date: d,
                    tx_count: 5_000 + (i as i64 % 3) * 10,
                    tx_fully_shielded: 1_000 + (i as i64 % 3) * 5,
                    sapling_inflow_zat: 500 * z,
                    sapling_outflow_zat: 400 * z,
                    orchard_inflow_zat: 1_500 * z,
                    orchard_outflow_zat: 1_200 * z,
                    avg_difficulty: 100_000_000.0 + ((i % 3) as f64) * 1_000.0,
                    end_supply_zat: 16_000_000 * z,
                    shielded_pool_zat: 3_000_000 * z, // 18.75%
                    zec_usd: Some(50.0),
                    largest_cross_pool_migration: None,
                }
            })
            .collect()
    }

    #[test]
    fn news_detects_anomalies_movers_aths_milestones_and_provisional() {
        let z = ZATOSHIS_PER_ZEC;
        let mut days = make_baseline_days(35);
        let last_date = days.last().unwrap().date.clone();
        // Trigger multiple events on the final day:
        // - tx spike + ATH
        // - hashrate jump + 7d up + ATH
        // - shielding milestone crossing 20% + 7d shielded pool growth
        // - cross-pool migration >= 4,000 ZEC
        // - price 1d & 7d up + price ATH
        {
            let last = days.last_mut().unwrap();
            last.tx_count = 25_000;
            last.avg_difficulty = 250_000_000.0;
            last.shielded_pool_zat = 3_300_000 * z; // 20.625% -> crosses 20%, +300k ZEC
            last.zec_usd = Some(70.0); // +40% 1d and 7d + ATH
            last.largest_cross_pool_migration = Some((Pool::Orchard, Pool::Ironwood, 5_000 * z));
        }

        // Closed day -> ATHs fire
        let closed = detect_news_history(&days, None);
        let last_types: Vec<&str> = closed
            .iter()
            .filter(|e| e.date == last_date)
            .map(|e| e.event_type.as_str())
            .collect();
        for expected in [
            "tx_volume_spike",
            "hashrate_increase",
            "hashrate_week_up",
            "shielded_pool_week_grew",
            "migration_orchard_ironwood",
            "price_move_up",
            "price_week_up",
            "ath_tx_count",
            "ath_hashrate",
            "ath_price",
            "ath_shielding_pct",
            "shielding_milestone",
        ] {
            assert!(
                last_types.contains(&expected),
                "missing expected event {expected}, got: {last_types:?}"
            );
        }

        // Provisional day -> no ATHs, provisional disclaimer appended
        let prov = detect_news_history(&days, Some(&last_date));
        let prov_last: Vec<&NewsEvent> = prov.iter().filter(|e| e.date == last_date).collect();
        assert!(!prov_last.iter().any(|e| e.event_type.starts_with("ath_")));
        assert!(prov_last.iter().any(|e| e.event_type == "tx_volume_spike"));
        assert!(prov_last
            .iter()
            .all(|e| e.body.contains("Today's figures are provisional")));
    }

    #[test]
    fn news_works_without_prices_and_respects_cooldowns() {
        let mut days = make_baseline_days(20);
        for d in &mut days {
            d.zec_usd = None;
        }
        // Two consecutive tx spikes -> cooldown (14d) must suppress the second one
        days[15].tx_count = 50_000;
        days[16].tx_count = 60_000;
        let events = detect_news_history(&days, None);
        let spikes: Vec<&NewsEvent> = events
            .iter()
            .filter(|e| e.event_type == "tx_volume_spike")
            .collect();
        assert_eq!(spikes.len(), 1, "14d cooldown suppresses consecutive spike");
        assert_eq!(spikes[0].date, days[15].date);
        assert!(
            !events.iter().any(|e| e.theme == "price"),
            "no price events when zec_usd is None"
        );
    }

    #[test]
    fn news_emits_monday_week_digest_and_full_price_map_prevents_false_price_ath() {
        // 2026-01-01 is Thursday; Mondays are Jan 5 (idx 4, prior < 7 -> skipped),
        // Jan 12 (idx 11, prior >= 7 -> fires!), Jan 19 (idx 18), Jan 26 (idx 25), Feb 2 (idx 32).
        let mut days = make_baseline_days(35);
        days.last_mut().unwrap().zec_usd = Some(75.0);

        let events = detect_news_history(&days, None);
        let digests: Vec<&NewsEvent> = events
            .iter()
            .filter(|e| e.event_type == "week_digest")
            .collect();
        assert!(
            !digests.is_empty(),
            "expected Monday week_digest events to fire"
        );
        for ev in &digests {
            let d = NaiveDate::parse_from_str(&ev.date, "%Y-%m-%d").unwrap();
            assert_eq!(d.weekday(), Weekday::Mon);
            assert_eq!(ev.theme, "network");
            assert_eq!(ev.severity, "notable");
            assert_eq!(ev.importance, 78.0);
            assert_eq!(ev.chart_id, "price");
        }

        // Case 1: full_price_map has a higher historical price ($500 in 2018) -> suppresses false ATH at $75!
        let mut hist_pm = BTreeMap::new();
        let hist_start = NaiveDate::from_ymd_opt(2025, 11, 1).unwrap();
        for i in 0..60 {
            let d = (hist_start + Duration::days(i))
                .format("%Y-%m-%d")
                .to_string();
            hist_pm.insert(d, if i == 10 { 500.0 } else { 40.0 });
        }
        for d in &days {
            if let Some(p) = d.zec_usd {
                hist_pm.insert(d.date.clone(), p);
            }
        }
        let with_hist = detect_news_history_with_prices(&days, None, Some(&hist_pm));
        assert!(
            !with_hist.iter().any(|e| e.event_type == "ath_price"),
            "historical $500 price must suppress false ATH at $75"
        );

        // Case 2: full_price_map with < 30 prior days suppresses false ATH even if $75 > all prior entries!
        let mut short_pm = BTreeMap::new();
        for d in days.iter().rev().take(15) {
            if let Some(p) = d.zec_usd {
                short_pm.insert(d.date.clone(), p);
            }
        }
        let with_short = detect_news_history_with_prices(&days, None, Some(&short_pm));
        assert!(
            !with_short.iter().any(|e| e.event_type == "ath_price"),
            "< 30 prior priced days in full_price_map must suppress ath_price"
        );

        // Case 3: full_price_map with >= 30 prior days all <= $50 -> $75 IS a genuine ATH!
        let mut real_pm = BTreeMap::new();
        for d in &days {
            if let Some(p) = d.zec_usd {
                real_pm.insert(d.date.clone(), p);
            }
        }
        let with_real = detect_news_history_with_prices(&days, None, Some(&real_pm));
        assert!(
            with_real.iter().any(|e| e.event_type == "ath_price"),
            "genuine ATH above >= 30 prior days in full_price_map must fire"
        );
    }
}
