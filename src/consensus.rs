//! Zcash mainnet consensus constants, monetary math, Founders' Reward schedule,
//! address hashing, nearest-rank percentiles, and shielding amount bucketing.
//!
//! Pure and I/O-free: every consensus height, subsidy schedule, halving
//! boundary, NSM accounting identity, Founders' Reward attribution, and
//! statistical helper lives here so indexers, verifiers, and HTTP/RPC servers
//! share one exact source of truth.
//!
//! All monetary values are represented as signed 64-bit integer zatoshis
//! (`i64`), with `i128` intermediates where summation or proportional scaling
//! could otherwise overflow.

use std::fmt;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Monetary & unit constants
// ---------------------------------------------------------------------------

/// Number of zatoshis in 1 ZEC (`10^8`).
pub const ZATOSHIS_PER_ZEC: i64 = 100_000_000;

/// Protocol supply cap: 21,000,000 ZEC in zatoshis.
pub const MAX_SUPPLY_ZAT: i64 = 2_100_000_000_000_000;

/// Zcash mainnet genesis UTC date (`YYYY-MM-DD`).
pub const GENESIS_DATE: &str = "2016-10-28";

/// Pre-Blossom base block subsidy before any halving: 12.5 ZEC in zatoshis.
pub const BASE_SUBSIDY_ZAT: i64 = 1_250_000_000;

/// Length of the mainnet mining slow-start ramp, in blocks.
pub const SLOW_START_INTERVAL: i64 = 20_000;

/// Halfway point of the slow-start ramp, where the ramp multiplier shifts from
/// `height` to `height + 1` so total slow-start issuance equals half the
/// interval's full subsidy.
pub const SLOW_START_SHIFT: i64 = 10_000;

// ---------------------------------------------------------------------------
// Network upgrade activation heights, dates, and identifiers
// ---------------------------------------------------------------------------

/// Overwinter activation height on mainnet.
pub const OVERWINTER_HEIGHT: i64 = 347_500;

/// Sapling activation height on mainnet.
pub const SAPLING_HEIGHT: i64 = 419_200;

/// Blossom activation height on mainnet: block spacing halved from 150s to 75s
/// and per-block subsidy halved with it.
pub const BLOSSOM_HEIGHT: i64 = 653_600;

/// Blossom activation UTC date (`YYYY-MM-DD`).
pub const BLOSSOM_DATE: &str = "2019-12-11";

/// Heartwood activation height on mainnet.
pub const HEARTWOOD_HEIGHT: i64 = 903_000;

/// Canopy / first halving height on mainnet (post-Blossom schedule).
pub const FIRST_HALVING_HEIGHT: i64 = 1_046_400;

/// Last mainnet block that paid a Founders' Reward (`FIRST_HALVING_HEIGHT - 1`).
pub const LAST_FR_HEIGHT: i64 = 1_046_399;

/// NU5 activation height on mainnet (Orchard pool, Halo 2 proofs).
pub const NU5_HEIGHT: i64 = 1_687_104;

/// NU6 / second halving activation height on mainnet (deferred dev-fund lockbox).
pub const NU6_HEIGHT: i64 = 2_726_400;

/// NU6.1 activation height on mainnet.
pub const NU6_1_HEIGHT: i64 = 3_146_400;

/// Ironwood (NU6.3) activation height on mainnet.
pub const IRONWOOD_HEIGHT: i64 = 3_428_143;

/// Ironwood activation UTC date (`YYYY-MM-DD`).
pub const IRONWOOD_DATE: &str = "2026-07-28";

/// NU7 activation height on mainnet (ZIP 259/218/235/237): block spacing cut
/// from 75s to 25s, per-block subsidy divided by 3, and NSM activated.
pub const NU7_HEIGHT: i64 = 3_543_405;

/// NU7 activation UTC date (`YYYY-MM-DD`).
pub const NU7_DATE: &str = "2026-11-06";

/// NU8 activation height on mainnet (ZIP 248/273/233/219/235/1018): V7
/// transactions with explicit `valuePoolDeltas`, PQ transparent I/O, and the
/// FDLDF lockbox pool.
pub const NU8_HEIGHT: i64 = 3_685_000;

/// NU8 activation UTC date (`YYYY-MM-DD`).
pub const NU8_DATE: &str = "2026-12-17";

/// Consensus branch ID for NU8.
pub const NU8_BRANCH_ID: u32 = 0x42E1_3092;

/// Version group ID for V7 transactions (ZIP 248).
pub const NU8_V7_VERSION_GROUP_ID: u32 = 0x8787_A320;

/// Third halving height on mainnet after NU7's 3x block-spacing stretch.
pub const THIRD_HALVING_HEIGHT: i64 = 6_132_390;

// ---------------------------------------------------------------------------
// Halving intervals, NSM, and Founders' Reward totals
// ---------------------------------------------------------------------------

/// Blocks per halving before Blossom (150s spacing).
pub const PRE_BLOSSOM_HALVING_INTERVAL: i64 = 840_000;

/// Blocks per halving from Blossom through NU7 (75s spacing).
pub const POST_BLOSSOM_HALVING_INTERVAL: i64 = 1_680_000;

/// Blocks per halving from NU7 onward (25s spacing).
pub const POST_NU7_HALVING_INTERVAL: i64 = 5_040_000;

/// NSM value balance seeded at NU7 activation (ZIP 237): unclaimed pre-NU6
/// subsidy and fees, measured at height 2,726,399 and verified at 3,543,404.
pub const INITIAL_NSM_BALANCE_ZAT: i64 = 36_858_445_520;

/// First mainnet height whose block subsidy includes NSM reissuance (ZIP 259).
pub const NSM_REISSUANCE_HEIGHT: i64 = 8_939_664;

/// Total Founders' Reward issued across heights `1..=1_046_399`: exactly
/// 2,100,000 ZEC (10% of the 21,000,000 ZEC supply cap).
pub const FOUNDERS_TOTAL_ISSUED_ZAT: i64 = 210_000_000_000_000;

// ---------------------------------------------------------------------------
// Indexing, flow classification, and energy-model constants
// ---------------------------------------------------------------------------

/// Outflows at or below 0.001 ZEC (`100_000` zat) are treated as miner fees
/// leaving a shielded pool rather than user deshielding actions.
///
/// Shielding flows intentionally have no such floor: any negative shielded
/// value balance (or positive Sprout `vpub_old`) counts as shielding.
pub const FEE_THRESHOLD_ZAT: i64 = 100_000;

/// Minimum transparent input count for a sweep/consolidation-shaped transaction.
pub const SWEEP_MIN_INPUTS: usize = 15;

/// Maximum transparent output count for a sweep/consolidation-shaped transaction.
pub const SWEEP_MAX_OUTPUTS: usize = 2;

/// Minimum dwell time (7 days) before a transparent coin re-shielded into a
/// shielded pool is classified as shielded savings rather than a fast hop.
pub const SAVINGS_MIN_SECS: i64 = 7 * 86_400;

/// Number of blocks behind the live tip where forward-only UTXO and address
/// indexers stop to remain immune to shallow chain reorganizations.
pub const UTXO_REORG_SAFETY: i64 = 100;

/// Number of blocks behind the indexed tip where incremental flow scanners stop.
pub const TIP_BUFFER: i64 = 2;

/// Number of already-indexed blocks re-scanned on each pass for reorg self-healing.
pub const RESCAN_OVERLAP: i64 = 8;

/// Reference ASIC energy efficiency for Equihash (200,9): Antminer Z15 Pro
/// (1,650 W at 840,000 Sol/s), expressed in joules per solution.
pub const ZEC_J_PER_SOL: f64 = 1650.0 / 840_000.0;

// ---------------------------------------------------------------------------
// Internal helpers / private constants
// ---------------------------------------------------------------------------

const PRE_BLOSSOM_SPACING_SECS: i64 = 150;
const POST_BLOSSOM_SPACING_SECS: i64 = 75;
const POST_NU7_SPACING_SECS: i64 = 25;

const PRE_BLOSSOM_BLOCKS_PER_DAY: u64 = 576;
const POST_BLOSSOM_BLOCKS_PER_DAY: u64 = 1_152;
const POST_NU7_BLOCKS_PER_DAY: u64 = 3_456;

const FR_DIVISOR: i64 = 5;

// ---------------------------------------------------------------------------
// Unit conversions
// ---------------------------------------------------------------------------

/// Convert integer zatoshis to whole-and-fractional ZEC (`f64`) for display or
/// floating-point analytics.
pub fn zat_to_zec(zat: i64) -> f64 {
    zat as f64 / ZATOSHIS_PER_ZEC as f64
}

/// Convert a ZEC amount (`f64`) to integer zatoshis, rounding to the nearest
/// zatoshi rather than truncating.
pub fn zec_to_zat(zec: f64) -> i64 {
    (zec * ZATOSHIS_PER_ZEC as f64).round() as i64
}

// ---------------------------------------------------------------------------
// Value pools
// ---------------------------------------------------------------------------

/// A Zcash value pool reported by Zebra's `valuePools` RPC array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pool {
    Transparent,
    Sprout,
    Sapling,
    Orchard,
    Ironwood,
    Lockbox,
    Fdldf,
}

/// All shielded value pools in chronological activation order.
pub const SHIELDED_POOLS: &[Pool] = &[Pool::Sprout, Pool::Sapling, Pool::Orchard, Pool::Ironwood];

/// All pools that participate in user-directed value flows (transparent + shielded).
pub const FLOW_POOLS: &[Pool] = &[
    Pool::Transparent,
    Pool::Sprout,
    Pool::Sapling,
    Pool::Orchard,
    Pool::Ironwood,
];

impl Pool {
    /// Parse a Zebra RPC `valuePools[].id` string into a [`Pool`], matching
    /// ASCII case-insensitively. Returns `None` for unrecognized pool IDs.
    pub fn from_rpc_id(id: &str) -> Option<Self> {
        if id.eq_ignore_ascii_case("transparent") {
            Some(Self::Transparent)
        } else if id.eq_ignore_ascii_case("sprout") {
            Some(Self::Sprout)
        } else if id.eq_ignore_ascii_case("sapling") {
            Some(Self::Sapling)
        } else if id.eq_ignore_ascii_case("orchard") {
            Some(Self::Orchard)
        } else if id.eq_ignore_ascii_case("ironwood") {
            Some(Self::Ironwood)
        } else if id.eq_ignore_ascii_case("lockbox") {
            Some(Self::Lockbox)
        } else if id.eq_ignore_ascii_case("fdldf") {
            Some(Self::Fdldf)
        } else {
            None
        }
    }

    /// Canonical lowercase identifier matching Zebra RPC and persisted columns.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Transparent => "transparent",
            Self::Sprout => "sprout",
            Self::Sapling => "sapling",
            Self::Orchard => "orchard",
            Self::Ironwood => "ironwood",
            Self::Lockbox => "lockbox",
            Self::Fdldf => "fdldf",
        }
    }

    /// Returns `true` for the four shielded pools (`Sprout`, `Sapling`,
    /// `Orchard`, `Ironwood`) and `false` for `Transparent`, `Lockbox`, and
    /// `Fdldf`.
    pub const fn is_shielded(&self) -> bool {
        matches!(
            self,
            Self::Sprout | Self::Sapling | Self::Orchard | Self::Ironwood
        )
    }
}

impl fmt::Display for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Block spacing, chain-days, halving schedule, subsidy, NSM, and hashrate
// ---------------------------------------------------------------------------

/// Target block spacing in seconds at `height`.
///
/// - Pre-Blossom (`< 653_600`): 150 s
/// - Blossom through NU7 (`653_600..3_543_405`): 75 s
/// - NU7 onward (`>= 3_543_405`): 25 s
pub fn spacing_secs(height: i64) -> i64 {
    if height < BLOSSOM_HEIGHT {
        PRE_BLOSSOM_SPACING_SECS
    } else if height < NU7_HEIGHT {
        POST_BLOSSOM_SPACING_SECS
    } else {
        POST_NU7_SPACING_SECS
    }
}

/// Target number of blocks per day at `height`.
///
/// Matches `Chain::blocks_per_day_at`:
/// - `height <= 653_600`: 576 blocks/day (150 s)
/// - `653_600 < height < 3_543_405`: 1,152 blocks/day (75 s)
/// - `height >= 3_543_405`: 3,456 blocks/day (25 s)
pub const fn blocks_per_day_at(height: u64) -> u64 {
    if height <= BLOSSOM_HEIGHT as u64 {
        PRE_BLOSSOM_BLOCKS_PER_DAY
    } else if height < NU7_HEIGHT as u64 {
        POST_BLOSSOM_BLOCKS_PER_DAY
    } else {
        POST_NU7_BLOCKS_PER_DAY
    }
}

/// Whole days of chain elapsed at `height`, accounting for both the Blossom
/// (150s -> 75s) and NU7 (75s -> 25s) target spacing changes.
pub fn height_to_chain_days(height: u64) -> u64 {
    let blossom = BLOSSOM_HEIGHT as u64;
    let nu7 = NU7_HEIGHT as u64;
    if height <= blossom {
        height / PRE_BLOSSOM_BLOCKS_PER_DAY
    } else if height < nu7 {
        blossom / PRE_BLOSSOM_BLOCKS_PER_DAY + (height - blossom) / POST_BLOSSOM_BLOCKS_PER_DAY
    } else {
        blossom / PRE_BLOSSOM_BLOCKS_PER_DAY
            + (nu7 - blossom) / POST_BLOSSOM_BLOCKS_PER_DAY
            + (height - nu7) / POST_NU7_BLOCKS_PER_DAY
    }
}

/// `Halving(height)`: the 0-based halving index at `height`, matching
/// `zebra-chain`'s three-era formula.
pub fn halving_index(height: i64) -> i64 {
    let h = height as i128;
    let idx = if h < SLOW_START_SHIFT as i128 {
        0
    } else if h < BLOSSOM_HEIGHT as i128 {
        (h - SLOW_START_SHIFT as i128) / PRE_BLOSSOM_HALVING_INTERVAL as i128
    } else if h < NU7_HEIGHT as i128 {
        ((BLOSSOM_HEIGHT as i128 - SLOW_START_SHIFT as i128) * 2
            + (h - BLOSSOM_HEIGHT as i128))
            / POST_BLOSSOM_HALVING_INTERVAL as i128
    } else {
        ((BLOSSOM_HEIGHT as i128 - SLOW_START_SHIFT as i128) * 6
            + (NU7_HEIGHT as i128 - BLOSSOM_HEIGHT as i128) * 3
            + (h - NU7_HEIGHT as i128))
            / POST_NU7_HALVING_INTERVAL as i128
    };
    idx.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// First height whose halving index is `n` (counting from 1).
///
/// For `n <= 0`, returns [`BLOSSOM_HEIGHT`] (where the post-Blossom regime
/// began). Extreme inputs saturate cleanly to `i64::MAX`.
pub fn halving_height(n: i64) -> i64 {
    if n <= 0 {
        return BLOSSOM_HEIGHT;
    }
    let n128 = n as i128;
    let pre =
        FIRST_HALVING_HEIGHT as i128 + (n128 - 1) * POST_BLOSSOM_HALVING_INTERVAL as i128;
    if pre < NU7_HEIGHT as i128 {
        return pre.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    }
    let offset = (BLOSSOM_HEIGHT as i128 - SLOW_START_SHIFT as i128) * 6
        + (NU7_HEIGHT as i128 - BLOSSOM_HEIGHT as i128) * 3;
    let h = NU7_HEIGHT as i128 + n128 * POST_NU7_HALVING_INTERVAL as i128 - offset;
    h.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Number of halvings that have occurred at or before `height`.
pub fn halvings_elapsed(height: i64) -> i64 {
    if height < BLOSSOM_HEIGHT {
        return 0;
    }
    halving_index(height)
}

/// `ScheduledBlockSubsidy(height)` in zatoshis, matching `zebra-chain`
/// including the mining slow start, Blossom halving of per-block subsidy, and
/// NU7 division by 3.
///
/// Note: starting at [`NSM_REISSUANCE_HEIGHT`], actual block rewards also add a
/// share of the NSM balance; this function returns the base scheduled subsidy
/// curve that defines the 21M cap and NSM accounting.
pub fn block_subsidy_zat(height: i64) -> i64 {
    if height < 0 {
        return 0;
    }
    if height < SLOW_START_INTERVAL {
        let rate = BASE_SUBSIDY_ZAT / SLOW_START_INTERVAL;
        return if height < SLOW_START_SHIFT {
            rate * height
        } else {
            rate * (height + 1)
        };
    }
    let idx = halving_index(height);
    if !(0..63).contains(&idx) {
        return 0;
    }
    let base = if height < BLOSSOM_HEIGHT {
        BASE_SUBSIDY_ZAT
    } else if height < NU7_HEIGHT {
        BASE_SUBSIDY_ZAT / 2
    } else {
        BASE_SUBSIDY_ZAT / 2 / 3
    };
    base >> idx
}

/// Sum of [`block_subsidy_zat`] over heights `0..=height`, in zatoshis.
///
/// Walks constant-subsidy runs between era and halving boundaries in O(log cap)
/// steps rather than iterating block-by-block.
pub fn cumulative_scheduled_issuance_zat(height: i64) -> i64 {
    if height < 0 {
        return 0;
    }
    let mut total: i64 = (0..SLOW_START_INTERVAL.min(height.saturating_add(1)))
        .map(block_subsidy_zat)
        .sum();
    let mut h = SLOW_START_INTERVAL;
    while h <= height {
        let s = block_subsidy_zat(h);
        if s == 0 {
            break;
        }
        let idx = halving_index(h);
        let era_end = if h < BLOSSOM_HEIGHT {
            BLOSSOM_HEIGHT
        } else if h < NU7_HEIGHT {
            NU7_HEIGHT
        } else {
            i64::MAX
        };
        let next_halving = halving_height(idx + 1);
        let run_end = era_end.min(next_halving).min(height.saturating_add(1));
        total += s * (run_end - h);
        h = run_end;
    }
    total
}

/// Exact Network Sustainability Mechanism (NSM) balance at the end of `height`,
/// derived from ZIP 237's conservation identity:
///
/// `NSM(h) = cumulative_scheduled_issuance_zat(h) - chain_supply_zat`
///
/// Returns `None` for heights before `NU7_HEIGHT - 1` (`3_543_404`), before the
/// NSM existed. At height `3_543_404` with `chain_supply_zat = 1_702_620_172_804_480`,
/// this reproduces [`INITIAL_NSM_BALANCE_ZAT`] (`36_858_445_520`) to the zatoshi.
pub fn nsm_balance_zat(height: i64, chain_supply_zat: i64) -> Option<i64> {
    if height < NU7_HEIGHT - 1 {
        return None;
    }
    Some(cumulative_scheduled_issuance_zat(height) - chain_supply_zat)
}

/// Estimated seconds from `tip` until `target_height`, summing each block
/// interval `[tip, target_height)` at its era's target spacing:
/// - `< BLOSSOM_HEIGHT`: 150 s
/// - `BLOSSOM_HEIGHT..NU7_HEIGHT`: 75 s
/// - `>= NU7_HEIGHT`: 25 s
///
/// Returns `None` if `target_height <= tip`.
pub fn secs_until(tip: i64, target_height: i64) -> Option<i64> {
    if target_height <= tip {
        return None;
    }
    let pre_blossom = (target_height.min(BLOSSOM_HEIGHT) - tip).max(0);
    let blossom_to_nu7 = (target_height.min(NU7_HEIGHT) - tip.max(BLOSSOM_HEIGHT)).max(0);
    let post_nu7 = (target_height - tip.max(NU7_HEIGHT)).max(0);
    Some(
        pre_blossom * PRE_BLOSSOM_SPACING_SECS
            + blossom_to_nu7 * POST_BLOSSOM_SPACING_SECS
            + post_nu7 * POST_NU7_SPACING_SECS,
    )
}

/// Estimated network hashrate (Sol/s) from Equihash difficulty and target block
/// spacing in seconds: `difficulty * 8192.0 / spacing_secs`.
pub fn hashrate_from_difficulty(difficulty: f64, spacing_secs: f64) -> f64 {
    difficulty * 8192.0 / spacing_secs
}

/// Estimated network hashrate (Sol/s) from Equihash difficulty on UTC `date`
/// (`YYYY-MM-DD`), selecting the target block spacing active on that date
/// (`25s` on/after [`NU7_DATE`], `75s` on/after [`BLOSSOM_DATE`], else `150s`).
pub fn hashrate_on_date(difficulty: f64, date: &str) -> f64 {
    let spacing = if date >= NU7_DATE {
        POST_NU7_SPACING_SECS as f64
    } else if date >= BLOSSOM_DATE {
        POST_BLOSSOM_SPACING_SECS as f64
    } else {
        PRE_BLOSSOM_SPACING_SECS as f64
    };
    hashrate_from_difficulty(difficulty, spacing)
}

// ---------------------------------------------------------------------------
// Founders' Reward schedule & attribution
// ---------------------------------------------------------------------------

/// The 48 transparent 2-of-3 P2SH multisig addresses that received the
/// Founders' Reward across blocks `1..=1_046_399`, in exact `zcashd`
/// `vFoundersRewardAddress` rotation order.
pub const FOUNDERS_ADDRESSES: [&str; 48] = [
    "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd",
    "t3cL9AucCajm3HXDhb5jBnJK2vapVoXsop3",
    "t3fqvkzrrNaMcamkQMwAyHRjfDdM2xQvDTR",
    "t3TgZ9ZT2CTSK44AnUPi6qeNaHa2eC7pUyF",
    "t3SpkcPQPfuRYHsP5vz3Pv86PgKo5m9KVmx",
    "t3Xt4oQMRPagwbpQqkgAViQgtST4VoSWR6S",
    "t3ayBkZ4w6kKXynwoHZFUSSgXRKtogTXNgb",
    "t3adJBQuaa21u7NxbR8YMzp3km3TbSZ4MGB",
    "t3K4aLYagSSBySdrfAGGeUd5H9z5Qvz88t2",
    "t3RYnsc5nhEvKiva3ZPhfRSk7eyh1CrA6Rk",
    "t3Ut4KUq2ZSMTPNE67pBU5LqYCi2q36KpXQ",
    "t3ZnCNAvgu6CSyHm1vWtrx3aiN98dSAGpnD",
    "t3fB9cB3eSYim64BS9xfwAHQUKLgQQroBDG",
    "t3cwZfKNNj2vXMAHBQeewm6pXhKFdhk18kD",
    "t3YcoujXfspWy7rbNUsGKxFEWZqNstGpeG4",
    "t3bLvCLigc6rbNrUTS5NwkgyVrZcZumTRa4",
    "t3VvHWa7r3oy67YtU4LZKGCWa2J6eGHvShi",
    "t3eF9X6X2dSo7MCvTjfZEzwWrVzquxRLNeY",
    "t3esCNwwmcyc8i9qQfyTbYhTqmYXZ9AwK3X",
    "t3M4jN7hYE2e27yLsuQPPjuVek81WV3VbBj",
    "t3gGWxdC67CYNoBbPjNvrrWLAWxPqZLxrVY",
    "t3LTWeoxeWPbmdkUD3NWBquk4WkazhFBmvU",
    "t3P5KKX97gXYFSaSjJPiruQEX84yF5z3Tjq",
    "t3f3T3nCWsEpzmD35VK62JgQfFig74dV8C9",
    "t3Rqonuzz7afkF7156ZA4vi4iimRSEn41hj",
    "t3fJZ5jYsyxDtvNrWBeoMbvJaQCj4JJgbgX",
    "t3Pnbg7XjP7FGPBUuz75H65aczphHgkpoJW",
    "t3WeKQDxCijL5X7rwFem1MTL9ZwVJkUFhpF",
    "t3Y9FNi26J7UtAUC4moaETLbMo8KS1Be6ME",
    "t3aNRLLsL2y8xcjPheZZwFy3Pcv7CsTwBec",
    "t3gQDEavk5VzAAHK8TrQu2BWDLxEiF1unBm",
    "t3Rbykhx1TUFrgXrmBYrAJe2STxRKFL7G9r",
    "t3aaW4aTdP7a8d1VTE1Bod2yhbeggHgMajR",
    "t3YEiAa6uEjXwFL2v5ztU1fn3yKgzMQqNyo",
    "t3g1yUUwt2PbmDvMDevTCPWUcbDatL2iQGP",
    "t3dPWnep6YqGPuY1CecgbeZrY9iUwH8Yd4z",
    "t3QRZXHDPh2hwU46iQs2776kRuuWfwFp4dV",
    "t3enhACRxi1ZD7e8ePomVGKn7wp7N9fFJ3r",
    "t3PkLgT71TnF112nSwBToXsD77yNbx2gJJY",
    "t3LQtHUDoe7ZhhvddRv4vnaoNAhCr2f4oFN",
    "t3fNcdBUbycvbCtsD2n9q3LuxG7jVPvFB8L",
    "t3dKojUU2EMjs28nHV84TvkVEUDu1M1FaEx",
    "t3aKH6NiWN1ofGd8c19rZiqgYpkJ3n679ME",
    "t3MEXDF9Wsi63KwpPuQdD6by32Mw2bNTbEa",
    "t3WDhPfik343yNmPTqtkZAoQZeqA83K7Y3f",
    "t3PSn5TbMMAEw7Eu36DYctFezRzpX1hzf3M",
    "t3R3Y5vnBLrEn8L6wFjPjBLnxSUQsKnmFpv",
    "t3Pcm737EsVkGTbhsu2NekKtJeG92mvYyoN",
];

/// Founders' Reward paid at a single block `height`, in zatoshis (20% of the
/// block subsidy over heights `1..=LAST_FR_HEIGHT`, and `0` outside that era).
pub fn founders_reward_zat(height: i64) -> i64 {
    if !(1..=LAST_FR_HEIGHT).contains(&height) {
        return 0;
    }
    block_subsidy_zat(height) / FR_DIVISOR
}

/// Closed-form cumulative Founders' Reward paid over heights `1..=height`, in
/// zatoshis. Clamps `height` to `0..=LAST_FR_HEIGHT`.
pub fn cumulative_fr_zat(height: i64) -> i64 {
    let h = height.clamp(0, LAST_FR_HEIGHT);
    if h < 1 {
        return 0;
    }
    let ramp_step = BASE_SUBSIDY_ZAT / SLOW_START_INTERVAL / FR_DIVISOR; // 12,500 zat
    let half = SLOW_START_SHIFT;

    // Slow-start first arm: heights 1..=min(h, half - 1), paying ramp_step * n.
    let a_end = h.min(half - 1);
    let mut total = if a_end >= 1 {
        ramp_step * (a_end * (a_end + 1) / 2)
    } else {
        0
    };

    // Slow-start second arm: heights half..=min(h, SLOW_START_INTERVAL - 1),
    // paying ramp_step * (n + 1).
    let b_end = h.min(SLOW_START_INTERVAL - 1);
    if b_end >= half {
        let (lo, hi) = (half + 1, b_end + 1);
        total += ramp_step * ((lo + hi) * (hi - lo + 1) / 2);
    }

    // Flat pre-Blossom subsidy: 2.5 ZEC per block.
    let c_end = h.min(BLOSSOM_HEIGHT - 1);
    if c_end >= SLOW_START_INTERVAL {
        total += (BASE_SUBSIDY_ZAT / FR_DIVISOR) * (c_end - SLOW_START_INTERVAL + 1);
    }

    // Halved post-Blossom subsidy: 1.25 ZEC per block.
    if h >= BLOSSOM_HEIGHT {
        total += (BASE_SUBSIDY_ZAT / 2 / FR_DIVISOR) * (h - BLOSSOM_HEIGHT + 1);
    }

    total
}

/// Founders' Reward paid over the inclusive height range `from_height..=to_height`,
/// in zatoshis. Heights outside the Founders' Reward era contribute zero, and
/// reversed ranges return zero.
pub fn fr_zat_in_range(from_height: i64, to_height: i64) -> i64 {
    if to_height < from_height {
        return 0;
    }
    cumulative_fr_zat(to_height) - cumulative_fr_zat(from_height.saturating_sub(1))
}

/// One UTC day's inclusive block range for Founders' Reward attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundersDayInput {
    pub date: String,
    pub block_start: i64,
    pub block_end: i64,
}

/// One UTC day's watermark-clamped Founders' Reward attribution in zatoshis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundersDayAttribution {
    pub date: String,
    pub block_start: i64,
    pub block_end: i64,
    pub zec_zat: i64,
    pub cum_zat: i64,
}

/// Attribute Founders' Reward issuance across ascending UTC day ranges.
///
/// Uses a monotonically advancing height watermark so overlapping block ranges
/// (caused by out-of-order block timestamps across day boundaries) can never
/// double-count a block. Gaps between days are preserved honestly rather than
/// filled in, and days with zero Founders' Reward issuance are omitted.
pub fn attribute_founders_days(days: &[FoundersDayInput]) -> Vec<FoundersDayAttribution> {
    let mut out = Vec::new();
    let mut counted_through = 0i64;
    let mut cum_zat = 0i64;

    for day in days {
        let start = day.block_start.max(counted_through + 1);
        let zec_zat = fr_zat_in_range(start, day.block_end);
        if zec_zat == 0 {
            continue;
        }
        counted_through = counted_through.max(day.block_end);
        cum_zat += zec_zat;
        out.push(FoundersDayAttribution {
            date: day.date.clone(),
            block_start: start,
            block_end: day.block_end.min(LAST_FR_HEIGHT),
            zec_zat,
            cum_zat,
        });
    }

    out
}

// ---------------------------------------------------------------------------
// Address hashing, nearest-rank percentiles, and amount buckets
// ---------------------------------------------------------------------------

/// Stable 64-bit hash of a transparent address: FNV-1a 64-bit followed by a
/// splitmix64 finalizer, returned as `i64` for SQLite storage.
///
/// This hash is part of the persisted `t_addr_first_seen` format and must never
/// change across Rust versions or releases.
pub fn addr_hash(addr: &str) -> i64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a 64-bit offset basis
    for b in addr.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3); // FNV prime
    }
    // splitmix64 finalizer
    let mut z = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as i64
}

/// Summary distribution computed over a sorted slice of `i64` values via
/// nearest-rank indexing (no interpolation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Percentiles {
    pub count: usize,
    pub total: i64,
    pub mean: i64,
    pub min: i64,
    pub p10: i64,
    pub p25: i64,
    pub p50: i64,
    pub p75: i64,
    pub p90: i64,
    pub p99: i64,
    pub max: i64,
}

/// Compute exact nearest-rank percentiles over a **non-decreasingly sorted**
/// slice of `i64` values.
///
/// Uses `idx = (p * (n - 1) as f64).round().clamp(0.0, (n - 1) as f64) as usize`
/// and sums in `i128` to avoid overflow in `mean` (saturating `total` to `i64`
/// if the sum exceeds `i64::MIN..=i64::MAX`). Returns `None` for an empty slice.
pub fn nearest_rank_percentiles(sorted: &[i64]) -> Option<Percentiles> {
    if sorted.is_empty() {
        return None;
    }
    let n = sorted.len();
    let max_idx = (n - 1) as f64;
    let at = |p: f64| -> i64 {
        let idx = (p * max_idx).round().clamp(0.0, max_idx) as usize;
        sorted[idx]
    };
    let sum: i128 = sorted.iter().map(|&v| v as i128).sum();
    let total = sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let mean = (sum / n as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    Some(Percentiles {
        count: n,
        total,
        mean,
        min: sorted[0],
        p10: at(0.10),
        p25: at(0.25),
        p50: at(0.50),
        p75: at(0.75),
        p90: at(0.90),
        p99: at(0.99),
        max: sorted[n - 1],
    })
}

/// Map a zatoshi amount into one of the 14 half-open shielding histogram
/// buckets (in ZEC):
/// `"<0.01"`, `"0.01-0.1"`, `"0.1-0.5"`, `"0.5-1"`, `"1-2"`, `"2-5"`,
/// `"5-10"`, `"10-25"`, `"25-50"`, `"50-100"`, `"100-500"`, `"500-1K"`,
/// `"1K-10K"`, `"10K+"`.
pub fn shielding_bucket(zat: i64) -> &'static str {
    if zat < 1_000_000 {
        "<0.01"
    } else if zat < 10_000_000 {
        "0.01-0.1"
    } else if zat < 50_000_000 {
        "0.1-0.5"
    } else if zat < 100_000_000 {
        "0.5-1"
    } else if zat < 200_000_000 {
        "1-2"
    } else if zat < 500_000_000 {
        "2-5"
    } else if zat < 1_000_000_000 {
        "5-10"
    } else if zat < 2_500_000_000 {
        "10-25"
    } else if zat < 5_000_000_000 {
        "25-50"
    } else if zat < 10_000_000_000 {
        "50-100"
    } else if zat < 50_000_000_000 {
        "100-500"
    } else if zat < 100_000_000_000 {
        "500-1K"
    } else if zat < 1_000_000_000_000 {
        "1K-10K"
    } else {
        "10K+"
    }
}

/// Returns `true` when `zat` represents a positive, low-entropy "round" ZEC
/// amount (whole, half, or tenth ZEC with no sub-cent remainder), matching the
/// round-deshield privacy heuristic.
pub fn is_round_zec_amount(zat: i64) -> bool {
    let zec = zat_to_zec(zat);
    if zec <= 0.0 {
        return false;
    }
    let cents = (zec * 100.0).round();
    let is_round_cents = (zec * 100.0 - cents).abs() < 0.001;
    let is_simple = zec == zec.round()
        || (zec * 2.0) == (zec * 2.0).round()
        || (zec * 10.0) == (zec * 10.0).round();
    is_round_cents && is_simple
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn unit_conversions_round_accurately() {
        assert_eq!(zec_to_zat(0.0), 0);
        assert_eq!(zec_to_zat(1.0), ZATOSHIS_PER_ZEC);
        assert_eq!(zec_to_zat(12.5), BASE_SUBSIDY_ZAT);
        assert_eq!(zec_to_zat(-2.5), -250_000_000);
        assert_eq!(zec_to_zat(21_000_000.0), MAX_SUPPLY_ZAT);
        // Classic float representation case: 0.29 * 1e8 must round, not truncate.
        assert_eq!(zec_to_zat(0.29), 29_000_000);
        assert_eq!(zat_to_zec(0), 0.0);
        assert_eq!(zat_to_zec(ZATOSHIS_PER_ZEC), 1.0);
        assert_eq!(zat_to_zec(-50_000_000), -0.5);
        assert_eq!(zat_to_zec(MAX_SUPPLY_ZAT), 21_000_000.0);
    }

    #[test]
    fn pool_round_trips_and_classification() {
        let all = [
            (Pool::Transparent, "transparent", false),
            (Pool::Sprout, "sprout", true),
            (Pool::Sapling, "sapling", true),
            (Pool::Orchard, "orchard", true),
            (Pool::Ironwood, "ironwood", true),
            (Pool::Lockbox, "lockbox", false),
            (Pool::Fdldf, "fdldf", false),
        ];
        for (pool, slug, shielded) in all {
            assert_eq!(pool.as_str(), slug);
            assert_eq!(pool.to_string(), slug);
            assert_eq!(pool.is_shielded(), shielded);
            assert_eq!(Pool::from_rpc_id(slug), Some(pool));
            assert_eq!(Pool::from_rpc_id(&slug.to_ascii_uppercase()), Some(pool));
            let json = serde_json::to_string(&pool).unwrap();
            assert_eq!(json, format!("\"{slug}\""));
            let back: Pool = serde_json::from_str(&json).unwrap();
            assert_eq!(back, pool);
        }
        assert_eq!(Pool::from_rpc_id("unknown"), None);
        assert_eq!(Pool::from_rpc_id(""), None);
        assert_eq!(SHIELDED_POOLS.len(), 4);
        assert!(SHIELDED_POOLS.iter().all(|p| p.is_shielded()));
        assert_eq!(FLOW_POOLS.len(), 5);
        assert_eq!(FLOW_POOLS[0], Pool::Transparent);
        assert_eq!(&FLOW_POOLS[1..], SHIELDED_POOLS);
    }

    #[test]
    fn spacing_blocks_per_day_and_chain_days_across_all_eras() {
        assert_eq!(spacing_secs(0), 150);
        assert_eq!(spacing_secs(BLOSSOM_HEIGHT - 1), 150);
        assert_eq!(spacing_secs(BLOSSOM_HEIGHT), 75);
        assert_eq!(spacing_secs(NU7_HEIGHT - 1), 75);
        assert_eq!(spacing_secs(NU7_HEIGHT), 25);

        assert_eq!(blocks_per_day_at(0), 576);
        assert_eq!(blocks_per_day_at(BLOSSOM_HEIGHT as u64), 576);
        assert_eq!(blocks_per_day_at(BLOSSOM_HEIGHT as u64 + 1), 1_152);
        assert_eq!(blocks_per_day_at(NU7_HEIGHT as u64 - 1), 1_152);
        assert_eq!(blocks_per_day_at(NU7_HEIGHT as u64), 3_456);

        assert_eq!(height_to_chain_days(0), 0);
        assert_eq!(height_to_chain_days(576), 1);
        let blossom_days = BLOSSOM_HEIGHT as u64 / 576;
        assert_eq!(height_to_chain_days(BLOSSOM_HEIGHT as u64), blossom_days);
        assert_eq!(
            height_to_chain_days(BLOSSOM_HEIGHT as u64 + 1_152),
            blossom_days + 1
        );
        let nu7_days =
            blossom_days + (NU7_HEIGHT as u64 - BLOSSOM_HEIGHT as u64) / 1_152;
        assert_eq!(height_to_chain_days(NU7_HEIGHT as u64), nu7_days);
        assert_eq!(
            height_to_chain_days(NU7_HEIGHT as u64 + 3_456),
            nu7_days + 1
        );
    }

    #[test]
    fn known_halving_heights_and_indices() {
        assert_eq!(halving_height(0), BLOSSOM_HEIGHT);
        assert_eq!(halving_height(-3), BLOSSOM_HEIGHT);
        assert_eq!(halving_height(1), FIRST_HALVING_HEIGHT);
        assert_eq!(halving_height(2), NU6_HEIGHT);
        assert_eq!(halving_height(3), THIRD_HALVING_HEIGHT);
        assert_eq!(
            halving_height(4),
            THIRD_HALVING_HEIGHT + POST_NU7_HALVING_INTERVAL
        );

        for n in 1..10 {
            let h = halving_height(n);
            assert_eq!(halving_index(h), n, "halving {n} at {h}");
            assert_eq!(halving_index(h - 1), n - 1, "block before halving {n}");
        }

        assert_eq!(halvings_elapsed(0), 0);
        assert_eq!(halvings_elapsed(BLOSSOM_HEIGHT - 1), 0);
        assert_eq!(halvings_elapsed(FIRST_HALVING_HEIGHT - 1), 0);
        assert_eq!(halvings_elapsed(FIRST_HALVING_HEIGHT), 1);
        assert_eq!(halvings_elapsed(NU6_HEIGHT - 1), 1);
        assert_eq!(halvings_elapsed(NU6_HEIGHT), 2);
        assert_eq!(halvings_elapsed(4_406_400), 2);
        assert_eq!(halvings_elapsed(THIRD_HALVING_HEIGHT), 3);
    }

    #[test]
    fn block_subsidy_matches_consensus_at_every_boundary() {
        assert_eq!(block_subsidy_zat(-1), 0);
        assert_eq!(block_subsidy_zat(0), 0);
        assert_eq!(block_subsidy_zat(1), 62_500);
        assert_eq!(block_subsidy_zat(9_999), 62_500 * 9_999);
        assert_eq!(block_subsidy_zat(10_000), 62_500 * 10_001);
        assert_eq!(block_subsidy_zat(19_999), 62_500 * 20_000);
        assert_eq!(block_subsidy_zat(20_000), 1_250_000_000);
        assert_eq!(block_subsidy_zat(BLOSSOM_HEIGHT - 1), 1_250_000_000);
        assert_eq!(block_subsidy_zat(BLOSSOM_HEIGHT), 625_000_000);
        assert_eq!(block_subsidy_zat(FIRST_HALVING_HEIGHT), 312_500_000);
        assert_eq!(block_subsidy_zat(NU6_HEIGHT), 156_250_000);
        assert_eq!(block_subsidy_zat(NU7_HEIGHT - 1), 156_250_000);
        assert_eq!(block_subsidy_zat(NU7_HEIGHT), 52_083_333);
        assert_eq!(block_subsidy_zat(THIRD_HALVING_HEIGHT), 26_041_666);

        // Daily emission rate stays invariant across spacing transitions.
        let daily = |h: i64| block_subsidy_zat(h) * 86_400 / spacing_secs(h);
        assert_eq!(daily(BLOSSOM_HEIGHT - 1), daily(BLOSSOM_HEIGHT));
        assert!((daily(NU7_HEIGHT - 1) - daily(NU7_HEIGHT)).abs() < 4_000);
    }

    #[test]
    fn cumulative_issuance_and_nu7_nsm_checkpoint() {
        assert_eq!(cumulative_scheduled_issuance_zat(-1), 0);
        for h in [
            0,
            1,
            9_999,
            10_000,
            19_999,
            20_000,
            BLOSSOM_HEIGHT - 1,
            BLOSSOM_HEIGHT,
            FIRST_HALVING_HEIGHT,
        ] {
            let brute: i64 = (0..=h).map(block_subsidy_zat).sum();
            assert_eq!(cumulative_scheduled_issuance_zat(h), brute, "at height {h}");
        }

        // Live node checkpoint at height 3,543,404 (last pre-NU7 block).
        let supply_3543404 = 1_702_620_172_804_480;
        assert_eq!(
            nsm_balance_zat(NU7_HEIGHT - 1, supply_3543404),
            Some(INITIAL_NSM_BALANCE_ZAT)
        );
        assert_eq!(nsm_balance_zat(NU7_HEIGHT - 2, supply_3543404), None);

        // Post-NU7 incremental step.
        let at_nu7_prev = cumulative_scheduled_issuance_zat(NU7_HEIGHT - 1);
        assert_eq!(
            cumulative_scheduled_issuance_zat(NU7_HEIGHT + 9),
            at_nu7_prev + 10 * 52_083_333
        );
        assert!(cumulative_scheduled_issuance_zat(500_000_000) <= MAX_SUPPLY_ZAT);
    }

    #[test]
    fn secs_until_spans_all_three_spacing_eras() {
        assert_eq!(secs_until(100, 100), None);
        assert_eq!(secs_until(3_000_000, NU6_HEIGHT), None);

        // Pure pre-Blossom.
        assert_eq!(secs_until(1_000, 1_010), Some(10 * 150));
        // Crossing Blossom only.
        assert_eq!(
            secs_until(BLOSSOM_HEIGHT - 5, BLOSSOM_HEIGHT + 7),
            Some(5 * 150 + 7 * 75)
        );
        // Crossing both Blossom and NU7.
        let cross_all = secs_until(BLOSSOM_HEIGHT - 10, NU7_HEIGHT + 20).unwrap();
        let expected =
            10 * 150 + (NU7_HEIGHT - BLOSSOM_HEIGHT) * 75 + 20 * 25;
        assert_eq!(cross_all, expected);
        // Crossing NU7 only.
        assert_eq!(
            secs_until(3_543_000, THIRD_HALVING_HEIGHT),
            Some(405 * 75 + (THIRD_HALVING_HEIGHT - NU7_HEIGHT) * 25)
        );
        // Pure post-NU7.
        assert_eq!(secs_until(NU7_HEIGHT, NU7_HEIGHT + 10), Some(250));

        // Exact equivalence with summing spacing_secs(h) for h in tip..target.
        for (a, b) in [
            (BLOSSOM_HEIGHT - 3, BLOSSOM_HEIGHT + 4),
            (NU7_HEIGHT - 3, NU7_HEIGHT + 4),
        ] {
            let direct: i64 = (a..b).map(spacing_secs).sum();
            assert_eq!(secs_until(a, b), Some(direct));
        }
    }

    #[test]
    fn hashrate_calculations_use_correct_era_spacing() {
        assert_eq!(hashrate_from_difficulty(1000.0, 75.0), 1000.0 * 8192.0 / 75.0);
        assert_eq!(
            hashrate_on_date(1000.0, "2019-12-10"),
            1000.0 * 8192.0 / 150.0
        );
        assert_eq!(
            hashrate_on_date(1000.0, BLOSSOM_DATE),
            1000.0 * 8192.0 / 75.0
        );
        assert_eq!(
            hashrate_on_date(1000.0, "2026-11-05"),
            1000.0 * 8192.0 / 75.0
        );
        assert_eq!(
            hashrate_on_date(1000.0, NU7_DATE),
            1000.0 * 8192.0 / 25.0
        );
    }

    #[test]
    fn founders_reward_brute_force_sum_and_closed_form_match_exactly() {
        let mut running = 0i64;
        for h in 0..=(LAST_FR_HEIGHT + 10) {
            running += founders_reward_zat(h);
            assert_eq!(
                cumulative_fr_zat(h),
                running,
                "cumulative FR diverges at height {h}"
            );
        }
        assert_eq!(running, FOUNDERS_TOTAL_ISSUED_ZAT);
        assert_eq!(cumulative_fr_zat(LAST_FR_HEIGHT), FOUNDERS_TOTAL_ISSUED_ZAT);
        assert_eq!(
            fr_zat_in_range(1, LAST_FR_HEIGHT),
            FOUNDERS_TOTAL_ISSUED_ZAT
        );
        // Reversed and out-of-era ranges.
        assert_eq!(fr_zat_in_range(500, 400), 0);
        assert_eq!(fr_zat_in_range(-100, 0), 0);
        assert_eq!(fr_zat_in_range(FIRST_HALVING_HEIGHT, FIRST_HALVING_HEIGHT + 1000), 0);
        // Straddling LAST_FR_HEIGHT.
        assert_eq!(
            fr_zat_in_range(LAST_FR_HEIGHT - 9, LAST_FR_HEIGHT + 500),
            125_000_000 * 10
        );
    }

    #[test]
    fn founders_addresses_are_48_unique_valid_t3_addresses() {
        assert_eq!(FOUNDERS_ADDRESSES.len(), 48);
        let unique: HashSet<&str> = FOUNDERS_ADDRESSES.iter().copied().collect();
        assert_eq!(unique.len(), 48);
        for addr in FOUNDERS_ADDRESSES {
            assert!(addr.starts_with("t3"), "expected P2SH t3 address: {addr}");
            assert_eq!(addr.len(), 35, "expected 35-char base58 address: {addr}");
        }
    }

    #[test]
    fn attribute_founders_days_clamps_overlaps_and_drops_post_era() {
        let input = vec![
            FoundersDayInput {
                date: "2020-07-10".into(),
                block_start: 700_000,
                block_end: 700_009,
            },
            FoundersDayInput {
                date: "2020-07-11".into(),
                block_start: 700_008, // overlaps by 2 blocks
                block_end: 700_019,
            },
            FoundersDayInput {
                date: "2020-07-12".into(),
                block_start: 700_010, // fully swallowed
                block_end: 700_015,
            },
            FoundersDayInput {
                date: "2020-11-18".into(),
                block_start: LAST_FR_HEIGHT - 4,
                block_end: LAST_FR_HEIGHT + 50, // straddles end of FR
            },
            FoundersDayInput {
                date: "2020-11-19".into(),
                block_start: LAST_FR_HEIGHT + 51,
                block_end: LAST_FR_HEIGHT + 1_200, // entirely post-FR
            },
        ];

        let out = attribute_founders_days(&input);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].block_start, 700_000);
        assert_eq!(out[0].block_end, 700_009);
        assert_eq!(out[0].zec_zat, 125_000_000 * 10);
        assert_eq!(out[0].cum_zat, 125_000_000 * 10);

        assert_eq!(out[1].block_start, 700_010);
        assert_eq!(out[1].block_end, 700_019);
        assert_eq!(out[1].zec_zat, 125_000_000 * 10);
        assert_eq!(out[1].cum_zat, 125_000_000 * 20);

        assert_eq!(out[2].date, "2020-11-18");
        assert_eq!(out[2].block_start, LAST_FR_HEIGHT - 4);
        assert_eq!(out[2].block_end, LAST_FR_HEIGHT);
        assert_eq!(out[2].zec_zat, 125_000_000 * 5);
        assert_eq!(out[2].cum_zat, 125_000_000 * 25);

        // Full-era duplicated input can never exceed FOUNDERS_TOTAL_ISSUED_ZAT.
        let dup = vec![
            FoundersDayInput {
                date: "a".into(),
                block_start: 0,
                block_end: LAST_FR_HEIGHT,
            },
            FoundersDayInput {
                date: "b".into(),
                block_start: 1,
                block_end: LAST_FR_HEIGHT,
            },
        ];
        let dup_out = attribute_founders_days(&dup);
        assert_eq!(dup_out.len(), 1);
        assert_eq!(dup_out[0].block_start, 1);
        assert_eq!(dup_out[0].zec_zat, FOUNDERS_TOTAL_ISSUED_ZAT);
        assert_eq!(dup_out[0].cum_zat, FOUNDERS_TOTAL_ISSUED_ZAT);
    }

    #[test]
    fn addr_hash_is_deterministic_and_matches_pinned_vectors() {
        // Pinned on-disk vectors from production `t_addr_first_seen`.
        assert_eq!(
            addr_hash("t1fpcZ2Dbwn4oj35oWBTUhtmUciSq7HG7LU"),
            -3_037_986_612_330_178_889
        );
        assert_eq!(
            addr_hash("t3cFfPt1Bcvgez9ZbMBFWeZsskxTkPzGCow"),
            -3_193_713_979_378_181_652
        );
        assert_eq!(addr_hash(""), -4_359_066_618_775_142_608);

        // Determinism and avalanche on near-identical inputs.
        let a = addr_hash("t1fpcZ2Dbwn4oj35oWBTUhtmUciSq7HG7LU");
        let b = addr_hash("t1fpcZ2Dbwn4oj35oWBTUhtmUciSq7HG7LV");
        assert_eq!(a, addr_hash("t1fpcZ2Dbwn4oj35oWBTUhtmUciSq7HG7LU"));
        assert_ne!(a, b);
        let flipped = (a ^ b).count_ones();
        assert!((16..=48).contains(&flipped), "weak avalanche: {flipped} bits");
    }

    #[test]
    fn nearest_rank_percentiles_handles_empty_single_deciles_and_large_sums() {
        assert_eq!(nearest_rank_percentiles(&[]), None);

        let single = nearest_rank_percentiles(&[42]).unwrap();
        assert_eq!(
            single,
            Percentiles {
                count: 1,
                total: 42,
                mean: 42,
                min: 42,
                p10: 42,
                p25: 42,
                p50: 42,
                p75: 42,
                p90: 42,
                p99: 42,
                max: 42,
            }
        );

        let deciles =
            nearest_rank_percentiles(&[10, 20, 30, 40, 50, 60, 70, 80, 90, 100]).unwrap();
        assert_eq!(deciles.count, 10);
        assert_eq!(deciles.total, 550);
        assert_eq!(deciles.mean, 55);
        assert_eq!(deciles.min, 10);
        assert_eq!(deciles.p10, 20); // round(0.10 * 9) = 1 -> 20
        assert_eq!(deciles.p25, 30); // round(0.25 * 9) = 2 -> 30
        assert_eq!(deciles.p50, 60); // round(0.50 * 9) = 5 -> 60
        assert_eq!(deciles.p75, 80); // round(0.75 * 9) = 7 -> 80
        assert_eq!(deciles.p90, 90); // round(0.90 * 9) = 8 -> 90
        assert_eq!(deciles.p99, 100); // round(0.99 * 9) = 9 -> 100
        assert_eq!(deciles.max, 100);

        // Large values that overflow i64 when summed still compute exact mean via i128.
        let huge = nearest_rank_percentiles(&[i64::MAX - 2, i64::MAX]).unwrap();
        assert_eq!(huge.count, 2);
        assert_eq!(huge.total, i64::MAX);
        assert_eq!(huge.mean, i64::MAX - 1);
    }

    #[test]
    fn shielding_buckets_are_half_open_at_every_boundary() {
        let cases = [
            (0.0, "<0.01"),
            (0.009_999_99, "<0.01"),
            (0.01, "0.01-0.1"),
            (0.099_999_99, "0.01-0.1"),
            (0.1, "0.1-0.5"),
            (0.499_999_99, "0.1-0.5"),
            (0.5, "0.5-1"),
            (1.0, "1-2"),
            (2.0, "2-5"),
            (5.0, "5-10"),
            (10.0, "10-25"),
            (25.0, "25-50"),
            (50.0, "50-100"),
            (100.0, "100-500"),
            (500.0, "500-1K"),
            (1_000.0, "1K-10K"),
            (9_999.99, "1K-10K"),
            (10_000.0, "10K+"),
            (1_000_000.0, "10K+"),
        ];
        for (zec, expected) in cases {
            assert_eq!(
                shielding_bucket(zec_to_zat(zec)),
                expected,
                "for {zec} ZEC"
            );
        }
        assert_eq!(shielding_bucket(1), "<0.01");
        assert_eq!(shielding_bucket(999_999), "<0.01");
        assert_eq!(shielding_bucket(1_000_000), "0.01-0.1");
    }

    #[test]
    fn is_round_zec_amount_matches_privacy_heuristic() {
        assert!(!is_round_zec_amount(0));
        assert!(!is_round_zec_amount(-100_000_000));
        assert!(is_round_zec_amount(zec_to_zat(1.0)));
        assert!(is_round_zec_amount(zec_to_zat(10.0)));
        assert!(is_round_zec_amount(zec_to_zat(100.0)));
        assert!(is_round_zec_amount(zec_to_zat(0.5)));
        assert!(is_round_zec_amount(zec_to_zat(0.1)));
        assert!(is_round_zec_amount(zec_to_zat(2.5)));
        assert!(!is_round_zec_amount(zec_to_zat(0.12345678)));
        assert!(!is_round_zec_amount(zec_to_zat(1.01)));
        assert!(!is_round_zec_amount(zec_to_zat(0.25)));
        assert!(!is_round_zec_amount(100_000_001));
    }

    #[test]
    fn extreme_i64_inputs_do_not_overflow_or_panic() {
        let max_idx = halving_index(i64::MAX);
        assert!(max_idx > 63, "halving_index(i64::MAX) must remain positive, got {max_idx}");
        assert_eq!(halving_index(i64::MIN), 0);
        assert_eq!(halving_height(i64::MAX), i64::MAX);
        assert_eq!(halving_height(i64::MIN), BLOSSOM_HEIGHT);
        assert_eq!(block_subsidy_zat(i64::MAX), 0);
        assert_eq!(block_subsidy_zat(i64::MIN), 0);
        assert_eq!(fr_zat_in_range(i64::MIN, 10), cumulative_fr_zat(10));
        assert_eq!(fr_zat_in_range(i64::MIN, i64::MIN), 0);
    }
}
