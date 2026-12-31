//! Local self-audit suite (`audit_local`) and live remote `zecstats.com`
//! cross-verifier (`verify_remote`).
//!
//! Together, these two routines let any Zcash full-node operator:
//! 1. Independently audit their own node and SQLite cache against every
//!    consensus and accounting invariant (`INVARIANTS.md`).
//! 2. Fetch public endpoints from `https://zecstats.com` (or any compatible
//!    `zecstats_core` instance) and verify every on-chain metric against their
//!    own full node and local SQLite cache.
//!
//! All monetary checks operate in exact `i64` zatoshis wherever the remote
//! schema exposes zatoshi integers, falling back to tight ZEC tolerances only
//! where an endpoint serializes floating-point ZEC.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::consensus::{
    BLOSSOM_HEIGHT, FIRST_HALVING_HEIGHT, FOUNDERS_ADDRESSES, FOUNDERS_TOTAL_ISSUED_ZAT,
    GENESIS_DATE, INITIAL_NSM_BALANCE_ZAT, IRONWOOD_HEIGHT, LAST_FR_HEIGHT, MAX_SUPPLY_ZAT,
    NSM_REISSUANCE_HEIGHT, NU5_HEIGHT, NU6_HEIGHT, NU7_HEIGHT, SLOW_START_INTERVAL,
    cumulative_fr_zat, nsm_balance_zat, zat_to_zec,
};
use crate::extract::extract_block_stats;
use crate::metrics::{
    aggregate_blocks_into_daily, build_dev_fund_report, build_founders_report,
    build_ironwood_tx_sizes, build_nsm_report, build_orchard_turnstile_report,
    orchard_migration_pct,
};
use crate::model::{ChainSupply, DailyFeeStats, DailyStats, PoolBalances, ValuePoolEntry};
use crate::rpc::ZcashRpc;
use crate::store::{
    CURSOR_ACTIVITY, CURSOR_ADDRESSES, CURSOR_FEES, CURSOR_UTXO, STATE_UNKNOWN_POOL_ID, Store,
};

const USER_AGENT: &str = "zecstats_core/0.1";
const FLOW_SIGN_THRESHOLD_ZAT: i64 = 10_000_000_000; // 100 ZEC
const ZEC_EPS_STRICT: f64 = 1e-8;
const ZEC_EPS_RELAXED: f64 = 1e-6;
const FOUNDERS_EPS_ZEC: f64 = 1e-4;
const DIFFICULTY_REL_TOL: f64 = 1e-4;
const ROLLUP_DIFFICULTY_REL_TOL: f64 = 1e-9;
const UTXO_DRIFT_TOLERANCE_PCT: f64 = 0.5;
const NO_CACHE_HINT: &str = "run 'zecstats_core sync' first";

/// Maximum remote HTTP response body accepted by [`verify_remote`] (32 MiB).
pub const MAX_REMOTE_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Public Report & Configuration Types
// ---------------------------------------------------------------------------

/// Outcome of an individual audit check or endpoint verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Warn,
    Skip,
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => f.write_str("PASS"),
            Self::Fail => f.write_str("FAIL"),
            Self::Warn => f.write_str("WARN"),
            Self::Skip => f.write_str("SKIP"),
        }
    }
}

/// Result of one invariant check in [`SelfAuditReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditCheck {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// Summary report produced by [`audit_local`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfAuditReport {
    pub passed: usize,
    pub failed: usize,
    pub warned: usize,
    pub skipped: usize,
    pub ok: bool,
    pub checks: Vec<AuditCheck>,
}

impl SelfAuditReport {
    fn from_checks(checks: Vec<AuditCheck>) -> Self {
        let mut passed = 0;
        let mut failed = 0;
        let mut warned = 0;
        let mut skipped = 0;
        for c in &checks {
            match c.status {
                CheckStatus::Pass => passed += 1,
                CheckStatus::Fail => failed += 1,
                CheckStatus::Warn => warned += 1,
                CheckStatus::Skip => skipped += 1,
            }
        }
        Self {
            passed,
            failed,
            warned,
            skipped,
            ok: failed == 0,
            checks,
        }
    }
}

/// One concrete disagreement between local ground truth and a remote endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldDiff {
    pub scope: String,
    pub field: String,
    pub expected_local: String,
    pub actual_remote: String,
    pub delta: Option<String>,
}

/// Verification summary for a single remote HTTP endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointVerification {
    pub endpoint: String,
    pub status: CheckStatus,
    pub checked_items: usize,
    pub matched_items: usize,
    pub mismatches: Vec<FieldDiff>,
    pub note: String,
}

/// Depth of remote cross-verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    /// Instant live RPC spot-checks plus cross-checks against any locally
    /// cached dates.
    Quick,
    /// Deeper pool-balance sampling plus full cross-checks across all locally
    /// cached subsystems.
    Full,
}

impl fmt::Display for VerifyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quick => f.write_str("quick"),
            Self::Full => f.write_str("full"),
        }
    }
}

/// Options controlling [`verify_remote`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyOptions {
    pub base_url: String,
    pub mode: VerifyMode,
    pub sample_pool_blocks: usize,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub timeout_secs: u64,
    pub max_mismatches_per_endpoint: usize,
    /// When `false` (default), the trailing in-progress UTC day is always
    /// excluded from day-total comparisons even if `from_date`/`to_date` is set.
    #[serde(default)]
    pub include_edge_day: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            base_url: "https://zecstats.com".to_string(),
            mode: VerifyMode::Quick,
            sample_pool_blocks: 10,
            from_date: None,
            to_date: None,
            timeout_secs: 30,
            max_mismatches_per_endpoint: 25,
            include_edge_day: false,
        }
    }
}

/// Complete report returned by [`verify_remote`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationReport {
    pub target_url: String,
    pub node_tip_height: u64,
    pub passed_endpoints: usize,
    pub failed_endpoints: usize,
    pub skipped_endpoints: usize,
    pub warned_endpoints: usize,
    pub ok: bool,
    pub endpoints: Vec<EndpointVerification>,
    pub local_audit: SelfAuditReport,
}

/// Run a synchronous [`Store`] closure on Tokio's blocking thread pool so
/// async worker threads are never stalled by SQLite I/O or lock acquisition.
async fn db<T, F>(store: &Store, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T> + Send + 'static,
{
    let s = store.clone();
    tokio::task::spawn_blocking(move || f(&s))
        .await
        .map_err(|e| anyhow::anyhow!("blocking SQLite worker failed: {e}"))?
}

/// Validate a remote verification base URL (`http://` or `https://`, non-empty
/// host, no userinfo, no query string, no fragment).
pub fn validate_remote_base_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw.trim())
        .with_context(|| format!("invalid remote base URL '{raw}'"))?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!(
            "base_url must use http:// or https:// scheme (got '{}')",
            url.scheme()
        );
    }
    if url.host_str().is_none() {
        anyhow::bail!("base_url must include a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("base_url must not contain userinfo (username/password)");
    }
    if url.query().is_some() {
        anyhow::bail!("base_url must not contain a query string");
    }
    if url.fragment().is_some() {
        anyhow::bail!("base_url must not contain a URL fragment");
    }
    Ok(url)
}

// ---------------------------------------------------------------------------
// 1. Local Self-Audit Suite (`audit_local`)
// ---------------------------------------------------------------------------

/// Run the full local invariant self-audit against an optional live Zcash RPC
/// client and an optional local SQLite [`Store`].
///
/// Checks whose required input (`rpc`, `store`, or an optional backfill table)
/// is absent or empty are cleanly marked [`CheckStatus::Skip`].
///
/// All synchronous SQLite checks execute inside `tokio::task::spawn_blocking`
/// so async Tokio worker threads are never blocked.
pub async fn audit_local(
    rpc: Option<&dyn ZcashRpc>,
    store: Option<&Store>,
) -> Result<SelfAuditReport> {
    let mut checks = Vec::with_capacity(16);

    // --- Live node RPC tip checks ---
    if let Some(rpc) = rpc {
        let info = rpc
            .get_blockchain_info()
            .await
            .context("audit_local: getblockchaininfo failed")?;
        let (pools, unknown_pools) =
            PoolBalances::from_rpc_pools(&info.value_pools, info.chain_supply.as_ref());

        // 1. tip_supply_conservation
        checks.push(match info.chain_supply.as_ref().and_then(ChainSupply::amount_zat) {
            None => AuditCheck {
                id: "tip_supply_conservation".into(),
                title: "Tip supply conservation (chainSupply == SUM(valuePools))".into(),
                status: CheckStatus::Warn,
                detail: "Node did not return monitored chainSupply; cannot verify pool conservation"
                    .into(),
            },
            Some(cs_zat) => {
                let sum = pools.sum_of_pools_zat();
                let diff = cs_zat - sum;
                if diff == 0 {
                    AuditCheck {
                        id: "tip_supply_conservation".into(),
                        title: "Tip supply conservation (chainSupply == SUM(valuePools))".into(),
                        status: CheckStatus::Pass,
                        detail: format!(
                            "height {}: chainSupply {} zat == SUM(valuePools)",
                            info.blocks, cs_zat
                        ),
                    }
                } else {
                    AuditCheck {
                        id: "tip_supply_conservation".into(),
                        title: "Tip supply conservation (chainSupply == SUM(valuePools))".into(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "height {}: chainSupply {} zat != SUM(valuePools) {} zat (diff {} zat)",
                            info.blocks, cs_zat, sum, diff
                        ),
                    }
                }
            }
        });

        // 2. tip_supply_cap_and_nonneg
        {
            let supply = pools.total_supply_zat;
            let pool_entries = [
                ("transparent", pools.transparent_zat),
                ("sprout", pools.sprout_zat),
                ("sapling", pools.sapling_zat),
                ("orchard", pools.orchard_zat),
                ("ironwood", pools.ironwood_zat),
                ("lockbox", pools.lockbox_zat),
                ("fdldf", pools.fdldf_zat),
            ];
            let mut problems = Vec::new();
            if supply <= 0 || supply >= MAX_SUPPLY_ZAT {
                problems.push(format!(
                    "chainSupply {supply} zat outside (0, {MAX_SUPPLY_ZAT})"
                ));
            }
            for (name, val) in pool_entries {
                if val < 0 || val > supply {
                    problems.push(format!("{name}={val} zat outside [0, {supply}]"));
                }
            }
            checks.push(if problems.is_empty() {
                AuditCheck {
                    id: "tip_supply_cap_and_nonneg".into(),
                    title: "Tip supply cap and pool non-negativity".into(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "chainSupply {:.8} ZEC within (0, 21M) and all 7 pools within [0, supply]",
                        zat_to_zec(supply)
                    ),
                }
            } else {
                AuditCheck {
                    id: "tip_supply_cap_and_nonneg".into(),
                    title: "Tip supply cap and pool non-negativity".into(),
                    status: CheckStatus::Fail,
                    detail: problems.join("; "),
                }
            });
        }

        // 3. tip_nsm_identity
        {
            let h = info.blocks as i64;
            if h < NU7_HEIGHT - 1 {
                checks.push(AuditCheck {
                    id: "tip_nsm_identity".into(),
                    title: "Tip NSM conservation identity".into(),
                    status: CheckStatus::Skip,
                    detail: format!("Tip height {h} is before NU7 activation ({NU7_HEIGHT})"),
                });
            } else {
                let derived = nsm_balance_zat(h, pools.total_supply_zat)
                    .expect("h >= NU7_HEIGHT - 1 guarantees Some");
                let rpc_nsm_zat = info
                    .nsm_value_balance
                    .as_ref()
                    .and_then(ValuePoolEntry::amount_zat);
                let mut problems = Vec::new();
                if derived < INITIAL_NSM_BALANCE_ZAT {
                    problems.push(format!(
                        "derived NSM {derived} zat < seed {INITIAL_NSM_BALANCE_ZAT} zat"
                    ));
                }
                if let Some(rpc_nsm) = rpc_nsm_zat
                    && rpc_nsm != derived
                {
                    problems.push(format!(
                        "derived NSM {derived} zat != RPC nsmValueBalance {rpc_nsm} zat (diff {} zat)",
                        derived - rpc_nsm
                    ));
                }
                checks.push(if problems.is_empty() {
                    let rpc_note = match rpc_nsm_zat {
                        Some(r) => format!(", exact match with RPC nsmValueBalance ({r} zat)"),
                        None => " (RPC nsmValueBalance not reported by node)".to_string(),
                    };
                    AuditCheck {
                        id: "tip_nsm_identity".into(),
                        title: "Tip NSM conservation identity".into(),
                        status: CheckStatus::Pass,
                        detail: format!(
                            "height {h}: derived NSM {derived} zat ({:.8} ZEC) >= seed{rpc_note}",
                            zat_to_zec(derived)
                        ),
                    }
                } else {
                    AuditCheck {
                        id: "tip_nsm_identity".into(),
                        title: "Tip NSM conservation identity".into(),
                        status: CheckStatus::Fail,
                        detail: problems.join("; "),
                    }
                });
            }
        }

        // 4. tip_unknown_pools
        checks.push(if unknown_pools.is_empty() {
            AuditCheck {
                id: "tip_unknown_pools".into(),
                title: "Tip unrecognized value pool IDs".into(),
                status: CheckStatus::Pass,
                detail: "All node-reported valuePools IDs are recognized".into(),
            }
        } else {
            AuditCheck {
                id: "tip_unknown_pools".into(),
                title: "Tip unrecognized value pool IDs".into(),
                status: CheckStatus::Warn,
                detail: format!("Unrecognized valuePools IDs: {}", unknown_pools.join(", ")),
            }
        });
    } else {
        for (id, title) in [
            (
                "tip_supply_conservation",
                "Tip supply conservation (chainSupply == SUM(valuePools))",
            ),
            (
                "tip_supply_cap_and_nonneg",
                "Tip supply cap and pool non-negativity",
            ),
            ("tip_nsm_identity", "Tip NSM conservation identity"),
            ("tip_unknown_pools", "Tip unrecognized value pool IDs"),
        ] {
            checks.push(AuditCheck {
                id: id.into(),
                title: title.into(),
                status: CheckStatus::Skip,
                detail: "No Zcash RPC client provided".into(),
            });
        }
    }

    // --- Local SQLite store checks (always offloaded to blocking pool) ---
    if let Some(store) = store {
        let store_checks = db(store, audit_store_sync).await?;
        checks.extend(store_checks);
    } else {
        for (id, title) in [
            ("block_pool_conservation", "Stored block pool conservation"),
            (
                "block_tx_5way_partition",
                "Stored block 5-way tx classification partition",
            ),
            ("daily_rollup_faithfulness", "Daily rollup faithfulness"),
            ("daily_pool_conservation", "Daily pool conservation"),
            ("pool_flow_sign_consistency", "Pool flow sign consistency"),
            (
                "orchard_turnstile_non_negative",
                "Orchard turnstile non-negative",
            ),
            (
                "utxo_transparent_reconciliation",
                "UTXO transparent supply reconciliation",
            ),
            ("fee_percentile_monotonicity", "Fee percentile monotonicity"),
            ("shield_hop_consistency", "Shield-hop consistency"),
        ] {
            checks.push(AuditCheck {
                id: id.into(),
                title: title.into(),
                status: CheckStatus::Skip,
                detail: "No local Store provided".into(),
            });
        }
        // 14. founders_schedule_and_received still checks consensus math without Store
        checks.push(audit_founders_schedule_and_received(None)?);
        checks.push(AuditCheck {
            id: "new_addresses_bounds".into(),
            title: "Daily new transparent address bounds".into(),
            status: CheckStatus::Skip,
            detail: "No local Store provided".into(),
        });
        checks.push(AuditCheck {
            id: "stored_unknown_pools".into(),
            title: "Stored unrecognized value pool IDs".into(),
            status: CheckStatus::Skip,
            detail: "No local Store provided".into(),
        });
    }

    Ok(SelfAuditReport::from_checks(checks))
}

/// Synchronous SQLite invariant audit suite run inside `spawn_blocking`.
fn audit_store_sync(store: &Store) -> Result<Vec<AuditCheck>> {
    let mut checks = Vec::with_capacity(12);
    let status = store.status()?;
    let daily = store.get_daily_stats(None, None)?;

    // 5. block_pool_conservation
    checks.push(if status.block_count == 0 {
        AuditCheck {
            id: "block_pool_conservation".into(),
            title: "Stored block pool conservation".into(),
            status: CheckStatus::Skip,
            detail: "No blocks stored in block_stats".into(),
        }
    } else {
        let v = store.count_block_pool_conservation_violations()?;
        if v == 0 {
            AuditCheck {
                id: "block_pool_conservation".into(),
                title: "Stored block pool conservation".into(),
                status: CheckStatus::Pass,
                detail: format!("0 violations across {} stored blocks", status.block_count),
            }
        } else {
            AuditCheck {
                id: "block_pool_conservation".into(),
                title: "Stored block pool conservation".into(),
                status: CheckStatus::Fail,
                detail: format!("{v} blocks violate SUM(end_pools) == end_supply_zat"),
            }
        }
    });

    // 6. block_tx_5way_partition
    checks.push(if status.block_count == 0 {
        AuditCheck {
            id: "block_tx_5way_partition".into(),
            title: "Stored block 5-way tx classification partition".into(),
            status: CheckStatus::Skip,
            detail: "No blocks stored in block_stats".into(),
        }
    } else {
        let v = store.count_block_tx_partition_violations()?;
        if v == 0 {
            AuditCheck {
                id: "block_tx_5way_partition".into(),
                title: "Stored block 5-way tx classification partition".into(),
                status: CheckStatus::Pass,
                detail: format!("0 violations across {} stored blocks", status.block_count),
            }
        } else {
            AuditCheck {
                id: "block_tx_5way_partition".into(),
                title: "Stored block 5-way tx classification partition".into(),
                status: CheckStatus::Fail,
                detail: format!("{v} blocks violate 5-way tx partition == tx_count"),
            }
        }
    });

    // 7. daily_rollup_faithfulness
    checks.push(audit_daily_rollup_faithfulness(store, &daily, &status)?);

    // 8. daily_pool_conservation
    checks.push(audit_daily_pool_conservation(&daily));

    // 9. pool_flow_sign_consistency
    checks.push(audit_pool_flow_sign_consistency(&daily));

    // 10. orchard_turnstile_non_negative
    checks.push(audit_orchard_turnstile(&daily));

    // 11. utxo_transparent_reconciliation
    checks.push(audit_utxo_reconciliation(store)?);

    // 12. fee_percentile_monotonicity
    checks.push(audit_fee_monotonicity(store)?);

    // 13. shield_hop_consistency
    checks.push(audit_shield_hop_consistency(store)?);

    // 14. founders_schedule_and_received
    checks.push(audit_founders_schedule_and_received(Some(store))?);

    // 15. new_addresses_bounds
    checks.push(audit_new_addresses_bounds(store)?);

    // 16. stored_unknown_pools (persisted during block sync)
    checks.push(match store.get_state(STATE_UNKNOWN_POOL_ID)? {
        Some(id) if !id.is_empty() => AuditCheck {
            id: "stored_unknown_pools".into(),
            title: "Stored unrecognized value pool IDs".into(),
            status: CheckStatus::Warn,
            detail: format!("Unrecognized value pool ID persisted during block sync: {id}"),
        },
        _ if status.block_count == 0 => AuditCheck {
            id: "stored_unknown_pools".into(),
            title: "Stored unrecognized value pool IDs".into(),
            status: CheckStatus::Skip,
            detail: "No blocks stored in block_stats".into(),
        },
        _ => AuditCheck {
            id: "stored_unknown_pools".into(),
            title: "Stored unrecognized value pool IDs".into(),
            status: CheckStatus::Pass,
            detail: "No unrecognized value pool IDs encountered during block sync".into(),
        },
    });

    Ok(checks)
}

fn audit_daily_rollup_faithfulness(
    store: &Store,
    daily: &[DailyStats],
    status: &crate::store::StoreStatus,
) -> Result<AuditCheck> {
    if daily.is_empty() {
        return Ok(AuditCheck {
            id: "daily_rollup_faithfulness".into(),
            title: "Daily rollup faithfulness".into(),
            status: CheckStatus::Skip,
            detail: "No rows in daily_stats".into(),
        });
    }

    let iw_by_date: HashMap<String, (i64, i64)> = if status.block_count > 0 {
        store
            .get_ironwood_daily()?
            .into_iter()
            .map(|r| (r.date, (r.total_zat, r.shielded_zat)))
            .collect()
    } else {
        HashMap::new()
    };

    let mut violations = Vec::new();
    let mut verified_against_blocks = 0usize;

    for row in daily {
        let sum5 = row.tx_transparent_only
            + row.tx_shielding
            + row.tx_deshielding
            + row.tx_fully_shielded
            + row.tx_mixed;
        if sum5 != row.tx_count {
            violations.push(format!(
                "{}: 5-way sum {sum5} != tx_count {}",
                row.date, row.tx_count
            ));
        }

        if status.block_count == 0 {
            continue;
        }

        let blocks = store.get_blocks_for_date(&row.date)?;
        if blocks.is_empty() {
            // Only flag missing blocks when the daily row's height range lies
            // inside the stored block span.
            if let (Some(min_h), Some(max_h)) = (status.min_height, status.max_height)
                && row.block_start >= min_h
                && row.block_end <= max_h
            {
                violations.push(format!(
                    "{}: daily_stats has {} blocks but block_stats has 0",
                    row.date, row.block_count
                ));
            }
            continue;
        }

        let (iw_total, iw_shielded) = iw_by_date.get(&row.date).copied().unwrap_or((0, 0));
        if let Some(reagg) =
            aggregate_blocks_into_daily(&row.date, &blocks, iw_total, iw_shielded)
        {
            verified_against_blocks += 1;
            let checks_i64: [(&str, i64, i64); 40] = [
                ("block_start", row.block_start, reagg.block_start),
                ("block_end", row.block_end, reagg.block_end),
                ("block_count", row.block_count, reagg.block_count),
                (
                    "total_block_bytes",
                    row.total_block_bytes,
                    reagg.total_block_bytes,
                ),
                ("tx_count", row.tx_count, reagg.tx_count),
                (
                    "tx_transparent_only",
                    row.tx_transparent_only,
                    reagg.tx_transparent_only,
                ),
                ("tx_shielding", row.tx_shielding, reagg.tx_shielding),
                ("tx_deshielding", row.tx_deshielding, reagg.tx_deshielding),
                (
                    "tx_fully_shielded",
                    row.tx_fully_shielded,
                    reagg.tx_fully_shielded,
                ),
                ("tx_mixed", row.tx_mixed, reagg.tx_mixed),
                (
                    "shielded_tx_count",
                    row.shielded_tx_count,
                    reagg.shielded_tx_count,
                ),
                (
                    "transparent_inputs",
                    row.transparent_inputs,
                    reagg.transparent_inputs,
                ),
                (
                    "transparent_outputs",
                    row.transparent_outputs,
                    reagg.transparent_outputs,
                ),
                (
                    "transparent_volume_zat",
                    row.transparent_volume_zat,
                    reagg.transparent_volume_zat,
                ),
                ("coinbase_zat", row.coinbase_zat, reagg.coinbase_zat),
                (
                    "joinsplit_count",
                    row.joinsplit_count,
                    reagg.joinsplit_count,
                ),
                ("sapling_spends", row.sapling_spends, reagg.sapling_spends),
                (
                    "sapling_outputs",
                    row.sapling_outputs,
                    reagg.sapling_outputs,
                ),
                (
                    "orchard_actions",
                    row.orchard_actions,
                    reagg.orchard_actions,
                ),
                (
                    "orchard_actions_shielded",
                    row.orchard_actions_shielded,
                    reagg.orchard_actions_shielded,
                ),
                (
                    "ironwood_actions",
                    row.ironwood_actions,
                    reagg.ironwood_actions,
                ),
                (
                    "total_shielded_actions",
                    row.total_shielded_actions,
                    reagg.total_shielded_actions,
                ),
                (
                    "sprout_inflow_zat",
                    row.sprout_inflow_zat,
                    reagg.sprout_inflow_zat,
                ),
                (
                    "sprout_outflow_zat",
                    row.sprout_outflow_zat,
                    reagg.sprout_outflow_zat,
                ),
                (
                    "sapling_inflow_zat",
                    row.sapling_inflow_zat,
                    reagg.sapling_inflow_zat,
                ),
                (
                    "sapling_outflow_zat",
                    row.sapling_outflow_zat,
                    reagg.sapling_outflow_zat,
                ),
                (
                    "orchard_inflow_zat",
                    row.orchard_inflow_zat,
                    reagg.orchard_inflow_zat,
                ),
                (
                    "orchard_outflow_zat",
                    row.orchard_outflow_zat,
                    reagg.orchard_outflow_zat,
                ),
                (
                    "ironwood_inflow_zat",
                    row.ironwood_inflow_zat,
                    reagg.ironwood_inflow_zat,
                ),
                (
                    "ironwood_outflow_zat",
                    row.ironwood_outflow_zat,
                    reagg.ironwood_outflow_zat,
                ),
                (
                    "ironwood_inflow_shielded_zat",
                    row.ironwood_inflow_shielded_zat,
                    reagg.ironwood_inflow_shielded_zat,
                ),
                (
                    "round_deshield_count",
                    row.round_deshield_count,
                    reagg.round_deshield_count,
                ),
                (
                    "total_deshield_count",
                    row.total_deshield_count,
                    reagg.total_deshield_count,
                ),
                (
                    "end_supply_zat",
                    row.end_pools.total_supply_zat,
                    reagg.end_pools.total_supply_zat,
                ),
                (
                    "end_transparent_zat",
                    row.end_pools.transparent_zat,
                    reagg.end_pools.transparent_zat,
                ),
                (
                    "end_sprout_zat",
                    row.end_pools.sprout_zat,
                    reagg.end_pools.sprout_zat,
                ),
                (
                    "end_sapling_zat",
                    row.end_pools.sapling_zat,
                    reagg.end_pools.sapling_zat,
                ),
                (
                    "end_orchard_zat",
                    row.end_pools.orchard_zat,
                    reagg.end_pools.orchard_zat,
                ),
                (
                    "end_ironwood_zat",
                    row.end_pools.ironwood_zat,
                    reagg.end_pools.ironwood_zat,
                ),
                (
                    "end_lockbox_zat",
                    row.end_pools.lockbox_zat,
                    reagg.end_pools.lockbox_zat,
                ),
            ];
            for (field, stored, expected) in checks_i64 {
                if stored != expected {
                    violations.push(format!("{}: {field} stored={stored} reagg={expected}", row.date));
                }
            }
            if row.end_pools.fdldf_zat != reagg.end_pools.fdldf_zat {
                violations.push(format!(
                    "{}: end_fdldf_zat stored={} reagg={}",
                    row.date, row.end_pools.fdldf_zat, reagg.end_pools.fdldf_zat
                ));
            }
            if row.end_nsm_zat != reagg.end_nsm_zat {
                violations.push(format!(
                    "{}: end_nsm_zat stored={:?} reagg={:?}",
                    row.date, row.end_nsm_zat, reagg.end_nsm_zat
                ));
            }
            let diff_scale = row
                .avg_difficulty
                .abs()
                .max(reagg.avg_difficulty.abs())
                .max(1e-12);
            let diff_delta = (row.avg_difficulty - reagg.avg_difficulty).abs();
            if !diff_delta.is_finite() || diff_delta > ROLLUP_DIFFICULTY_REL_TOL * diff_scale {
                violations.push(format!(
                    "{}: avg_difficulty stored={} reagg={}",
                    row.date, row.avg_difficulty, reagg.avg_difficulty
                ));
            }
        }
    }

    if !violations.is_empty() {
        let sample = violations
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        return Ok(AuditCheck {
            id: "daily_rollup_faithfulness".into(),
            title: "Daily rollup faithfulness".into(),
            status: CheckStatus::Fail,
            detail: format!("{} violations (sample: {sample})", violations.len()),
        });
    }

    if status.block_count == 0 {
        return Ok(AuditCheck {
            id: "daily_rollup_faithfulness".into(),
            title: "Daily rollup faithfulness".into(),
            status: CheckStatus::Skip,
            detail: format!(
                "block_stats is empty (verified 5-way sum on {} daily rows)",
                daily.len()
            ),
        });
    }

    Ok(AuditCheck {
        id: "daily_rollup_faithfulness".into(),
        title: "Daily rollup faithfulness".into(),
        status: CheckStatus::Pass,
        detail: format!(
            "All {verified_against_blocks} daily_stats rows match re-aggregated block_stats (all 44 columns)"
        ),
    })
}

fn audit_daily_pool_conservation(daily: &[DailyStats]) -> AuditCheck {
    let with_supply: Vec<&DailyStats> = daily
        .iter()
        .filter(|d| d.end_pools.total_supply_zat > 0)
        .collect();
    if with_supply.is_empty() {
        return AuditCheck {
            id: "daily_pool_conservation".into(),
            title: "Daily pool conservation".into(),
            status: CheckStatus::Skip,
            detail: "No daily_stats rows with end_supply_zat > 0".into(),
        };
    }

    let mut bad = Vec::new();
    for d in &with_supply {
        if !d.end_pools.is_conserved() {
            bad.push(format!(
                "{} (sum={} != supply={})",
                d.date,
                d.end_pools.sum_of_pools_zat(),
                d.end_pools.total_supply_zat
            ));
        }
    }

    if bad.is_empty() {
        AuditCheck {
            id: "daily_pool_conservation".into(),
            title: "Daily pool conservation".into(),
            status: CheckStatus::Pass,
            detail: format!("All {} daily_stats rows conserve supply", with_supply.len()),
        }
    } else {
        AuditCheck {
            id: "daily_pool_conservation".into(),
            title: "Daily pool conservation".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} daily rows violate conservation (sample: {})",
                bad.len(),
                bad.into_iter().take(5).collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

fn audit_pool_flow_sign_consistency(daily: &[DailyStats]) -> AuditCheck {
    if daily.len() < 2 {
        return AuditCheck {
            id: "pool_flow_sign_consistency".into(),
            title: "Pool flow vs balance delta sign consistency".into(),
            status: CheckStatus::Skip,
            detail: "Need at least 2 daily_stats rows".into(),
        };
    }

    let mut checked = 0usize;
    let mut historical_breaks = Vec::new();
    let mut recent_breaks = Vec::new();

    for win in daily.windows(2) {
        let prev = &win[0];
        let cur = &win[1];
        if prev.end_pools.total_supply_zat <= 0 || cur.end_pools.total_supply_zat <= 0 {
            continue;
        }
        // Skip non-contiguous calendar gaps where intermediate blocks are absent.
        if let (Ok(d0), Ok(d1)) = (
            NaiveDate::parse_from_str(&prev.date, "%Y-%m-%d"),
            NaiveDate::parse_from_str(&cur.date, "%Y-%m-%d"),
        ) && (d1 - d0).num_days() != 1
        {
            continue;
        }

        let is_recent = cur.block_end >= NU6_HEIGHT || cur.date.as_str() >= "2024-11-23";

        let pairs = [
            (
                "sapling",
                cur.sapling_inflow_zat - cur.sapling_outflow_zat,
                cur.end_pools.sapling_zat - prev.end_pools.sapling_zat,
            ),
            (
                "orchard",
                cur.orchard_inflow_zat - cur.orchard_outflow_zat,
                cur.end_pools.orchard_zat - prev.end_pools.orchard_zat,
            ),
        ];

        for (pool, flow_net, bal_delta) in pairs {
            if flow_net == 0 || bal_delta == 0 {
                continue;
            }
            checked += 1;
            if (flow_net - bal_delta).abs() > FLOW_SIGN_THRESHOLD_ZAT
                && (flow_net > 0) != (bal_delta > 0)
            {
                let msg = format!(
                    "{} {pool}: flow_net={flow_net} zat vs bal_delta={bal_delta} zat",
                    cur.date
                );
                if is_recent {
                    recent_breaks.push(msg);
                } else {
                    historical_breaks.push(msg);
                }
            }
        }
    }

    if !recent_breaks.is_empty() {
        AuditCheck {
            id: "pool_flow_sign_consistency".into(),
            title: "Pool flow vs balance delta sign consistency".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} recent sign breaks (+ {} historical) across {checked} pool-days (sample: {})",
                recent_breaks.len(),
                historical_breaks.len(),
                recent_breaks
                    .into_iter()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    } else if !historical_breaks.is_empty() {
        AuditCheck {
            id: "pool_flow_sign_consistency".into(),
            title: "Pool flow vs balance delta sign consistency".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "{} historical migration-era sign breaks across {checked} pool-days (sample: {})",
                historical_breaks.len(),
                historical_breaks
                    .into_iter()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    } else {
        AuditCheck {
            id: "pool_flow_sign_consistency".into(),
            title: "Pool flow vs balance delta sign consistency".into(),
            status: CheckStatus::Pass,
            detail: format!("0 sign breaks across {checked} Sapling/Orchard pool-days"),
        }
    }
}

fn audit_orchard_turnstile(daily: &[DailyStats]) -> AuditCheck {
    if daily.is_empty() {
        return AuditCheck {
            id: "orchard_turnstile_non_negative".into(),
            title: "Orchard turnstile non-negative".into(),
            status: CheckStatus::Skip,
            detail: "No rows in daily_stats".into(),
        };
    }

    let report = build_orchard_turnstile_report(daily);
    if report.days == 0 {
        return AuditCheck {
            id: "orchard_turnstile_non_negative".into(),
            title: "Orchard turnstile non-negative".into(),
            status: CheckStatus::Skip,
            detail: "No Orchard activity in daily_stats".into(),
        };
    }

    if !report.covers_activation {
        if report.min_balance_zat >= 0 {
            AuditCheck {
                id: "orchard_turnstile_non_negative".into(),
                title: "Orchard turnstile non-negative".into(),
                status: CheckStatus::Pass,
                detail: format!(
                    "{} Orchard days (window starts after NU5; node balances non-negative): min_balance={} zat",
                    report.days, report.min_balance_zat
                ),
            }
        } else {
            AuditCheck {
                id: "orchard_turnstile_non_negative".into(),
                title: "Orchard turnstile non-negative".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "Negative Orchard node balance detected (window starts after NU5): min_balance={} zat",
                    report.min_balance_zat
                ),
            }
        }
    } else if !report.ever_negative {
        AuditCheck {
            id: "orchard_turnstile_non_negative".into(),
            title: "Orchard turnstile non-negative".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} Orchard days: min_balance={} zat, min_reconstructed={} zat",
                report.days, report.min_balance_zat, report.min_reconstructed_zat
            ),
        }
    } else {
        AuditCheck {
            id: "orchard_turnstile_non_negative".into(),
            title: "Orchard turnstile non-negative".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "Negative Orchard balance detected: min_balance={} zat, min_reconstructed={} zat",
                report.min_balance_zat, report.min_reconstructed_zat
            ),
        }
    }
}

fn audit_utxo_reconciliation(store: &Store) -> Result<AuditCheck> {
    let Some(cursor_h) = store.get_cursor(CURSOR_UTXO)? else {
        return Ok(AuditCheck {
            id: "utxo_transparent_reconciliation".into(),
            title: "UTXO transparent supply reconciliation".into(),
            status: CheckStatus::Skip,
            detail: "utxo_cursor is not set".into(),
        });
    };

    let Some(block) = store.get_block_stats(cursor_h)? else {
        return Ok(AuditCheck {
            id: "utxo_transparent_reconciliation".into(),
            title: "UTXO transparent supply reconciliation".into(),
            status: CheckStatus::Skip,
            detail: format!("block_stats missing row at utxo_cursor height {cursor_h}"),
        });
    };

    let Some(pools) = block.end_pools else {
        return Ok(AuditCheck {
            id: "utxo_transparent_reconciliation".into(),
            title: "UTXO transparent supply reconciliation".into(),
            status: CheckStatus::Skip,
            detail: format!("block_stats at height {cursor_h} has no end_pools"),
        });
    };

    let (utxo_total_zat, utxo_count) = match store.get_utxo_reconcile_snapshot()? {
        Some((snap_h, snap_count, snap_val)) if snap_h == cursor_h => (snap_val, snap_count),
        _ => store.utxo_summary()?,
    };
    let target = pools.transparent_zat;
    let diff = (utxo_total_zat - target).abs();

    if diff == 0 {
        return Ok(AuditCheck {
            id: "utxo_transparent_reconciliation".into(),
            title: "UTXO transparent supply reconciliation".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "height {cursor_h}: SUM(utxo_set) {utxo_total_zat} zat ({utxo_count} UTXOs) == end_transparent_zat"
            ),
        });
    }

    let drift_pct = if target > 0 {
        (diff as f64 / target as f64) * 100.0
    } else {
        100.0
    };

    let status = if drift_pct <= UTXO_DRIFT_TOLERANCE_PCT {
        CheckStatus::Warn
    } else {
        CheckStatus::Fail
    };

    Ok(AuditCheck {
        id: "utxo_transparent_reconciliation".into(),
        title: "UTXO transparent supply reconciliation".into(),
        status,
        detail: format!(
            "height {cursor_h}: SUM(utxo_set) {utxo_total_zat} zat vs end_transparent_zat {target} zat (diff {diff} zat, {drift_pct:.4}%)"
        ),
    })
}

fn is_fee_row_monotone(f: &DailyFeeStats) -> bool {
    0 <= f.min_fee_zat
        && f.min_fee_zat <= f.p10_fee_zat
        && f.p10_fee_zat <= f.p25_fee_zat
        && f.p25_fee_zat <= f.median_fee_zat
        && f.median_fee_zat <= f.p75_fee_zat
        && f.p75_fee_zat <= f.p90_fee_zat
        && f.p90_fee_zat <= f.p99_fee_zat
        && f.p99_fee_zat <= f.max_fee_zat
}

fn audit_fee_monotonicity(store: &Store) -> Result<AuditCheck> {
    let rows = store.get_daily_fee_stats(None, None)?;
    if rows.is_empty() {
        return Ok(AuditCheck {
            id: "fee_percentile_monotonicity".into(),
            title: "Fee percentile monotonicity".into(),
            status: CheckStatus::Skip,
            detail: "No rows in daily_fee_stats".into(),
        });
    }

    let bad: Vec<String> = rows
        .iter()
        .filter(|r| !is_fee_row_monotone(r))
        .map(|r| r.date.clone())
        .collect();

    Ok(if bad.is_empty() {
        AuditCheck {
            id: "fee_percentile_monotonicity".into(),
            title: "Fee percentile monotonicity".into(),
            status: CheckStatus::Pass,
            detail: format!("All {} daily_fee_stats rows have monotone percentiles", rows.len()),
        }
    } else {
        AuditCheck {
            id: "fee_percentile_monotonicity".into(),
            title: "Fee percentile monotonicity".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} non-monotone daily_fee_stats rows (sample: {})",
                bad.len(),
                bad.into_iter().take(5).collect::<Vec<_>>().join(", ")
            ),
        }
    })
}

fn audit_shield_hop_consistency(store: &Store) -> Result<AuditCheck> {
    let rows = store.get_shield_hop_daily(None, None, None)?;
    if rows.is_empty() {
        return Ok(AuditCheck {
            id: "shield_hop_consistency".into(),
            title: "Shield-hop percentile & partition consistency".into(),
            status: CheckStatus::Skip,
            detail: "No rows in shield_hop_daily".into(),
        });
    }

    let mut violations = Vec::new();
    let mut by_date: BTreeMap<&str, HashMap<&str, i64>> = BTreeMap::new();

    for r in &rows {
        let monotone = 0 <= r.min_zat
            && r.min_zat <= r.p10_zat
            && r.p10_zat <= r.p25_zat
            && r.p25_zat <= r.p50_zat
            && r.p50_zat <= r.p75_zat
            && r.p75_zat <= r.p90_zat
            && r.p90_zat <= r.p99_zat
            && r.p99_zat <= r.max_zat;
        if !monotone {
            violations.push(format!("{} [{}]: non-monotone percentiles", r.date, r.class));
        }
        by_date
            .entry(r.date.as_str())
            .or_default()
            .insert(r.class.as_str(), r.hop_count);
    }

    for (date, classes) in &by_date {
        if let (Some(&all), Some(&single), Some(&sweep)) = (
            classes.get("all"),
            classes.get("single"),
            classes.get("sweep"),
        ) && single + sweep != all
        {
            violations.push(format!(
                "{date}: single({single}) + sweep({sweep}) != all({all})"
            ));
        }
    }

    Ok(if violations.is_empty() {
        AuditCheck {
            id: "shield_hop_consistency".into(),
            title: "Shield-hop percentile & partition consistency".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "All {} shield_hop_daily rows across {} dates are monotone and additive",
                rows.len(),
                by_date.len()
            ),
        }
    } else {
        AuditCheck {
            id: "shield_hop_consistency".into(),
            title: "Shield-hop percentile & partition consistency".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} violations (sample: {})",
                violations.len(),
                violations
                    .into_iter()
                    .take(5)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    })
}

fn audit_founders_schedule_and_received(store: Option<&Store>) -> Result<AuditCheck> {
    let sched = cumulative_fr_zat(LAST_FR_HEIGHT);
    if sched != FOUNDERS_TOTAL_ISSUED_ZAT {
        return Ok(AuditCheck {
            id: "founders_schedule_and_received".into(),
            title: "Founders' Reward schedule & cumulative received".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "cumulative_fr_zat({LAST_FR_HEIGHT}) = {sched} != {FOUNDERS_TOTAL_ISSUED_ZAT}"
            ),
        });
    }

    let Some(store) = store else {
        return Ok(AuditCheck {
            id: "founders_schedule_and_received".into(),
            title: "Founders' Reward schedule & cumulative received".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "Schedule exact ({FOUNDERS_TOTAL_ISSUED_ZAT} zat = 2,100,000 ZEC); no store provided"
            ),
        });
    };

    let addrs = store.get_founders_addresses()?;
    if addrs.len() < FOUNDERS_ADDRESSES.len() {
        return Ok(AuditCheck {
            id: "founders_schedule_and_received".into(),
            title: "Founders' Reward schedule & cumulative received".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "Schedule exact (2,100,000 ZEC); {}/{} addresses swept locally",
                addrs.len(),
                FOUNDERS_ADDRESSES.len()
            ),
        });
    }

    let sum_received: i64 = addrs.iter().map(|a| a.received_zat).sum();
    let bad_bal = addrs
        .iter()
        .filter(|a| a.balance_zat < 0 || a.balance_zat > a.received_zat)
        .count();

    if sum_received < FOUNDERS_TOTAL_ISSUED_ZAT || bad_bal > 0 {
        Ok(AuditCheck {
            id: "founders_schedule_and_received".into(),
            title: "Founders' Reward schedule & cumulative received".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "48 addresses swept: SUM(received)={sum_received} zat (expected >= {FOUNDERS_TOTAL_ISSUED_ZAT}), invalid_balance_rows={bad_bal}"
            ),
        })
    } else {
        Ok(AuditCheck {
            id: "founders_schedule_and_received".into(),
            title: "Founders' Reward schedule & cumulative received".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "Schedule exact (2,100,000 ZEC) and 48-address SUM(received)={sum_received} zat >= 2,100,000 ZEC"
            ),
        })
    }
}

fn audit_new_addresses_bounds(store: &Store) -> Result<AuditCheck> {
    let rows = store.get_daily_new_addresses(None, None)?;
    if rows.is_empty() {
        return Ok(AuditCheck {
            id: "new_addresses_bounds".into(),
            title: "Daily new transparent address bounds".into(),
            status: CheckStatus::Skip,
            detail: "No rows in t_addr_daily".into(),
        });
    }

    let bad: Vec<String> = rows
        .iter()
        .filter(|r| {
            r.new_total < 0
                || r.new_p2pkh < 0
                || r.new_p2sh < 0
                || r.new_coinbase < 0
                || r.new_coinbase > r.new_total
                || r.new_p2pkh + r.new_p2sh > r.new_total
        })
        .map(|r| {
            format!(
                "{} (total={}, p2pkh={}, p2sh={}, coinbase={})",
                r.date, r.new_total, r.new_p2pkh, r.new_p2sh, r.new_coinbase
            )
        })
        .collect();

    Ok(if bad.is_empty() {
        AuditCheck {
            id: "new_addresses_bounds".into(),
            title: "Daily new transparent address bounds".into(),
            status: CheckStatus::Pass,
            detail: format!("All {} t_addr_daily rows satisfy bounds", rows.len()),
        }
    } else {
        AuditCheck {
            id: "new_addresses_bounds".into(),
            title: "Daily new transparent address bounds".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} t_addr_daily rows violate bounds (sample: {})",
                bad.len(),
                bad.into_iter().take(5).collect::<Vec<_>>().join("; ")
            ),
        }
    })
}

// ---------------------------------------------------------------------------
// 2. Remote `zecstats.com` Cross-Verifier (`verify_remote`)
// ---------------------------------------------------------------------------

/// Cross-verify public endpoints on `opts.base_url` (default
/// `https://zecstats.com`) against the caller's own local Zcash node (`rpc`)
/// and local SQLite cache (`store`).
///
/// Also runs [`audit_local`] so any local node/cache inconsistency is surfaced
/// alongside the remote comparison.
pub async fn verify_remote(
    rpc: &dyn ZcashRpc,
    store: &Store,
    opts: &VerifyOptions,
) -> Result<VerificationReport> {
    let parsed_url = validate_remote_base_url(&opts.base_url)?;
    let base = parsed_url.as_str().trim_end_matches('/').to_string();

    let local_audit = audit_local(Some(rpc), Some(store)).await?;
    let info = rpc
        .get_blockchain_info()
        .await
        .context("verify_remote: getblockchaininfo failed")?;
    let node_tip_height = info.blocks;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(opts.timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .build()
        .context("building reqwest client for verify_remote")?;

    // Determine whether the earliest indexed UTC date in each local table is
    // partial (i.e. block `min_h - 1` falls on the same UTC day).
    let (min_block_h, min_fee_h, min_act_h) = db(store, |s| {
        Ok((
            s.min_max_block_height()?.map(|(lo, _)| lo),
            s.min_fee_height()?,
            s.min_activity_height()?,
        ))
    })
    .await?;
    let block_incomplete_min = incomplete_leading_date(rpc, store, min_block_h).await;
    let fee_incomplete_min = incomplete_leading_date(rpc, store, min_fee_h).await;
    let activity_incomplete_min = incomplete_leading_date(rpc, store, min_act_h).await;

    let mut endpoints = Vec::with_capacity(15);

    // --- Live RPC spot-checks (always run in both Quick and Full modes) ---
    endpoints.push(verify_latest_block(&client, &base, rpc, node_tip_height, opts).await);
    endpoints.push(verify_pool_balances(&client, &base, rpc, node_tip_height, opts).await);
    endpoints.push(
        verify_nsm(
            &client,
            &base,
            rpc,
            store,
            node_tip_height,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(
        verify_founders_reward(
            &client,
            &base,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );

    // --- Local SQLite cache-backed checks ---
    endpoints.push(
        verify_daily_stats(
            &client,
            &base,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(
        verify_tx_by_pool_csv(
            &client,
            &base,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(
        verify_dev_fund(
            &client,
            &base,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );

    let (iw_sources_res, remote_iw_scanned) =
        verify_ironwood_sources(&client, &base, store, opts).await;
    endpoints.push(iw_sources_res);
    endpoints.push(
        verify_ironwood_daily(
            &client,
            &base,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(verify_ironwood_tx_sizes(&client, &base, store, remote_iw_scanned, opts).await);

    endpoints.push(
        verify_pool_transfers(
            &client,
            &base,
            rpc,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(
        verify_fee_stats(
            &client,
            &base,
            store,
            fee_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(
        verify_new_addresses(
            &client,
            &base,
            store,
            block_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(
        verify_shield_hops(
            &client,
            &base,
            rpc,
            store,
            activity_incomplete_min.as_deref(),
            opts,
        )
        .await,
    );
    endpoints.push(verify_utxo_cohorts(&client, &base, store, opts).await);

    let mut passed_endpoints = 0;
    let mut failed_endpoints = 0;
    let mut skipped_endpoints = 0;
    let mut warned_endpoints = 0;
    for ep in &endpoints {
        match ep.status {
            CheckStatus::Pass => passed_endpoints += 1,
            CheckStatus::Fail => failed_endpoints += 1,
            CheckStatus::Skip => skipped_endpoints += 1,
            CheckStatus::Warn => warned_endpoints += 1,
        }
    }

    Ok(VerificationReport {
        target_url: base,
        node_tip_height,
        passed_endpoints,
        failed_endpoints,
        skipped_endpoints,
        warned_endpoints,
        ok: failed_endpoints == 0 && local_audit.ok,
        endpoints,
        local_audit,
    })
}

// ---------------------------------------------------------------------------
// Remote HTTP Fetch & Diff Accumulator Helpers
// ---------------------------------------------------------------------------

async fn fetch_bytes(client: &reqwest::Client, base: &str, path: &str) -> Result<Vec<u8>> {
    let url = format!("{base}{path}");
    let mut resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("GET {url} returned HTTP {status}");
    }
    if let Some(cl) = resp.content_length()
        && cl > MAX_REMOTE_RESPONSE_BYTES as u64
    {
        anyhow::bail!(
            "GET {url} response Content-Length {cl} exceeds limit {MAX_REMOTE_RESPONSE_BYTES} bytes"
        );
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading response chunk from GET {url}"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_REMOTE_RESPONSE_BYTES {
            anyhow::bail!(
                "GET {url} response body exceeds limit of {MAX_REMOTE_RESPONSE_BYTES} bytes"
            );
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_json<T: DeserializeOwned>(
    client: &reqwest::Client,
    base: &str,
    path: &str,
) -> Result<T> {
    let bytes = fetch_bytes(client, base, path).await?;
    serde_json::from_slice::<T>(&bytes)
        .with_context(|| format!("decoding JSON from GET {base}{path}"))
}

async fn fetch_text(client: &reqwest::Client, base: &str, path: &str) -> Result<String> {
    let bytes = fetch_bytes(client, base, path).await?;
    String::from_utf8(bytes).with_context(|| format!("decoding UTF-8 body from GET {base}{path}"))
}

struct EndpointAcc {
    endpoint: String,
    checked_items: usize,
    matched_items: usize,
    total_mismatches: usize,
    mismatches: Vec<FieldDiff>,
    cap: usize,
}

impl EndpointAcc {
    fn new(endpoint: &str, opts: &VerifyOptions) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            checked_items: 0,
            matched_items: 0,
            total_mismatches: 0,
            mismatches: Vec::new(),
            cap: opts.max_mismatches_per_endpoint,
        }
    }

    fn push_diff(
        &mut self,
        scope: impl Into<String>,
        field: impl Into<String>,
        expected_local: impl Into<String>,
        actual_remote: impl Into<String>,
        delta: Option<String>,
    ) {
        self.total_mismatches += 1;
        if self.cap == 0 || self.mismatches.len() < self.cap {
            self.mismatches.push(FieldDiff {
                scope: scope.into(),
                field: field.into(),
                expected_local: expected_local.into(),
                actual_remote: actual_remote.into(),
                delta,
            });
        }
    }

    fn check_eq_i64(&mut self, scope: &str, field: &str, local: i64, remote: i64) -> bool {
        if local == remote {
            true
        } else {
            self.push_diff(
                scope,
                field,
                local.to_string(),
                remote.to_string(),
                Some(format!("{:+}", remote - local)),
            );
            false
        }
    }

    fn check_eq_str(&mut self, scope: &str, field: &str, local: &str, remote: &str) -> bool {
        if local == remote {
            true
        } else {
            self.push_diff(scope, field, local, remote, None);
            false
        }
    }

    fn check_abs_f64(
        &mut self,
        scope: &str,
        field: &str,
        local: f64,
        remote: f64,
        abs_tol: f64,
    ) -> bool {
        let diff = remote - local;
        if diff.is_finite() && diff.abs() <= abs_tol {
            true
        } else {
            self.push_diff(
                scope,
                field,
                format!("{local:.8}"),
                format!("{remote:.8}"),
                Some(format!("{diff:+.8}")),
            );
            false
        }
    }

    fn check_rel_f64(
        &mut self,
        scope: &str,
        field: &str,
        local: f64,
        remote: f64,
        rel_tol: f64,
    ) -> bool {
        let diff = remote - local;
        let scale = local.abs().max(remote.abs()).max(1e-12);
        if diff.is_finite() && diff.abs() <= rel_tol * scale {
            true
        } else {
            self.push_diff(
                scope,
                field,
                format!("{local:.6}"),
                format!("{remote:.6}"),
                Some(format!("{diff:+.6} ({:.4}%)", (diff / scale) * 100.0)),
            );
            false
        }
    }

    fn finish_fail(endpoint: &str, note: String) -> EndpointVerification {
        EndpointVerification {
            endpoint: endpoint.to_string(),
            status: CheckStatus::Fail,
            checked_items: 0,
            matched_items: 0,
            mismatches: Vec::new(),
            note,
        }
    }

    fn finish_skip(endpoint: &str, note: String) -> EndpointVerification {
        EndpointVerification {
            endpoint: endpoint.to_string(),
            status: CheckStatus::Skip,
            checked_items: 0,
            matched_items: 0,
            mismatches: Vec::new(),
            note,
        }
    }

    fn finish(self, ok_note: String) -> EndpointVerification {
        if self.total_mismatches > 0 {
            let truncated = if self.mismatches.len() < self.total_mismatches {
                format!(
                    " (showing first {} of {})",
                    self.mismatches.len(),
                    self.total_mismatches
                )
            } else {
                String::new()
            };
            EndpointVerification {
                endpoint: self.endpoint,
                status: CheckStatus::Fail,
                checked_items: self.checked_items,
                matched_items: self.matched_items,
                mismatches: self.mismatches,
                note: format!(
                    "{} field mismatch(es) across {} checked item(s){truncated}",
                    self.total_mismatches, self.checked_items
                ),
            }
        } else if self.checked_items == 0 {
            EndpointVerification {
                endpoint: self.endpoint,
                status: CheckStatus::Skip,
                checked_items: 0,
                matched_items: 0,
                mismatches: Vec::new(),
                note: ok_note,
            }
        } else {
            EndpointVerification {
                endpoint: self.endpoint,
                status: CheckStatus::Pass,
                checked_items: self.checked_items,
                matched_items: self.matched_items,
                mismatches: Vec::new(),
                note: ok_note,
            }
        }
    }
}

fn date_in_filter(date: &str, opts: &VerifyOptions) -> bool {
    if let Some(from) = &opts.from_date
        && date < from.as_str()
    {
        return false;
    }
    if let Some(to) = &opts.to_date
        && date > to.as_str()
    {
        return false;
    }
    true
}

fn utc_date_from_ts(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// Resolve the UTC timestamp of `height` from local `block_stats` first,
/// falling back to a single `rpc.get_block_v1` call.
async fn block_time_at_height(rpc: &dyn ZcashRpc, store: &Store, height: i64) -> Option<i64> {
    if height <= 0 {
        return None;
    }
    if let Ok(Some(b)) = db(store, move |s| s.get_block_stats(height)).await {
        return Some(b.time);
    }
    rpc.get_block_v1(height as u64).await.ok().map(|b| b.time)
}

/// Determine whether the earliest indexed height `min_h` of a local table
/// begins mid-day (so its UTC calendar day is partial and must be excluded from
/// daily-sum comparisons).
///
/// - If `min_h <= 1`: complete from genesis -> returns `None`.
/// - Fetches `min_h - 1` (store first, then single `rpc.get_block_v1`):
///   - If `utc_date(prev.time) < utc_date(cur.time)`: exact UTC midnight start
///     -> complete -> returns `None`.
///   - Otherwise (same UTC date, or prev block unavailable): returns `Some(d_min)`.
async fn incomplete_leading_date(
    rpc: &dyn ZcashRpc,
    store: &Store,
    min_h: Option<i64>,
) -> Option<String> {
    let min_h = min_h?;
    if min_h <= 1 {
        return None;
    }
    let cur_time = block_time_at_height(rpc, store, min_h).await?;
    let d_min = utc_date_from_ts(cur_time);
    if d_min.is_empty() {
        return None;
    }
    match block_time_at_height(rpc, store, min_h - 1).await {
        Some(prev_time) if utc_date_from_ts(prev_time) < d_min => None,
        _ => Some(d_min),
    }
}

fn is_completed_overlap_date(
    date: &str,
    remote_max: Option<&str>,
    local_max: Option<&str>,
    local_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> bool {
    if !date_in_filter(date, opts) {
        return false;
    }
    if let Some(inc_min) = local_incomplete_min
        && date == inc_min
    {
        return false;
    }
    if !opts.include_edge_day {
        if let Some(rm) = remote_max
            && date >= rm
        {
            return false;
        }
        if let Some(lm) = local_max
            && date >= lm
        {
            return false;
        }
    }
    true
}

fn day_end_ts(date: &str) -> Option<i64> {
    let parsed = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    let start = parsed.and_hms_opt(0, 0, 0)?.and_utc().timestamp();
    Some(start + 86_400)
}

async fn local_cursor_scanned_time(store: &Store, cursor_key: &'static str) -> Option<i64> {
    db(store, move |s| {
        let Some(height) = s.get_cursor(cursor_key)? else {
            return Ok(None);
        };
        if height <= 0 {
            return Ok(None);
        }
        let conn = s.readers().lock_recover();
        let ts: Option<i64> = conn
            .query_row(
                "SELECT time FROM block_stats WHERE height <= ?1 ORDER BY height DESC LIMIT 1",
                rusqlite::params![height],
                |r| r.get::<_, i64>(0),
            )
            .ok();
        Ok(ts)
    })
    .await
    .ok()
    .flatten()
}

fn sample_indices(len: usize, max_samples: usize) -> Vec<usize> {
    if len == 0 || max_samples == 0 {
        return Vec::new();
    }
    if len <= max_samples {
        return (0..len).collect();
    }
    if max_samples == 1 {
        return vec![len - 1];
    }
    let mut set = BTreeSet::new();
    set.insert(0);
    set.insert(len - 1);
    for i in 0..max_samples {
        let idx = (i * (len - 1)) / (max_samples - 1);
        set.insert(idx);
    }
    set.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Endpoint 1: GET /api/latest-block
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteLatestBlock {
    #[serde(default)]
    height: i64,
    #[serde(default)]
    time: i64,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    size: Option<i64>,
    #[serde(default)]
    tx_count: Option<i64>,
    #[serde(default)]
    coinbase_zat: Option<i64>,
    #[serde(default)]
    orchard_actions: Option<i64>,
    #[serde(default)]
    sapling_spends: Option<i64>,
    #[serde(default)]
    sapling_outputs: Option<i64>,
    #[serde(default)]
    shielded_tx_count: Option<i64>,
    #[serde(default)]
    end_supply_zat: Option<i64>,
    #[serde(default)]
    end_orchard_zat: Option<i64>,
    #[serde(default)]
    end_ironwood_zat: Option<i64>,
}

async fn verify_latest_block(
    client: &reqwest::Client,
    base: &str,
    rpc: &dyn ZcashRpc,
    node_tip_height: u64,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/latest-block";
    let remote: RemoteLatestBlock = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    if remote.height <= 0 {
        return EndpointAcc::finish_skip(EP, "Remote /api/latest-block reported height 0".into());
    }
    let h = remote.height as u64;
    if h > node_tip_height {
        return EndpointAcc::finish_skip(
            EP,
            format!(
                "Local node tip ({node_tip_height}) is behind remote tip ({h}); sync local node to verify"
            ),
        );
    }

    let blk = match rpc.get_block_v2(h).await {
        Ok(b) => b,
        Err(e) => {
            return EndpointAcc::finish_fail(
                EP,
                format!("local rpc.get_block_v2({h}) failed: {e}"),
            );
        }
    };

    let (stats, _) = extract_block_stats(&blk);

    let mut acc = EndpointAcc::new(EP, opts);
    let scope = format!("block:{h}");
    let mut item_ok = true;
    acc.checked_items = 1;

    item_ok &= acc.check_eq_str(&scope, "hash", &blk.hash, &remote.hash);
    item_ok &= acc.check_eq_i64(&scope, "time", blk.time, remote.time);

    if let Some(rs) = remote.size {
        item_ok &= acc.check_eq_i64(&scope, "size", stats.size, rs);
    }
    if let Some(rt) = remote.tx_count {
        item_ok &= acc.check_eq_i64(&scope, "tx_count", stats.tx_count, rt);
    }
    if let Some(rc) = remote.coinbase_zat {
        item_ok &= acc.check_eq_i64(&scope, "coinbase_zat", stats.coinbase_zat, rc);
    }
    if let Some(ro) = remote.orchard_actions {
        item_ok &= acc.check_eq_i64(&scope, "orchard_actions", stats.orchard_actions, ro);
    }
    if let Some(rsp) = remote.sapling_spends {
        item_ok &= acc.check_eq_i64(&scope, "sapling_spends", stats.sapling_spends, rsp);
    }
    if let Some(rso) = remote.sapling_outputs {
        item_ok &= acc.check_eq_i64(&scope, "sapling_outputs", stats.sapling_outputs, rso);
    }
    if let Some(rsh) = remote.shielded_tx_count {
        item_ok &= acc.check_eq_i64(&scope, "shielded_tx_count", stats.shielded_tx_count, rsh);
    }

    let has_pools = !blk.value_pools.is_empty() || blk.chain_supply.is_some();
    if has_pools {
        let (pools, _) = PoolBalances::from_rpc_pools(&blk.value_pools, blk.chain_supply.as_ref());
        match remote.end_supply_zat {
            Some(rs) => {
                item_ok &= acc.check_eq_i64(&scope, "end_supply_zat", pools.total_supply_zat, rs);
            }
            None if remote.height >= NU5_HEIGHT && pools.total_supply_zat > 0 => {
                item_ok = false;
                acc.push_diff(
                    &scope,
                    "end_supply_zat",
                    pools.total_supply_zat.to_string(),
                    "null",
                    None,
                );
            }
            None => {}
        }
        match remote.end_orchard_zat {
            Some(ro) => {
                item_ok &= acc.check_eq_i64(&scope, "end_orchard_zat", pools.orchard_zat, ro);
            }
            None if remote.height >= NU5_HEIGHT && pools.orchard_zat > 0 => {
                item_ok = false;
                acc.push_diff(
                    &scope,
                    "end_orchard_zat",
                    pools.orchard_zat.to_string(),
                    "null",
                    None,
                );
            }
            None => {}
        }
        if let Some(ri) = remote.end_ironwood_zat {
            item_ok &= acc.check_eq_i64(&scope, "end_ironwood_zat", pools.ironwood_zat, ri);
        }
    }

    if item_ok {
        acc.matched_items = 1;
    }

    acc.finish(format!("Exact RPC match at remote tip block {h}"))
}

// ---------------------------------------------------------------------------
// Endpoint 2: GET /api/pool-balances
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemotePoolBalance {
    #[serde(default)]
    height: i64,
    #[serde(default)]
    transparent_zat: i64,
    #[serde(default)]
    sprout_zat: i64,
    #[serde(default)]
    sapling_zat: i64,
    #[serde(default)]
    orchard_zat: i64,
    #[serde(default)]
    ironwood_zat: i64,
    #[serde(default)]
    lockbox_zat: i64,
    #[serde(default)]
    fdldf_zat: i64,
    #[serde(default)]
    total_supply_zat: i64,
}

async fn verify_pool_balances(
    client: &reqwest::Client,
    base: &str,
    rpc: &dyn ZcashRpc,
    node_tip_height: u64,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/pool-balances";
    let rows: Vec<RemotePoolBalance> = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let eligible: Vec<&RemotePoolBalance> = rows
        .iter()
        .filter(|r| r.height > 0 && (r.height as u64) <= node_tip_height)
        .collect();

    if eligible.is_empty() {
        return EndpointAcc::finish_skip(
            EP,
            format!("No remote pool-balance snapshots at or below local tip ({node_tip_height})"),
        );
    }

    let sample_cap = match opts.mode {
        VerifyMode::Quick => opts.sample_pool_blocks.max(1),
        VerifyMode::Full => {
            if opts.sample_pool_blocks == 0 {
                eligible.len()
            } else {
                opts.sample_pool_blocks.max(50)
            }
        }
    };
    let indices = sample_indices(eligible.len(), sample_cap);

    let mut acc = EndpointAcc::new(EP, opts);
    let mut seen_heights = BTreeSet::new();

    for idx in indices {
        let snap = eligible[idx];
        if !seen_heights.insert(snap.height) {
            continue;
        }
        let h = snap.height as u64;
        let scope = format!("height:{h}");

        let blk = match rpc.get_block_v1(h).await {
            Ok(b) => b,
            Err(e) => {
                acc.checked_items += 1;
                acc.push_diff(&scope, "rpc", "BlockV1", format!("error: {e}"), None);
                continue;
            }
        };

        if blk.value_pools.is_empty() && blk.chain_supply.is_none() {
            continue;
        }

        let (pools, _) = PoolBalances::from_rpc_pools(&blk.value_pools, blk.chain_supply.as_ref());
        acc.checked_items += 1;
        let mut ok = true;
        ok &= acc.check_eq_i64(
            &scope,
            "total_supply_zat",
            pools.total_supply_zat,
            snap.total_supply_zat,
        );
        ok &= acc.check_eq_i64(
            &scope,
            "transparent_zat",
            pools.transparent_zat,
            snap.transparent_zat,
        );
        ok &= acc.check_eq_i64(&scope, "sprout_zat", pools.sprout_zat, snap.sprout_zat);
        ok &= acc.check_eq_i64(&scope, "sapling_zat", pools.sapling_zat, snap.sapling_zat);
        ok &= acc.check_eq_i64(&scope, "orchard_zat", pools.orchard_zat, snap.orchard_zat);
        ok &= acc.check_eq_i64(
            &scope,
            "ironwood_zat",
            pools.ironwood_zat,
            snap.ironwood_zat,
        );
        ok &= acc.check_eq_i64(&scope, "lockbox_zat", pools.lockbox_zat, snap.lockbox_zat);
        ok &= acc.check_eq_i64(&scope, "fdldf_zat", pools.fdldf_zat, snap.fdldf_zat);
        if ok {
            acc.matched_items += 1;
        }
    }

    let checked = acc.checked_items;
    acc.finish(format!(
        "Exact zatoshi match across {checked} sampled pool-balance snapshot(s) (of {} total)",
        eligible.len()
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 3: GET /api/nsm
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteNsmNow {
    height: i64,
    balance: f64,
    #[serde(default)]
    burned_since_nu7: Option<f64>,
    #[serde(default)]
    burned_24h: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RemoteNsm {
    #[serde(default)]
    dates: Vec<String>,
    #[serde(default)]
    balance: Vec<f64>,
    #[serde(default)]
    burned: Vec<f64>,
    #[serde(default)]
    cumulative_burned: Vec<f64>,
    seed: f64,
    reissuance_height: i64,
    #[serde(default)]
    now: Option<RemoteNsmNow>,
}

async fn verify_nsm(
    client: &reqwest::Client,
    base: &str,
    rpc: &dyn ZcashRpc,
    store: &Store,
    node_tip_height: u64,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/nsm";
    let remote: RemoteNsm = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut acc = EndpointAcc::new(EP, opts);

    // Constants check
    acc.checked_items += 1;
    let mut consts_ok = true;
    consts_ok &= acc.check_abs_f64(
        "constants",
        "seed",
        zat_to_zec(INITIAL_NSM_BALANCE_ZAT),
        remote.seed,
        ZEC_EPS_STRICT,
    );
    consts_ok &= acc.check_eq_i64(
        "constants",
        "reissuance_height",
        NSM_REISSUANCE_HEIGHT,
        remote.reissuance_height,
    );
    if consts_ok {
        acc.matched_items += 1;
    }

    // Live `now` spot-check against local node RPC
    if let Some(now) = &remote.now
        && now.height >= NU7_HEIGHT - 1
        && (now.height as u64) <= node_tip_height
    {
        let h = now.height as u64;
        let scope = format!("now:{h}");
        acc.checked_items += 1;
        match rpc.get_block_v1(h).await {
            Ok(blk) => {
                let (pools, _) =
                    PoolBalances::from_rpc_pools(&blk.value_pools, blk.chain_supply.as_ref());
                if let Some(local_nsm) = nsm_balance_zat(now.height, pools.total_supply_zat) {
                    let mut ok = true;
                    ok &= acc.check_abs_f64(
                        &scope,
                        "now.balance",
                        zat_to_zec(local_nsm),
                        now.balance,
                        ZEC_EPS_STRICT,
                    );
                    if let Some(rb) = now.burned_since_nu7 {
                        ok &= acc.check_abs_f64(
                            &scope,
                            "now.burned_since_nu7",
                            zat_to_zec(local_nsm - INITIAL_NSM_BALANCE_ZAT),
                            rb,
                            ZEC_EPS_STRICT,
                        );
                    }
                    if let Some(rb24) = now.burned_24h {
                        let target_ts = blk.time - 86_400;
                        let block_24h = db(store, move |s| s.block_at_or_before_time(target_ts))
                            .await
                            .ok()
                            .flatten();
                        if let Some(prev_b) = block_24h
                            && (target_ts - prev_b.time).abs() <= 3_600
                            && let Some(prev_supply) = prev_b
                                .end_pools
                                .as_ref()
                                .map(|p| p.total_supply_zat)
                                .filter(|&s| s > 0)
                            && let Some(prev_nsm) = nsm_balance_zat(prev_b.height, prev_supply)
                        {
                            ok &= acc.check_abs_f64(
                                &scope,
                                "now.burned_24h",
                                zat_to_zec(local_nsm - prev_nsm),
                                rb24,
                                ZEC_EPS_STRICT,
                            );
                        }
                    }
                    if ok {
                        acc.matched_items += 1;
                    }
                }
            }
            Err(e) => {
                acc.push_diff(&scope, "rpc", "BlockV1", format!("error: {e}"), None);
            }
        }
    }

    // Cross-check overlapping completed dates against local daily_stats cache.
    // Build NSM report over full local history so day-over-day `burned` has the
    // true prior-day anchor even when `opts.from_date` is set.
    let mut daily_checked = 0usize;
    if remote.dates.len() == remote.balance.len() && !remote.dates.is_empty() {
        let all_local_daily = db(store, |s| s.get_daily_stats(None, None))
            .await
            .unwrap_or_default();
        if !all_local_daily.is_empty() {
            let local_report = build_nsm_report(&all_local_daily, None, None);
            let local_daily_by_date: HashMap<&str, &DailyStats> = all_local_daily
                .iter()
                .map(|d| (d.date.as_str(), d))
                .collect();
            let mut local_nsm_by_date: HashMap<&str, (&crate::metrics::NsmDay, bool)> =
                HashMap::new();
            for (idx, day) in local_report.days.iter().enumerate() {
                let has_exact_prev = if idx > 0 {
                    let prev_d = &local_report.days[idx - 1].date;
                    match (
                        NaiveDate::parse_from_str(prev_d, "%Y-%m-%d"),
                        NaiveDate::parse_from_str(&day.date, "%Y-%m-%d"),
                    ) {
                        (Ok(d0), Ok(d1)) => (d1 - d0).num_days() == 1,
                        _ => false,
                    }
                } else {
                    local_daily_by_date
                        .get(day.date.as_str())
                        .is_some_and(|ld| ld.block_start <= NU7_HEIGHT)
                };
                local_nsm_by_date.insert(day.date.as_str(), (day, has_exact_prev));
            }

            let remote_max = remote.dates.last().map(String::as_str);
            let local_max = all_local_daily.last().map(|d| d.date.as_str());

            for (idx, (date, &r_bal)) in
                remote.dates.iter().zip(remote.balance.iter()).enumerate()
            {
                if !is_completed_overlap_date(
                    date,
                    remote_max,
                    local_max,
                    block_incomplete_min,
                    opts,
                ) {
                    continue;
                }
                let Some(&(local_day, has_exact_prev)) = local_nsm_by_date.get(date.as_str())
                else {
                    continue;
                };
                acc.checked_items += 1;
                daily_checked += 1;
                let mut ok = true;
                ok &= acc.check_abs_f64(
                    date,
                    "balance",
                    local_day.balance_zec,
                    r_bal,
                    ZEC_EPS_STRICT,
                );
                if let Some(&r_cum) = remote.cumulative_burned.get(idx) {
                    ok &= acc.check_abs_f64(
                        date,
                        "cumulative_burned",
                        local_day.cumulative_burned_zec,
                        r_cum,
                        ZEC_EPS_STRICT,
                    );
                }
                if has_exact_prev
                    && let Some(&r_burned) = remote.burned.get(idx)
                {
                    ok &= acc.check_abs_f64(
                        date,
                        "burned",
                        local_day.burned_zec,
                        r_burned,
                        ZEC_EPS_STRICT,
                    );
                }
                if ok {
                    acc.matched_items += 1;
                }
            }
        }
    }

    acc.finish(format!(
        "Verified NSM constants, live RPC tip balance, and {daily_checked} cached day(s)"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 4: GET /api/founders-reward
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteFoundersEra {
    first_height: i64,
    last_height: i64,
    halving_height: i64,
    blossom_height: i64,
    #[serde(default)]
    slow_start_interval: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RemoteFoundersHolder {
    address: String,
    balance_zec: f64,
    #[serde(default)]
    received_zec: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RemoteFoundersUnmoved {
    #[serde(default)]
    addresses_covered: usize,
    #[serde(default)]
    balance_zec: f64,
    #[serde(default)]
    received_zec: f64,
    #[serde(default)]
    still_holding: Vec<RemoteFoundersHolder>,
}

#[derive(Debug, Deserialize)]
struct RemoteFoundersDay {
    date: String,
    zec: f64,
    #[serde(default)]
    cum_zec: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RemoteFoundersReward {
    era: RemoteFoundersEra,
    schedule_zec: f64,
    #[serde(default)]
    unmoved: Option<RemoteFoundersUnmoved>,
    #[serde(default, alias = "points")]
    days: Vec<RemoteFoundersDay>,
}

async fn verify_founders_reward(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/founders-reward";
    let remote: RemoteFoundersReward = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut acc = EndpointAcc::new(EP, opts);

    // Consensus constants
    acc.checked_items += 1;
    let mut consts_ok = true;
    consts_ok &= acc.check_abs_f64(
        "schedule",
        "schedule_zec",
        zat_to_zec(FOUNDERS_TOTAL_ISSUED_ZAT),
        remote.schedule_zec,
        ZEC_EPS_STRICT,
    );
    consts_ok &= acc.check_eq_i64("era", "first_height", 1, remote.era.first_height);
    consts_ok &= acc.check_eq_i64("era", "last_height", LAST_FR_HEIGHT, remote.era.last_height);
    consts_ok &= acc.check_eq_i64(
        "era",
        "halving_height",
        FIRST_HALVING_HEIGHT,
        remote.era.halving_height,
    );
    consts_ok &= acc.check_eq_i64(
        "era",
        "blossom_height",
        BLOSSOM_HEIGHT,
        remote.era.blossom_height,
    );
    if let Some(ssi) = remote.era.slow_start_interval {
        consts_ok &= acc.check_eq_i64("era", "slow_start_interval", SLOW_START_INTERVAL, ssi);
    }
    if consts_ok {
        acc.matched_items += 1;
    }

    let (local_addrs, local_daily) = db(store, |s| {
        Ok((s.get_founders_addresses()?, s.get_daily_stats(None, None)?))
    })
    .await
    .unwrap_or_default();

    // Compare 48-address balances bidirectionally if both local and remote have full coverage
    let mut checked_addrs = false;
    if local_addrs.len() == FOUNDERS_ADDRESSES.len()
        && let Some(unmoved) = &remote.unmoved
        && unmoved.addresses_covered == FOUNDERS_ADDRESSES.len()
    {
        checked_addrs = true;
        let local_bal_zat: i64 = local_addrs.iter().map(|a| a.balance_zat).sum();
        let local_rec_zat: i64 = local_addrs.iter().map(|a| a.received_zat).sum();

        acc.checked_items += 1;
        let mut totals_ok = true;
        totals_ok &= acc.check_abs_f64(
            "unmoved",
            "balance_zec",
            zat_to_zec(local_bal_zat),
            unmoved.balance_zec,
            FOUNDERS_EPS_ZEC,
        );
        totals_ok &= acc.check_abs_f64(
            "unmoved",
            "received_zec",
            zat_to_zec(local_rec_zat),
            unmoved.received_zec,
            FOUNDERS_EPS_ZEC,
        );
        if totals_ok {
            acc.matched_items += 1;
        }

        let local_map: HashMap<&str, (i64, i64)> = local_addrs
            .iter()
            .map(|a| (a.address.as_str(), (a.balance_zat, a.received_zat)))
            .collect();
        let mut remote_holding_addrs: BTreeSet<&str> = BTreeSet::new();

        for holder in &unmoved.still_holding {
            remote_holding_addrs.insert(holder.address.as_str());
            acc.checked_items += 1;
            if let Some(&(l_bal, l_rec)) = local_map.get(holder.address.as_str()) {
                let mut h_ok = true;
                h_ok &= acc.check_abs_f64(
                    &holder.address,
                    "balance_zec",
                    zat_to_zec(l_bal),
                    holder.balance_zec,
                    FOUNDERS_EPS_ZEC,
                );
                if let Some(r_rec) = holder.received_zec {
                    h_ok &= acc.check_abs_f64(
                        &holder.address,
                        "received_zec",
                        zat_to_zec(l_rec),
                        r_rec,
                        FOUNDERS_EPS_ZEC,
                    );
                }
                if h_ok {
                    acc.matched_items += 1;
                }
            } else {
                acc.push_diff(
                    &holder.address,
                    "still_holding",
                    "not a Founders' Reward address",
                    format!("{:.8} ZEC", holder.balance_zec),
                    None,
                );
            }
        }

        // Bidirectional check: any local positive-balance Founders address must
        // appear in remote `still_holding`.
        for a in local_addrs.iter().filter(|a| a.balance_zat > 0) {
            if !remote_holding_addrs.contains(a.address.as_str()) {
                acc.checked_items += 1;
                acc.push_diff(
                    &a.address,
                    "still_holding",
                    format!("{:.8} ZEC", zat_to_zec(a.balance_zat)),
                    "missing",
                    None,
                );
            }
        }
    }

    // Cross-check daily Founders' Reward attribution when local covers FR heights
    let mut checked_fr_days = 0usize;
    if !remote.days.is_empty() && local_daily.iter().any(|d| d.block_start <= LAST_FR_HEIGHT) {
        let local_report = build_founders_report(&local_daily, &local_addrs, None);
        let covers_genesis = local_daily.first().is_some_and(|d| d.block_start <= 1);
        let remote_max = remote.days.last().map(|d| d.date.as_str());
        let local_max = local_daily.last().map(|d| d.date.as_str());
        let local_day_map: HashMap<&str, &crate::consensus::FoundersDayAttribution> = local_report
            .days
            .iter()
            .map(|d| (d.date.as_str(), d))
            .collect();

        for r in &remote.days {
            if !is_completed_overlap_date(
                &r.date,
                remote_max,
                local_max,
                block_incomplete_min,
                opts,
            ) {
                continue;
            }
            let Some(l) = local_day_map.get(r.date.as_str()) else {
                continue;
            };
            acc.checked_items += 1;
            checked_fr_days += 1;
            let mut ok = true;
            ok &= acc.check_abs_f64(&r.date, "zec", zat_to_zec(l.zec_zat), r.zec, FOUNDERS_EPS_ZEC);
            if covers_genesis
                && let Some(r_cum) = r.cum_zec
            {
                ok &= acc.check_abs_f64(
                    &r.date,
                    "cum_zec",
                    zat_to_zec(l.cum_zat),
                    r_cum,
                    FOUNDERS_EPS_ZEC,
                );
            }
            if ok {
                acc.matched_items += 1;
            }
        }
    }

    let addr_note = if checked_addrs {
        "and 48-address unmoved balances"
    } else {
        "(local 48-address sweep not cached)"
    };
    let days_note = if checked_fr_days > 0 {
        format!(" + {checked_fr_days} FR attribution day(s)")
    } else {
        String::new()
    };
    acc.finish(format!(
        "Verified Founders' Reward schedule/era {addr_note}{days_note}"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 5: GET /api/daily-stats
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteDailyStat {
    date: String,
    #[serde(default)]
    block_count: i64,
    #[serde(default)]
    tx_count: i64,
    #[serde(default)]
    tx_transparent_only: i64,
    #[serde(default)]
    tx_shielding: i64,
    #[serde(default)]
    tx_deshielding: i64,
    #[serde(default)]
    tx_fully_shielded: i64,
    #[serde(default)]
    tx_mixed: i64,
    #[serde(default)]
    shielded_tx_count: i64,
    #[serde(default)]
    sapling_spends: i64,
    #[serde(default)]
    sapling_outputs: i64,
    #[serde(default)]
    orchard_actions: i64,
    #[serde(default)]
    orchard_actions_shielded: i64,
    #[serde(default)]
    joinsplit_count: i64,
    #[serde(default)]
    ironwood_actions: i64,
    #[serde(default)]
    total_shielded_actions: i64,
    #[serde(default)]
    transparent_inputs: i64,
    #[serde(default)]
    transparent_outputs: i64,
    #[serde(default)]
    transparent_volume_zat: i64,
    #[serde(default)]
    coinbase_zat: i64,
    #[serde(default)]
    total_block_bytes: i64,
    #[serde(default)]
    sprout_inflow_zat: i64,
    #[serde(default)]
    sprout_outflow_zat: i64,
    #[serde(default)]
    sapling_inflow_zat: i64,
    #[serde(default)]
    sapling_outflow_zat: i64,
    #[serde(default)]
    orchard_inflow_zat: i64,
    #[serde(default)]
    orchard_outflow_zat: i64,
    #[serde(default)]
    ironwood_inflow_zat: i64,
    #[serde(default)]
    ironwood_inflow_shielded_zat: i64,
    #[serde(default)]
    end_supply_zat: i64,
    #[serde(default)]
    end_transparent_zat: i64,
    #[serde(default)]
    end_sprout_zat: i64,
    #[serde(default)]
    end_sapling_zat: i64,
    #[serde(default)]
    end_orchard_zat: i64,
    #[serde(default)]
    end_ironwood_zat: i64,
    #[serde(default)]
    end_lockbox_zat: i64,
    #[serde(default)]
    end_fdldf_zat: i64,
    #[serde(default)]
    avg_difficulty: f64,
}

async fn verify_daily_stats(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/daily-stats";
    let remote: Vec<RemoteDailyStat> = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = match db(store, move |s| {
        s.get_daily_stats(from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local.is_empty() || remote.is_empty() {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping daily_stats in local cache; {NO_CACHE_HINT}"),
        );
    }

    let remote_max = remote.iter().map(|r| r.date.as_str()).max();
    let local_max = local.iter().map(|d| d.date.as_str()).max();
    let local_map: HashMap<&str, &DailyStats> =
        local.iter().map(|d| (d.date.as_str(), d)).collect();

    let mut acc = EndpointAcc::new(EP, opts);

    for r in &remote {
        if !is_completed_overlap_date(&r.date, remote_max, local_max, block_incomplete_min, opts) {
            continue;
        }
        let Some(l) = local_map.get(r.date.as_str()) else {
            continue;
        };

        acc.checked_items += 1;
        let d = r.date.as_str();
        let mut ok = true;

        ok &= acc.check_eq_i64(d, "block_count", l.block_count, r.block_count);
        ok &= acc.check_eq_i64(d, "tx_count", l.tx_count, r.tx_count);
        ok &= acc.check_eq_i64(
            d,
            "tx_transparent_only",
            l.tx_transparent_only,
            r.tx_transparent_only,
        );
        ok &= acc.check_eq_i64(d, "tx_shielding", l.tx_shielding, r.tx_shielding);
        ok &= acc.check_eq_i64(d, "tx_deshielding", l.tx_deshielding, r.tx_deshielding);
        ok &= acc.check_eq_i64(
            d,
            "tx_fully_shielded",
            l.tx_fully_shielded,
            r.tx_fully_shielded,
        );
        ok &= acc.check_eq_i64(d, "tx_mixed", l.tx_mixed, r.tx_mixed);
        ok &= acc.check_eq_i64(
            d,
            "shielded_tx_count",
            l.shielded_tx_count,
            r.shielded_tx_count,
        );
        ok &= acc.check_eq_i64(d, "sapling_spends", l.sapling_spends, r.sapling_spends);
        ok &= acc.check_eq_i64(d, "sapling_outputs", l.sapling_outputs, r.sapling_outputs);
        ok &= acc.check_eq_i64(d, "orchard_actions", l.orchard_actions, r.orchard_actions);
        ok &= acc.check_eq_i64(
            d,
            "orchard_actions_shielded",
            l.orchard_actions_shielded,
            r.orchard_actions_shielded,
        );
        ok &= acc.check_eq_i64(d, "joinsplit_count", l.joinsplit_count, r.joinsplit_count);
        ok &= acc.check_eq_i64(
            d,
            "ironwood_actions",
            l.ironwood_actions,
            r.ironwood_actions,
        );
        ok &= acc.check_eq_i64(
            d,
            "total_shielded_actions",
            l.total_shielded_actions,
            r.total_shielded_actions,
        );
        ok &= acc.check_eq_i64(
            d,
            "transparent_inputs",
            l.transparent_inputs,
            r.transparent_inputs,
        );
        ok &= acc.check_eq_i64(
            d,
            "transparent_outputs",
            l.transparent_outputs,
            r.transparent_outputs,
        );
        ok &= acc.check_eq_i64(
            d,
            "transparent_volume_zat",
            l.transparent_volume_zat,
            r.transparent_volume_zat,
        );
        ok &= acc.check_eq_i64(d, "coinbase_zat", l.coinbase_zat, r.coinbase_zat);
        ok &= acc.check_eq_i64(
            d,
            "total_block_bytes",
            l.total_block_bytes,
            r.total_block_bytes,
        );
        ok &= acc.check_eq_i64(
            d,
            "sprout_inflow_zat",
            l.sprout_inflow_zat,
            r.sprout_inflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "sprout_outflow_zat",
            l.sprout_outflow_zat,
            r.sprout_outflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "sapling_inflow_zat",
            l.sapling_inflow_zat,
            r.sapling_inflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "sapling_outflow_zat",
            l.sapling_outflow_zat,
            r.sapling_outflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "orchard_inflow_zat",
            l.orchard_inflow_zat,
            r.orchard_inflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "orchard_outflow_zat",
            l.orchard_outflow_zat,
            r.orchard_outflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "ironwood_inflow_zat",
            l.ironwood_inflow_zat,
            r.ironwood_inflow_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "ironwood_inflow_shielded_zat",
            l.ironwood_inflow_shielded_zat,
            r.ironwood_inflow_shielded_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_supply_zat",
            l.end_pools.total_supply_zat,
            r.end_supply_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_transparent_zat",
            l.end_pools.transparent_zat,
            r.end_transparent_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_sprout_zat",
            l.end_pools.sprout_zat,
            r.end_sprout_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_sapling_zat",
            l.end_pools.sapling_zat,
            r.end_sapling_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_orchard_zat",
            l.end_pools.orchard_zat,
            r.end_orchard_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_ironwood_zat",
            l.end_pools.ironwood_zat,
            r.end_ironwood_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_lockbox_zat",
            l.end_pools.lockbox_zat,
            r.end_lockbox_zat,
        );
        ok &= acc.check_eq_i64(
            d,
            "end_fdldf_zat",
            l.end_pools.fdldf_zat,
            r.end_fdldf_zat,
        );
        ok &= acc.check_rel_f64(
            d,
            "avg_difficulty",
            l.avg_difficulty,
            r.avg_difficulty,
            DIFFICULTY_REL_TOL,
        );

        if ok {
            acc.matched_items += 1;
        }
    }

    if acc.checked_items == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping completed daily_stats days in local cache; {NO_CACHE_HINT}"),
        );
    }

    let checked = acc.checked_items;
    acc.finish(format!(
        "Exact match across {checked} overlapping completed UTC day(s)"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 6: GET /api/tx-by-pool.csv
// ---------------------------------------------------------------------------

const TX_BY_POOL_CSV_HEADER: &str =
    "date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx";

async fn verify_tx_by_pool_csv(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/tx-by-pool.csv";
    let body = match fetch_text(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut lines = body.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return EndpointAcc::finish_fail(EP, "Empty CSV response".into());
    };

    let mut acc = EndpointAcc::new(EP, opts);
    if header.trim() != TX_BY_POOL_CSV_HEADER {
        acc.checked_items += 1;
        acc.push_diff(
            "header",
            "columns",
            TX_BY_POOL_CSV_HEADER,
            header.trim(),
            None,
        );
        return acc.finish(String::new());
    }

    struct CsvRow {
        date: String,
        transparent: i64,
        shielding: i64,
        deshielding: i64,
        fully_shielded: i64,
        mixed: i64,
        total_tx: i64,
    }

    let mut parsed = Vec::new();
    for (idx, line) in lines.enumerate() {
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() != 7 {
            acc.checked_items += 1;
            acc.push_diff(
                format!("line:{}", idx + 2),
                "column_count",
                "7",
                cols.len().to_string(),
                None,
            );
            continue;
        }
        let nums: Result<Vec<i64>, _> = cols[1..].iter().map(|s| s.trim().parse::<i64>()).collect();
        let Ok(v) = nums else {
            acc.checked_items += 1;
            acc.push_diff(format!("line:{}", idx + 2), "parse", "i64", line, None);
            continue;
        };
        let row = CsvRow {
            date: cols[0].trim().to_string(),
            transparent: v[0],
            shielding: v[1],
            deshielding: v[2],
            fully_shielded: v[3],
            mixed: v[4],
            total_tx: v[5],
        };
        let sum = row.transparent + row.shielding + row.deshielding + row.fully_shielded + row.mixed;
        if sum != row.total_tx {
            acc.checked_items += 1;
            acc.push_diff(
                &row.date,
                "5way_partition",
                row.total_tx.to_string(),
                sum.to_string(),
                Some(format!("{:+}", sum - row.total_tx)),
            );
        }
        parsed.push(row);
    }

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = db(store, move |s| {
        s.get_daily_stats(from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    .unwrap_or_default();
    let remote_max = parsed.iter().map(|r| r.date.as_str()).max();
    let local_max = local.iter().map(|d| d.date.as_str()).max();
    let local_map: HashMap<&str, &DailyStats> =
        local.iter().map(|d| (d.date.as_str(), d)).collect();

    let mut compared_local = 0usize;
    for r in &parsed {
        if !is_completed_overlap_date(&r.date, remote_max, local_max, block_incomplete_min, opts) {
            continue;
        }
        let Some(l) = local_map.get(r.date.as_str()) else {
            continue;
        };
        acc.checked_items += 1;
        compared_local += 1;
        let d = r.date.as_str();
        let mut ok = true;
        ok &= acc.check_eq_i64(d, "transparent", l.tx_transparent_only, r.transparent);
        ok &= acc.check_eq_i64(d, "shielding", l.tx_shielding, r.shielding);
        ok &= acc.check_eq_i64(d, "deshielding", l.tx_deshielding, r.deshielding);
        ok &= acc.check_eq_i64(d, "fully_shielded", l.tx_fully_shielded, r.fully_shielded);
        ok &= acc.check_eq_i64(d, "mixed", l.tx_mixed, r.mixed);
        ok &= acc.check_eq_i64(d, "total_tx", l.tx_count, r.total_tx);
        if ok {
            acc.matched_items += 1;
        }
    }

    if compared_local == 0 && acc.total_mismatches == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!(
                "Remote CSV header & 5-way partition valid ({} rows), but no overlapping local daily_stats; {NO_CACHE_HINT}",
                parsed.len()
            ),
        );
    }

    acc.finish(format!(
        "Header + 5-way partition valid ({} remote rows) and {compared_local} completed day(s) match local cache",
        parsed.len()
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 7: GET /api/dev-fund
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteDevFund {
    #[serde(default)]
    dates: Vec<String>,
    #[serde(default)]
    cumulative_in: Vec<f64>,
    #[serde(default)]
    cumulative_out: Vec<f64>,
    #[serde(default)]
    balance: Vec<f64>,
    #[serde(default)]
    pct_paid: Vec<f64>,
    #[serde(default)]
    total_in: Option<f64>,
    #[serde(default)]
    total_out: Option<f64>,
    #[serde(default)]
    pct_paid_now: Option<f64>,
}

async fn verify_dev_fund(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/dev-fund";
    let remote: RemoteDevFund = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut acc = EndpointAcc::new(EP, opts);

    let n = remote.dates.len();
    if remote.cumulative_in.len() != n
        || remote.cumulative_out.len() != n
        || remote.balance.len() != n
        || (!remote.pct_paid.is_empty() && remote.pct_paid.len() != n)
    {
        acc.checked_items += 1;
        acc.push_diff(
            "shape",
            "array_lengths",
            format!("all {n}"),
            format!(
                "in={}, out={}, bal={}, pct_paid={}",
                remote.cumulative_in.len(),
                remote.cumulative_out.len(),
                remote.balance.len(),
                remote.pct_paid.len()
            ),
            None,
        );
        return acc.finish(String::new());
    }

    // Structural conservation & pct_paid checks on every day
    for i in 0..n {
        let d = remote.dates[i].as_str();
        let expected_bal = remote.cumulative_in[i] - remote.cumulative_out[i];
        if (remote.balance[i] - expected_bal).abs() > ZEC_EPS_RELAXED {
            acc.checked_items += 1;
            acc.check_abs_f64(
                d,
                "cumulative_in - cumulative_out == balance",
                expected_bal,
                remote.balance[i],
                ZEC_EPS_RELAXED,
            );
        }
        if let Some(&rp) = remote.pct_paid.get(i) {
            let expected_pct = if remote.cumulative_in[i] > 0.0 {
                remote.cumulative_out[i] / remote.cumulative_in[i] * 100.0
            } else {
                0.0
            };
            if (rp - expected_pct).abs() > 1e-4 {
                acc.checked_items += 1;
                acc.check_abs_f64(d, "pct_paid", expected_pct, rp, 1e-4);
            }
        }
        if i > 0 {
            if remote.cumulative_in[i] + ZEC_EPS_STRICT < remote.cumulative_in[i - 1] {
                acc.checked_items += 1;
                acc.push_diff(
                    d,
                    "cumulative_in_monotone",
                    format!(">= {:.8}", remote.cumulative_in[i - 1]),
                    format!("{:.8}", remote.cumulative_in[i]),
                    None,
                );
            }
            if remote.cumulative_out[i] + ZEC_EPS_STRICT < remote.cumulative_out[i - 1] {
                acc.checked_items += 1;
                acc.push_diff(
                    d,
                    "cumulative_out_monotone",
                    format!(">= {:.8}", remote.cumulative_out[i - 1]),
                    format!("{:.8}", remote.cumulative_out[i]),
                    None,
                );
            }
        }
    }

    // Headline scalar self-consistency
    if n > 0 {
        let last_in = remote.cumulative_in[n - 1];
        let last_out = remote.cumulative_out[n - 1];
        let last_pct = if last_in > 0.0 {
            last_out / last_in * 100.0
        } else {
            0.0
        };
        if let Some(ti) = remote.total_in
            && (ti - last_in).abs() > ZEC_EPS_RELAXED
        {
            acc.checked_items += 1;
            acc.check_abs_f64("totals", "total_in", last_in, ti, ZEC_EPS_RELAXED);
        }
        if let Some(to) = remote.total_out
            && (to - last_out).abs() > ZEC_EPS_RELAXED
        {
            acc.checked_items += 1;
            acc.check_abs_f64("totals", "total_out", last_out, to, ZEC_EPS_RELAXED);
        }
        if let Some(pn) = remote.pct_paid_now
            && (pn - last_pct).abs() > 1e-4
        {
            acc.checked_items += 1;
            acc.check_abs_f64("totals", "pct_paid_now", last_pct, pn, 1e-4);
        }
    }

    let local_all = db(store, |s| s.get_daily_stats(None, None))
        .await
        .unwrap_or_default();
    let covers_nu6 = local_all.first().is_some_and(|d| d.block_start <= NU6_HEIGHT);
    let local_dev_report = if covers_nu6 {
        Some(build_dev_fund_report(&local_all))
    } else {
        None
    };
    let local_dev_by_date: HashMap<&str, &crate::metrics::DevFundDay> = local_dev_report
        .as_ref()
        .map(|r| r.days.iter().map(|d| (d.date.as_str(), d)).collect())
        .unwrap_or_default();

    let remote_max = remote.dates.last().map(String::as_str);
    let local_max = local_all.last().map(|d| d.date.as_str());
    let local_map: HashMap<&str, &DailyStats> =
        local_all.iter().map(|d| (d.date.as_str(), d)).collect();

    let mut compared = 0usize;
    for i in 0..n {
        let date = remote.dates[i].as_str();
        if !is_completed_overlap_date(date, remote_max, local_max, block_incomplete_min, opts) {
            continue;
        }
        let Some(ld) = local_map.get(date) else {
            continue;
        };
        if ld.end_pools.lockbox_zat <= 0 {
            continue;
        }
        acc.checked_items += 1;
        compared += 1;
        let mut ok = true;
        ok &= acc.check_abs_f64(
            date,
            "balance",
            zat_to_zec(ld.end_pools.lockbox_zat),
            remote.balance[i],
            ZEC_EPS_RELAXED,
        );
        if let Some(l_dev) = local_dev_by_date.get(date) {
            ok &= acc.check_abs_f64(
                date,
                "cumulative_in",
                l_dev.cumulative_in_zec,
                remote.cumulative_in[i],
                ZEC_EPS_RELAXED,
            );
            ok &= acc.check_abs_f64(
                date,
                "cumulative_out",
                l_dev.cumulative_out_zec,
                remote.cumulative_out[i],
                ZEC_EPS_RELAXED,
            );
        }
        if ok {
            acc.matched_items += 1;
        }
    }

    if compared == 0 && acc.total_mismatches == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!(
                "Remote dev-fund conservation & monotonicity valid ({n} days), but no overlapping local lockbox days; {NO_CACHE_HINT}"
            ),
        );
    }

    acc.finish(format!(
        "Conserved & monotone cumulative_in/out and {compared} overlapping completed lockbox day(s) match"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 8: GET /api/ironwood-sources
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteIronwoodSources {
    #[serde(default)]
    scanned_height: i64,
    #[serde(default)]
    total_zat: i64,
    #[serde(default)]
    sources: BTreeMap<String, i64>,
    #[serde(default)]
    orchard_base_zat: Option<i64>,
    #[serde(default)]
    orchard_migration_pct: Option<f64>,
}

async fn verify_ironwood_sources(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    opts: &VerifyOptions,
) -> (EndpointVerification, Option<i64>) {
    const EP: &str = "/api/ironwood-sources";
    let remote: RemoteIronwoodSources = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return (EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")), None),
    };

    let scanned_opt = if remote.scanned_height > 0 {
        Some(remote.scanned_height)
    } else {
        None
    };

    let mut acc = EndpointAcc::new(EP, opts);

    // Structural check: SUM(sources) == total_zat
    let remote_sum: i64 = remote.sources.values().copied().sum();
    if remote_sum != remote.total_zat {
        acc.checked_items += 1;
        acc.push_diff(
            "totals",
            "sum(sources) == total_zat",
            remote.total_zat.to_string(),
            remote_sum.to_string(),
            Some(format!("{:+}", remote_sum - remote.total_zat)),
        );
    }

    let scanned_h = remote.scanned_height;
    let (local_min_h, local_max_h, local_sources_map, local_orchard_base) = match db(store, move |s| {
        let (min_h, max_h) = s.min_max_block_height()?.unwrap_or((0, 0));
        let sources = if scanned_h > 0 && min_h > 0 && min_h <= IRONWOOD_HEIGHT && max_h >= scanned_h {
            s.get_ironwood_source_totals_up_to(scanned_h)?
        } else {
            BTreeMap::new()
        };
        let base_zat = match s.get_block_stats(IRONWOOD_HEIGHT)?.and_then(|b| b.end_pools) {
            Some(p) if p.orchard_zat > 0 => Some(p.orchard_zat),
            _ => s
                .get_block_stats(IRONWOOD_HEIGHT - 1)?
                .and_then(|b| b.end_pools)
                .map(|p| p.orchard_zat)
                .filter(|&v| v > 0),
        };
        Ok((min_h, max_h, sources, base_zat))
    })
    .await
    {
        Ok(v) => v,
        Err(e) => {
            return (
                EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
                scanned_opt,
            );
        }
    };

    if scanned_h <= 0 || local_max_h < scanned_h {
        if acc.total_mismatches > 0 {
            return (acc.finish(String::new()), scanned_opt);
        }
        return (
            EndpointAcc::finish_skip(
                EP,
                format!(
                    "Local block cache max height ({local_max_h}) has not reached remote scanned_height ({scanned_h}); {NO_CACHE_HINT}"
                ),
            ),
            scanned_opt,
        );
    }

    if local_min_h == 0 || local_min_h > IRONWOOD_HEIGHT {
        if acc.total_mismatches > 0 {
            return (acc.finish(String::new()), scanned_opt);
        }
        return (
            EndpointAcc::finish_skip(
                EP,
                format!(
                    "Local block cache starts at {local_min_h} (after Ironwood activation {IRONWOOD_HEIGHT}); sync from {IRONWOOD_HEIGHT} to verify cumulative source totals"
                ),
            ),
            scanned_opt,
        );
    }

    let local_sources: BTreeMap<String, i64> = local_sources_map
        .into_iter()
        .filter(|&(_, v)| v > 0)
        .map(|(p, v)| (p.as_str().to_string(), v))
        .collect();

    if local_sources.is_empty() && remote.total_zat == 0 {
        return (
            EndpointAcc::finish_skip(EP, "No Ironwood source flows on local or remote".into()),
            scanned_opt,
        );
    }

    let local_total: i64 = local_sources.values().copied().sum();
    let all_pools: BTreeSet<&str> = local_sources
        .keys()
        .chain(remote.sources.keys())
        .map(String::as_str)
        .collect();

    acc.checked_items += 1;
    let mut ok = true;
    ok &= acc.check_eq_i64("totals", "total_zat", local_total, remote.total_zat);
    for pool in all_pools {
        let lv = local_sources.get(pool).copied().unwrap_or(0);
        let rv = remote.sources.get(pool).copied().unwrap_or(0);
        ok &= acc.check_eq_i64("sources", pool, lv, rv);
    }
    if let (Some(l_base), Some(r_base)) = (local_orchard_base, remote.orchard_base_zat) {
        ok &= acc.check_eq_i64("headline", "orchard_base_zat", l_base, r_base);
    }
    if let Some(r_pct) = remote.orchard_migration_pct {
        let local_orchard_migrated = local_sources.get("orchard").copied().unwrap_or(0);
        let denom = local_orchard_base.or(remote.orchard_base_zat);
        if let Some(l_pct) = orchard_migration_pct(local_orchard_migrated, denom) {
            ok &= acc.check_abs_f64("headline", "orchard_migration_pct", l_pct, r_pct, 1e-4);
        }
    }
    if ok {
        acc.matched_items += 1;
    }

    (
        acc.finish(format!(
            "Exact Ironwood source totals match through height {scanned_h}"
        )),
        scanned_opt,
    )
}

// ---------------------------------------------------------------------------
// Endpoint 9: GET /api/ironwood-daily
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteIronwoodDailyRow {
    date: String,
    #[serde(default)]
    orchard_zat: i64,
    #[serde(default)]
    total_zat: i64,
    #[serde(default)]
    complete: bool,
}

#[derive(Debug, Deserialize)]
struct RemoteIronwoodDaily {
    #[serde(default)]
    days: Vec<RemoteIronwoodDailyRow>,
}

async fn verify_ironwood_daily(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/ironwood-daily";
    let remote: RemoteIronwoodDaily = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let (local_rows, local_daily_max) = match db(store, |s| {
        let iw = s.get_ironwood_daily()?;
        let max_d = s
            .get_daily_stats(None, None)?
            .last()
            .map(|d| d.date.clone());
        Ok((iw, max_d))
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local_rows.is_empty() || remote.days.is_empty() {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping Ironwood daily flows in local cache; {NO_CACHE_HINT}"),
        );
    }

    let local_map: HashMap<&str, (i64, i64)> = local_rows
        .iter()
        .map(|r| (r.date.as_str(), (r.orchard_zat, r.total_zat)))
        .collect();

    let mut acc = EndpointAcc::new(EP, opts);

    for r in &remote.days {
        if !r.complete || !date_in_filter(&r.date, opts) {
            continue;
        }
        if let Some(inc_min) = block_incomplete_min
            && r.date.as_str() == inc_min
        {
            continue;
        }
        if !opts.include_edge_day
            && let Some(lm) = local_daily_max.as_deref()
            && r.date.as_str() >= lm
        {
            continue;
        }
        let Some(&(l_orchard, l_total)) = local_map.get(r.date.as_str()) else {
            continue;
        };
        acc.checked_items += 1;
        let mut ok = true;
        ok &= acc.check_eq_i64(&r.date, "orchard_zat", l_orchard, r.orchard_zat);
        ok &= acc.check_eq_i64(&r.date, "total_zat", l_total, r.total_zat);
        if ok {
            acc.matched_items += 1;
        }
    }

    if acc.checked_items == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping completed Ironwood daily rows; {NO_CACHE_HINT}"),
        );
    }

    let checked = acc.checked_items;
    acc.finish(format!(
        "Exact match across {checked} completed Ironwood migration day(s)"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 10: GET /api/ironwood-tx-sizes
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteCdfPoint {
    zat: i64,
    cum: f64,
}

#[derive(Debug, Deserialize)]
struct RemoteIronwoodTxSizes {
    #[serde(default)]
    count: usize,
    #[serde(default)]
    total_zat: i64,
    #[serde(default)]
    min_zat: i64,
    #[serde(default)]
    p10_zat: i64,
    #[serde(default)]
    p25_zat: i64,
    #[serde(default)]
    median_zat: i64,
    #[serde(default)]
    p75_zat: i64,
    #[serde(default)]
    p90_zat: i64,
    #[serde(default)]
    p99_zat: i64,
    #[serde(default)]
    max_zat: i64,
    #[serde(default)]
    points: Vec<RemoteCdfPoint>,
}

async fn verify_ironwood_tx_sizes(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    remote_scanned_height: Option<i64>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/ironwood-tx-sizes";
    let remote: RemoteIronwoodTxSizes = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut acc = EndpointAcc::new(EP, opts);

    // Structural check on remote percentiles & CDF
    if remote.count > 0 {
        let monotone = 0 <= remote.min_zat
            && remote.min_zat <= remote.p10_zat
            && remote.p10_zat <= remote.p25_zat
            && remote.p25_zat <= remote.median_zat
            && remote.median_zat <= remote.p75_zat
            && remote.p75_zat <= remote.p90_zat
            && remote.p90_zat <= remote.p99_zat
            && remote.p99_zat <= remote.max_zat;
        if !monotone {
            acc.checked_items += 1;
            acc.push_diff(
                "percentiles",
                "monotonicity",
                "min<=p10<=p25<=median<=p75<=p90<=p99<=max",
                format!(
                    "{},{},{},{},{},{},{},{}",
                    remote.min_zat,
                    remote.p10_zat,
                    remote.p25_zat,
                    remote.median_zat,
                    remote.p75_zat,
                    remote.p90_zat,
                    remote.p99_zat,
                    remote.max_zat
                ),
                None,
            );
        }
        for w in remote.points.windows(2) {
            if w[1].zat < w[0].zat || w[1].cum + 1e-12 < w[0].cum {
                acc.checked_items += 1;
                acc.push_diff(
                    "cdf",
                    "monotone",
                    format!("({}, {:.4})", w[0].zat, w[0].cum),
                    format!("({}, {:.4})", w[1].zat, w[1].cum),
                    None,
                );
                break;
            }
        }
    }

    let Some(scanned_h) = remote_scanned_height else {
        if acc.total_mismatches > 0 {
            return acc.finish(String::new());
        }
        return EndpointAcc::finish_skip(
            EP,
            format!("Remote Ironwood scanned_height unavailable; {NO_CACHE_HINT}"),
        );
    };

    let (local_min_h, local_max_h, local_amounts) = match db(store, move |s| {
        let (min_h, max_h) = s.min_max_block_height()?.unwrap_or((0, 0));
        let amounts = if min_h > 0 && min_h <= IRONWOOD_HEIGHT && max_h >= scanned_h {
            s.get_ironwood_tx_amounts_up_to(scanned_h)?
        } else {
            Vec::new()
        };
        Ok((min_h, max_h, amounts))
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local_max_h < scanned_h {
        if acc.total_mismatches > 0 {
            return acc.finish(String::new());
        }
        return EndpointAcc::finish_skip(
            EP,
            format!(
                "Local block cache ({local_max_h}) behind remote Ironwood scanned_height ({scanned_h}); {NO_CACHE_HINT}"
            ),
        );
    }

    if local_min_h == 0 || local_min_h > IRONWOOD_HEIGHT {
        if acc.total_mismatches > 0 {
            return acc.finish(String::new());
        }
        return EndpointAcc::finish_skip(
            EP,
            format!(
                "Local block cache starts at {local_min_h} (after Ironwood activation {IRONWOOD_HEIGHT}); sync from {IRONWOOD_HEIGHT} to verify cumulative tx-size distribution"
            ),
        );
    }

    let local_amounts: Vec<i64> = local_amounts.into_iter().filter(|&v| v > 0).collect();

    if local_amounts.is_empty() && remote.count == 0 {
        return EndpointAcc::finish_skip(EP, "No Ironwood migration txs locally or remotely".into());
    }

    let local = build_ironwood_tx_sizes(&local_amounts);
    acc.checked_items += 1;
    let mut ok = true;
    ok &= acc.check_eq_i64("summary", "count", local.count as i64, remote.count as i64);
    ok &= acc.check_eq_i64("summary", "total_zat", local.total_zat, remote.total_zat);
    ok &= acc.check_eq_i64("summary", "min_zat", local.min_zat, remote.min_zat);
    ok &= acc.check_eq_i64("summary", "p10_zat", local.p10_zat, remote.p10_zat);
    ok &= acc.check_eq_i64("summary", "p25_zat", local.p25_zat, remote.p25_zat);
    ok &= acc.check_eq_i64("summary", "median_zat", local.median_zat, remote.median_zat);
    ok &= acc.check_eq_i64("summary", "p75_zat", local.p75_zat, remote.p75_zat);
    ok &= acc.check_eq_i64("summary", "p90_zat", local.p90_zat, remote.p90_zat);
    ok &= acc.check_eq_i64("summary", "p99_zat", local.p99_zat, remote.p99_zat);
    ok &= acc.check_eq_i64("summary", "max_zat", local.max_zat, remote.max_zat);

    // Compare empirical CDF points when present on remote
    ok &= acc.check_eq_i64(
        "cdf",
        "points.len",
        local.points.len() as i64,
        remote.points.len() as i64,
    );
    for (idx, (lp, rp)) in local.points.iter().zip(remote.points.iter()).enumerate() {
        let scope = format!("cdf[{idx}]");
        ok &= acc.check_eq_i64(&scope, "zat", lp.zat, rp.zat);
        ok &= acc.check_abs_f64(&scope, "cum", lp.cum, rp.cum, 1e-9);
    }

    if ok {
        acc.matched_items += 1;
    }

    acc.finish(format!(
        "Exact match on Ironwood tx size distribution + CDF (n={}) through height {scanned_h}",
        local.count
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 11: GET /api/pool-transfers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemotePoolTransferFlow {
    date: String,
    from: String,
    to: String,
    zec: f64,
}

#[derive(Debug, Deserialize)]
struct RemotePoolTransfers {
    #[serde(default)]
    scanned_height: Option<i64>,
    #[serde(default)]
    complete: Option<bool>,
    #[serde(default)]
    flows: Vec<RemotePoolTransferFlow>,
}

async fn verify_pool_transfers(
    client: &reqwest::Client,
    base: &str,
    rpc: &dyn ZcashRpc,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/pool-transfers";
    let path = match opts.mode {
        VerifyMode::Full => "/api/pool-transfers?days=4000",
        VerifyMode::Quick => EP,
    };
    let remote: RemotePoolTransfers = match fetch_json(client, base, path).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = match db(store, move |s| {
        s.get_daily_pool_transfers(from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local.is_empty() || remote.flows.is_empty() {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping pool_transfers in local cache; {NO_CACHE_HINT}"),
        );
    }

    // If remote reports incomplete backfill (`complete == Some(false)`), resolve
    // its `scanned_height` UTC date so any partially backfilled dates at or
    // after `scanned_height` are excluded cleanly.
    let remote_incomplete_cutoff: Option<String> =
        if remote.complete == Some(false)
            && let Some(sh) = remote.scanned_height
            && sh > 0
        {
            block_time_at_height(rpc, store, sh)
                .await
                .map(utc_date_from_ts)
                .filter(|d| !d.is_empty())
        } else {
            None
        };

    let remote_dates: BTreeSet<&str> = remote.flows.iter().map(|f| f.date.as_str()).collect();
    let local_dates: BTreeSet<&str> = local.iter().map(|f| f.date.as_str()).collect();
    let remote_max = remote_dates.iter().next_back().copied();
    let remote_min = remote_dates.iter().next().copied();
    let local_max = local_dates.iter().next_back().copied();
    // Unconditionally drop `remote_min` whenever `remote_min > GENESIS_DATE`
    // because `/api/pool-transfers` slices by height, leaving its oldest day
    // potentially partial.
    let drop_remote_min = remote_min.is_some_and(|d| d > GENESIS_DATE);

    let mut remote_map: BTreeMap<(&str, &str, &str), f64> = BTreeMap::new();
    for f in &remote.flows {
        *remote_map
            .entry((f.date.as_str(), f.from.as_str(), f.to.as_str()))
            .or_insert(0.0) += f.zec;
    }

    let mut local_map: BTreeMap<(&str, &str, &str), i64> = BTreeMap::new();
    for f in &local {
        *local_map
            .entry((f.date.as_str(), f.from_pool.as_str(), f.to_pool.as_str()))
            .or_insert(0) += f.amount_zat;
    }

    let overlap_dates: Vec<&str> = remote_dates
        .intersection(&local_dates)
        .copied()
        .filter(|&d| {
            is_completed_overlap_date(d, remote_max, local_max, block_incomplete_min, opts)
                && !(drop_remote_min && Some(d) == remote_min)
                && remote_incomplete_cutoff
                    .as_deref()
                    .is_none_or(|cut| d < cut)
        })
        .collect();

    if overlap_dates.is_empty() {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping completed pool_transfers days; {NO_CACHE_HINT}"),
        );
    }

    let overlap_set: BTreeSet<&str> = overlap_dates.iter().copied().collect();
    let mut keys: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    for &k in remote_map.keys() {
        if overlap_set.contains(k.0) {
            keys.insert(k);
        }
    }
    for &k in local_map.keys() {
        if overlap_set.contains(k.0) {
            keys.insert(k);
        }
    }

    let mut acc = EndpointAcc::new(EP, opts);
    for (date, from, to) in keys {
        let local_zec = zat_to_zec(local_map.get(&(date, from, to)).copied().unwrap_or(0));
        let remote_zec = remote_map.get(&(date, from, to)).copied().unwrap_or(0.0);
        acc.checked_items += 1;
        let field = format!("{from}->{to}");
        if acc.check_abs_f64(date, &field, local_zec, remote_zec, ZEC_EPS_RELAXED) {
            acc.matched_items += 1;
        }
    }

    let checked = acc.checked_items;
    acc.finish(format!(
        "Matched {checked} directed (date, from, to) transfer edge(s) across {} completed day(s)",
        overlap_dates.len()
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 12: GET /api/fee-stats
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteFeeDay {
    date: String,
    tx_count: i64,
    mean_fee_zat: f64,
    min_fee_zat: i64,
    p10_fee_zat: i64,
    p25_fee_zat: i64,
    median_fee_zat: i64,
    p75_fee_zat: i64,
    p90_fee_zat: i64,
    p99_fee_zat: i64,
    max_fee_zat: i64,
    #[serde(default)]
    complete: bool,
}

#[derive(Debug, Deserialize)]
struct RemoteFeeStats {
    #[serde(default)]
    days: Vec<RemoteFeeDay>,
}

async fn verify_fee_stats(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    fee_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/fee-stats";
    let remote: RemoteFeeStats = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut acc = EndpointAcc::new(EP, opts);

    // Structural check on remote fee percentile monotonicity
    for r in &remote.days {
        let monotone = 0 <= r.min_fee_zat
            && r.min_fee_zat <= r.p10_fee_zat
            && r.p10_fee_zat <= r.p25_fee_zat
            && r.p25_fee_zat <= r.median_fee_zat
            && r.median_fee_zat <= r.p75_fee_zat
            && r.p75_fee_zat <= r.p90_fee_zat
            && r.p90_fee_zat <= r.p99_fee_zat
            && r.p99_fee_zat <= r.max_fee_zat;
        if !monotone {
            acc.checked_items += 1;
            acc.push_diff(
                &r.date,
                "percentile_monotonicity",
                "monotone",
                format!(
                    "{},{},{},{},{},{},{},{}",
                    r.min_fee_zat,
                    r.p10_fee_zat,
                    r.p25_fee_zat,
                    r.median_fee_zat,
                    r.p75_fee_zat,
                    r.p90_fee_zat,
                    r.p99_fee_zat,
                    r.max_fee_zat
                ),
                None,
            );
        }
    }

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = match db(store, move |s| {
        s.get_daily_fee_stats(from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local.is_empty() || remote.days.is_empty() {
        if acc.total_mismatches > 0 {
            return acc.finish(String::new());
        }
        return EndpointAcc::finish_skip(
            EP,
            format!("No local daily_fee_stats cached; {NO_CACHE_HINT}"),
        );
    }

    let local_scanned_time = local_cursor_scanned_time(store, CURSOR_FEES).await;
    let local_map: HashMap<&str, &DailyFeeStats> =
        local.iter().map(|d| (d.date.as_str(), d)).collect();

    let mut compared = 0usize;
    for r in &remote.days {
        if !r.complete || !date_in_filter(&r.date, opts) {
            continue;
        }
        if let Some(inc_min) = fee_incomplete_min
            && r.date.as_str() == inc_min
        {
            continue;
        }
        if let Some(st) = local_scanned_time
            && day_end_ts(&r.date).is_none_or(|end| end > st)
        {
            continue;
        }
        let Some(l) = local_map.get(r.date.as_str()) else {
            continue;
        };

        acc.checked_items += 1;
        compared += 1;
        let d = r.date.as_str();
        let mut ok = true;
        ok &= acc.check_eq_i64(d, "tx_count", l.tx_count, r.tx_count);
        ok &= acc.check_eq_i64(d, "min_fee_zat", l.min_fee_zat, r.min_fee_zat);
        ok &= acc.check_eq_i64(d, "p10_fee_zat", l.p10_fee_zat, r.p10_fee_zat);
        ok &= acc.check_eq_i64(d, "p25_fee_zat", l.p25_fee_zat, r.p25_fee_zat);
        ok &= acc.check_eq_i64(d, "median_fee_zat", l.median_fee_zat, r.median_fee_zat);
        ok &= acc.check_eq_i64(d, "p75_fee_zat", l.p75_fee_zat, r.p75_fee_zat);
        ok &= acc.check_eq_i64(d, "p90_fee_zat", l.p90_fee_zat, r.p90_fee_zat);
        ok &= acc.check_eq_i64(d, "p99_fee_zat", l.p99_fee_zat, r.p99_fee_zat);
        ok &= acc.check_eq_i64(d, "max_fee_zat", l.max_fee_zat, r.max_fee_zat);
        ok &= acc.check_eq_i64(
            d,
            "mean_fee_zat",
            l.mean_fee_zat.round() as i64,
            r.mean_fee_zat.round() as i64,
        );
        if ok {
            acc.matched_items += 1;
        }
    }

    if compared == 0 && acc.total_mismatches == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping completed daily_fee_stats days; {NO_CACHE_HINT}"),
        );
    }

    acc.finish(format!(
        "Exact fee distribution match across {compared} completed day(s)"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 13: GET /api/new-addresses
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteNewAddressesDay {
    date: String,
    new_total: i64,
    new_p2pkh: i64,
    new_p2sh: i64,
    new_coinbase: i64,
    #[serde(default)]
    complete: bool,
}

#[derive(Debug, Deserialize)]
struct RemoteNewAddresses {
    #[serde(default)]
    days: Vec<RemoteNewAddressesDay>,
}

async fn verify_new_addresses(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    block_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/new-addresses";
    let remote: RemoteNewAddresses = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let mut acc = EndpointAcc::new(EP, opts);

    // Structural bounds check on remote rows
    for r in &remote.days {
        if r.new_coinbase > r.new_total || r.new_p2pkh + r.new_p2sh > r.new_total {
            acc.checked_items += 1;
            acc.push_diff(
                &r.date,
                "bounds",
                "coinbase<=total && p2pkh+p2sh<=total",
                format!(
                    "total={}, p2pkh={}, p2sh={}, coinbase={}",
                    r.new_total, r.new_p2pkh, r.new_p2sh, r.new_coinbase
                ),
                None,
            );
        }
    }

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = match db(store, move |s| {
        s.get_daily_new_addresses(from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local.is_empty() || remote.days.is_empty() {
        if acc.total_mismatches > 0 {
            return acc.finish(String::new());
        }
        return EndpointAcc::finish_skip(
            EP,
            format!("No local t_addr_daily rows cached; {NO_CACHE_HINT}"),
        );
    }

    let local_scanned_time = local_cursor_scanned_time(store, CURSOR_ADDRESSES).await;
    let local_map: HashMap<&str, &crate::model::DailyNewAddresses> =
        local.iter().map(|d| (d.date.as_str(), d)).collect();

    let mut compared = 0usize;
    for r in &remote.days {
        if !r.complete || !date_in_filter(&r.date, opts) {
            continue;
        }
        if let Some(inc_min) = block_incomplete_min
            && r.date.as_str() == inc_min
        {
            continue;
        }
        if let Some(st) = local_scanned_time
            && day_end_ts(&r.date).is_none_or(|end| end > st)
        {
            continue;
        }
        let Some(l) = local_map.get(r.date.as_str()) else {
            continue;
        };

        acc.checked_items += 1;
        compared += 1;
        let d = r.date.as_str();
        let mut ok = true;
        ok &= acc.check_eq_i64(d, "new_total", l.new_total, r.new_total);
        ok &= acc.check_eq_i64(d, "new_p2pkh", l.new_p2pkh, r.new_p2pkh);
        ok &= acc.check_eq_i64(d, "new_p2sh", l.new_p2sh, r.new_p2sh);
        ok &= acc.check_eq_i64(d, "new_coinbase", l.new_coinbase, r.new_coinbase);
        if ok {
            acc.matched_items += 1;
        }
    }

    if compared == 0 && acc.total_mismatches == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping completed t_addr_daily days; {NO_CACHE_HINT}"),
        );
    }

    acc.finish(format!(
        "Exact match across {compared} completed new-address day(s)"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 14: GET /api/shield-hops
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteShieldHopRow {
    date: String,
    class: String,
    count: i64,
    total_zat: i64,
    #[serde(default)]
    min_zat: i64,
    #[serde(default)]
    p10_zat: i64,
    #[serde(default)]
    p25_zat: i64,
    p50_zat: i64,
    #[serde(default)]
    p75_zat: i64,
    p90_zat: i64,
    #[serde(default)]
    p99_zat: i64,
    #[serde(default)]
    max_zat: i64,
    #[serde(default)]
    top_value_zat: Option<i64>,
    #[serde(default)]
    top_value_count: Option<i64>,
    #[serde(default)]
    dwell_p50_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RemoteShieldHops {
    #[serde(default)]
    scanned_height: Option<i64>,
    #[serde(default)]
    days: Vec<RemoteShieldHopRow>,
}

async fn verify_shield_hops(
    client: &reqwest::Client,
    base: &str,
    rpc: &dyn ZcashRpc,
    store: &Store,
    activity_incomplete_min: Option<&str>,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/shield-hops";
    let cuts: &[(&str, &str, String)] = match opts.mode {
        VerifyMode::Quick => &[("single", "keep", EP.to_string())],
        VerifyMode::Full => &[
            ("all", "keep", format!("{EP}?class=all&repeat=keep&days=4000")),
            (
                "single",
                "keep",
                format!("{EP}?class=single&repeat=keep&days=4000"),
            ),
            (
                "sweep",
                "keep",
                format!("{EP}?class=sweep&repeat=keep&days=4000"),
            ),
            ("all", "drop", format!("{EP}?class=all&repeat=drop&days=4000")),
            (
                "single",
                "drop",
                format!("{EP}?class=single&repeat=drop&days=4000"),
            ),
            (
                "sweep",
                "drop",
                format!("{EP}?class=sweep&repeat=drop&days=4000"),
            ),
        ],
    };

    let mut fetched_cuts: Vec<(&str, &str, RemoteShieldHops)> = Vec::with_capacity(cuts.len());
    for (class, repeat, path) in cuts {
        let remote: RemoteShieldHops = match fetch_json(client, base, path).await {
            Ok(v) => v,
            Err(e) => {
                return EndpointAcc::finish_fail(
                    EP,
                    format!("fetch failed for {path}: {e}"),
                );
            }
        };
        fetched_cuts.push((class, repeat, remote));
    }

    let mut acc = EndpointAcc::new(EP, opts);

    // Structural percentile monotonicity check across all fetched cuts
    for (_, repeat, remote) in &fetched_cuts {
        for r in &remote.days {
            if r.count > 0 && r.max_zat > 0 {
                let monotone = 0 <= r.min_zat
                    && r.min_zat <= r.p10_zat
                    && r.p10_zat <= r.p25_zat
                    && r.p25_zat <= r.p50_zat
                    && r.p50_zat <= r.p75_zat
                    && r.p75_zat <= r.p90_zat
                    && r.p90_zat <= r.p99_zat
                    && r.p99_zat <= r.max_zat;
                if !monotone {
                    acc.checked_items += 1;
                    acc.push_diff(
                        format!("{}[{}:{repeat}]", r.date, r.class),
                        "percentile_monotonicity",
                        "monotone",
                        format!(
                            "{},{},{},{},{},{},{},{}",
                            r.min_zat,
                            r.p10_zat,
                            r.p25_zat,
                            r.p50_zat,
                            r.p75_zat,
                            r.p90_zat,
                            r.p99_zat,
                            r.max_zat
                        ),
                        None,
                    );
                }
            }
        }
    }

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = match db(store, move |s| {
        s.get_shield_hop_daily(None, from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    let any_remote_rows = fetched_cuts.iter().any(|(_, _, r)| !r.days.is_empty());
    if local.is_empty() || !any_remote_rows {
        if acc.total_mismatches > 0 {
            return acc.finish(String::new());
        }
        return EndpointAcc::finish_skip(
            EP,
            format!("No local shield_hop_daily rows cached; {NO_CACHE_HINT}"),
        );
    }

    let local_scanned_time = local_cursor_scanned_time(store, CURSOR_ACTIVITY).await;
    let local_max = local.iter().map(|r| r.date.as_str()).max();
    let local_map: HashMap<(&str, &str), &crate::model::DailyShieldHopStats> = local
        .iter()
        .map(|r| ((r.date.as_str(), r.class.as_str()), r))
        .collect();

    let mut compared = 0usize;
    let mut seen_keys: BTreeSet<(String, String)> = BTreeSet::new();

    for (_, repeat, remote) in &fetched_cuts {
        let remote_max = remote.days.iter().map(|r| r.date.as_str()).max();
        let remote_scanned_time = match remote.scanned_height {
            Some(sh) if sh > 0 => block_time_at_height(rpc, store, sh).await,
            _ => None,
        };

        for r in &remote.days {
            if !is_completed_overlap_date(
                &r.date,
                remote_max,
                local_max,
                activity_incomplete_min,
                opts,
            ) {
                continue;
            }
            if let Some(st) = local_scanned_time
                && day_end_ts(&r.date).is_none_or(|end| end > st)
            {
                continue;
            }
            if let Some(rst) = remote_scanned_time
                && day_end_ts(&r.date).is_none_or(|end| end > rst)
            {
                continue;
            }

            let local_class = if *repeat == "drop" && !r.class.ends_with("_norepeat") {
                format!("{}_norepeat", r.class)
            } else {
                r.class.clone()
            };
            if !seen_keys.insert((r.date.clone(), local_class.clone())) {
                continue;
            }
            let Some(l) = local_map.get(&(r.date.as_str(), local_class.as_str())) else {
                continue;
            };

            acc.checked_items += 1;
            compared += 1;
            let scope = format!("{}[{local_class}]", r.date);
            let mut ok = true;
            ok &= acc.check_eq_i64(&scope, "count", l.hop_count, r.count);
            ok &= acc.check_eq_i64(&scope, "total_zat", l.total_zat, r.total_zat);
            ok &= acc.check_eq_i64(&scope, "min_zat", l.min_zat, r.min_zat);
            ok &= acc.check_eq_i64(&scope, "p10_zat", l.p10_zat, r.p10_zat);
            ok &= acc.check_eq_i64(&scope, "p25_zat", l.p25_zat, r.p25_zat);
            ok &= acc.check_eq_i64(&scope, "p50_zat", l.p50_zat, r.p50_zat);
            ok &= acc.check_eq_i64(&scope, "p75_zat", l.p75_zat, r.p75_zat);
            ok &= acc.check_eq_i64(&scope, "p90_zat", l.p90_zat, r.p90_zat);
            ok &= acc.check_eq_i64(&scope, "p99_zat", l.p99_zat, r.p99_zat);
            ok &= acc.check_eq_i64(&scope, "max_zat", l.max_zat, r.max_zat);
            if let Some(tv) = r.top_value_zat {
                ok &= acc.check_eq_i64(&scope, "top_value_zat", l.top_value_zat, tv);
            }
            if let Some(tc) = r.top_value_count {
                ok &= acc.check_eq_i64(&scope, "top_value_count", l.top_value_count, tc);
            }
            if let Some(dw) = r.dwell_p50_secs {
                ok &= acc.check_eq_i64(&scope, "dwell_p50_secs", l.dwell_p50_secs, dw);
            }
            if ok {
                acc.matched_items += 1;
            }
        }
    }

    if compared == 0 && acc.total_mismatches == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping completed shield_hop_daily dates; {NO_CACHE_HINT}"),
        );
    }

    acc.finish(format!(
        "Exact 13-column match across {compared} overlapping shield-hop day/class row(s)"
    ))
}

// ---------------------------------------------------------------------------
// Endpoint 15: GET /api/utxo-cohorts
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RemoteUtxoCohort {
    date: String,
    cohort: String,
    total_zat: i64,
    utxo_count: i64,
}

async fn verify_utxo_cohorts(
    client: &reqwest::Client,
    base: &str,
    store: &Store,
    opts: &VerifyOptions,
) -> EndpointVerification {
    const EP: &str = "/api/utxo-cohorts";
    let remote: Vec<RemoteUtxoCohort> = match fetch_json(client, base, EP).await {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("fetch failed: {e}")),
    };

    let from_opt = opts.from_date.clone();
    let to_opt = opts.to_date.clone();
    let local = match db(store, move |s| {
        s.get_utxo_cohorts(from_opt.as_deref(), to_opt.as_deref())
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return EndpointAcc::finish_fail(EP, format!("local query failed: {e}")),
    };

    if local.is_empty() || remote.is_empty() {
        return EndpointAcc::finish_skip(
            EP,
            format!("No local utxo_cohorts rows cached; {NO_CACHE_HINT}"),
        );
    }

    let remote_max = remote.iter().map(|r| r.date.as_str()).max();
    let local_max = local.iter().map(|r| r.date.as_str()).max();
    let local_map: HashMap<(&str, &str), &crate::model::UtxoCohortRow> = local
        .iter()
        .map(|r| ((r.date.as_str(), r.cohort.as_str()), r))
        .collect();

    let mut acc = EndpointAcc::new(EP, opts);

    // 1. Exact 0-zatoshi equality on all completed historical milestones
    //    (excluding the live edge date `remote_max` / `local_max` unless
    //    `opts.include_edge_day` is explicitly requested).
    for r in &remote {
        if !is_completed_overlap_date(&r.date, remote_max, local_max, None, opts) {
            continue;
        }
        let Some(l) = local_map.get(&(r.date.as_str(), r.cohort.as_str())) else {
            continue;
        };

        acc.checked_items += 1;
        let scope = format!("{}[{}]", r.date, r.cohort);
        let mut ok = true;
        ok &= acc.check_eq_i64(&scope, "total_zat", l.total_zat, r.total_zat);
        ok &= acc.check_eq_i64(&scope, "utxo_count", l.utxo_count, r.utxo_count);
        if ok {
            acc.matched_items += 1;
        }
    }

    if acc.checked_items > 0 {
        let checked = acc.checked_items;
        return acc.finish(format!(
            "Exact match across {checked} overlapping historical UTXO cohort milestone row(s)"
        ));
    }

    // 2. No historical milestone overlapped; if the live edge date overlaps,
    //    verify non-negativity + total transparent supply consistency within
    //    `UTXO_DRIFT_TOLERANCE_PCT`.
    let mut remote_edge_totals: BTreeMap<&str, i128> = BTreeMap::new();
    let mut local_edge_totals: BTreeMap<&str, i128> = BTreeMap::new();
    for r in &remote {
        if !date_in_filter(&r.date, opts) {
            continue;
        }
        if r.total_zat < 0 || r.utxo_count < 0 {
            acc.checked_items += 1;
            acc.push_diff(
                format!("{}[{}]", r.date, r.cohort),
                "non_negative",
                ">= 0",
                format!("total_zat={}, utxo_count={}", r.total_zat, r.utxo_count),
                None,
            );
        }
        *remote_edge_totals.entry(r.date.as_str()).or_insert(0) += r.total_zat as i128;
    }
    for l in &local {
        if !date_in_filter(&l.date, opts) {
            continue;
        }
        *local_edge_totals.entry(l.date.as_str()).or_insert(0) += l.total_zat as i128;
    }

    let mut edge_checked = 0usize;
    for (date, r_sum) in remote_edge_totals {
        let Some(&l_sum) = local_edge_totals.get(date) else {
            continue;
        };
        acc.checked_items += 1;
        edge_checked += 1;
        let diff = (r_sum - l_sum).abs();
        let drift_pct = if l_sum > 0 {
            (diff as f64 / l_sum as f64) * 100.0
        } else if diff == 0 {
            0.0
        } else {
            100.0
        };
        if drift_pct <= UTXO_DRIFT_TOLERANCE_PCT {
            acc.matched_items += 1;
        } else {
            acc.push_diff(
                date,
                "edge_total_transparent_zat",
                l_sum.to_string(),
                r_sum.to_string(),
                Some(format!("{:+} ({drift_pct:.4}%)", r_sum - l_sum)),
            );
        }
    }

    if edge_checked == 0 && acc.total_mismatches == 0 {
        return EndpointAcc::finish_skip(
            EP,
            format!("No overlapping utxo_cohorts dates; {NO_CACHE_HINT}"),
        );
    }

    acc.finish(format!(
        "Live edge UTXO cohort snapshot consistent within {UTXO_DRIFT_TOLERANCE_PCT:.2}% tolerance across {edge_checked} date(s) (no historical milestones overlapped)"
    ))
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::extract::{Query, State};
    use axum::http::header::CONTENT_TYPE;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;
    use crate::consensus::{
        Pool, ZATOSHIS_PER_ZEC, block_subsidy_zat, cumulative_scheduled_issuance_zat,
    };
    use crate::metrics::build_tx_by_pool_csv;
    use crate::model::{
        AddressOutput, BlockStats, BlockV2, BlockchainInfo, ChainSupply, FoundersAddressRow,
        IronwoodSourceFlow, IronwoodTxFlow, PoolTransfer, ScriptKind, TransparentActivityRow,
        ValuePoolEntry,
    };
    use crate::rpc::MockRpc;
    use crate::store::{BlockBatchEntry, CURSOR_BLOCKS};

    const ZAT: i64 = ZATOSHIS_PER_ZEC;
    const SUPPLY_AT_NU7_PREV: i64 = 1_702_620_172_804_480;

    fn make_pools(
        transparent: i64,
        sprout: i64,
        sapling: i64,
        orchard: i64,
        ironwood: i64,
        lockbox: i64,
        fdldf: i64,
    ) -> PoolBalances {
        let total = transparent + sprout + sapling + orchard + ironwood + lockbox + fdldf;
        PoolBalances {
            transparent_zat: transparent,
            sprout_zat: sprout,
            sapling_zat: sapling,
            orchard_zat: orchard,
            ironwood_zat: ironwood,
            lockbox_zat: lockbox,
            fdldf_zat: fdldf,
            total_supply_zat: total,
        }
    }

    fn pools_to_rpc(p: &PoolBalances) -> (Vec<ValuePoolEntry>, ChainSupply) {
        let entries = vec![
            ValuePoolEntry {
                id: "transparent".into(),
                chain_value_zat: Some(p.transparent_zat),
                monitored: true,
                ..Default::default()
            },
            ValuePoolEntry {
                id: "sprout".into(),
                chain_value_zat: Some(p.sprout_zat),
                monitored: true,
                ..Default::default()
            },
            ValuePoolEntry {
                id: "sapling".into(),
                chain_value_zat: Some(p.sapling_zat),
                monitored: true,
                ..Default::default()
            },
            ValuePoolEntry {
                id: "orchard".into(),
                chain_value_zat: Some(p.orchard_zat),
                monitored: true,
                ..Default::default()
            },
            ValuePoolEntry {
                id: "ironwood".into(),
                chain_value_zat: Some(p.ironwood_zat),
                monitored: true,
                ..Default::default()
            },
            ValuePoolEntry {
                id: "lockbox".into(),
                chain_value_zat: Some(p.lockbox_zat),
                monitored: true,
                ..Default::default()
            },
            ValuePoolEntry {
                id: "fdldf".into(),
                chain_value_zat: Some(p.fdldf_zat),
                monitored: true,
                ..Default::default()
            },
        ];
        let cs = ChainSupply {
            chain_value_zat: Some(p.total_supply_zat),
            monitored: true,
            ..Default::default()
        };
        (entries, cs)
    }

    /// Build a completely valid, self-consistent local node + SQLite fixture
    /// spanning 3 UTC days post-NU7:
    /// - Day 1: `2026-12-01` (completed)
    /// - Day 2: `2026-12-02` (completed)
    /// - Day 3: `2026-12-03` (in-progress edge day)
    fn build_valid_fixture() -> (MockRpc, Store, Vec<BlockV2>, Vec<DailyStats>) {
        let rpc = MockRpc::new();
        let store = Store::open_in_memory().unwrap();

        let h0 = NU7_HEIGHT + 1_000;
        let h1 = h0 + 1;
        let h2 = h0 + 2;

        // Register `h0 - 1` on the previous UTC day so `incomplete_leading_date`
        // proves Day 1 (`2026-12-01`) starts cleanly at UTC midnight.
        let ts_prev = NaiveDate::from_ymd_opt(2026, 11, 30)
            .unwrap()
            .and_hms_opt(23, 59, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        rpc.insert_block_v2(BlockV2 {
            hash: format!("0000hash_{}", h0 - 1),
            height: h0 - 1,
            time: ts_prev,
            size: 1024,
            difficulty: 1_500_000.0,
            ..Default::default()
        });

        let ts_d1 = NaiveDate::from_ymd_opt(2026, 12, 1)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        let ts_d2 = NaiveDate::from_ymd_opt(2026, 12, 2)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        let ts_d3 = NaiveDate::from_ymd_opt(2026, 12, 3)
            .unwrap()
            .and_hms_opt(6, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();

        let sched_h0 = cumulative_scheduled_issuance_zat(h0);
        let sched_h1 = cumulative_scheduled_issuance_zat(h1);
        let sched_h2 = cumulative_scheduled_issuance_zat(h2);

        // Burn 50_000, 80_000, 100_000 zat into NSM beyond seed
        let s0 = sched_h0 - (INITIAL_NSM_BALANCE_ZAT + 50_000);
        let s1 = sched_h1 - (INITIAL_NSM_BALANCE_ZAT + 80_000);
        let s2 = sched_h2 - (INITIAL_NSM_BALANCE_ZAT + 100_000);

        let p0 = make_pools(
            s0 - 600_000 * ZAT,
            10_000 * ZAT,
            100_000 * ZAT,
            300_000 * ZAT,
            100_000 * ZAT,
            80_000 * ZAT,
            10_000 * ZAT,
        );
        let p1 = make_pools(
            s1 - 610_000 * ZAT,
            10_000 * ZAT,
            100_000 * ZAT,
            305_000 * ZAT,
            104_000 * ZAT,
            81_000 * ZAT,
            10_000 * ZAT,
        );
        let p2 = make_pools(
            s2 - 612_000 * ZAT,
            10_000 * ZAT,
            100_000 * ZAT,
            306_000 * ZAT,
            105_000 * ZAT,
            81_000 * ZAT,
            10_000 * ZAT,
        );

        let day_specs = [
            ("2026-12-01", h0, ts_d1, &p0, 300_000 * ZAT, 0, 10_000 * ZAT, 5_000 * ZAT),
            ("2026-12-02", h1, ts_d2, &p1, 5_000 * ZAT, 0, 4_000 * ZAT, 3_000 * ZAT),
            ("2026-12-03", h2, ts_d3, &p2, 1_000 * ZAT, 0, 1_000 * ZAT, 800 * ZAT),
        ];

        let mut rpc_blocks = Vec::new();
        let mut batch_entries = Vec::new();

        for (date, h, ts, pools, orch_in, orch_out, iw_tot, iw_orch) in day_specs {
            let (vp, cs) = pools_to_rpc(pools);
            let hash = format!("0000hash_{h}");
            let b = BlockV2 {
                hash: hash.clone(),
                height: h,
                time: ts,
                size: 4096,
                difficulty: 1_500_000.0,
                chain_supply: Some(cs),
                value_pools: vp,
                tx: Vec::new(),
            };
            rpc.insert_block_v2(b.clone());
            rpc_blocks.push(b);

            let bs = BlockStats {
                height: h,
                hash,
                time: ts,
                size: 4096,
                difficulty: 1_500_000.0,
                tx_count: 10,
                tx_transparent_only: 4,
                tx_shielding: 2,
                tx_deshielding: 1,
                tx_fully_shielded: 2,
                tx_mixed: 1,
                shielded_tx_count: 6,
                transparent_inputs: 8,
                transparent_outputs: 12,
                transparent_volume_zat: 500 * ZAT,
                coinbase_zat: block_subsidy_zat(h),
                joinsplit_count: 0,
                sapling_spends: 2,
                sapling_outputs: 2,
                orchard_actions: 6,
                orchard_actions_shielded: 4,
                ironwood_actions: 2,
                total_shielded_actions: 12,
                sprout_inflow_zat: 0,
                sprout_outflow_zat: 0,
                sapling_inflow_zat: 100 * ZAT,
                sapling_outflow_zat: 100 * ZAT,
                orchard_inflow_zat: orch_in,
                orchard_outflow_zat: orch_out,
                ironwood_inflow_zat: iw_tot,
                ironwood_outflow_zat: 0,
                round_deshield_count: 1,
                total_deshield_count: 1,
                end_pools: Some(pools.clone()),
                unknown_pools: Vec::new(),
            };

            let pool_transfers = vec![
                PoolTransfer {
                    height: h,
                    from_pool: Pool::Transparent,
                    to_pool: Pool::Orchard,
                    amount_zat: 200 * ZAT,
                },
                PoolTransfer {
                    height: h,
                    from_pool: Pool::Orchard,
                    to_pool: Pool::Ironwood,
                    amount_zat: iw_orch,
                },
            ];

            let ironwood_sources = vec![
                IronwoodSourceFlow {
                    height: h,
                    pool: Pool::Orchard,
                    inflow_zat: iw_orch,
                },
                IronwoodSourceFlow {
                    height: h,
                    pool: Pool::Transparent,
                    inflow_zat: iw_tot - iw_orch,
                },
            ];

            let ironwood_txs = vec![IronwoodTxFlow {
                height: h,
                txid: format!("iw_tx_{h}"),
                inflow_zat: iw_tot,
            }];

            batch_entries.push(BlockBatchEntry {
                stats: bs,
                flows: Vec::new(),
                pool_transfers,
                ironwood_sources,
                ironwood_txs,
                date: date.to_string(),
            });
        }

        // Configure live tip with Zebra 8+ nsmValueBalance
        let (tip_vp, tip_cs) = pools_to_rpc(&p2);
        let tip_nsm = nsm_balance_zat(h2, p2.total_supply_zat).unwrap();
        rpc.set_blockchain_info(BlockchainInfo {
            blocks: h2 as u64,
            chain: Some("main".into()),
            bestblockhash: Some(format!("0000hash_{h2}")),
            estimatedheight: Some(h2 as u64),
            verificationprogress: Some(1.0),
            difficulty: Some(1_500_000.0),
            value_pools: tip_vp,
            chain_supply: Some(tip_cs),
            nsm_value_balance: Some(ValuePoolEntry {
                id: "nsm".into(),
                chain_value_zat: Some(tip_nsm),
                chain_value: Some(zat_to_zec(tip_nsm)),
                monitored: true,
            }),
        });

        store.write_block_batch(&batch_entries, Some(h2)).unwrap();
        store.set_cursor(CURSOR_BLOCKS, h2).unwrap();

        let mut dailies = Vec::new();
        for (date, _, _, _, _, _, iw_tot, iw_orch) in day_specs {
            let blks = store.get_blocks_for_date(date).unwrap();
            let d = aggregate_blocks_into_daily(date, &blks, iw_tot, iw_orch).unwrap();
            store.upsert_daily_stats(&d).unwrap();
            dailies.push(d);
        }

        // Fees for day 1 & day 2 (cursor at h2, clearing day 1 & day 2)
        store
            .write_fee_batch(
                &[
                    (h0, 1, "2026-12-01".into(), 10_000),
                    (h0, 2, "2026-12-01".into(), 20_000),
                    (h0, 3, "2026-12-01".into(), 50_000),
                    (h1, 1, "2026-12-02".into(), 15_000),
                    (h1, 2, "2026-12-02".into(), 25_000),
                ],
                None,
                Some(h2),
            )
            .unwrap();
        store
            .recompute_daily_fee_stats(&["2026-12-01".into(), "2026-12-02".into()])
            .unwrap();

        // New addresses for day 1 & day 2
        store
            .apply_address_batch(
                &[
                    (
                        h0,
                        "2026-12-01".into(),
                        vec![
                            AddressOutput {
                                address: "t1a".into(),
                                addr_hash: 1,
                                script_type: ScriptKind::P2pkh,
                                is_coinbase: true,
                            },
                            AddressOutput {
                                address: "t3b".into(),
                                addr_hash: 2,
                                script_type: ScriptKind::P2sh,
                                is_coinbase: false,
                            },
                        ],
                    ),
                    (
                        h1,
                        "2026-12-02".into(),
                        vec![AddressOutput {
                            address: "t1c".into(),
                            addr_hash: 3,
                            script_type: ScriptKind::P2pkh,
                            is_coinbase: false,
                        }],
                    ),
                ],
                h2,
            )
            .unwrap();

        // UTXO set reconciled EXACTLY at h0
        store
            .apply_utxo_batch(&[], &[("utxo_tx".into(), 0, p0.transparent_zat, h0)], h0)
            .unwrap();
        store.snapshot_utxo_cohorts("2026-12-01", h0).unwrap();

        // Shield hops on day 1 & day 2
        store
            .write_activity_batch(
                &[
                    TransparentActivityRow {
                        height: h0,
                        tx_idx: 1,
                        vin_idx: 0,
                        date: "2026-12-01".into(),
                        value_zat: 100 * ZAT,
                        dwell_secs: 600,
                        is_shield: true,
                        origin_deshielded: false,
                        is_sweep_shaped: false,
                    },
                    TransparentActivityRow {
                        height: h0,
                        tx_idx: 2,
                        vin_idx: 0,
                        date: "2026-12-01".into(),
                        value_zat: 500 * ZAT,
                        dwell_secs: 1200,
                        is_shield: true,
                        origin_deshielded: false,
                        is_sweep_shaped: true,
                    },
                    TransparentActivityRow {
                        height: h1,
                        tx_idx: 1,
                        vin_idx: 0,
                        date: "2026-12-02".into(),
                        value_zat: 250 * ZAT,
                        dwell_secs: 300,
                        is_shield: true,
                        origin_deshielded: false,
                        is_sweep_shaped: false,
                    },
                ],
                None,
                Some(h2),
            )
            .unwrap();
        store.recompute_shield_hops_for_date("2026-12-01").unwrap();
        store.recompute_shield_hops_for_date("2026-12-02").unwrap();

        // All 48 Founders' Reward addresses totaling >= 2,100,000 ZEC
        let per_addr = FOUNDERS_TOTAL_ISSUED_ZAT / 48;
        let rem = FOUNDERS_TOTAL_ISSUED_ZAT - per_addr * 48;
        for (idx, addr) in FOUNDERS_ADDRESSES.iter().enumerate() {
            let received = per_addr + if idx == 0 { rem } else { 0 };
            let balance = if idx == 0 { 10 * ZAT } else { 0 };
            store
                .upsert_founders_address(&FoundersAddressRow {
                    address: (*addr).to_string(),
                    balance_zat: balance,
                    received_zat: received,
                    updated_at: ts_d2,
                })
                .unwrap();
        }

        (rpc, store, rpc_blocks, dailies)
    }

    // -----------------------------------------------------------------------
    // Mock `zecstats.com` HTTP Server with Tamper Knobs
    // -----------------------------------------------------------------------

    #[derive(Clone, Default)]
    struct Tamper {
        lie_latest_supply: Option<i64>,
        lie_latest_hash: Option<String>,
        lie_daily_tx_count_d1: Option<i64>,
        lie_daily_edge_tx_count_d3: Option<i64>,
        lie_fee_median_d1: Option<i64>,
        lie_nsm_now_balance: Option<f64>,
    }

    #[derive(Clone)]
    struct MockServerState {
        store: Store,
        tamper: Tamper,
        tip_block: BlockV2,
        all_blocks: Vec<BlockV2>,
    }

    async fn spawn_mock_zecstats(state: MockServerState) -> String {
        let app = Router::new()
            .route("/api/latest-block", get(mock_latest_block))
            .route("/api/pool-balances", get(mock_pool_balances))
            .route("/api/nsm", get(mock_nsm))
            .route("/api/founders-reward", get(mock_founders_reward))
            .route("/api/daily-stats", get(mock_daily_stats))
            .route("/api/tx-by-pool.csv", get(mock_tx_by_pool_csv))
            .route("/api/dev-fund", get(mock_dev_fund))
            .route("/api/ironwood-sources", get(mock_ironwood_sources))
            .route("/api/ironwood-daily", get(mock_ironwood_daily))
            .route("/api/ironwood-tx-sizes", get(mock_ironwood_tx_sizes))
            .route("/api/pool-transfers", get(mock_pool_transfers))
            .route("/api/fee-stats", get(mock_fee_stats))
            .route("/api/new-addresses", get(mock_new_addresses))
            .route("/api/shield-hops", get(mock_shield_hops))
            .route("/api/utxo-cohorts", get(mock_utxo_cohorts))
            .with_state(Arc::new(state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn mock_latest_block(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let (pools, _) = PoolBalances::from_rpc_pools(
            &st.tip_block.value_pools,
            st.tip_block.chain_supply.as_ref(),
        );
        Json(json!({
            "height": st.tip_block.height,
            "time": st.tip_block.time,
            "hash": st.tamper.lie_latest_hash.clone().unwrap_or_else(|| st.tip_block.hash.clone()),
            "end_supply_zat": st.tamper.lie_latest_supply.unwrap_or(pools.total_supply_zat),
            "end_orchard_zat": pools.orchard_zat,
            "end_ironwood_zat": pools.ironwood_zat,
        }))
    }

    async fn mock_pool_balances(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let rows: Vec<Value> = st
            .all_blocks
            .iter()
            .map(|b| {
                let (p, _) = PoolBalances::from_rpc_pools(&b.value_pools, b.chain_supply.as_ref());
                json!({
                    "timestamp": "2026-12-01 00:00:00",
                    "height": b.height,
                    "transparent_zat": p.transparent_zat,
                    "sprout_zat": p.sprout_zat,
                    "sapling_zat": p.sapling_zat,
                    "orchard_zat": p.orchard_zat,
                    "ironwood_zat": p.ironwood_zat,
                    "lockbox_zat": p.lockbox_zat,
                    "fdldf_zat": p.fdldf_zat,
                    "total_supply_zat": p.total_supply_zat,
                })
            })
            .collect();
        Json(json!(rows))
    }

    async fn mock_nsm(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let daily = st.store.get_daily_stats(None, None).unwrap();
        let latest = st.store.latest_block().unwrap();
        let report = crate::metrics::build_nsm_report(&daily, latest.as_ref(), None);
        let now_json = report.now.map(|n| {
            json!({
                "height": n.height,
                "time": n.time,
                "balance": st.tamper.lie_nsm_now_balance.unwrap_or(n.balance_zec),
                "burned_since_nu7": n.burned_since_nu7_zec,
                "burned_24h": n.burned_24h_zec,
            })
        });
        Json(json!({
            "dates": report.days.iter().map(|d| d.date.clone()).collect::<Vec<_>>(),
            "balance": report.days.iter().map(|d| d.balance_zec).collect::<Vec<_>>(),
            "burned": report.days.iter().map(|d| d.burned_zec).collect::<Vec<_>>(),
            "cumulative_burned": report.days.iter().map(|d| d.cumulative_burned_zec).collect::<Vec<_>>(),
            "seed": report.seed_zec,
            "reissuance_height": report.reissuance_height,
            "now": now_json,
        }))
    }

    async fn mock_founders_reward(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let daily = st.store.get_daily_stats(None, None).unwrap();
        let addrs = st.store.get_founders_addresses().unwrap();
        let r = crate::metrics::build_founders_report(&daily, &addrs, None);
        let holding: Vec<Value> = r
            .unmoved
            .still_holding
            .iter()
            .map(|a| {
                json!({
                    "address": a.address,
                    "balance_zec": zat_to_zec(a.balance_zat),
                    "received_zec": zat_to_zec(a.received_zat),
                })
            })
            .collect();
        Json(json!({
            "era": {
                "first_height": r.era.first_height,
                "last_height": r.era.last_height,
                "halving_height": r.era.halving_height,
                "blossom_height": r.era.blossom_height,
                "slow_start_interval": r.era.slow_start_interval,
            },
            "schedule_zec": r.schedule_zec,
            "covered_zec": r.covered_zec,
            "unmoved": {
                "addresses_total": r.unmoved.addresses_total,
                "addresses_covered": r.unmoved.addresses_covered,
                "balance_zec": r.unmoved.balance_zec,
                "received_zec": r.unmoved.received_zec,
                "still_holding": holding,
            }
        }))
    }

    async fn mock_daily_stats(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let daily = st.store.get_daily_stats(None, None).unwrap();
        let rows: Vec<Value> = daily
            .iter()
            .map(|d| {
                let mut tx_count = d.tx_count;
                if d.date == "2026-12-01"
                    && let Some(lie) = st.tamper.lie_daily_tx_count_d1
                {
                    tx_count = lie;
                }
                if d.date == "2026-12-03"
                    && let Some(lie) = st.tamper.lie_daily_edge_tx_count_d3
                {
                    tx_count = lie;
                }
                json!({
                    "date": d.date,
                    "block_count": d.block_count,
                    "tx_count": tx_count,
                    "tx_transparent_only": d.tx_transparent_only,
                    "tx_shielding": d.tx_shielding,
                    "tx_deshielding": d.tx_deshielding,
                    "tx_fully_shielded": d.tx_fully_shielded,
                    "tx_mixed": d.tx_mixed,
                    "shielded_tx_count": d.shielded_tx_count,
                    "sapling_spends": d.sapling_spends,
                    "sapling_outputs": d.sapling_outputs,
                    "orchard_actions": d.orchard_actions,
                    "orchard_actions_shielded": d.orchard_actions_shielded,
                    "joinsplit_count": d.joinsplit_count,
                    "ironwood_actions": d.ironwood_actions,
                    "total_shielded_actions": d.total_shielded_actions,
                    "transparent_inputs": d.transparent_inputs,
                    "transparent_outputs": d.transparent_outputs,
                    "transparent_volume_zat": d.transparent_volume_zat,
                    "coinbase_zat": d.coinbase_zat,
                    "total_block_bytes": d.total_block_bytes,
                    "sprout_inflow_zat": d.sprout_inflow_zat,
                    "sprout_outflow_zat": d.sprout_outflow_zat,
                    "sapling_inflow_zat": d.sapling_inflow_zat,
                    "sapling_outflow_zat": d.sapling_outflow_zat,
                    "orchard_inflow_zat": d.orchard_inflow_zat,
                    "orchard_outflow_zat": d.orchard_outflow_zat,
                    "ironwood_inflow_zat": d.ironwood_inflow_zat,
                    "ironwood_inflow_shielded_zat": d.ironwood_inflow_shielded_zat,
                    "end_supply_zat": d.end_pools.total_supply_zat,
                    "end_transparent_zat": d.end_pools.transparent_zat,
                    "end_sprout_zat": d.end_pools.sprout_zat,
                    "end_sapling_zat": d.end_pools.sapling_zat,
                    "end_orchard_zat": d.end_pools.orchard_zat,
                    "end_ironwood_zat": d.end_pools.ironwood_zat,
                    "end_lockbox_zat": d.end_pools.lockbox_zat,
                    "end_fdldf_zat": d.end_pools.fdldf_zat,
                    "avg_difficulty": d.avg_difficulty,
                })
            })
            .collect();
        Json(json!(rows))
    }

    async fn mock_tx_by_pool_csv(State(st): State<Arc<MockServerState>>) -> impl IntoResponse {
        let daily = st.store.get_daily_stats(None, None).unwrap();
        let csv = build_tx_by_pool_csv(&daily);
        ([(CONTENT_TYPE, "text/csv; charset=utf-8")], csv)
    }

    async fn mock_dev_fund(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let daily = st.store.get_daily_stats(None, None).unwrap();
        let r = crate::metrics::build_dev_fund_report(&daily);
        Json(json!({
            "dates": r.days.iter().map(|d| d.date.clone()).collect::<Vec<_>>(),
            "cumulative_in": r.days.iter().map(|d| d.cumulative_in_zec).collect::<Vec<_>>(),
            "cumulative_out": r.days.iter().map(|d| d.cumulative_out_zec).collect::<Vec<_>>(),
            "balance": r.days.iter().map(|d| d.balance_zec).collect::<Vec<_>>(),
            "pct_paid": r.days.iter().map(|d| d.pct_paid).collect::<Vec<_>>(),
            "total_in": r.total_in_zec,
            "total_out": r.total_out_zec,
            "pct_paid_now": r.pct_paid_now,
        }))
    }

    async fn mock_ironwood_sources(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let sources = st.store.get_ironwood_source_totals().unwrap();
        let total: i64 = sources.values().copied().sum();
        let mut map = serde_json::Map::new();
        for (p, v) in sources {
            map.insert(p.as_str().to_string(), json!(v));
        }
        Json(json!({
            "scanned_height": st.tip_block.height,
            "total_zat": total,
            "sources": map,
        }))
    }

    async fn mock_ironwood_daily(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let rows: Vec<Value> = st
            .store
            .get_ironwood_daily()
            .unwrap()
            .into_iter()
            .map(|r| {
                let complete = r.date != "2026-12-03";
                json!({
                    "date": r.date,
                    "orchard_zat": r.orchard_zat,
                    "total_zat": r.total_zat,
                    "complete": complete,
                })
            })
            .collect();
        Json(json!({
            "scanned_height": st.tip_block.height,
            "days": rows,
        }))
    }

    async fn mock_ironwood_tx_sizes(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let amounts = st.store.get_ironwood_tx_amounts().unwrap();
        let r = build_ironwood_tx_sizes(&amounts);
        Json(json!({
            "count": r.count,
            "total_zat": r.total_zat,
            "min_zat": r.min_zat,
            "p10_zat": r.p10_zat,
            "p25_zat": r.p25_zat,
            "median_zat": r.median_zat,
            "p75_zat": r.p75_zat,
            "p90_zat": r.p90_zat,
            "p99_zat": r.p99_zat,
            "max_zat": r.max_zat,
            "points": r.points,
        }))
    }

    async fn mock_pool_transfers(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let rows = st.store.get_daily_pool_transfers(None, None).unwrap();
        let flows: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "date": r.date,
                    "from": r.from_pool.as_str(),
                    "to": r.to_pool.as_str(),
                    "zec": zat_to_zec(r.amount_zat),
                })
            })
            .collect();
        Json(json!({
            "days": 365,
            "flows": flows,
        }))
    }

    async fn mock_fee_stats(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let rows = st.store.get_daily_fee_stats(None, None).unwrap();
        let days: Vec<Value> = rows
            .iter()
            .map(|r| {
                let median = if r.date == "2026-12-01"
                    && let Some(lie) = st.tamper.lie_fee_median_d1
                {
                    lie
                } else {
                    r.median_fee_zat
                };
                json!({
                    "date": r.date,
                    "tx_count": r.tx_count,
                    "mean_fee_zat": r.mean_fee_zat as i64,
                    "min_fee_zat": r.min_fee_zat,
                    "p10_fee_zat": r.p10_fee_zat,
                    "p25_fee_zat": r.p25_fee_zat,
                    "median_fee_zat": median,
                    "p75_fee_zat": r.p75_fee_zat,
                    "p90_fee_zat": r.p90_fee_zat,
                    "p99_fee_zat": r.p99_fee_zat,
                    "max_fee_zat": r.max_fee_zat,
                    "complete": true,
                })
            })
            .collect();
        Json(json!({ "days": days }))
    }

    async fn mock_new_addresses(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let rows = st.store.get_daily_new_addresses(None, None).unwrap();
        let days: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "date": r.date,
                    "new_total": r.new_total,
                    "new_p2pkh": r.new_p2pkh,
                    "new_p2sh": r.new_p2sh,
                    "new_coinbase": r.new_coinbase,
                    "complete": true,
                })
            })
            .collect();
        Json(json!({ "days": days }))
    }

    async fn mock_shield_hops(
        State(st): State<Arc<MockServerState>>,
        Query(q): Query<HashMap<String, String>>,
    ) -> Json<Value> {
        let base_class = match q.get("class").map(String::as_str) {
            Some("all") => "all",
            Some("sweep") => "sweep",
            _ => "single",
        };
        let drop_repeat = q.get("repeat").map(String::as_str) == Some("drop");
        let stored_class = if drop_repeat {
            format!("{base_class}_norepeat")
        } else {
            base_class.to_string()
        };
        let rows = st
            .store
            .get_shield_hop_daily(Some(&stored_class), None, None)
            .unwrap();
        let days: Vec<Value> = rows
            .iter()
            .filter(|r| r.hop_count > 0)
            .map(|r| {
                json!({
                    "date": r.date,
                    "class": base_class,
                    "count": r.hop_count,
                    "total_zat": r.total_zat,
                    "min_zat": r.min_zat,
                    "p10_zat": r.p10_zat,
                    "p25_zat": r.p25_zat,
                    "p50_zat": r.p50_zat,
                    "p75_zat": r.p75_zat,
                    "p90_zat": r.p90_zat,
                    "p99_zat": r.p99_zat,
                    "max_zat": r.max_zat,
                    "top_value_zat": r.top_value_zat,
                    "top_value_count": r.top_value_count,
                    "dwell_p50_secs": r.dwell_p50_secs,
                })
            })
            .collect();
        Json(json!({
            "class": base_class,
            "repeat": if drop_repeat { "drop" } else { "keep" },
            "days": days,
        }))
    }

    async fn mock_utxo_cohorts(State(st): State<Arc<MockServerState>>) -> Json<Value> {
        let rows = st.store.get_utxo_cohorts(None, None).unwrap();
        let out: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "date": r.date,
                    "cohort": r.cohort,
                    "total_zat": r.total_zat,
                    "utxo_count": r.utxo_count,
                })
            })
            .collect();
        Json(json!(out))
    }

    // -----------------------------------------------------------------------
    // 1. Local Self-Audit Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn audit_local_passes_on_valid_fixture() {
        let (rpc, store, _, _) = build_valid_fixture();
        let report = audit_local(Some(&rpc), Some(&store)).await.unwrap();
        assert!(
            report.ok,
            "expected clean audit, failures: {:?}",
            report
                .checks
                .iter()
                .filter(|c| c.status == CheckStatus::Fail)
                .collect::<Vec<_>>()
        );
        assert_eq!(report.failed, 0);
        assert_eq!(report.skipped, 0);
        assert_eq!(report.passed, 16);
    }

    #[tokio::test]
    async fn audit_local_skips_cleanly_when_none() {
        let report = audit_local(None, None).await.unwrap();
        assert!(report.ok);
        assert_eq!(report.failed, 0);
        assert_eq!(report.passed, 1); // founders schedule check
        assert_eq!(report.skipped, 15);
    }

    #[tokio::test]
    async fn audit_local_catches_injected_violations() {
        let (rpc, store, _, _) = build_valid_fixture();

        // 1. Corrupt block_stats pool conservation & tx 5-way partition
        {
            let conn = store.readers().lock_recover();
            conn.execute(
                "UPDATE block_stats SET end_supply_zat = end_supply_zat + 12345, tx_count = tx_count + 3 WHERE height = (SELECT MIN(height) FROM block_stats)",
                [],
            )
            .unwrap();
            // 2. Corrupt fee percentile monotonicity (p25 > median)
            conn.execute(
                "UPDATE daily_fee_stats SET p25_fee_zat = median_fee_zat + 99999 WHERE date = '2026-12-01'",
                [],
            )
            .unwrap();
            // 3. Inject large UTXO drift (>0.5%)
            conn.execute(
                "UPDATE utxo_set SET value_zat = value_zat / 2",
                [],
            )
            .unwrap();
            // 4. Corrupt new_addresses bounds (coinbase > total)
            conn.execute(
                "UPDATE t_addr_daily SET new_coinbase = new_total + 5 WHERE date = '2026-12-01'",
                [],
            )
            .unwrap();
        }

        let report = audit_local(Some(&rpc), Some(&store)).await.unwrap();
        assert!(!report.ok);

        let status_of = |id: &str| {
            report
                .checks
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.status)
                .unwrap()
        };
        assert_eq!(status_of("block_pool_conservation"), CheckStatus::Fail);
        assert_eq!(status_of("block_tx_5way_partition"), CheckStatus::Fail);
        assert_eq!(status_of("daily_rollup_faithfulness"), CheckStatus::Fail);
        assert_eq!(status_of("fee_percentile_monotonicity"), CheckStatus::Fail);
        assert_eq!(status_of("utxo_transparent_reconciliation"), CheckStatus::Fail);
        assert_eq!(status_of("new_addresses_bounds"), CheckStatus::Fail);
    }

    #[tokio::test]
    async fn audit_local_catches_tip_nsm_mismatch_and_unknown_pool() {
        let (rpc, store, _, _) = build_valid_fixture();
        let mut info = rpc.get_blockchain_info().await.unwrap();
        let nsm_entry = info.nsm_value_balance.as_mut().unwrap();
        nsm_entry.chain_value_zat = nsm_entry.chain_value_zat.map(|v| v + 42);
        info.value_pools.push(ValuePoolEntry {
            id: "future_pool_x".into(),
            chain_value_zat: Some(0),
            monitored: true,
            ..Default::default()
        });
        rpc.set_blockchain_info(info);

        // Also persist an unknown pool ID in sync_state to verify B-MEDIUM-6
        store.set_state(STATE_UNKNOWN_POOL_ID, "future_pool_y").unwrap();

        let report = audit_local(Some(&rpc), Some(&store)).await.unwrap();
        assert!(!report.ok);
        let nsm_chk = report.checks.iter().find(|c| c.id == "tip_nsm_identity").unwrap();
        assert_eq!(nsm_chk.status, CheckStatus::Fail);
        let unk_chk = report.checks.iter().find(|c| c.id == "tip_unknown_pools").unwrap();
        assert_eq!(unk_chk.status, CheckStatus::Warn);
        assert!(unk_chk.detail.contains("future_pool_x"));
        let stored_unk = report.checks.iter().find(|c| c.id == "stored_unknown_pools").unwrap();
        assert_eq!(stored_unk.status, CheckStatus::Warn);
        assert!(stored_unk.detail.contains("future_pool_y"));
    }

    // -----------------------------------------------------------------------
    // 2. Remote `zecstats.com` Cross-Verifier Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn verify_remote_passes_with_zero_mismatches_when_honest() {
        let (rpc, store, blocks, _) = build_valid_fixture();
        let url = spawn_mock_zecstats(MockServerState {
            store: store.clone(),
            tamper: Tamper::default(),
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let opts = VerifyOptions {
            base_url: url,
            mode: VerifyMode::Full,
            ..VerifyOptions::default()
        };
        let report = verify_remote(&rpc, &store, &opts).await.unwrap();
        assert!(
            report.ok,
            "expected clean verification, endpoints: {:?}",
            report.endpoints
        );
        assert_eq!(report.failed_endpoints, 0);
        // 13 endpoints pass; /api/ironwood-sources and /api/ironwood-tx-sizes skip
        // cleanly because this synthetic post-NU7 fixture starts after IRONWOOD_HEIGHT.
        assert_eq!(report.passed_endpoints, 13);
        assert_eq!(report.skipped_endpoints, 2);
        for ep in &report.endpoints {
            assert!(ep.mismatches.is_empty(), "{}: {:?}", ep.endpoint, ep.mismatches);
            if matches!(
                ep.endpoint.as_str(),
                "/api/ironwood-sources" | "/api/ironwood-tx-sizes"
            ) {
                assert_eq!(ep.status, CheckStatus::Skip);
            } else {
                assert_eq!(ep.status, CheckStatus::Pass, "{}: {}", ep.endpoint, ep.note);
            }
        }
    }

    #[tokio::test]
    async fn verify_ironwood_cumulative_passes_when_cache_covers_activation() {
        let (_rpc, store, blocks, _) = build_valid_fixture();
        // Seed an Ironwood activation anchor block at IRONWOOD_HEIGHT so cumulative
        // source totals and tx-size CDFs cover the full Ironwood era.
        let iw_ts = NaiveDate::from_ymd_opt(2026, 7, 28)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        let iw_pools = make_pools(
            1_000_000 * ZAT,
            10_000 * ZAT,
            100_000 * ZAT,
            400_000 * ZAT,
            0,
            80_000 * ZAT,
            0,
        );
        let iw_stats = BlockStats {
            height: IRONWOOD_HEIGHT,
            hash: format!("0000hash_{IRONWOOD_HEIGHT}"),
            time: iw_ts,
            size: 1024,
            difficulty: 1_500_000.0,
            tx_count: 1,
            tx_transparent_only: 1,
            coinbase_zat: 156_250_000,
            end_pools: Some(iw_pools),
            ..Default::default()
        };
        store
            .write_block_batch(
                &[BlockBatchEntry {
                    stats: iw_stats,
                    flows: vec![],
                    pool_transfers: vec![],
                    ironwood_sources: vec![],
                    ironwood_txs: vec![],
                    date: "2026-07-28".into(),
                }],
                None,
            )
            .unwrap();

        let url = spawn_mock_zecstats(MockServerState {
            store: store.clone(),
            tamper: Tamper::default(),
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let client = reqwest::Client::new();
        let opts = VerifyOptions {
            base_url: url.clone(),
            mode: VerifyMode::Full,
            ..VerifyOptions::default()
        };
        let (src_ep, scanned_opt) = verify_ironwood_sources(&client, &url, &store, &opts).await;
        assert_eq!(src_ep.status, CheckStatus::Pass, "{src_ep:?}");
        let sz_ep = verify_ironwood_tx_sizes(&client, &url, &store, scanned_opt, &opts).await;
        assert_eq!(sz_ep.status, CheckStatus::Pass, "{sz_ep:?}");
    }

    #[tokio::test]
    async fn verify_remote_detects_lies_with_exact_field_diffs() {
        let (rpc, store, blocks, _) = build_valid_fixture();
        let url = spawn_mock_zecstats(MockServerState {
            store: store.clone(),
            tamper: Tamper {
                lie_latest_supply: Some(SUPPLY_AT_NU7_PREV),
                lie_latest_hash: Some("0000fakehash".into()),
                lie_daily_tx_count_d1: Some(999),
                lie_daily_edge_tx_count_d3: None,
                lie_fee_median_d1: Some(777_777),
                lie_nsm_now_balance: Some(123.45678901),
            },
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let opts = VerifyOptions {
            base_url: url,
            mode: VerifyMode::Quick,
            ..VerifyOptions::default()
        };
        let report = verify_remote(&rpc, &store, &opts).await.unwrap();
        assert!(!report.ok);
        assert_eq!(report.failed_endpoints, 4);

        let ep = |name: &str| {
            report
                .endpoints
                .iter()
                .find(|e| e.endpoint == name)
                .unwrap()
        };

        // /api/latest-block caught both hash and end_supply_zat lies
        let latest = ep("/api/latest-block");
        assert_eq!(latest.status, CheckStatus::Fail);
        assert!(latest.mismatches.iter().any(|d| d.field == "hash"));
        assert!(latest.mismatches.iter().any(|d| d.field == "end_supply_zat"));

        // /api/nsm caught now.balance lie
        let nsm = ep("/api/nsm");
        assert_eq!(nsm.status, CheckStatus::Fail);
        assert!(nsm.mismatches.iter().any(|d| d.field == "now.balance"));

        // /api/daily-stats caught tx_count lie on completed day 2026-12-01
        let daily = ep("/api/daily-stats");
        assert_eq!(daily.status, CheckStatus::Fail);
        assert!(
            daily
                .mismatches
                .iter()
                .any(|d| d.scope == "2026-12-01" && d.field == "tx_count")
        );

        // /api/fee-stats caught median_fee_zat lie on 2026-12-01
        let fees = ep("/api/fee-stats");
        assert_eq!(fees.status, CheckStatus::Fail);
        assert!(
            fees.mismatches
                .iter()
                .any(|d| d.scope == "2026-12-01" && d.field == "median_fee_zat")
        );
    }

    #[tokio::test]
    async fn verify_remote_skips_in_progress_edge_day_without_false_positives() {
        let (rpc, store, blocks, _) = build_valid_fixture();
        // Remote reports a different tx_count ONLY on the live edge day 2026-12-03.
        let url = spawn_mock_zecstats(MockServerState {
            store: store.clone(),
            tamper: Tamper {
                lie_daily_edge_tx_count_d3: Some(12345),
                ..Tamper::default()
            },
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let opts = VerifyOptions {
            base_url: url,
            mode: VerifyMode::Quick,
            ..VerifyOptions::default()
        };
        let report = verify_remote(&rpc, &store, &opts).await.unwrap();
        assert!(
            report.ok,
            "edge day difference must not fail verification: {:?}",
            report.endpoints
        );
        let daily = report
            .endpoints
            .iter()
            .find(|e| e.endpoint == "/api/daily-stats")
            .unwrap();
        assert_eq!(daily.status, CheckStatus::Pass);
        assert_eq!(daily.checked_items, 2); // 2026-12-01 and 2026-12-02 only
        assert_eq!(daily.matched_items, 2);
    }

    #[tokio::test]
    async fn verify_remote_skips_cache_endpoints_cleanly_when_local_store_empty() {
        let (rpc, full_store, blocks, _) = build_valid_fixture();
        let empty_store = Store::open_in_memory().unwrap();
        let url = spawn_mock_zecstats(MockServerState {
            store: full_store,
            tamper: Tamper::default(),
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let opts = VerifyOptions {
            base_url: url,
            mode: VerifyMode::Quick,
            ..VerifyOptions::default()
        };
        let report = verify_remote(&rpc, &empty_store, &opts).await.unwrap();
        assert!(report.ok);
        assert_eq!(report.passed_endpoints, 4); // latest-block, pool-balances, nsm, founders-reward
        assert_eq!(report.skipped_endpoints, 11);
        assert_eq!(report.failed_endpoints, 0);
        for ep in report
            .endpoints
            .iter()
            .filter(|e| e.status == CheckStatus::Skip)
        {
            assert!(
                ep.note.contains("zecstats_core sync"),
                "expected sync hint in skip note for {}: {}",
                ep.endpoint,
                ep.note
            );
        }
    }

    #[tokio::test]
    async fn audit_local_utxo_warn_band_and_shield_hop_and_sign_consistency() {
        let (rpc, store, _, _) = build_valid_fixture();

        // Inject 0.2% UTXO drift (within 0.5% -> Warn, not Fail)
        {
            let conn = store.readers().lock_recover();
            conn.execute(
                "UPDATE utxo_set SET value_zat = CAST(value_zat * 0.998 AS INTEGER)",
                [],
            )
            .unwrap();
        }
        let report_warn = audit_local(Some(&rpc), Some(&store)).await.unwrap();
        let utxo_chk = report_warn
            .checks
            .iter()
            .find(|c| c.id == "utxo_transparent_reconciliation")
            .unwrap();
        assert_eq!(utxo_chk.status, CheckStatus::Warn);
        assert!(report_warn.ok);

        // Corrupt shield_hop_daily partition (single + sweep != all) and recent flow sign
        {
            let conn = store.readers().lock_recover();
            conn.execute(
                "UPDATE shield_hop_daily SET hop_count = hop_count + 7 WHERE date = '2026-12-01' AND class = 'all'",
                [],
            )
            .unwrap();
            // On 2026-12-02 orchard balance increased by +5,000 ZEC, so make
            // flow net strongly negative (-200 ZEC -> > 100 ZEC divergence & opposite sign)
            conn.execute(
                "UPDATE daily_stats SET orchard_inflow_zat = 0, orchard_outflow_zat = 20000000000 WHERE date = '2026-12-02'",
                [],
            )
            .unwrap();
        }
        let report_fail = audit_local(Some(&rpc), Some(&store)).await.unwrap();
        assert!(!report_fail.ok);
        let status_of = |id: &str| {
            report_fail
                .checks
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.status)
                .unwrap()
        };
        assert_eq!(status_of("shield_hop_consistency"), CheckStatus::Fail);
        assert_eq!(status_of("pool_flow_sign_consistency"), CheckStatus::Fail);
    }

    #[tokio::test]
    async fn verify_remote_skips_latest_block_when_local_node_behind_remote_tip() {
        let (rpc, store, blocks, _) = build_valid_fixture();
        // Make local node report tip 10 blocks behind remote's tip
        let mut info = rpc.get_blockchain_info().await.unwrap();
        info.blocks -= 10;
        rpc.set_blockchain_info(info);

        let url = spawn_mock_zecstats(MockServerState {
            store: store.clone(),
            tamper: Tamper::default(),
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let opts = VerifyOptions {
            base_url: url,
            mode: VerifyMode::Quick,
            ..VerifyOptions::default()
        };
        let report = verify_remote(&rpc, &store, &opts).await.unwrap();
        let latest = report
            .endpoints
            .iter()
            .find(|e| e.endpoint == "/api/latest-block")
            .unwrap();
        assert_eq!(latest.status, CheckStatus::Skip);
        assert!(latest.note.contains("behind remote tip"));
    }

    #[test]
    fn validate_remote_base_url_rejects_unsafe_inputs() {
        assert!(validate_remote_base_url("https://zecstats.com").is_ok());
        assert!(validate_remote_base_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_remote_base_url("ftp://zecstats.com").is_err());
        assert!(validate_remote_base_url("https://user:pass@zecstats.com").is_err());
        assert!(validate_remote_base_url("https://zecstats.com?foo=bar").is_err());
        assert!(validate_remote_base_url("https://zecstats.com#frag").is_err());
    }

    #[tokio::test]
    async fn audit_local_handles_partial_window_orchard_drain_and_utxo_snapshot() {
        let (rpc, store, _, _) = build_valid_fixture();
        // Save O(1) UTXO reconciliation snapshot at cursor height
        let utxo_h = store.get_cursor(CURSOR_UTXO).unwrap().unwrap();
        store.save_utxo_reconcile_snapshot(utxo_h).unwrap();

        // Simulate post-NU5 partial window where Orchard drains (outflow > inflow)
        // while node-reported EOD balance stays positive.
        {
            let conn = store.readers().lock_recover();
            conn.execute(
                "UPDATE daily_stats SET orchard_inflow_zat = 1000, orchard_outflow_zat = 500000 WHERE date = '2026-12-01'",
                [],
            )
            .unwrap();
        }
        let report = audit_local(Some(&rpc), Some(&store)).await.unwrap();
        let orchard_chk = report
            .checks
            .iter()
            .find(|c| c.id == "orchard_turnstile_non_negative")
            .unwrap();
        assert_eq!(orchard_chk.status, CheckStatus::Pass);
        assert!(orchard_chk.detail.contains("window starts after NU5"));

        let utxo_chk = report
            .checks
            .iter()
            .find(|c| c.id == "utxo_transparent_reconciliation")
            .unwrap();
        assert_eq!(utxo_chk.status, CheckStatus::Pass);
    }

    #[tokio::test]
    async fn verify_remote_excludes_partial_leading_day_and_protects_edge_day_with_date_filter() {
        let (rpc, store, blocks, _) = build_valid_fixture();
        // Place `h0 - 1` on the SAME UTC date as `h0` (`2026-12-01`) so Day 1 is partial!
        let h0 = blocks[0].height;
        let ts_same_day = NaiveDate::from_ymd_opt(2026, 12, 1)
            .unwrap()
            .and_hms_opt(6, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        rpc.insert_block_v2(BlockV2 {
            hash: format!("0000hash_{}", h0 - 1),
            height: h0 - 1,
            time: ts_same_day,
            size: 1024,
            difficulty: 1_500_000.0,
            ..Default::default()
        });

        // Tamper BOTH Day 1 (leading partial day) and Day 3 (trailing edge day).
        // Even with explicit `from_date`/`to_date`, BOTH must be excluded!
        let url = spawn_mock_zecstats(MockServerState {
            store: store.clone(),
            tamper: Tamper {
                lie_daily_tx_count_d1: Some(99_999),
                lie_daily_edge_tx_count_d3: Some(88_888),
                ..Tamper::default()
            },
            tip_block: blocks.last().unwrap().clone(),
            all_blocks: blocks,
        })
        .await;

        let opts = VerifyOptions {
            base_url: url,
            mode: VerifyMode::Quick,
            from_date: Some("2026-12-01".into()),
            to_date: Some("2026-12-03".into()),
            ..VerifyOptions::default()
        };
        let report = verify_remote(&rpc, &store, &opts).await.unwrap();
        let daily = report
            .endpoints
            .iter()
            .find(|e| e.endpoint == "/api/daily-stats")
            .unwrap();
        assert_eq!(daily.status, CheckStatus::Pass, "{daily:?}");
        assert_eq!(daily.checked_items, 1); // Only 2026-12-02!
        assert_eq!(daily.matched_items, 1);
    }
}
