//! Pure, zero-I/O extraction functions mapping Zcash RPC blocks and
//! transactions into domain metrics.
//!
//! Every function in this module is deterministic and side-effect free,
//! operating solely on deserialized [`crate::model`] structures and consensus
//! constants from [`crate::consensus`].

use std::collections::BTreeMap;

use crate::consensus::{
    FEE_THRESHOLD_ZAT, FLOW_POOLS, Pool, SAVINGS_MIN_SECS, SWEEP_MAX_OUTPUTS, SWEEP_MIN_INPUTS,
    addr_hash, block_subsidy_zat, halving_height, halving_index, is_round_zec_amount,
    nsm_balance_zat, secs_until,
};
use crate::model::{
    ActivityBucket, AddressOutput, BlockFlow, BlockStats, BlockV2, BlockchainInfo, FlowDirection,
    IronwoodSourceFlow, IronwoodTxFlow, NodeInfo, PoolBalances, PoolTransfer, ScriptKind,
    TipSnapshot, TxInBlock, ValueFlow, ValuePoolEntry,
};

/// Determines whether a transaction shields value into and/or deshields value
/// out of shielded pools.
///
/// Preserves the consensus-calibrated asymmetry:
/// - **Shielding** is recognized at any strictly positive inflow (`balance < 0`
///   or `sprout_inflow > 0`), with no fee floor.
/// - **Deshielding** requires strictly exceeding [`FEE_THRESHOLD_ZAT`]
///   (`100_000` zat = `0.001 ZEC`) so miner fees leaving a shielded pool are
///   not misclassified as user deshielding.
/// - Sprout outflows (`vpub_new`) are summed across all JoinSplits in the
///   transaction before applying the fee floor, mirroring the tx-level value
///   balances of Sapling, Orchard, and Ironwood.
pub fn tx_value_flow(tx: &TxInBlock) -> ValueFlow {
    let sap_bal = tx.sapling_balance_zat();
    let orch_bal = tx.orchard_balance_zat();
    let iron_bal = tx.ironwood_balance_zat();
    let sprout_in = tx.sprout_inflow_zat();
    let sprout_out = tx.sprout_outflow_zat();

    let shields = sap_bal < 0 || orch_bal < 0 || iron_bal < 0 || sprout_in > 0;
    let deshields = sap_bal > FEE_THRESHOLD_ZAT
        || orch_bal > FEE_THRESHOLD_ZAT
        || iron_bal > FEE_THRESHOLD_ZAT
        || sprout_out > FEE_THRESHOLD_ZAT;

    ValueFlow { shields, deshields }
}

/// Extracts scalar per-block statistics and per-transaction shielding /
/// deshielding flow records from a decoded `getblock` verbosity=2 response.
///
/// Guarantees the 5-way transaction classification invariant:
/// `tx_transparent_only + tx_shielding + tx_deshielding + tx_fully_shielded + tx_mixed == tx_count`.
pub fn extract_block_stats(block: &BlockV2) -> (BlockStats, Vec<BlockFlow>) {
    let mut bs = BlockStats {
        height: block.height,
        hash: block.hash.clone(),
        time: block.time,
        size: block.size as i64,
        difficulty: block.difficulty,
        ..BlockStats::default()
    };

    if !block.value_pools.is_empty() || block.chain_supply.is_some() {
        let (pools, unknown) =
            PoolBalances::from_rpc_pools(&block.value_pools, block.chain_supply.as_ref());
        if !unknown.is_empty() {
            tracing::warn!(
                height = block.height,
                ?unknown,
                "unknown valuePool id(s) in block"
            );
            bs.unknown_pools = unknown;
        }
        if pools.total_supply_zat > 0 {
            bs.end_pools = Some(pools);
        }
    }

    let mut flows = Vec::new();

    for (idx, tx) in block.tx.iter().enumerate() {
        let tx_idx = idx as i64;
        bs.tx_count += 1;

        let is_coinbase = tx.is_coinbase();
        let tx_t_out_val = tx.transparent_output_value_zat();
        if is_coinbase {
            bs.coinbase_zat = bs.coinbase_zat.saturating_add(tx_t_out_val);
        }

        let t_inputs = if is_coinbase {
            0
        } else {
            tx.transparent_input_count() as i64
        };
        let t_outputs = tx.transparent_output_count() as i64;
        bs.transparent_inputs += t_inputs;
        bs.transparent_outputs += t_outputs;
        bs.transparent_volume_zat = bs.transparent_volume_zat.saturating_add(tx_t_out_val);

        // --- Sprout (per-JoinSplit parity with production indexer) ---
        let js_count = tx.vjoinsplit.len() as i64;
        bs.joinsplit_count += js_count;
        for (js_idx, js) in tx.vjoinsplit.iter().enumerate() {
            let inflow = js.inflow_zat();
            let outflow = js.outflow_zat();
            if inflow > 0 {
                bs.sprout_inflow_zat = bs.sprout_inflow_zat.saturating_add(inflow);
                flows.push(BlockFlow {
                    height: block.height,
                    tx_idx,
                    flow_idx: js_idx as i64,
                    pool: Pool::Sprout,
                    direction: FlowDirection::Shield,
                    amount_zat: inflow,
                });
            }
            if outflow > 0 {
                bs.sprout_outflow_zat = bs.sprout_outflow_zat.saturating_add(outflow);
                flows.push(BlockFlow {
                    height: block.height,
                    tx_idx,
                    flow_idx: js_idx as i64,
                    pool: Pool::Sprout,
                    direction: FlowDirection::Deshield,
                    amount_zat: outflow,
                });
                bs.total_deshield_count += 1;
                if is_round_zec_amount(outflow) {
                    bs.round_deshield_count += 1;
                }
            }
        }

        // --- Sapling ---
        let sap_spends = tx.v_shielded_spend.len() as i64;
        let sap_outputs = tx.v_shielded_output.len() as i64;
        bs.sapling_spends += sap_spends;
        bs.sapling_outputs += sap_outputs;

        let sap_bal = tx.sapling_balance_zat();
        if sap_bal > 0 {
            bs.sapling_outflow_zat = bs.sapling_outflow_zat.saturating_add(sap_bal);
            if sap_bal > FEE_THRESHOLD_ZAT {
                flows.push(BlockFlow {
                    height: block.height,
                    tx_idx,
                    flow_idx: 0,
                    pool: Pool::Sapling,
                    direction: FlowDirection::Deshield,
                    amount_zat: sap_bal,
                });
                bs.total_deshield_count += 1;
                if is_round_zec_amount(sap_bal) {
                    bs.round_deshield_count += 1;
                }
            }
        } else if sap_bal < 0 {
            let inflow = sap_bal.saturating_neg();
            bs.sapling_inflow_zat = bs.sapling_inflow_zat.saturating_add(inflow);
            flows.push(BlockFlow {
                height: block.height,
                tx_idx,
                flow_idx: 0,
                pool: Pool::Sapling,
                direction: FlowDirection::Shield,
                amount_zat: inflow,
            });
        }

        // --- Orchard ---
        let orch_actions = tx.orchard_action_count();
        bs.orchard_actions += orch_actions;

        let orch_bal = tx.orchard_balance_zat();
        if orch_bal > 0 {
            bs.orchard_outflow_zat = bs.orchard_outflow_zat.saturating_add(orch_bal);
            if orch_bal > FEE_THRESHOLD_ZAT {
                flows.push(BlockFlow {
                    height: block.height,
                    tx_idx,
                    flow_idx: 0,
                    pool: Pool::Orchard,
                    direction: FlowDirection::Deshield,
                    amount_zat: orch_bal,
                });
                bs.total_deshield_count += 1;
                if is_round_zec_amount(orch_bal) {
                    bs.round_deshield_count += 1;
                }
            }
        } else if orch_bal < 0 {
            let inflow = orch_bal.saturating_neg();
            bs.orchard_inflow_zat = bs.orchard_inflow_zat.saturating_add(inflow);
            flows.push(BlockFlow {
                height: block.height,
                tx_idx,
                flow_idx: 0,
                pool: Pool::Orchard,
                direction: FlowDirection::Shield,
                amount_zat: inflow,
            });
        }

        // --- Ironwood (NU7) ---
        let iron_actions = tx.ironwood_action_count();
        bs.ironwood_actions += iron_actions;

        let iron_bal = tx.ironwood_balance_zat();
        if iron_bal > 0 {
            bs.ironwood_outflow_zat = bs.ironwood_outflow_zat.saturating_add(iron_bal);
        } else if iron_bal < 0 {
            bs.ironwood_inflow_zat = bs
                .ironwood_inflow_zat
                .saturating_add(iron_bal.saturating_neg());
        }

        // --- Shielded action density ---
        let shielded_actions = sap_spends + sap_outputs + orch_actions + iron_actions + js_count;
        if shielded_actions > 0 {
            bs.shielded_tx_count += 1;
            bs.total_shielded_actions += shielded_actions;
        }

        // --- 5-way transaction classification ---
        let has_shielded = tx.has_shielded();
        if is_coinbase {
            // ZIP 213 shielded coinbase (or V7 coinbase with shielded outputs)
            // classifies as shielding; transparent-only coinbase classifies as
            // transparent_only.
            if has_shielded {
                bs.tx_shielding += 1;
            } else {
                bs.tx_transparent_only += 1;
            }
            continue;
        }

        let has_transparent_in = t_inputs > 0;
        let has_transparent_out = tx.has_transparent_output_value();
        let flow = tx_value_flow(tx);

        if !has_shielded {
            bs.tx_transparent_only += 1;
        } else if !has_transparent_in && !has_transparent_out {
            bs.tx_fully_shielded += 1;
            bs.orchard_actions_shielded += orch_actions;
        } else if flow.shields && !flow.deshields {
            bs.tx_shielding += 1;
        } else if flow.deshields && !flow.shields {
            bs.tx_deshielding += 1;
        } else {
            bs.tx_mixed += 1;
        }
    }

    (bs, flows)
}

/// Decomposes a single non-coinbase transaction into directed `(from, to, zat)`
/// value transfers across the five flow pools (`Transparent`, `Sprout`,
/// `Sapling`, `Orchard`, `Ironwood`) using proportional maximum-entropy
/// attribution with `i128` intermediate arithmetic.
///
/// Coinbase transactions (legacy, ZIP 213 shielded, and V7/NU8) return an
/// empty list because block subsidy creates new supply rather than moving
/// existing coins between pools.
///
/// The transparent net is derived as `-(sapling + orchard + ironwood + sprout)`
/// so that the five pools sum to zero exactly (folding transaction fees and
/// NSM burns into the transparent residual).
pub fn decompose_tx_pool_transfers(tx: &TxInBlock) -> Vec<(Pool, Pool, i64)> {
    if tx.is_coinbase() {
        return Vec::new();
    }

    let sapling = tx.sapling_balance_zat() as i128;
    let orchard = tx.orchard_balance_zat() as i128;
    let ironwood = tx.ironwood_balance_zat() as i128;
    let sprout: i128 = tx
        .vjoinsplit
        .iter()
        .map(|js| js.outflow_zat() as i128 - js.inflow_zat() as i128)
        .sum();
    let transparent = -(sapling + orchard + ironwood + sprout);

    let nets: [(Pool, i128); 5] = [
        (Pool::Transparent, transparent),
        (Pool::Sprout, sprout),
        (Pool::Sapling, sapling),
        (Pool::Orchard, orchard),
        (Pool::Ironwood, ironwood),
    ];

    let mut sources: Vec<(Pool, i128)> = Vec::new();
    let mut sinks: Vec<(Pool, i128)> = Vec::new();
    let mut total_src: i128 = 0;

    for &(pool, net) in &nets {
        if net > 0 {
            sources.push((pool, net));
            total_src += net;
        } else if net < 0 {
            sinks.push((pool, -net));
        }
    }

    if total_src <= 0 || sinks.is_empty() {
        return Vec::new();
    }

    let mut edges = Vec::with_capacity(sources.len() * sinks.len());
    for &(src, s_amt) in &sources {
        for &(sink, k_amt) in &sinks {
            let amt_128 = match s_amt.checked_mul(k_amt) {
                Some(prod) => prod / total_src,
                None => (s_amt / total_src).saturating_mul(k_amt),
            };
            let amt = amt_128.clamp(0, i64::MAX as i128) as i64;
            if amt > 0 {
                edges.push((src, sink, amt));
            }
        }
    }
    edges
}

/// Aggregates all cross-pool transfers in a block by `(from_pool, to_pool)`.
pub fn decompose_block_pool_transfers(block: &BlockV2) -> Vec<PoolTransfer> {
    let mut acc: BTreeMap<(&'static str, &'static str), (Pool, Pool, i64)> = BTreeMap::new();

    for tx in &block.tx {
        for (from, to, amt) in decompose_tx_pool_transfers(tx) {
            let key = (from.as_str(), to.as_str());
            acc.entry(key)
                .and_modify(|e| e.2 = e.2.saturating_add(amt))
                .or_insert((from, to, amt));
        }
    }

    acc.into_values()
        .filter(|(_, _, amt)| *amt > 0)
        .map(|(from_pool, to_pool, amount_zat)| PoolTransfer {
            height: block.height,
            from_pool,
            to_pool,
            amount_zat,
        })
        .collect()
}

/// Attributes all Ironwood inflows in a block both by source pool and by
/// migrating transaction ID, delegating to [`decompose_tx_pool_transfers`] so
/// the attribution stays in exact lockstep with pool-to-pool transfers.
pub fn extract_ironwood_attribution(
    block: &BlockV2,
) -> (Vec<IronwoodSourceFlow>, Vec<IronwoodTxFlow>) {
    let mut per_pool: BTreeMap<&'static str, (Pool, i64)> = BTreeMap::new();
    let mut per_tx: Vec<IronwoodTxFlow> = Vec::new();

    for tx in &block.tx {
        let mut tx_inflow: i64 = 0;
        for (from, to, amt) in decompose_tx_pool_transfers(tx) {
            if to == Pool::Ironwood && amt > 0 {
                per_pool
                    .entry(from.as_str())
                    .and_modify(|e| e.1 = e.1.saturating_add(amt))
                    .or_insert((from, amt));
                tx_inflow = tx_inflow.saturating_add(amt);
            }
        }
        if tx_inflow > 0 && !tx.txid.is_empty() {
            per_tx.push(IronwoodTxFlow {
                height: block.height,
                txid: tx.txid.clone(),
                inflow_zat: tx_inflow,
            });
        }
    }

    // Emit source flows in canonical FLOW_POOLS order for deterministic output.
    let mut source_flows = Vec::new();
    for &pool in FLOW_POOLS {
        if let Some(&(_, inflow_zat)) = per_pool.get(pool.as_str())
            && inflow_zat > 0
        {
            source_flows.push(IronwoodSourceFlow {
                height: block.height,
                pool,
                inflow_zat,
            });
        }
    }

    (source_flows, per_tx)
}

/// Computes the exact transaction fee in zatoshis.
///
/// - Returns `None` for coinbase transactions (coinbases collect fees rather
///   than paying them).
/// - For V7 (NU8) transactions carrying `valuePoolDeltas`, reads the explicit
///   fee delta (`-fee_delta_zat()`) directly without needing prevout lookups.
/// - For legacy v1–v6 transactions, applies the consensus conservation
///   identity across transparent (legacy + PQ) inputs/outputs and ALL shielded
///   pools (Sprout, Sapling, Orchard, Ironwood):
///   `fee = t_in - t_out + sapling + orchard + ironwood + (sprout_out - sprout_in)`.
///   Returns `None` if any spent transparent prevout cannot be resolved.
pub fn compute_tx_fee_zat<F>(tx: &TxInBlock, mut resolve_prevout: F) -> Option<i64>
where
    F: FnMut(&str, u32) -> Option<i64>,
{
    if tx.is_coinbase() {
        return None;
    }
    if tx.value_pool_deltas.is_some() {
        return tx.fee_delta_zat().unwrap_or(0).checked_neg();
    }

    let mut t_in: i128 = 0;
    for (prev_txid, prev_vout) in tx.transparent_inputs() {
        t_in += resolve_prevout(&prev_txid, prev_vout)? as i128;
    }

    let t_out: i128 = tx.vout.iter().map(|v| v.amount_zat() as i128).sum::<i128>()
        + tx.pqvout.iter().map(|v| v.amount_zat() as i128).sum::<i128>();
    let sap_bal = tx.sapling_balance_zat() as i128;
    let orch_bal = tx.orchard_balance_zat() as i128;
    let iron_bal = tx.ironwood_balance_zat() as i128;
    let sprout_net: i128 = tx
        .vjoinsplit
        .iter()
        .map(|js| js.outflow_zat() as i128 - js.inflow_zat() as i128)
        .sum();

    let fee_i128 = t_in - t_out + sap_bal + orch_bal + iron_bal + sprout_net;
    i64::try_from(fee_i128).ok()
}

/// Extracts every transparent address payout from a block in transaction and
/// output order.
///
/// Handles both legacy `scriptPubKey.addresses[0]` and singular
/// `scriptPubKey.address`, across both `vout` and `pqvout`, classifying script
/// types into [`ScriptKind`] and hashing each address with
/// [`crate::consensus::addr_hash`]. Outputs with no address (e.g. `OP_RETURN`)
/// are skipped.
pub fn extract_block_addresses(block: &BlockV2) -> Vec<AddressOutput> {
    let mut out = Vec::new();
    for tx in &block.tx {
        let is_coinbase = tx.is_coinbase();
        for vout in &tx.vout {
            if let Some(spk) = &vout.script_pub_key
                && let Some(addr) = spk.primary_address()
            {
                out.push(AddressOutput {
                    address: addr.to_string(),
                    addr_hash: addr_hash(addr),
                    script_type: ScriptKind::from_rpc_type(spk.script_type.as_deref()),
                    is_coinbase,
                });
            }
        }
        for pqvout in &tx.pqvout {
            if let Some(spk) = &pqvout.script_pub_key
                && let Some(addr) = spk.primary_address()
            {
                out.push(AddressOutput {
                    address: addr.to_string(),
                    addr_hash: addr_hash(addr),
                    script_type: ScriptKind::from_rpc_type(spk.script_type.as_deref()),
                    is_coinbase,
                });
            }
        }
    }
    out
}

/// Returns `true` when a non-coinbase transaction has a consolidation /
/// sweep-shaped fan-in (`transparent_inputs >= SWEEP_MIN_INPUTS` and
/// `transparent_outputs <= SWEEP_MAX_OUTPUTS`).
pub fn is_sweep_shaped(tx: &TxInBlock) -> bool {
    if tx.is_coinbase() {
        return false;
    }
    tx.transparent_input_count() >= SWEEP_MIN_INPUTS
        && tx.transparent_output_count() <= SWEEP_MAX_OUTPUTS
}

/// Classifies a spent transparent UTXO into the 4-leaf MECE activity taxonomy.
pub fn classify_activity_leaf(
    is_shield: bool,
    dwell_secs: i64,
    is_sweep_shaped: bool,
) -> ActivityBucket {
    if is_shield && dwell_secs >= SAVINGS_MIN_SECS {
        ActivityBucket::ShieldedSavings
    } else if is_shield {
        ActivityBucket::ShieldedFastHop
    } else if is_sweep_shaped {
        ActivityBucket::ExchangeShaped
    } else {
        ActivityBucket::OrdinaryTransparent
    }
}

/// Builds a [`TipSnapshot`] from live RPC outputs (`getblockchaininfo`,
/// optional `getnetworkhashps`, optional tip `BlockV2`, and optional
/// `NodeInfo`).
pub fn extract_tip_snapshot(
    info: &BlockchainInfo,
    hashps: Option<f64>,
    tip_block: Option<&BlockV2>,
    node_info: Option<&NodeInfo>,
) -> TipSnapshot {
    let height = info.blocks;
    let height_i64 = height as i64;

    let (pools, unknown_pools) =
        PoolBalances::from_rpc_pools(&info.value_pools, info.chain_supply.as_ref());
    let shielded_supply_zat = pools.shielded_zat();
    let shielded_pct = pools.shielded_pct();

    let rpc_nsm_balance_zat = info
        .nsm_value_balance
        .as_ref()
        .and_then(ValuePoolEntry::amount_zat);
    let nsm_balance = nsm_balance_zat(height_i64, pools.total_supply_zat);

    let scheduled_subsidy_zat = block_subsidy_zat(height_i64);
    let h_idx = halving_index(height_i64);
    let next_halving_height = halving_height(h_idx + 1);
    let secs_until_next_halving = secs_until(height_i64, next_halving_height);

    let block_reward_zat = tip_block
        .and_then(|b| b.tx.iter().find(|t| t.is_coinbase()))
        .map(TxInBlock::transparent_output_value_zat);

    let best_block_hash = info
        .bestblockhash
        .clone()
        .or_else(|| tip_block.map(|b| b.hash.clone()));

    TipSnapshot {
        height,
        best_block_hash,
        block_time: tip_block.map(|b| b.time),
        estimated_height: info.estimatedheight,
        verification_progress: info.verificationprogress,
        pools,
        shielded_supply_zat,
        shielded_pct,
        nsm_balance_zat: nsm_balance,
        rpc_nsm_balance_zat,
        scheduled_subsidy_zat,
        halving_index: h_idx,
        next_halving_height,
        secs_until_next_halving,
        block_reward_zat,
        network_hashps: hashps,
        node_version: node_info.and_then(NodeInfo::display_version),
        unknown_pools,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ActionBundle, ChainSupply, JoinSplit, LockboxDeposit, PqVin, PqVout, RawTransaction,
        ScriptPubKey, TxVin, TxVout, V7Coinbase, ValuePoolDelta, ValuePoolEntry,
    };
    use serde_json::json;
    use std::collections::HashMap;

    fn make_block(height: i64, txs: Vec<TxInBlock>) -> BlockV2 {
        BlockV2 {
            hash: format!("0000block{height}"),
            height,
            time: 1_700_000_000 + height * 75,
            size: 1024,
            difficulty: 100_000.0,
            chain_supply: None,
            value_pools: Vec::new(),
            tx: txs,
        }
    }

    // -----------------------------------------------------------------------
    // 1. All 3 coinbase formats: legacy, ZIP 213 shielded, V7 NU8
    // -----------------------------------------------------------------------

    #[test]
    fn all_three_coinbase_types_classified_and_excluded_from_transfers_and_fees() {
        // Legacy transparent coinbase
        let legacy_cb = TxInBlock {
            txid: "cb_legacy".into(),
            vin: vec![TxVin {
                coinbase: Some("03abcdef".into()),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(156_250_000),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(legacy_cb.is_coinbase());
        assert_eq!(compute_tx_fee_zat(&legacy_cb, |_, _| Some(0)), None);
        assert!(decompose_tx_pool_transfers(&legacy_cb).is_empty());

        // ZIP 213 shielded coinbase (Orchard output, negative valueBalanceZat)
        let shielded_cb = TxInBlock {
            txid: "cb_zip213".into(),
            vin: vec![TxVin {
                coinbase: Some("03shielded".into()),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(31_250_000),
                ..Default::default()
            }],
            orchard: Some(ActionBundle {
                actions: vec![json!({}), json!({})],
                value_balance: -1.25,
                value_balance_zat: Some(-125_000_000),
            }),
            ..Default::default()
        };
        assert!(shielded_cb.is_coinbase());
        assert_eq!(compute_tx_fee_zat(&shielded_cb, |_, _| Some(0)), None);
        assert!(decompose_tx_pool_transfers(&shielded_cb).is_empty());

        // V7 (NU8) coinbase with empty vin, `coinbase` object + `valuePoolDeltas` type 1 + PQ payout
        let v7_cb = TxInBlock {
            txid: "cb_v7".into(),
            version: Some(7),
            vin: Vec::new(),
            vout: vec![TxVout {
                value_zat: Some(50_000_000),
                ..Default::default()
            }],
            pqvout: vec![PqVout {
                value_zat: Some(75_000_000),
                n: Some(1),
                ..Default::default()
            }],
            value_pool_deltas: Some(vec![
                ValuePoolDelta {
                    bundle_type: 1,
                    value_zat: 156_250_000,
                },
                ValuePoolDelta {
                    bundle_type: 5,
                    value_zat: 20_000,
                },
            ]),
            coinbase: Some(V7Coinbase {
                block_height: 3_685_000,
                block_subsidy_zat: 156_250_000,
                lockbox_deposits: vec![LockboxDeposit {
                    lockbox_id: 1,
                    value_zat: 31_250_000,
                }],
            }),
            ..Default::default()
        };
        assert!(v7_cb.is_coinbase());
        assert_eq!(compute_tx_fee_zat(&v7_cb, |_, _| Some(0)), None);
        assert!(decompose_tx_pool_transfers(&v7_cb).is_empty());

        // Also test V7 coinbase identified ONLY by bundleType==1 in valuePoolDeltas
        let v7_delta_only_cb = TxInBlock {
            txid: "cb_v7_delta".into(),
            version: Some(7),
            value_pool_deltas: Some(vec![ValuePoolDelta {
                bundle_type: 1,
                value_zat: 100_000_000,
            }]),
            ..Default::default()
        };
        assert!(v7_delta_only_cb.is_coinbase());

        // Check block classification for each coinbase type
        let (bs_legacy, _) = extract_block_stats(&make_block(100, vec![legacy_cb]));
        assert_eq!(bs_legacy.tx_transparent_only, 1);
        assert_eq!(bs_legacy.tx_shielding, 0);
        assert_eq!(bs_legacy.coinbase_zat, 156_250_000);
        assert_eq!(bs_legacy.transparent_inputs, 0);

        let (bs_shielded, flows_shielded) =
            extract_block_stats(&make_block(2_000_000, vec![shielded_cb]));
        assert_eq!(bs_shielded.tx_shielding, 1);
        assert_eq!(bs_shielded.tx_transparent_only, 0);
        assert_eq!(bs_shielded.coinbase_zat, 31_250_000);
        assert_eq!(bs_shielded.orchard_inflow_zat, 125_000_000);
        assert_eq!(flows_shielded.len(), 1);
        assert_eq!(flows_shielded[0].pool, Pool::Orchard);
        assert_eq!(flows_shielded[0].direction, FlowDirection::Shield);
        assert_eq!(flows_shielded[0].amount_zat, 125_000_000);

        let (bs_v7, _) = extract_block_stats(&make_block(3_685_000, vec![v7_cb]));
        assert_eq!(bs_v7.tx_transparent_only, 1);
        assert_eq!(bs_v7.coinbase_zat, 125_000_000);
        assert_eq!(bs_v7.transparent_volume_zat, 125_000_000);
        assert_eq!(bs_v7.transparent_outputs, 2);
        assert_eq!(bs_v7.transparent_inputs, 0);
    }

    // -----------------------------------------------------------------------
    // 2. V7 valuePoolDeltas empty-list authoritativeness
    // -----------------------------------------------------------------------

    #[test]
    fn v7_empty_value_pool_deltas_is_authoritative_and_never_falls_back() {
        let tx = TxInBlock {
            txid: "v7_empty_deltas".into(),
            version: Some(7),
            value_balance: 9.0,
            value_balance_zat: Some(900_000_000),
            orchard: Some(ActionBundle {
                actions: vec![json!({}), json!({})],
                value_balance: -5.0,
                value_balance_zat: Some(-500_000_000),
            }),
            ironwood: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance: 3.0,
                value_balance_zat: Some(300_000_000),
            }),
            // Empty list `[]` is `Some(vec![])` -> authoritative zeros!
            value_pool_deltas: Some(Vec::new()),
            ..Default::default()
        };

        assert_eq!(tx.sapling_balance_zat(), 0);
        assert_eq!(tx.orchard_balance_zat(), 0);
        assert_eq!(tx.ironwood_balance_zat(), 0);
        assert_eq!(tx.fee_delta_zat(), None);
        assert_eq!(tx.nsm_delta_zat(), None);
        // Fee on V7 with empty deltas is 0 without touching prevouts.
        assert_eq!(compute_tx_fee_zat(&tx, |_, _| panic!("must not resolve")), Some(0));
        assert!(decompose_tx_pool_transfers(&tx).is_empty());

        // Verify JSON deserialization preserves `null`/absent -> None vs `[]` -> Some(vec![])
        let from_empty: TxInBlock =
            serde_json::from_value(json!({"txid": "a", "valueBalanceZat": 500, "valuePoolDeltas": []}))
                .unwrap();
        assert_eq!(from_empty.sapling_balance_zat(), 0);

        let from_null: TxInBlock =
            serde_json::from_value(json!({"txid": "b", "valueBalanceZat": 500, "valuePoolDeltas": null}))
                .unwrap();
        assert_eq!(from_null.sapling_balance_zat(), 500);

        let from_absent: TxInBlock =
            serde_json::from_value(json!({"txid": "c", "valueBalanceZat": 500})).unwrap();
        assert_eq!(from_absent.sapling_balance_zat(), 500);
    }

    // -----------------------------------------------------------------------
    // 3. PQ pqvin / pqvout accounting in volume, inputs/outputs, indices, fees
    // -----------------------------------------------------------------------

    #[test]
    fn pq_transparent_inputs_and_outputs_accounted_everywhere() {
        let tx = TxInBlock {
            txid: "pq_tx".into(),
            vin: vec![TxVin {
                txid: Some("prev_legacy".into()),
                vout: Some(0),
                ..Default::default()
            }],
            pqvin: vec![PqVin {
                txid: Some("prev_pq".into()),
                vout: Some(2),
            }],
            vout: vec![
                TxVout {
                    value_zat: Some(100_000_000),
                    n: Some(0),
                    script_pub_key: Some(ScriptPubKey {
                        addresses: vec!["t1LegacyAddr".into()],
                        script_type: Some("pubkeyhash".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                TxVout {
                    value_zat: Some(50_000_000),
                    n: None, // defaults to index 1
                    ..Default::default()
                },
            ],
            pqvout: vec![
                PqVout {
                    value_zat: Some(200_000_000),
                    n: None, // defaults to vout.len() + 0 = 2
                    script_pub_key: Some(ScriptPubKey {
                        address: Some("t3PqScriptAddr".into()),
                        script_type: Some("scripthash".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                PqVout {
                    value_zat: Some(49_990_000),
                    n: Some(3),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        assert_eq!(
            tx.transparent_inputs(),
            vec![("prev_legacy".to_string(), 0), ("prev_pq".to_string(), 2)]
        );
        assert_eq!(tx.transparent_input_count(), 2);
        assert_eq!(
            tx.transparent_outputs(),
            vec![
                (0, 100_000_000),
                (1, 50_000_000),
                (2, 200_000_000),
                (3, 49_990_000),
            ]
        );
        assert_eq!(tx.transparent_output_count(), 4);
        assert_eq!(tx.transparent_output_value_zat(), 399_990_000);

        let mut prevouts = HashMap::new();
        prevouts.insert(("prev_legacy".to_string(), 0u32), 150_000_000i64);
        prevouts.insert(("prev_pq".to_string(), 2u32), 250_000_000i64);

        let fee = compute_tx_fee_zat(&tx, |id, idx| prevouts.get(&(id.to_string(), idx)).copied());
        assert_eq!(fee, Some(10_000));

        // Missing PQ prevout must return None (never guess!)
        let partial_fee = compute_tx_fee_zat(&tx, |id, idx| {
            if id == "prev_legacy" && idx == 0 {
                Some(150_000_000)
            } else {
                None
            }
        });
        assert_eq!(partial_fee, None);

        let block = make_block(3_600_000, vec![tx]);
        let (bs, _) = extract_block_stats(&block);
        assert_eq!(bs.transparent_inputs, 2);
        assert_eq!(bs.transparent_outputs, 4);
        assert_eq!(bs.transparent_volume_zat, 399_990_000);
        assert_eq!(bs.tx_transparent_only, 1);

        let addrs = extract_block_addresses(&block);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].address, "t1LegacyAddr");
        assert_eq!(addrs[0].script_type, ScriptKind::P2pkh);
        assert_eq!(addrs[1].address, "t3PqScriptAddr");
        assert_eq!(addrs[1].script_type, ScriptKind::P2sh);
    }

    // -----------------------------------------------------------------------
    // 4. Signed valueBalance and Sprout vpub_old/vpub_new conventions
    // -----------------------------------------------------------------------

    #[test]
    fn signed_value_balance_and_sprout_vpub_conventions() {
        // Sprout: vpub_old = shield (inflow), vpub_new = deshield (outflow)
        // Prefer *Zat over float!
        let sprout_tx = TxInBlock {
            txid: "sprout_tx".into(),
            vin: vec![TxVin {
                txid: Some("p".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(200_000_000),
                ..Default::default()
            }],
            vjoinsplit: vec![
                JoinSplit {
                    vpub_old: 1.0,
                    vpub_old_zat: Some(100_000_001), // integer takes precedence over float
                    vpub_new: 0.0,
                    vpub_new_zat: None,
                },
                JoinSplit {
                    vpub_old: 0.0,
                    vpub_old_zat: None,
                    vpub_new: 2.0,
                    vpub_new_zat: None, // float fallback -> 200_000_000
                },
            ],
            ..Default::default()
        };
        assert_eq!(sprout_tx.sprout_inflow_zat(), 100_000_001);
        assert_eq!(sprout_tx.sprout_outflow_zat(), 200_000_000);

        let flow = tx_value_flow(&sprout_tx);
        assert!(flow.shields);
        assert!(flow.deshields);

        let (bs, block_flows) = extract_block_stats(&make_block(50_000, vec![sprout_tx]));
        assert_eq!(bs.joinsplit_count, 2);
        assert_eq!(bs.sprout_inflow_zat, 100_000_001);
        assert_eq!(bs.sprout_outflow_zat, 200_000_000);
        assert_eq!(bs.tx_mixed, 1);
        assert_eq!(bs.total_deshield_count, 1);
        assert_eq!(bs.round_deshield_count, 1); // 2.0 ZEC is round
        assert_eq!(block_flows.len(), 2);
    }

    // -----------------------------------------------------------------------
    // 5. FEE_THRESHOLD_ZAT = 100_000 boundary (exact 100_000 vs 100_001)
    // -----------------------------------------------------------------------

    #[test]
    fn fee_threshold_boundary_asymmetry_for_all_pools() {
        // Deshield at exact 100_000 zat -> NOT a deshield (fee-sized)
        let sap_at_threshold = TxInBlock {
            v_shielded_spend: vec![json!({})],
            value_balance_zat: Some(FEE_THRESHOLD_ZAT),
            ..Default::default()
        };
        assert_eq!(
            tx_value_flow(&sap_at_threshold),
            ValueFlow {
                shields: false,
                deshields: false
            }
        );

        // Deshield at 100_001 zat -> IS a deshield
        let sap_above_threshold = TxInBlock {
            v_shielded_spend: vec![json!({})],
            value_balance_zat: Some(FEE_THRESHOLD_ZAT + 1),
            ..Default::default()
        };
        assert_eq!(
            tx_value_flow(&sap_above_threshold),
            ValueFlow {
                shields: false,
                deshields: true
            }
        );

        // Shield at 1 zat (negative balance) -> IS a shield (no fee floor!)
        let sap_tiny_shield = TxInBlock {
            v_shielded_output: vec![json!({})],
            value_balance_zat: Some(-1),
            ..Default::default()
        };
        assert_eq!(
            tx_value_flow(&sap_tiny_shield),
            ValueFlow {
                shields: true,
                deshields: false
            }
        );

        // Sprout summed across two JoinSplits: 50_000 + 50_000 = 100_000 (not deshield),
        // vs 50_000 + 50_001 = 100_001 (deshield!).
        let sprout_exact = TxInBlock {
            vjoinsplit: vec![
                JoinSplit {
                    vpub_new_zat: Some(50_000),
                    ..Default::default()
                },
                JoinSplit {
                    vpub_new_zat: Some(50_000),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(!tx_value_flow(&sprout_exact).deshields);

        let sprout_just_over = TxInBlock {
            vjoinsplit: vec![
                JoinSplit {
                    vpub_new_zat: Some(50_000),
                    ..Default::default()
                },
                JoinSplit {
                    vpub_new_zat: Some(50_001),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(tx_value_flow(&sprout_just_over).deshields);

        // Verify block_flows also respects the exact 100_000 vs 100_001 boundary
        let (bs, flows) = extract_block_stats(&make_block(
            2_500_000,
            vec![sap_at_threshold, sap_above_threshold],
        ));
        assert_eq!(bs.sapling_outflow_zat, FEE_THRESHOLD_ZAT * 2 + 1);
        assert_eq!(bs.total_deshield_count, 1);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].amount_zat, FEE_THRESHOLD_ZAT + 1);
        assert_eq!(flows[0].tx_idx, 1);
    }

    // -----------------------------------------------------------------------
    // 6. Cross-pool Orchard -> Ironwood migration fee conservation
    // -----------------------------------------------------------------------

    #[test]
    fn orchard_to_ironwood_migration_fee_is_conserved_not_giant() {
        // Orchard releases 2,000.0002 ZEC; Ironwood absorbs 2,000.0000 ZEC;
        // true fee is 20,000 zat (0.0002 ZEC), NOT 2,000 ZEC!
        let migration_tx = TxInBlock {
            txid: "migrate_o2i".into(),
            orchard: Some(ActionBundle {
                actions: vec![json!({}), json!({})],
                value_balance_zat: Some(200_000_020_000),
                ..Default::default()
            }),
            ironwood: Some(ActionBundle {
                actions: vec![json!({}), json!({})],
                value_balance_zat: Some(-200_000_000_000),
                ..Default::default()
            }),
            ..Default::default()
        };

        let fee = compute_tx_fee_zat(&migration_tx, |_, _| panic!("no transparent inputs"));
        assert_eq!(fee, Some(20_000));

        // Classified as fully shielded (no transparent in/out)
        let block = make_block(3_430_000, vec![migration_tx]);
        let (bs, _) = extract_block_stats(&block);
        assert_eq!(bs.tx_fully_shielded, 1);
        assert_eq!(bs.orchard_actions, 2);
        assert_eq!(bs.orchard_actions_shielded, 2);
        assert_eq!(bs.ironwood_actions, 2);
        assert_eq!(bs.total_shielded_actions, 4);
        assert_eq!(bs.orchard_outflow_zat, 200_000_020_000);
        assert_eq!(bs.ironwood_inflow_zat, 200_000_000_000);

        // Ironwood attribution credits Orchard for 200_000_000_000 zat
        let (sources, txs) = extract_ironwood_attribution(&block);
        assert_eq!(
            sources,
            vec![IronwoodSourceFlow {
                height: 3_430_000,
                pool: Pool::Orchard,
                inflow_zat: 200_000_000_000,
            }]
        );
        assert_eq!(
            txs,
            vec![IronwoodTxFlow {
                height: 3_430_000,
                txid: "migrate_o2i".into(),
                inflow_zat: 200_000_000_000,
            }]
        );
    }

    // -----------------------------------------------------------------------
    // 7. Proportional max-entropy pool transfer decomposition & conservation
    // -----------------------------------------------------------------------

    #[test]
    fn proportional_pool_transfer_decomposition_and_conservation() {
        // Multi-source, multi-sink tx:
        // Sapling releases 300 ZEC, Orchard releases 700 ZEC (total src = 1000 ZEC).
        // Ironwood absorbs 600 ZEC, Transparent residual absorbs 400 ZEC (total sink = 1000 ZEC).
        // Proportional split:
        //   Sapling -> Ironwood: 300 * 600 / 1000 = 180 ZEC
        //   Sapling -> Transparent: 300 * 400 / 1000 = 120 ZEC
        //   Orchard -> Ironwood: 700 * 600 / 1000 = 420 ZEC
        //   Orchard -> Transparent: 700 * 400 / 1000 = 280 ZEC
        let z = 100_000_000i64;
        let tx = TxInBlock {
            txid: "multi_pool".into(),
            value_balance_zat: Some(300 * z),
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(700 * z),
                ..Default::default()
            }),
            ironwood: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(-600 * z),
                ..Default::default()
            }),
            ..Default::default()
        };

        let edges = decompose_tx_pool_transfers(&tx);
        assert_eq!(
            edges,
            vec![
                (Pool::Sapling, Pool::Transparent, 120 * z),
                (Pool::Sapling, Pool::Ironwood, 180 * z),
                (Pool::Orchard, Pool::Transparent, 280 * z),
                (Pool::Orchard, Pool::Ironwood, 420 * z),
            ]
        );
        // Exact conservation: sum of edges == total released == 1000 ZEC
        let total: i64 = edges.iter().map(|&(_, _, amt)| amt).sum();
        assert_eq!(total, 1000 * z);

        // Large amounts (> 10M ZEC) must not overflow i64 * i64 thanks to i128
        let huge = TxInBlock {
            txid: "whale_i128".into(),
            orchard: Some(ActionBundle {
                value_balance_zat: Some(1_000_000_000_000_000), // 10M ZEC
                ..Default::default()
            }),
            ironwood: Some(ActionBundle {
                value_balance_zat: Some(-1_000_000_000_000_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        let huge_edges = decompose_tx_pool_transfers(&huge);
        assert_eq!(
            huge_edges,
            vec![(Pool::Orchard, Pool::Ironwood, 1_000_000_000_000_000)]
        );

        // Per-block aggregation combines duplicate (from, to) edges
        let block = make_block(3_500_000, vec![tx, huge]);
        let transfers = decompose_block_pool_transfers(&block);
        let o2i = transfers
            .iter()
            .find(|t| t.from_pool == Pool::Orchard && t.to_pool == Pool::Ironwood)
            .expect("Orchard->Ironwood transfer present");
        assert_eq!(o2i.amount_zat, 420 * z + 1_000_000_000_000_000);
    }

    // -----------------------------------------------------------------------
    // 8. Activity classification & sweep detection
    // -----------------------------------------------------------------------

    #[test]
    fn sweep_detection_and_activity_leaf_classification() {
        let mut sweep_tx = TxInBlock {
            vout: vec![TxVout {
                value_zat: Some(100_000_000),
                ..Default::default()
            }],
            ..Default::default()
        };
        for i in 0..SWEEP_MIN_INPUTS {
            sweep_tx.vin.push(TxVin {
                txid: Some(format!("in{i}")),
                vout: Some(0),
                ..Default::default()
            });
        }
        assert!(is_sweep_shaped(&sweep_tx));

        // Too many outputs -> not sweep-shaped
        sweep_tx.vout.push(TxVout::default());
        sweep_tx.vout.push(TxVout::default());
        assert!(!is_sweep_shaped(&sweep_tx));

        // 4 MECE activity leaves
        assert_eq!(
            classify_activity_leaf(true, SAVINGS_MIN_SECS, false),
            ActivityBucket::ShieldedSavings
        );
        assert_eq!(
            classify_activity_leaf(true, SAVINGS_MIN_SECS - 1, true),
            ActivityBucket::ShieldedFastHop
        );
        assert_eq!(
            classify_activity_leaf(false, 100, true),
            ActivityBucket::ExchangeShaped
        );
        assert_eq!(
            classify_activity_leaf(false, 100, false),
            ActivityBucket::OrdinaryTransparent
        );
    }

    // -----------------------------------------------------------------------
    // 9. RawTransaction flatten round-trip & Deref
    // -----------------------------------------------------------------------

    #[test]
    fn raw_transaction_deserializes_and_derefs_to_tx_in_block() {
        let raw_json = json!({
            "txid": "deadbeef",
            "version": 5,
            "blockhash": "0000abc",
            "height": 3_000_000,
            "blocktime": 1_750_000_000,
            "time": 1_750_000_000,
            "vin": [{"txid": "prev1", "vout": 0}],
            "vout": [{"value": 1.5, "valueZat": 150_000_000, "n": 0}],
            "orchard": {"actions": [{}], "valueBalanceZat": -50_000_000}
        });
        let raw: RawTransaction = serde_json::from_value(raw_json).unwrap();
        assert_eq!(raw.txid(), "deadbeef");
        assert_eq!(raw.txid, "deadbeef");
        assert_eq!(raw.height, Some(3_000_000));
        assert_eq!(raw.orchard_balance_zat(), -50_000_000);
        assert!(tx_value_flow(&raw).shields);

        // Round-trip serialization must not fail on duplicate keys
        let reserialized = serde_json::to_string(&raw).unwrap();
        let reparsed: RawTransaction = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(reparsed, raw);
    }

    // -----------------------------------------------------------------------
    // 10. Real fixture deserialization (pre-NU7 and post-NU7 getblockchaininfo)
    // -----------------------------------------------------------------------

    #[test]
    fn fixture_getblockchaininfo_pre_nu7_deserializes_and_conserves_supply() {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/getblockchaininfo.json")).unwrap();
        let info: BlockchainInfo = serde_json::from_value(raw["result"].clone()).unwrap();

        assert_eq!(info.blocks, 3_284_674);
        assert_eq!(info.chain.as_deref(), Some("main"));
        assert_eq!(info.estimatedheight, Some(3_284_676));
        assert_eq!(info.value_pools.len(), 5);

        let node_info = NodeInfo {
            build: Some("v2.3.0".into()),
            subversion: Some("/Zebra:2.3.0/".into()),
            version: Some(170_120),
            blocks: Some(3_284_674),
        };
        let tip = extract_tip_snapshot(&info, Some(12_345_678.0), None, Some(&node_info));
        assert_eq!(tip.height, 3_284_674);
        assert!(tip.pools.is_conserved());
        assert_eq!(tip.pools.total_supply_zat, 1_662_193_610_304_480);
        assert_eq!(tip.pools.ironwood_zat, 0);
        assert_eq!(
            tip.shielded_supply_zat,
            2_542_447_009_822 + 61_504_303_896_368 + 451_068_193_722_926
        );
        assert!(tip.shielded_pct > 30.0 && tip.shielded_pct < 32.0);
        assert!(tip.unknown_pools.is_empty());
        assert_eq!(tip.nsm_balance_zat, None); // pre-NU7 (NSM activates at NU7_HEIGHT - 1)
        assert_eq!(tip.node_version.as_deref(), Some("v2.3.0"));
        assert_eq!(tip.network_hashps, Some(12_345_678.0));
    }

    #[test]
    fn fixture_getblockchaininfo_post_nu7_includes_ironwood_and_conserves_supply() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/getblockchaininfo_post_nu7.json"
        ))
        .unwrap();
        let info: BlockchainInfo = serde_json::from_value(raw["result"].clone()).unwrap();

        assert_eq!(info.blocks, 3_430_000);
        assert_eq!(info.value_pools.len(), 6);

        let tip = extract_tip_snapshot(&info, None, None, None);
        assert!(tip.pools.is_conserved());
        assert_eq!(tip.pools.ironwood_zat, 99_731_600_000_000);
        assert_eq!(tip.pools.total_supply_zat, 1_761_925_210_304_480);
        assert_eq!(
            tip.shielded_supply_zat,
            2_542_447_009_822 + 61_504_303_896_368 + 451_068_193_722_926 + 99_731_600_000_000
        );
        assert!(tip.unknown_pools.is_empty());
    }

    #[test]
    fn unknown_value_pool_is_reported_rather_than_silently_dropped() {
        let pools = vec![
            ValuePoolEntry {
                id: "transparent".into(),
                chain_value_zat: Some(1_000),
                ..Default::default()
            },
            ValuePoolEntry {
                id: "future_pool_nu9".into(),
                chain_value_zat: Some(500),
                ..Default::default()
            },
        ];
        let supply = ChainSupply {
            chain_value_zat: Some(1_500),
            ..Default::default()
        };
        let (parsed, unknown) = PoolBalances::from_rpc_pools(&pools, Some(&supply));
        assert_eq!(unknown, vec!["future_pool_nu9".to_string()]);
        assert!(!parsed.is_conserved());

        // Missing chainSupply must NOT fabricate total_supply_zat = sum_of_pools_zat()
        let (no_supply, unknown2) = PoolBalances::from_rpc_pools(&pools, None);
        assert_eq!(unknown2, vec!["future_pool_nu9".to_string()]);
        assert_eq!(no_supply.total_supply_zat, 0);
        assert!(!no_supply.is_conserved());
    }

    #[test]
    fn tip_snapshot_with_block_and_nsm_populates_reward_time_and_nsm() {
        let info = BlockchainInfo {
            blocks: 3_685_000,
            chain: Some("main".into()),
            bestblockhash: None, // falls back to tip_block.hash
            estimatedheight: Some(3_685_000),
            verificationprogress: Some(1.0),
            difficulty: Some(200_000_000.0),
            value_pools: vec![
                ValuePoolEntry {
                    id: "transparent".into(),
                    chain_value_zat: Some(1_000_000_000_000_000),
                    ..Default::default()
                },
                ValuePoolEntry {
                    id: "ironwood".into(),
                    chain_value_zat: Some(500_000_000_000_000),
                    ..Default::default()
                },
                ValuePoolEntry {
                    id: "fdldf".into(),
                    chain_value_zat: Some(100_000_000_000_000),
                    ..Default::default()
                },
            ],
            chain_supply: Some(ChainSupply {
                chain_value_zat: Some(1_600_000_000_000_000),
                ..Default::default()
            }),
            nsm_value_balance: Some(ValuePoolEntry {
                id: "nsm".into(),
                chain_value_zat: Some(40_000_000_000),
                ..Default::default()
            }),
        };

        let cb = TxInBlock {
            txid: "cb_nu8".into(),
            vout: vec![TxVout {
                value_zat: Some(20_000_000),
                ..Default::default()
            }],
            pqvout: vec![PqVout {
                value_zat: Some(32_083_333),
                ..Default::default()
            }],
            coinbase: Some(V7Coinbase {
                block_height: 3_685_000,
                block_subsidy_zat: 52_083_333,
                lockbox_deposits: Vec::new(),
            }),
            ..Default::default()
        };
        let tip_block = make_block(3_685_000, vec![cb]);
        let node_info = NodeInfo {
            build: None,
            subversion: Some("/Zebra:8.0.0/".into()),
            version: Some(170_140),
            blocks: Some(3_685_000),
        };

        let snap = extract_tip_snapshot(&info, Some(999.5), Some(&tip_block), Some(&node_info));
        assert_eq!(snap.best_block_hash.as_deref(), Some("0000block3685000"));
        assert_eq!(snap.block_time, Some(tip_block.time));
        assert_eq!(snap.block_reward_zat, Some(52_083_333));
        assert_eq!(snap.pools.fdldf_zat, 100_000_000_000_000);
        assert!(snap.pools.is_conserved());
        assert_eq!(snap.rpc_nsm_balance_zat, Some(40_000_000_000));
        assert!(snap.nsm_balance_zat.is_some());
        assert_eq!(snap.node_version.as_deref(), Some("/Zebra:8.0.0/"));
    }

    #[test]
    fn multi_joinsplit_sprout_per_joinsplit_flow_idx_and_parity() {
        let tx = TxInBlock {
            txid: "sprout_multi".into(),
            vin: vec![TxVin {
                txid: Some("p".into()),
                vout: Some(0),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(100_000_000),
                ..Default::default()
            }],
            vjoinsplit: vec![
                JoinSplit {
                    vpub_old_zat: Some(10_000_000),
                    vpub_new_zat: Some(50_000), // <= FEE_THRESHOLD_ZAT, still recorded per-JoinSplit
                    ..Default::default()
                },
                JoinSplit {
                    vpub_old_zat: Some(25_000_000),
                    vpub_new_zat: Some(100_000_000), // 1.0 ZEC (round)
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let (bs, flows) = extract_block_stats(&make_block(100_000, vec![tx]));
        assert_eq!(bs.joinsplit_count, 2);
        assert_eq!(bs.sprout_inflow_zat, 35_000_000);
        assert_eq!(bs.sprout_outflow_zat, 100_050_000);
        assert_eq!(bs.total_deshield_count, 2);
        assert_eq!(bs.round_deshield_count, 1);
        assert_eq!(flows.len(), 4);
        assert_eq!(flows[0].flow_idx, 0);
        assert_eq!(flows[0].direction, FlowDirection::Shield);
        assert_eq!(flows[0].amount_zat, 10_000_000);
        assert_eq!(flows[1].flow_idx, 0);
        assert_eq!(flows[1].direction, FlowDirection::Deshield);
        assert_eq!(flows[1].amount_zat, 50_000);
        assert_eq!(flows[2].flow_idx, 1);
        assert_eq!(flows[2].direction, FlowDirection::Shield);
        assert_eq!(flows[2].amount_zat, 25_000_000);
        assert_eq!(flows[3].flow_idx, 1);
        assert_eq!(flows[3].direction, FlowDirection::Deshield);
        assert_eq!(flows[3].amount_zat, 100_000_000);
    }

    #[test]
    fn v7_shielded_value_pool_deltas_without_action_arrays_marks_has_shielded() {
        // V7 tx with non-zero Orchard delta (bundleType 3) and no `orchard.actions` array.
        let v7_shield = TxInBlock {
            txid: "v7_orchard_delta_only".into(),
            version: Some(7),
            vin: vec![TxVin {
                txid: Some("prev".into()),
                vout: Some(0),
                ..Default::default()
            }],
            value_pool_deltas: Some(vec![
                ValuePoolDelta {
                    bundle_type: 0,
                    value_zat: 100_010_000,
                },
                ValuePoolDelta {
                    bundle_type: 3,
                    value_zat: -100_000_000,
                },
                ValuePoolDelta {
                    bundle_type: 5,
                    value_zat: -10_000,
                },
            ]),
            ..Default::default()
        };
        assert!(v7_shield.has_shielded());
        let (bs, flows) = extract_block_stats(&make_block(3_685_001, vec![v7_shield]));
        assert_eq!(bs.tx_shielding, 1);
        assert_eq!(bs.tx_transparent_only, 0);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].flow_idx, 0);
        assert_eq!(flows[0].pool, Pool::Orchard);

        // Zero shielded delta or transparent/fee-only deltas must NOT count as shielded.
        let v7_transparent = TxInBlock {
            txid: "v7_t_only".into(),
            version: Some(7),
            value_pool_deltas: Some(vec![
                ValuePoolDelta {
                    bundle_type: 0,
                    value_zat: 10_000,
                },
                ValuePoolDelta {
                    bundle_type: 3,
                    value_zat: 0,
                },
                ValuePoolDelta {
                    bundle_type: 5,
                    value_zat: -10_000,
                },
            ]),
            ..Default::default()
        };
        assert!(!v7_transparent.has_shielded());
    }

    #[test]
    fn i64_min_and_extreme_values_do_not_panic_in_extraction_or_fees() {
        let extreme_legacy = TxInBlock {
            txid: "extreme_legacy".into(),
            value_balance_zat: Some(i64::MIN),
            orchard: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(i64::MIN),
                ..Default::default()
            }),
            ironwood: Some(ActionBundle {
                actions: vec![json!({})],
                value_balance_zat: Some(i64::MIN),
                ..Default::default()
            }),
            ..Default::default()
        };

        let (bs, flows) = extract_block_stats(&make_block(3_600_000, vec![extreme_legacy.clone()]));
        assert_eq!(bs.sapling_inflow_zat, i64::MAX);
        assert_eq!(bs.orchard_inflow_zat, i64::MAX);
        assert_eq!(bs.ironwood_inflow_zat, i64::MAX);
        assert_eq!(flows.len(), 2);

        let edges = decompose_tx_pool_transfers(&extreme_legacy);
        assert!(!edges.is_empty());

        // Legacy fee overflowing i64 returns None instead of panicking.
        assert_eq!(compute_tx_fee_zat(&extreme_legacy, |_, _| Some(0)), None);

        // V7 fee_delta_zat == i64::MIN cannot be negated -> returns None safely.
        let extreme_v7 = TxInBlock {
            txid: "extreme_v7".into(),
            version: Some(7),
            value_pool_deltas: Some(vec![ValuePoolDelta {
                bundle_type: 5,
                value_zat: i64::MIN,
            }]),
            ..Default::default()
        };
        assert_eq!(compute_tx_fee_zat(&extreme_v7, |_, _| Some(0)), None);
    }

    #[test]
    fn unmonitored_pools_and_unknown_pools_in_block_stats() {
        // Unmonitored chainSupply -> end_pools must be None
        let unmonitored_block = BlockV2 {
            hash: "0000unmon".into(),
            height: 2_000_000,
            time: 1_700_000_000,
            size: 512,
            difficulty: 10.0,
            chain_supply: Some(ChainSupply {
                chain_value_zat: Some(1_000_000),
                chain_value: None,
                monitored: false,
            }),
            value_pools: vec![
                ValuePoolEntry {
                    id: "transparent".into(),
                    chain_value_zat: Some(1_000_000),
                    chain_value: None,
                    monitored: false,
                },
                ValuePoolEntry {
                    id: "future_pool".into(),
                    chain_value_zat: Some(42),
                    chain_value: None,
                    monitored: true,
                },
            ],
            tx: Vec::new(),
        };
        let (bs, _) = extract_block_stats(&unmonitored_block);
        assert!(bs.end_pools.is_none());
        assert_eq!(bs.unknown_pools, vec!["future_pool".to_string()]);

        // Deserializing unmonitored zcashd JSON with missing chainValueZat
        let entry: ValuePoolEntry =
            serde_json::from_value(json!({ "id": "sprout", "monitored": false })).unwrap();
        assert_eq!(entry.amount_zat(), None);

        // Deserializing float-only monitored pool falls back to zec_to_zat
        let float_entry: ValuePoolEntry =
            serde_json::from_value(json!({ "id": "sapling", "chainValue": 1.25 })).unwrap();
        assert_eq!(float_entry.amount_zat(), Some(125_000_000));
    }
}
