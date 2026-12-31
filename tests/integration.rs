//! End-to-end integration tests exercising the entire `zecstats_core` crate
//! through its public library API and compiled CLI binary.

use std::collections::{BTreeMap, HashMap};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::{Body, to_bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::NaiveDate;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use zecstats_core::consensus::{
    BLOSSOM_HEIGHT, FIRST_HALVING_HEIGHT, FOUNDERS_ADDRESSES, FOUNDERS_TOTAL_ISSUED_ZAT,
    INITIAL_NSM_BALANCE_ZAT, LAST_FR_HEIGHT, MAX_SUPPLY_ZAT, NSM_REISSUANCE_HEIGHT, NU7_HEIGHT,
    NU8_HEIGHT, Pool, SLOW_START_INTERVAL, ZATOSHIS_PER_ZEC, block_subsidy_zat,
    cumulative_scheduled_issuance_zat, nsm_balance_zat, zat_to_zec,
};
use zecstats_core::extract;
use zecstats_core::indexer::{self, SyncOptions};
use zecstats_core::metrics;
use zecstats_core::model::{
    ActionBundle, AddressBalance, BlockV2, BlockchainInfo, ChainSupply, LockboxDeposit, NodeInfo,
    PoolBalances, PqVin, PqVout, RawTransaction, ScriptPubKey, TxInBlock, TxVin, TxVout,
    V7Coinbase, ValuePoolDelta, ValuePoolEntry,
};
use zecstats_core::rpc::MockRpc;
use zecstats_core::server::{self, AppState, HealthResponse};
use zecstats_core::store::{CURSOR_ADDRESSES, Store, StoreStatus};
use zecstats_core::verify::{
    self, CheckStatus, SelfAuditReport, VerificationReport, VerifyMode, VerifyOptions,
};

const ZAT: i64 = ZATOSHIS_PER_ZEC;

// ---------------------------------------------------------------------------
// Synthetic NU7 + NU8 Multi-Day Chain Fixture
// ---------------------------------------------------------------------------

struct SeededChain {
    _tmp_dir: TempDir,
    db_path: std::path::PathBuf,
    rpc: Arc<MockRpc>,
    store: Store,
    h_start: i64,
    h_end: i64,
    day1: String,
    day2: String,
    day3: String,
}

#[allow(clippy::too_many_arguments)]
fn make_rpc_pools(
    transparent: i64,
    sprout: i64,
    sapling: i64,
    orchard: i64,
    ironwood: i64,
    lockbox: i64,
    fdldf: i64,
) -> (Vec<ValuePoolEntry>, ChainSupply) {
    let total = transparent + sprout + sapling + orchard + ironwood + lockbox + fdldf;
    let entries = vec![
        ValuePoolEntry {
            id: "transparent".into(),
            chain_value_zat: Some(transparent),
            chain_value: Some(zat_to_zec(transparent)),
            monitored: true,
        },
        ValuePoolEntry {
            id: "sprout".into(),
            chain_value_zat: Some(sprout),
            chain_value: Some(zat_to_zec(sprout)),
            monitored: true,
        },
        ValuePoolEntry {
            id: "sapling".into(),
            chain_value_zat: Some(sapling),
            chain_value: Some(zat_to_zec(sapling)),
            monitored: true,
        },
        ValuePoolEntry {
            id: "orchard".into(),
            chain_value_zat: Some(orchard),
            chain_value: Some(zat_to_zec(orchard)),
            monitored: true,
        },
        ValuePoolEntry {
            id: "ironwood".into(),
            chain_value_zat: Some(ironwood),
            chain_value: Some(zat_to_zec(ironwood)),
            monitored: true,
        },
        ValuePoolEntry {
            id: "lockbox".into(),
            chain_value_zat: Some(lockbox),
            chain_value: Some(zat_to_zec(lockbox)),
            monitored: true,
        },
        ValuePoolEntry {
            id: "fdldf".into(),
            chain_value_zat: Some(fdldf),
            chain_value: Some(zat_to_zec(fdldf)),
            monitored: true,
        },
    ];
    let cs = ChainSupply {
        chain_value_zat: Some(total),
        chain_value: Some(zat_to_zec(total)),
        monitored: true,
    };
    (entries, cs)
}

fn spk_p2pkh(addr: &str) -> ScriptPubKey {
    ScriptPubKey {
        addresses: vec![addr.to_string()],
        address: None,
        script_type: Some("pubkeyhash".to_string()),
    }
}

fn spk_p2sh_singular(addr: &str) -> ScriptPubKey {
    ScriptPubKey {
        addresses: Vec::new(),
        address: Some(addr.to_string()),
        script_type: Some("scripthash".to_string()),
    }
}

fn utc_ts(year: i32, month: u32, day: u32, h: u32, m: u32, s: u32) -> i64 {
    NaiveDate::from_ymd_opt(year, month, day)
        .expect("valid date")
        .and_hms_opt(h, m, s)
        .expect("valid time")
        .and_utc()
        .timestamp()
}

/// Build and fully sync a 4-block, 3-UTC-day synthetic chain spanning NU7
/// (`NU8_HEIGHT - 2`, `NU8_HEIGHT - 1`) and NU8 (`NU8_HEIGHT`,
/// `NU8_HEIGHT + 1`) into an on-disk `tempfile` SQLite database.
///
/// Covers:
/// - Legacy transparent coinbase, ZIP 213 shielded coinbase, and V7 NU8 coinbase
/// - Legacy `vin`/`vout` and PQ `pqvin`/`pqvout` transparent transactions
/// - V7 `valuePoolDeltas` (including empty `Some(vec![])` authoritativeness)
/// - Sapling, Orchard, and Ironwood pool crossings + Orchard->Ironwood migrations
/// - Single-input and sweep-shaped (>=15 inputs, <=2 outputs) shielding hops
/// - Dev-fund `lockbox` and NU8 `fdldf` lockbox deposits
/// - Exact NSM conservation (`cumulative_scheduled_issuance_zat - chainSupply`)
/// - Exact 0-zatoshi transparent UTXO set reconciliation
/// - All 48 mainnet Founders' Reward address balances
async fn build_and_sync_nu7_nu8_chain() -> SeededChain {
    let tmp_dir = TempDir::new().expect("create temp dir");
    let db_path = tmp_dir.path().join("zecstats-integration.db");
    let store = Store::open(&db_path).expect("open on-disk SQLite store");
    let rpc = Arc::new(MockRpc::new());

    let h0 = NU8_HEIGHT - 2; // 3_684_998 (NU7, Day 1)
    let h1 = NU8_HEIGHT - 1; // 3_684_999 (NU7, Day 1)
    let h2 = NU8_HEIGHT; // 3_685_000 (NU8, Day 2)
    let h3 = NU8_HEIGHT + 1; // 3_685_001 (NU8, Day 3)

    // Register `h0 - 1` on the previous UTC day so `verify_remote`'s
    // `incomplete_leading_date` proves Day 1 (`2026-12-16`) is complete.
    rpc.insert_block_v2(BlockV2 {
        hash: format!("0000hash_{}", h0 - 1),
        height: h0 - 1,
        time: utc_ts(2026, 12, 15, 23, 59, 0),
        size: 1_024,
        difficulty: 2_000_000.0,
        ..Default::default()
    });

    let ts0 = utc_ts(2026, 12, 16, 10, 0, 0);
    let ts1 = utc_ts(2026, 12, 16, 18, 0, 0);
    let ts2 = utc_ts(2026, 12, 17, 12, 0, 0);
    let ts3 = utc_ts(2026, 12, 18, 6, 0, 0);

    // Opening state immediately before h0 (at height h0 - 1).
    let mut nsm = INITIAL_NSM_BALANCE_ZAT + 1_000_000;
    let opening_supply = cumulative_scheduled_issuance_zat(h0 - 1) - nsm;
    let sprout = 25_000 * ZAT;
    let mut sapling = 600_000 * ZAT;
    let mut orchard = 4_500_000 * ZAT;
    let mut ironwood = 500_000 * ZAT;
    let mut lockbox = 30_000 * ZAT;
    let mut fdldf = 0i64;
    let mut transparent = opening_supply - (sprout + sapling + orchard + ironwood + lockbox + fdldf);

    // Seed pre-existing transparent UTXOs summing EXACTLY to `transparent`
    // at cursor `h0 - 1`, and register the origin transactions in MockRpc so
    // fee + activity backfills can resolve prevouts and dwell times.
    let single_val = 100 * ZAT;
    let sweep_each = 10 * ZAT;
    let sweep_count = 15usize;
    let pq_cross_val = 60 * ZAT;
    let pq_empty_val = 25 * ZAT;
    let whale_val =
        transparent - single_val - (sweep_each * sweep_count as i64) - pq_cross_val - pq_empty_val;
    assert!(whale_val > 0);

    let mut seed_utxos: Vec<(String, u32, i64, i64)> = vec![
        ("seed_single_tx".into(), 0, single_val, h0 - 10),
        ("seed_pq_tx".into(), 0, pq_cross_val, h0 - 30),
        ("seed_pq_empty_tx".into(), 0, pq_empty_val, h0 - 40),
        ("seed_whale_tx".into(), 0, whale_val, 1),
    ];
    let mut sweep_vouts = Vec::with_capacity(sweep_count);
    for idx in 0..sweep_count {
        seed_utxos.push(("seed_sweep_tx".into(), idx as u32, sweep_each, h0 - 20));
        sweep_vouts.push(TxVout {
            n: Some(idx as u32),
            value: zat_to_zec(sweep_each),
            value_zat: Some(sweep_each),
            script_pub_key: Some(spk_p2pkh(&format!("t1SweepSeed{idx:02}"))),
        });
    }
    store
        .apply_utxo_batch(&[], &seed_utxos, h0 - 1)
        .expect("seed UTXO set before h0");
    store
        .set_cursor(CURSOR_ADDRESSES, h0 - 1)
        .expect("seed address cursor before h0");

    rpc.insert_raw_tx(RawTransaction {
        blockhash: Some("0000seed_single".into()),
        height: Some(h0 - 10),
        blocktime: Some(ts0 - 3_600),
        time: Some(ts0 - 3_600),
        tx: TxInBlock {
            txid: "seed_single_tx".into(),
            vout: vec![TxVout {
                n: Some(0),
                value: zat_to_zec(single_val),
                value_zat: Some(single_val),
                script_pub_key: Some(spk_p2pkh("t1SingleSeedAddr000000000000000001")),
            }],
            ..Default::default()
        },
    });
    rpc.insert_raw_tx(RawTransaction {
        blockhash: Some("0000seed_sweep".into()),
        height: Some(h0 - 20),
        blocktime: Some(ts0 - 7_200),
        time: Some(ts0 - 7_200),
        tx: TxInBlock {
            txid: "seed_sweep_tx".into(),
            vout: sweep_vouts,
            ..Default::default()
        },
    });
    rpc.insert_raw_tx(RawTransaction {
        blockhash: Some("0000seed_pq".into()),
        height: Some(h0 - 30),
        blocktime: Some(ts2 - 5_400),
        time: Some(ts2 - 5_400),
        tx: TxInBlock {
            txid: "seed_pq_tx".into(),
            pqvout: vec![PqVout {
                n: Some(0),
                value: zat_to_zec(pq_cross_val),
                value_zat: Some(pq_cross_val),
                script_pub_key: Some(spk_p2pkh("t1PqSeedAddr0000000000000000000001")),
            }],
            ..Default::default()
        },
    });
    rpc.insert_raw_tx(RawTransaction {
        blockhash: Some("0000seed_pq_empty".into()),
        height: Some(h0 - 40),
        blocktime: Some(ts2 - 1_800),
        time: Some(ts2 - 1_800),
        tx: TxInBlock {
            txid: "seed_pq_empty_tx".into(),
            pqvout: vec![PqVout {
                n: Some(0),
                value: zat_to_zec(pq_empty_val),
                value_zat: Some(pq_empty_val),
                script_pub_key: Some(spk_p2pkh("t1PqEmptySeed000000000000000000001")),
            }],
            ..Default::default()
        },
    });

    // -----------------------------------------------------------------------
    // Block h0 (NU7, Day 1): Legacy coinbase + Sapling/Orchard crossing +
    // sweep-shaped shielding hop (15 inputs -> 1 change output + Orchard)
    // -----------------------------------------------------------------------
    let sub0 = block_subsidy_zat(h0);
    let lockbox_dep0 = 10_416_666;
    let fee0_a = 10_000;
    let fee0_b = 50_000;
    let fees0 = fee0_a + fee0_b;
    let burn0 = 36_000;
    let miner_pay0 = sub0 - lockbox_dep0 + fees0 - burn0;

    let sweep_change0 = 10 * ZAT - fee0_b;
    let sweep_shield0 = 140 * ZAT;
    let single_sap_out = 20 * ZAT;
    let single_orch_in = single_val + single_sap_out - fee0_a;

    let cb_h0 = TxInBlock {
        txid: format!("cb_{h0}"),
        version: Some(5),
        vin: vec![TxVin {
            coinbase: Some("03nu7legacy".into()),
            ..Default::default()
        }],
        vout: vec![TxVout {
            n: Some(0),
            value: zat_to_zec(miner_pay0),
            value_zat: Some(miner_pay0),
            script_pub_key: Some(spk_p2pkh("t1MinerNu7Legacy000000000000000001")),
        }],
        ..Default::default()
    };

    let tx_h0_single = TxInBlock {
        txid: "tx_h0_single_sap_orch".into(),
        version: Some(5),
        vin: vec![TxVin {
            txid: Some("seed_single_tx".into()),
            vout: Some(0),
            ..Default::default()
        }],
        v_shielded_spend: vec![json!({})],
        value_balance: zat_to_zec(single_sap_out),
        value_balance_zat: Some(single_sap_out),
        orchard: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: zat_to_zec(-single_orch_in),
            value_balance_zat: Some(-single_orch_in),
        }),
        ..Default::default()
    };

    let sweep_vins: Vec<TxVin> = (0..sweep_count)
        .map(|idx| TxVin {
            txid: Some("seed_sweep_tx".into()),
            vout: Some(idx as u32),
            ..Default::default()
        })
        .collect();
    let tx_h0_sweep = TxInBlock {
        txid: "tx_h0_sweep_hop".into(),
        version: Some(5),
        vin: sweep_vins,
        vout: vec![TxVout {
            n: Some(0),
            value: zat_to_zec(sweep_change0),
            value_zat: Some(sweep_change0),
            script_pub_key: Some(spk_p2sh_singular("t3SweepChange000000000000000000001")),
        }],
        orchard: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: zat_to_zec(-sweep_shield0),
            value_balance_zat: Some(-sweep_shield0),
        }),
        ..Default::default()
    };

    transparent += miner_pay0 + sweep_change0 - single_val - (sweep_each * sweep_count as i64);
    sapling -= single_sap_out;
    orchard += single_orch_in + sweep_shield0;
    lockbox += lockbox_dep0;
    nsm += burn0;

    let (vp0, cs0) = make_rpc_pools(transparent, sprout, sapling, orchard, ironwood, lockbox, fdldf);
    assert_eq!(nsm_balance_zat(h0, cs0.amount_zat().unwrap()), Some(nsm));

    let b0 = BlockV2 {
        hash: format!("0000hash_{h0}"),
        height: h0,
        time: ts0,
        size: 8_192,
        difficulty: 2_000_000.0,
        chain_supply: Some(cs0),
        value_pools: vp0,
        tx: vec![cb_h0, tx_h0_single, tx_h0_sweep],
    };

    // -----------------------------------------------------------------------
    // Block h1 (NU7, Day 1): ZIP 213 shielded coinbase + Orchard -> Ironwood
    // -----------------------------------------------------------------------
    let sub1 = block_subsidy_zat(h1);
    let lockbox_dep1 = 10_416_666;
    let fee1 = 20_000;
    let burn1 = 12_000;
    let cb1_orch_in = sub1 - lockbox_dep1 + fee1 - burn1;
    let mig1_orch_out = 50 * ZAT;
    let mig1_iw_in = mig1_orch_out - fee1;

    let cb_h1 = TxInBlock {
        txid: format!("cb_{h1}"),
        version: Some(5),
        vin: vec![TxVin {
            coinbase: Some("03zip213shielded".into()),
            ..Default::default()
        }],
        orchard: Some(ActionBundle {
            actions: vec![json!({})],
            value_balance: zat_to_zec(-cb1_orch_in),
            value_balance_zat: Some(-cb1_orch_in),
        }),
        ..Default::default()
    };

    let tx_h1_orch_to_iw = TxInBlock {
        txid: "tx_h1_orch_to_iw".into(),
        version: Some(6),
        orchard: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: zat_to_zec(mig1_orch_out),
            value_balance_zat: Some(mig1_orch_out),
        }),
        ironwood: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: zat_to_zec(-mig1_iw_in),
            value_balance_zat: Some(-mig1_iw_in),
        }),
        ..Default::default()
    };

    orchard += cb1_orch_in - mig1_orch_out;
    ironwood += mig1_iw_in;
    lockbox += lockbox_dep1;
    nsm += burn1;

    let (vp1, cs1) = make_rpc_pools(transparent, sprout, sapling, orchard, ironwood, lockbox, fdldf);
    assert_eq!(nsm_balance_zat(h1, cs1.amount_zat().unwrap()), Some(nsm));

    let b1 = BlockV2 {
        hash: format!("0000hash_{h1}"),
        height: h1,
        time: ts1,
        size: 6_144,
        difficulty: 2_050_000.0,
        chain_supply: Some(cs1),
        value_pools: vp1,
        tx: vec![cb_h1, tx_h1_orch_to_iw],
    };

    // -----------------------------------------------------------------------
    // Block h2 (NU8 activation, Day 2): V7 coinbase (PQ + FDLDF lockbox) +
    // V7 PQ transparent->Sapling/Ironwood tx + V7 Orchard->Ironwood migration
    // + V7 empty valuePoolDeltas authoritativeness tx
    // -----------------------------------------------------------------------
    let sub2 = block_subsidy_zat(h2);
    let fdldf_dep2 = 10_416_666;
    let fee2_a = 30_000;
    let fee2_b = 20_000;
    let fees2 = fee2_a + fee2_b;
    let burn2 = 30_000;
    let miner_pay2 = sub2 - fdldf_dep2 + fees2 - burn2;

    let pq_dest2_val = 20 * ZAT - fee2_a;
    let sap_in2 = 10 * ZAT;
    let iw_in2_t = 30 * ZAT;
    let mig2_orch_out = 25 * ZAT;
    let mig2_iw_in = mig2_orch_out - fee2_b;

    let cb_h2 = TxInBlock {
        txid: format!("cb_{h2}"),
        version: Some(7),
        pqvout: vec![PqVout {
            n: Some(0),
            value: zat_to_zec(miner_pay2),
            value_zat: Some(miner_pay2),
            script_pub_key: Some(spk_p2pkh("t1PqMinerNu80000000000000000000001")),
        }],
        coinbase: Some(V7Coinbase {
            block_height: h2 as u32,
            block_subsidy_zat: sub2,
            lockbox_deposits: vec![LockboxDeposit {
                lockbox_id: 1,
                value_zat: fdldf_dep2,
            }],
        }),
        value_pool_deltas: Some(vec![
            ValuePoolDelta {
                bundle_type: 1,
                value_zat: sub2,
            },
            ValuePoolDelta {
                bundle_type: 5,
                value_zat: fees2,
            },
            ValuePoolDelta {
                bundle_type: 6,
                value_zat: -burn2,
            },
        ]),
        ..Default::default()
    };

    let tx_h2_v7_pq_cross = TxInBlock {
        txid: "tx_h2_v7_pq_cross".into(),
        version: Some(7),
        pqvin: vec![PqVin {
            txid: Some("seed_pq_tx".into()),
            vout: Some(0),
        }],
        pqvout: vec![PqVout {
            n: Some(0),
            value: zat_to_zec(pq_dest2_val),
            value_zat: Some(pq_dest2_val),
            script_pub_key: Some(spk_p2pkh("t1PqDestAddr0000000000000000000001")),
        }],
        v_shielded_output: vec![json!({})],
        ironwood: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: 0.0,
            value_balance_zat: None,
        }),
        value_pool_deltas: Some(vec![
            ValuePoolDelta {
                bundle_type: 0,
                value_zat: pq_cross_val - pq_dest2_val,
            },
            ValuePoolDelta {
                bundle_type: 2,
                value_zat: -sap_in2,
            },
            ValuePoolDelta {
                bundle_type: 4,
                value_zat: -iw_in2_t,
            },
            ValuePoolDelta {
                bundle_type: 5,
                value_zat: -fee2_a,
            },
            ValuePoolDelta {
                bundle_type: 6,
                value_zat: -18_000,
            },
        ]),
        ..Default::default()
    };

    let tx_h2_v7_orch_to_iw = TxInBlock {
        txid: "tx_h2_v7_orch_to_iw".into(),
        version: Some(7),
        orchard: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: 0.0,
            value_balance_zat: None,
        }),
        ironwood: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: 0.0,
            value_balance_zat: None,
        }),
        value_pool_deltas: Some(vec![
            ValuePoolDelta {
                bundle_type: 3,
                value_zat: mig2_orch_out,
            },
            ValuePoolDelta {
                bundle_type: 4,
                value_zat: -mig2_iw_in,
            },
            ValuePoolDelta {
                bundle_type: 5,
                value_zat: -fee2_b,
            },
            ValuePoolDelta {
                bundle_type: 6,
                value_zat: -12_000,
            },
        ]),
        ..Default::default()
    };

    // Empty `valuePoolDeltas: Some(vec![])` MUST remain authoritative over any
    // legacy fields (proving no fallback when V7 emits an empty delta array).
    let tx_h2_v7_empty_deltas = TxInBlock {
        txid: "tx_h2_v7_empty_deltas".into(),
        version: Some(7),
        pqvin: vec![PqVin {
            txid: Some("seed_pq_empty_tx".into()),
            vout: Some(0),
        }],
        pqvout: vec![PqVout {
            n: Some(0),
            value: zat_to_zec(pq_empty_val),
            value_zat: Some(pq_empty_val),
            script_pub_key: Some(spk_p2pkh("t1PqEmptyDest000000000000000000001")),
        }],
        value_balance_zat: Some(999_999_999), // ignored because valuePoolDeltas is Some([])
        value_pool_deltas: Some(Vec::new()),
        ..Default::default()
    };

    transparent += miner_pay2 + pq_dest2_val - pq_cross_val;
    sapling += sap_in2;
    orchard -= mig2_orch_out;
    ironwood += iw_in2_t + mig2_iw_in;
    fdldf += fdldf_dep2;
    nsm += burn2;

    let (vp2, cs2) = make_rpc_pools(transparent, sprout, sapling, orchard, ironwood, lockbox, fdldf);
    assert_eq!(nsm_balance_zat(h2, cs2.amount_zat().unwrap()), Some(nsm));

    let b2 = BlockV2 {
        hash: format!("0000hash_{h2}"),
        height: h2,
        time: ts2,
        size: 10_240,
        difficulty: 2_100_000.0,
        chain_supply: Some(cs2),
        value_pools: vp2,
        tx: vec![
            cb_h2,
            tx_h2_v7_pq_cross,
            tx_h2_v7_orch_to_iw,
            tx_h2_v7_empty_deltas,
        ],
    };

    // -----------------------------------------------------------------------
    // Block h3 (NU8, Day 3 edge day): V7 coinbase + cross-block PQ shield hop
    // -----------------------------------------------------------------------
    let sub3 = block_subsidy_zat(h3);
    let fdldf_dep3 = 10_416_666;
    let fee3 = 10_000;
    let burn3 = 6_000;
    let miner_pay3 = sub3 - fdldf_dep3 + fee3 - burn3;
    let orch_in3 = pq_dest2_val - fee3;

    let cb_h3 = TxInBlock {
        txid: format!("cb_{h3}"),
        version: Some(7),
        pqvout: vec![PqVout {
            n: Some(0),
            value: zat_to_zec(miner_pay3),
            value_zat: Some(miner_pay3),
            script_pub_key: Some(spk_p2pkh("t1PqMinerNu80000000000000000000002")),
        }],
        coinbase: Some(V7Coinbase {
            block_height: h3 as u32,
            block_subsidy_zat: sub3,
            lockbox_deposits: vec![LockboxDeposit {
                lockbox_id: 1,
                value_zat: fdldf_dep3,
            }],
        }),
        value_pool_deltas: Some(vec![
            ValuePoolDelta {
                bundle_type: 1,
                value_zat: sub3,
            },
            ValuePoolDelta {
                bundle_type: 5,
                value_zat: fee3,
            },
            ValuePoolDelta {
                bundle_type: 6,
                value_zat: -burn3,
            },
        ]),
        ..Default::default()
    };

    let tx_h3_v7_shield = TxInBlock {
        txid: "tx_h3_v7_shield".into(),
        version: Some(7),
        pqvin: vec![PqVin {
            txid: Some("tx_h2_v7_pq_cross".into()),
            vout: Some(0),
        }],
        orchard: Some(ActionBundle {
            actions: vec![json!({}), json!({})],
            value_balance: 0.0,
            value_balance_zat: None,
        }),
        value_pool_deltas: Some(vec![
            ValuePoolDelta {
                bundle_type: 0,
                value_zat: pq_dest2_val,
            },
            ValuePoolDelta {
                bundle_type: 3,
                value_zat: -orch_in3,
            },
            ValuePoolDelta {
                bundle_type: 5,
                value_zat: -fee3,
            },
            ValuePoolDelta {
                bundle_type: 6,
                value_zat: -burn3,
            },
        ]),
        ..Default::default()
    };

    transparent += miner_pay3 - pq_dest2_val;
    orchard += orch_in3;
    fdldf += fdldf_dep3;
    nsm += burn3;

    let (vp3, cs3) = make_rpc_pools(transparent, sprout, sapling, orchard, ironwood, lockbox, fdldf);
    assert_eq!(nsm_balance_zat(h3, cs3.amount_zat().unwrap()), Some(nsm));

    let b3 = BlockV2 {
        hash: format!("0000hash_{h3}"),
        height: h3,
        time: ts3,
        size: 5_120,
        difficulty: 2_150_000.0,
        chain_supply: Some(cs3.clone()),
        value_pools: vp3.clone(),
        tx: vec![cb_h3, tx_h3_v7_shield],
    };

    rpc.insert_block_v2(b0)
        .insert_block_v2(b1)
        .insert_block_v2(b2)
        .insert_block_v2(b3.clone())
        .set_hashps(15_500_000.0)
        .set_node_info(NodeInfo {
            build: Some("v8.0.0-nu8".into()),
            ..Default::default()
        })
        .set_blockchain_info(BlockchainInfo {
            blocks: h3 as u64,
            chain: Some("main".into()),
            bestblockhash: Some(b3.hash.clone()),
            estimatedheight: Some(h3 as u64),
            verificationprogress: Some(1.0),
            difficulty: Some(b3.difficulty),
            value_pools: vp3,
            chain_supply: Some(cs3),
            nsm_value_balance: Some(ValuePoolEntry {
                id: "nsm".into(),
                chain_value_zat: Some(nsm),
                chain_value: Some(zat_to_zec(nsm)),
                monitored: true,
            }),
        });

    // Populate all 48 mainnet Founders' Reward addresses totaling 2,100,000 ZEC.
    let per_addr = FOUNDERS_TOTAL_ISSUED_ZAT / 48;
    let rem = FOUNDERS_TOTAL_ISSUED_ZAT - per_addr * 48;
    for (idx, addr) in FOUNDERS_ADDRESSES.iter().enumerate() {
        let received = per_addr + if idx == 0 { rem } else { 0 };
        let balance = match idx {
            0 => 500 * ZAT,
            1 => 250 * ZAT,
            _ => 0,
        };
        rpc.insert_address_balance(
            *addr,
            AddressBalance {
                balance,
                received,
            },
        );
    }

    // Run full indexer sync with every optional backfill enabled.
    let sync_opts = SyncOptions {
        from_height: Some(h0),
        to_height: Some(h3),
        batch_size: 8,
        include_fees: true,
        include_addresses: true,
        include_utxo: true,
        include_activity: true,
        include_founders: true,
    };
    let report = indexer::sync_all(rpc.as_ref(), &store, &sync_opts)
        .await
        .expect("sync_all succeeds");

    assert_eq!(report.blocks_synced, 4);
    assert_eq!(report.days_aggregated, 3);
    assert_eq!(report.fees_synced_blocks, 4);
    assert_eq!(report.addresses_synced_blocks, 4);
    assert_eq!(report.utxo_synced_blocks, 4);
    assert_eq!(report.activity_synced_blocks, 4);
    assert_eq!(report.founders_updated, 48);
    assert!(
        report.warnings.is_empty(),
        "unexpected sync warnings: {:?}",
        report.warnings
    );

    SeededChain {
        _tmp_dir: tmp_dir,
        db_path,
        rpc,
        store,
        h_start: h0,
        h_end: h3,
        day1: "2026-12-16".to_string(),
        day2: "2026-12-17".to_string(),
        day3: "2026-12-18".to_string(),
    }
}

async fn get_text(app: &Router, uri: &str) -> (StatusCode, String) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let (status, text) = get_text(app, uri).await;
    let val = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON from GET {uri}: {e} (body={text})"));
    (status, val)
}

async fn post_json(app: &Router, uri: &str, payload: &Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("invalid JSON from POST {uri}: {e}"));
    (status, val)
}

// ---------------------------------------------------------------------------
// 1. End-to-End Pipeline: Sync, Audit, Metrics, REST & JSON-RPC 2.0 Parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_pipeline_sync_audit_metrics_and_http_jsonrpc() {
    let chain = build_and_sync_nu7_nu8_chain().await;

    // 1. Local invariant self-audit must pass ALL 16 checks with 0 failures!
    let audit = verify::audit_local(Some(chain.rpc.as_ref()), Some(&chain.store))
        .await
        .expect("audit_local succeeds");
    assert!(audit.ok, "audit failed: {:#?}", audit.checks);
    assert_eq!(audit.failed, 0);
    assert_eq!(audit.warned, 0);
    assert_eq!(audit.skipped, 0);
    assert_eq!(audit.passed, 16);

    // 2. Verify specific NU7/NU8 extraction invariants directly in the store.
    let b2_stats = chain
        .store
        .get_block_stats(chain.h_start + 2)
        .unwrap()
        .expect("NU8 activation block stored");
    assert_eq!(b2_stats.tx_count, 4);
    assert_eq!(b2_stats.tx_transparent_only, 2); // V7 coinbase + V7 empty-deltas PQ tx
    assert_eq!(b2_stats.tx_shielding, 1); // V7 PQ -> Sapling/Ironwood
    assert_eq!(b2_stats.tx_fully_shielded, 1); // V7 Orchard -> Ironwood
    assert!(b2_stats.end_pools.as_ref().unwrap().fdldf_zat > 0);

    // 3. Mount Axum server router and exercise EVERY REST endpoint.
    let app = server::router(AppState::new(chain.rpc.clone(), chain.store.clone()));

    // /health
    let (st, health_val) = get_json(&app, "/health").await;
    assert_eq!(st, StatusCode::OK);
    let health: HealthResponse = serde_json::from_value(health_val).unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.service, "zecstats_core");

    // /v1/tx-by-pool.csv
    let (st, csv_body) = get_text(&app, "/v1/tx-by-pool.csv").await;
    assert_eq!(st, StatusCode::OK);
    let csv_lines: Vec<&str> = csv_body.lines().collect();
    assert_eq!(
        csv_lines[0],
        "date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx"
    );
    assert_eq!(csv_lines.len(), 4); // header + 3 UTC days

    // Exercise all 18 JSON REST endpoints and check exact parity with JSON-RPC 2.0.
    let block_height = chain.h_start as u64;
    let pairs: Vec<(String, &str, Option<Value>)> = vec![
        ("/v1/status".into(), "zecmetrics.status", None),
        ("/v1/tip".into(), "zecmetrics.tip", None),
        (
            format!("/v1/block/{block_height}"),
            "zecmetrics.block",
            Some(json!({ "height": block_height })),
        ),
        ("/v1/daily-stats".into(), "zecmetrics.dailyStats", None),
        ("/v1/nsm".into(), "zecmetrics.nsm", None),
        ("/v1/dev-fund".into(), "zecmetrics.devFund", None),
        ("/v1/ironwood".into(), "zecmetrics.ironwood", None),
        (
            "/v1/pool-transfers".into(),
            "zecmetrics.poolTransfers",
            None,
        ),
        ("/v1/fees".into(), "zecmetrics.fees", None),
        ("/v1/new-addresses".into(), "zecmetrics.newAddresses", None),
        ("/v1/shield-hops".into(), "zecmetrics.shieldHops", None),
        ("/v1/coin-age".into(), "zecmetrics.coinAge", None),
        ("/v1/utxo-cohorts".into(), "zecmetrics.utxoCohorts", None),
        ("/v1/founders".into(), "zecmetrics.founders", None),
        (
            "/v1/orchard-turnstile".into(),
            "zecmetrics.orchardTurnstile",
            None,
        ),
        ("/v1/metrics".into(), "zecmetrics.metrics", None),
        ("/v1/audit".into(), "zecmetrics.audit", None),
    ];

    let mut rest_results: BTreeMap<&str, Value> = BTreeMap::new();
    for (rest_path, rpc_method, rpc_params) in &pairs {
        let (st, rest_val) = get_json(&app, rest_path).await;
        assert_eq!(st, StatusCode::OK, "GET {rest_path} failed: {rest_val}");

        // Single JSON-RPC 2.0 request
        let mut req_obj = json!({
            "jsonrpc": "2.0",
            "id": rpc_method,
            "method": rpc_method,
        });
        if let Some(p) = rpc_params {
            req_obj["params"] = p.clone();
        }
        let (rpc_st, rpc_val) = post_json(&app, "/rpc", &req_obj).await;
        assert_eq!(rpc_st, StatusCode::OK);
        assert_eq!(rpc_val["jsonrpc"], "2.0");
        assert_eq!(rpc_val["id"], *rpc_method);
        assert!(
            rpc_val.get("error").is_none(),
            "JSON-RPC {rpc_method} errored: {rpc_val}"
        );
        assert_eq!(
            rpc_val["result"], rest_val,
            "REST {rest_path} != JSON-RPC {rpc_method}"
        );

        rest_results.insert(rpc_method, rest_val);
    }

    // Spot-check domain richness of the REST/RPC payloads.
    assert_eq!(rest_results["zecmetrics.status"]["block_count"], 4);
    assert_eq!(rest_results["zecmetrics.dailyStats"].as_array().unwrap().len(), 3);
    assert_eq!(rest_results["zecmetrics.audit"]["ok"], true);
    assert_eq!(rest_results["zecmetrics.audit"]["failed"], 0);
    assert!(rest_results["zecmetrics.ironwood"]["total_zat"].as_i64().unwrap() > 0);
    assert!(
        !rest_results["zecmetrics.poolTransfers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(rest_results["zecmetrics.fees"].as_array().unwrap().len(), 3);
    assert_eq!(
        rest_results["zecmetrics.newAddresses"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(
        !rest_results["zecmetrics.shieldHops"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Coin-age is cumulative-from-genesis and intentionally skipped on partial
    // windows (`min_height > 1`) so truncated history never produces bogus ages.
    assert!(
        rest_results["zecmetrics.coinAge"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !rest_results["zecmetrics.utxoCohorts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rest_results["zecmetrics.founders"]["unmoved"]["addresses_covered"],
        48
    );
    assert_eq!(
        rest_results["zecmetrics.orchardTurnstile"]["ever_negative"],
        false
    );
    assert_eq!(
        rest_results["zecmetrics.metrics"].as_array().unwrap().len(),
        25
    );

    // 4. Batch JSON-RPC 2.0 request (including positional params for block)
    let batch_req = json!([
        { "jsonrpc": "2.0", "id": 1, "method": "zecmetrics.status" },
        { "jsonrpc": "2.0", "id": 2, "method": "zecmetrics.block", "params": [block_height] },
        { "jsonrpc": "2.0", "id": 3, "method": "zecmetrics.nsm" },
        { "jsonrpc": "2.0", "id": 4, "method": "zecmetrics.ironwood" },
        { "jsonrpc": "2.0", "id": 5, "method": "zecmetrics.audit" }
    ]);
    let (batch_st, batch_val) = post_json(&app, "/rpc", &batch_req).await;
    assert_eq!(batch_st, StatusCode::OK);
    let batch_arr = batch_val.as_array().expect("batch array response");
    assert_eq!(batch_arr.len(), 5);
    assert_eq!(batch_arr[0]["result"], rest_results["zecmetrics.status"]);
    assert_eq!(batch_arr[1]["result"], rest_results["zecmetrics.block"]);
    assert_eq!(batch_arr[2]["result"], rest_results["zecmetrics.nsm"]);
    assert_eq!(batch_arr[3]["result"], rest_results["zecmetrics.ironwood"]);
    assert_eq!(batch_arr[4]["result"], rest_results["zecmetrics.audit"]);
}

// ---------------------------------------------------------------------------
// 2. End-to-End Remote Cross-Verification & Tamper Detection
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockZecstatsState {
    store: Store,
    tamper: Arc<AtomicBool>,
    tamper_date: String,
}

fn build_mock_zecstats_remote(state: MockZecstatsState) -> Router {
    Router::new()
        .route(
            "/api/latest-block",
            get(|State(st): State<MockZecstatsState>| async move {
                let b = st.store.latest_block().unwrap().unwrap();
                let pools = b.end_pools.unwrap();
                Json(json!({
                    "height": b.height,
                    "time": b.time,
                    "hash": b.hash,
                    "end_supply_zat": pools.total_supply_zat,
                    "end_orchard_zat": pools.orchard_zat,
                    "end_ironwood_zat": pools.ironwood_zat,
                }))
            }),
        )
        .route(
            "/api/pool-balances",
            get(|State(st): State<MockZecstatsState>| async move {
                let (min_h, max_h) = st.store.min_max_block_height().unwrap().unwrap();
                let blocks = st.store.get_block_range(min_h, max_h).unwrap();
                let rows: Vec<Value> = blocks
                    .into_iter()
                    .filter_map(|b| {
                        let p = b.end_pools?;
                        Some(json!({
                            "height": b.height,
                            "transparent_zat": p.transparent_zat,
                            "sprout_zat": p.sprout_zat,
                            "sapling_zat": p.sapling_zat,
                            "orchard_zat": p.orchard_zat,
                            "ironwood_zat": p.ironwood_zat,
                            "lockbox_zat": p.lockbox_zat,
                            "fdldf_zat": p.fdldf_zat,
                            "total_supply_zat": p.total_supply_zat,
                        }))
                    })
                    .collect();
                Json(Value::Array(rows))
            }),
        )
        .route(
            "/api/nsm",
            get(|State(st): State<MockZecstatsState>| async move {
                let daily = st.store.get_daily_stats(None, None).unwrap();
                let latest = st.store.latest_block().unwrap();
                let rep = metrics::build_nsm_report(&daily, latest.as_ref(), None);
                let dates: Vec<String> = rep.days.iter().map(|d| d.date.clone()).collect();
                let balance: Vec<f64> = rep.days.iter().map(|d| d.balance_zec).collect();
                let now = rep.now.map(|n| {
                    json!({
                        "height": n.height,
                        "balance": n.balance_zec,
                        "burned_since_nu7": n.burned_since_nu7_zec,
                    })
                });
                Json(json!({
                    "dates": dates,
                    "balance": balance,
                    "seed": rep.seed_zec,
                    "reissuance_height": NSM_REISSUANCE_HEIGHT,
                    "now": now,
                }))
            }),
        )
        .route(
            "/api/founders-reward",
            get(|State(st): State<MockZecstatsState>| async move {
                let addrs = st.store.get_founders_addresses().unwrap();
                let bal_zat: i64 = addrs.iter().map(|a| a.balance_zat).sum();
                let rec_zat: i64 = addrs.iter().map(|a| a.received_zat).sum();
                let holding: Vec<Value> = addrs
                    .iter()
                    .filter(|a| a.balance_zat > 0)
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
                        "first_height": 1,
                        "last_height": LAST_FR_HEIGHT,
                        "halving_height": FIRST_HALVING_HEIGHT,
                        "blossom_height": BLOSSOM_HEIGHT,
                        "slow_start_interval": SLOW_START_INTERVAL,
                    },
                    "schedule_zec": zat_to_zec(FOUNDERS_TOTAL_ISSUED_ZAT),
                    "unmoved": {
                        "addresses_covered": addrs.len(),
                        "balance_zec": zat_to_zec(bal_zat),
                        "received_zec": zat_to_zec(rec_zat),
                        "still_holding": holding,
                    }
                }))
            }),
        )
        .route(
            "/api/daily-stats",
            get(|State(st): State<MockZecstatsState>| async move {
                let tampered = st.tamper.load(Ordering::SeqCst);
                let daily = st.store.get_daily_stats(None, None).unwrap();
                let rows: Vec<Value> = daily
                    .into_iter()
                    .map(|d| {
                        let fudge = if tampered && d.date == st.tamper_date {
                            1
                        } else {
                            0
                        };
                        json!({
                            "date": d.date,
                            "block_count": d.block_count,
                            "tx_count": d.tx_count + fudge,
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
                            "end_supply_zat": d.end_pools.total_supply_zat + fudge,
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
                Json(Value::Array(rows))
            }),
        )
        .route(
            "/api/tx-by-pool.csv",
            get(|State(st): State<MockZecstatsState>| async move {
                let daily = st.store.get_daily_stats(None, None).unwrap();
                let csv = metrics::build_tx_by_pool_csv(&daily);
                let mut resp = (StatusCode::OK, csv).into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/csv; charset=utf-8"),
                );
                resp
            }),
        )
        .route(
            "/api/dev-fund",
            get(|State(st): State<MockZecstatsState>| async move {
                let daily = st.store.get_daily_stats(None, None).unwrap();
                let rep = metrics::build_dev_fund_report(&daily);
                Json(json!({
                    "dates": rep.days.iter().map(|d| d.date.clone()).collect::<Vec<_>>(),
                    "cumulative_in": rep.days.iter().map(|d| d.cumulative_in_zec).collect::<Vec<_>>(),
                    "cumulative_out": rep.days.iter().map(|d| d.cumulative_out_zec).collect::<Vec<_>>(),
                    "balance": rep.days.iter().map(|d| d.balance_zec).collect::<Vec<_>>(),
                    "pct_paid": rep.days.iter().map(|d| d.pct_paid).collect::<Vec<_>>(),
                    "total_in": rep.total_in_zec,
                    "total_out": rep.total_out_zec,
                    "pct_paid_now": rep.pct_paid_now,
                }))
            }),
        )
        .route(
            "/api/ironwood-sources",
            get(|State(st): State<MockZecstatsState>| async move {
                let rep = st.store.load_ironwood_report().unwrap();
                let sources: BTreeMap<String, i64> = rep
                    .sources
                    .into_iter()
                    .map(|(p, v)| (p.as_str().to_string(), v))
                    .collect();
                Json(json!({
                    "scanned_height": rep.scanned_height,
                    "total_zat": rep.total_zat,
                    "sources": sources,
                    "orchard_base_zat": rep.orchard_base_zat,
                    "orchard_migration_pct": rep.orchard_migration_pct,
                }))
            }),
        )
        .route(
            "/api/ironwood-daily",
            get(|State(st): State<MockZecstatsState>| async move {
                let days: Vec<Value> = st
                    .store
                    .get_ironwood_daily()
                    .unwrap()
                    .into_iter()
                    .map(|r| {
                        json!({
                            "date": r.date,
                            "orchard_zat": r.orchard_zat,
                            "total_zat": r.total_zat,
                            "complete": true,
                        })
                    })
                    .collect();
                Json(json!({ "days": days }))
            }),
        )
        .route(
            "/api/ironwood-tx-sizes",
            get(|State(st): State<MockZecstatsState>| async move {
                let amounts = st.store.get_ironwood_tx_amounts().unwrap();
                let dist = metrics::build_ironwood_tx_sizes(&amounts);
                let points: Vec<Value> = dist
                    .points
                    .into_iter()
                    .map(|p| json!({ "zat": p.zat, "cum": p.cum }))
                    .collect();
                Json(json!({
                    "count": dist.count,
                    "total_zat": dist.total_zat,
                    "min_zat": dist.min_zat,
                    "p10_zat": dist.p10_zat,
                    "p25_zat": dist.p25_zat,
                    "median_zat": dist.median_zat,
                    "p75_zat": dist.p75_zat,
                    "p90_zat": dist.p90_zat,
                    "p99_zat": dist.p99_zat,
                    "max_zat": dist.max_zat,
                    "points": points,
                }))
            }),
        )
        .route(
            "/api/pool-transfers",
            get(|State(st): State<MockZecstatsState>| async move {
                let rows = st.store.get_daily_pool_transfers(None, None).unwrap();
                let flows: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "date": r.date,
                            "from": r.from_pool,
                            "to": r.to_pool,
                            "zec": zat_to_zec(r.amount_zat),
                        })
                    })
                    .collect();
                Json(json!({ "days": 30, "flows": flows }))
            }),
        )
        .route(
            "/api/fee-stats",
            get(|State(st): State<MockZecstatsState>| async move {
                let rows = st.store.get_daily_fee_stats(None, None).unwrap();
                let days: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "date": r.date,
                            "tx_count": r.tx_count,
                            "mean_fee_zat": r.mean_fee_zat,
                            "min_fee_zat": r.min_fee_zat,
                            "p10_fee_zat": r.p10_fee_zat,
                            "p25_fee_zat": r.p25_fee_zat,
                            "median_fee_zat": r.median_fee_zat,
                            "p75_fee_zat": r.p75_fee_zat,
                            "p90_fee_zat": r.p90_fee_zat,
                            "p99_fee_zat": r.p99_fee_zat,
                            "max_fee_zat": r.max_fee_zat,
                            "complete": true,
                        })
                    })
                    .collect();
                Json(json!({ "days": days }))
            }),
        )
        .route(
            "/api/new-addresses",
            get(|State(st): State<MockZecstatsState>| async move {
                let rows = st.store.get_daily_new_addresses(None, None).unwrap();
                let days: Vec<Value> = rows
                    .into_iter()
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
            }),
        )
        .route(
            "/api/shield-hops",
            get(
                |State(st): State<MockZecstatsState>,
                 Query(q): Query<HashMap<String, String>>| async move {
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
                        .into_iter()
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
                        "days": days
                    }))
                },
            ),
        )
        .route(
            "/api/utxo-cohorts",
            get(|State(st): State<MockZecstatsState>| async move {
                let rows = st.store.get_utxo_cohorts(None, None).unwrap();
                let items: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "date": r.date,
                            "cohort": r.cohort,
                            "total_zat": r.total_zat,
                            "utxo_count": r.utxo_count,
                        })
                    })
                    .collect();
                Json(Value::Array(items))
            }),
        )
        .with_state(state)
}

#[tokio::test]
async fn end_to_end_remote_verify_pass_and_tamper_detection() {
    let chain = build_and_sync_nu7_nu8_chain().await;
    let tamper = Arc::new(AtomicBool::new(false));

    let remote_app = build_mock_zecstats_remote(MockZecstatsState {
        store: chain.store.clone(),
        tamper: Arc::clone(&tamper),
        tamper_date: chain.day1.clone(),
    });

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local ephemeral port");
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, remote_app).await;
    });

    // 1. Direct `verify::verify_remote` against clean remote server -> ALL 15 endpoints PASS!
    let opts = VerifyOptions {
        base_url: base_url.clone(),
        mode: VerifyMode::Full,
        sample_pool_blocks: 10,
        ..VerifyOptions::default()
    };
    let clean_report = verify::verify_remote(chain.rpc.as_ref(), &chain.store, &opts)
        .await
        .expect("verify_remote clean run");
    assert!(clean_report.ok, "clean verify failed: {clean_report:#?}");
    assert_eq!(clean_report.failed_endpoints, 0);
    // 13 pass; /api/ironwood-sources and /api/ironwood-tx-sizes skip cleanly when
    // the local cache starts after IRONWOOD_HEIGHT (preventing partial-window false failures).
    assert_eq!(clean_report.skipped_endpoints, 2);
    assert_eq!(clean_report.passed_endpoints, 13);
    let total_mismatches: usize = clean_report
        .endpoints
        .iter()
        .map(|e| e.mismatches.len())
        .sum();
    assert_eq!(total_mismatches, 0);

    // 2. Also verify via `POST /v1/verify` on `server::router` (with
    //    `allow_any_verify_target = true` for the local loopback mock server).
    let api_router = server::router(
        AppState::new(chain.rpc.clone(), chain.store.clone()).with_verify_policy(true, vec![]),
    );
    let (st, verify_val) = post_json(
        &api_router,
        "/v1/verify",
        &json!({
            "base_url": base_url,
            "mode": "full",
            "sample_pool_blocks": 10
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let http_report: VerificationReport = serde_json::from_value(verify_val).unwrap();
    assert!(http_report.ok);
    assert_eq!(http_report.failed_endpoints, 0);
    assert_eq!(http_report.passed_endpoints, 13);

    // 3. Flip tamper switch (+1 zatoshi on end_supply_zat and +1 on tx_count for day1)
    //    and verify `verify_remote` catches BOTH exact diffs!
    tamper.store(true, Ordering::SeqCst);
    let tampered_report = verify::verify_remote(chain.rpc.as_ref(), &chain.store, &opts)
        .await
        .expect("verify_remote tampered run");
    assert!(!tampered_report.ok);
    assert_eq!(tampered_report.failed_endpoints, 1);

    let daily_ep = tampered_report
        .endpoints
        .iter()
        .find(|e| e.endpoint == "/api/daily-stats")
        .expect("/api/daily-stats entry present");
    assert_eq!(daily_ep.status, CheckStatus::Fail);

    let supply_diff = daily_ep
        .mismatches
        .iter()
        .find(|m| m.scope == chain.day1 && m.field == "end_supply_zat")
        .expect("must catch exact +1 zatoshi end_supply_zat tamper");
    assert_eq!(supply_diff.delta.as_deref(), Some("+1"));

    let tx_diff = daily_ep
        .mismatches
        .iter()
        .find(|m| m.scope == chain.day1 && m.field == "tx_count")
        .expect("must catch exact +1 tx_count tamper");
    assert_eq!(tx_diff.delta.as_deref(), Some("+1"));

    server_handle.abort();
}

// ---------------------------------------------------------------------------
// 3. Real Node Fixtures Supply Conservation & Audit
// ---------------------------------------------------------------------------

fn load_fixture_blockchain_info(filename: &str) -> BlockchainInfo {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(filename);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading fixture {}: {e}", path.display()));
    let envelope: Value = serde_json::from_str(&raw).expect("valid JSON fixture envelope");
    serde_json::from_value(envelope["result"].clone()).expect("valid BlockchainInfo result")
}

#[tokio::test]
async fn real_node_fixtures_supply_and_audit() {
    // Fixture A: Real mainnet NU6.1 Zebra getblockchaininfo (height 3_284_674)
    let info_pre = load_fixture_blockchain_info("getblockchaininfo.json");
    let rpc_pre = MockRpc::new();
    rpc_pre.set_blockchain_info(info_pre.clone());

    let snap_pre = extract::extract_tip_snapshot(&info_pre, None, None, None);
    assert_eq!(snap_pre.height, 3_284_674);
    assert!(snap_pre.pools.is_conserved());
    assert_eq!(
        snap_pre.pools.sum_of_pools_zat(),
        snap_pre.pools.total_supply_zat
    );
    assert!(snap_pre.pools.total_supply_zat > 0);
    assert!(snap_pre.pools.total_supply_zat < MAX_SUPPLY_ZAT);
    assert_eq!(snap_pre.pools.ironwood_zat, 0);
    assert!(snap_pre.pools.transparent_zat >= 0);
    assert!(snap_pre.pools.sprout_zat >= 0);
    assert!(snap_pre.pools.sapling_zat >= 0);
    assert!(snap_pre.pools.orchard_zat >= 0);
    assert!(snap_pre.pools.lockbox_zat >= 0);

    let audit_pre = verify::audit_local(Some(&rpc_pre), None)
        .await
        .expect("audit_local pre-NU7 fixture");
    assert!(audit_pre.ok, "pre-NU7 audit failed: {:#?}", audit_pre.checks);
    assert_eq!(audit_pre.failed, 0);
    let check_status = |rep: &SelfAuditReport, id: &str| {
        rep.checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing check {id}"))
            .status
    };
    assert_eq!(
        check_status(&audit_pre, "tip_supply_conservation"),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&audit_pre, "tip_supply_cap_and_nonneg"),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&audit_pre, "tip_unknown_pools"),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&audit_pre, "tip_nsm_identity"),
        CheckStatus::Skip
    );

    // Fixture B: Post-Ironwood getblockchaininfo (height 3_430_000, includes Ironwood pool)
    let info_iw = load_fixture_blockchain_info("getblockchaininfo_post_nu7.json");
    let rpc_iw = MockRpc::new();
    rpc_iw.set_blockchain_info(info_iw.clone());

    let (pools_iw, unknown_iw) =
        PoolBalances::from_rpc_pools(&info_iw.value_pools, info_iw.chain_supply.as_ref());
    assert!(unknown_iw.is_empty());
    assert!(pools_iw.is_conserved());
    assert_eq!(pools_iw.ironwood_zat, 99_731_600_000_000);
    assert_eq!(
        pools_iw.shielded_zat(),
        pools_iw.sprout_zat + pools_iw.sapling_zat + pools_iw.orchard_zat + pools_iw.ironwood_zat
    );

    let snap_iw = extract::extract_tip_snapshot(&info_iw, None, None, None);
    assert_eq!(snap_iw.height, 3_430_000);
    assert_eq!(snap_iw.pools, pools_iw);
    assert!(snap_iw.pools.total_supply_zat > 0 && snap_iw.pools.total_supply_zat < MAX_SUPPLY_ZAT);
    assert!(snap_iw.height < NU7_HEIGHT as u64);

    let audit_iw = verify::audit_local(Some(&rpc_iw), None)
        .await
        .expect("audit_local post-Ironwood fixture");
    assert!(audit_iw.ok, "post-Ironwood audit failed: {:#?}", audit_iw.checks);
    assert_eq!(audit_iw.failed, 0);
    assert_eq!(
        check_status(&audit_iw, "tip_supply_conservation"),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&audit_iw, "tip_supply_cap_and_nonneg"),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&audit_iw, "tip_unknown_pools"),
        CheckStatus::Pass
    );
}

// ---------------------------------------------------------------------------
// 4. CLI Binary Smoke Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cli_binary_help_and_offline_audit() {
    let chain = build_and_sync_nu7_nu8_chain().await;
    let bin = env!("CARGO_BIN_EXE_zecstats_core");

    // 1. `--help` exits 0 and lists core subcommands.
    let help_out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("spawn zecstats_core --help");
    assert!(
        help_out.status.success(),
        "--help failed: stderr={}",
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help_stdout = String::from_utf8(help_out.stdout).unwrap();
    for expected in ["zecstats_core", "tip", "block", "sync", "metrics", "audit", "verify", "serve"] {
        assert!(
            help_stdout.contains(expected),
            "--help missing '{expected}':\n{help_stdout}"
        );
    }

    // 2. `audit --offline --db <tempdb> --json` exits 0 with valid JSON report (`ok == true`).
    let audit_out = Command::new(bin)
        .args(["audit", "--offline", "--db"])
        .arg(&chain.db_path)
        .arg("--json")
        .output()
        .expect("spawn zecstats_core audit --offline --json");
    assert!(
        audit_out.status.success(),
        "audit --offline failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&audit_out.stdout),
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit_report: SelfAuditReport = serde_json::from_slice(&audit_out.stdout)
        .expect("audit --json emits valid SelfAuditReport JSON on stdout");
    assert!(audit_report.ok);
    assert_eq!(audit_report.failed, 0);
    assert_eq!(audit_report.passed, 12); // 12 SQLite + consensus checks pass offline
    assert_eq!(audit_report.skipped, 4); // 4 live RPC checks skipped offline

    // 3. `metrics status --db <tempdb> --json` exits 0 with valid StoreStatus JSON.
    let status_out = Command::new(bin)
        .args(["metrics", "status", "--db"])
        .arg(&chain.db_path)
        .arg("--json")
        .output()
        .expect("spawn zecstats_core metrics status --json");
    assert!(
        status_out.status.success(),
        "metrics status failed: stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status: StoreStatus = serde_json::from_slice(&status_out.stdout)
        .expect("metrics status --json emits valid StoreStatus JSON on stdout");
    assert_eq!(status.block_count, 4);
    assert_eq!(status.daily_count, 3);
    assert_eq!(status.min_height, Some(chain.h_start));
    assert_eq!(status.max_height, Some(chain.h_end));
    assert_eq!(status.founders_covered, 48);

    // 4. `metrics tx-by-pool-csv --db <tempdb>` emits pure CSV on stdout.
    let csv_out = Command::new(bin)
        .args(["metrics", "tx-by-pool-csv", "--db"])
        .arg(&chain.db_path)
        .output()
        .expect("spawn zecstats_core metrics tx-by-pool-csv");
    assert!(csv_out.status.success());
    let csv = String::from_utf8(csv_out.stdout).unwrap();
    assert!(csv.starts_with("date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx\n"));
    assert!(csv.contains(&chain.day1));
    assert!(csv.contains(&chain.day2));
    assert!(csv.contains(&chain.day3));

    // Reference `Pool` so the import is verified against the public enum.
    assert_eq!(Pool::Ironwood.as_str(), "ironwood");
}

// ---------------------------------------------------------------------------
// 5. Carbon Audit Security & Edge-Case Integration Guarantees
// ---------------------------------------------------------------------------

#[tokio::test]
async fn security_ssrf_jsonrpc_error_codes_heavy_gate_and_partial_orchard() {
    let chain = build_and_sync_nu7_nu8_chain().await;
    // Default AppState has `allow_any_verify_target == false`
    let state = AppState::new(chain.rpc.clone(), chain.store.clone());
    let app = server::router(state.clone());

    // 1. SSRF rejection on `/v1/verify` for loopback, link-local metadata,
    //    userinfo, and unlisted origins when `allow_any_verify_target == false`.
    for target in [
        "http://127.0.0.1:9999",
        "http://169.254.169.254",
        "https://attacker.example.com",
        "https://user:pass@zecstats.com",
    ] {
        let (st, body) = post_json(&app, "/v1/verify", &json!({ "base_url": target })).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected SSRF rejection for {target}, got {body}"
        );
    }

    // 2. JSON-RPC `-32004` (`Not found`) on missing block height.
    let (rpc_st, rpc_val) = post_json(
        &app,
        "/rpc",
        &json!({
            "jsonrpc": "2.0",
            "id": "missing-block",
            "method": "zecmetrics.block",
            "params": { "height": 999_999_999 }
        }),
    )
    .await;
    assert_eq!(rpc_st, StatusCode::OK);
    assert_eq!(rpc_val["error"]["code"], -32004);
    assert_eq!(rpc_val["error"]["message"], "Not found");

    // 3. Non-blocking `/v1/audit` succeeds and respects the `heavy_op_gate`
    //    concurrency limit (returning 429 / -32029 when already held).
    let (st, audit_val) = get_json(&app, "/v1/audit").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(audit_val["ok"], true);

    let held_permit = state
        .heavy_op_gate
        .clone()
        .try_acquire_owned()
        .expect("acquire heavy_op_gate");
    let (busy_st, _) = get_json(&app, "/v1/audit").await;
    assert_eq!(busy_st, StatusCode::TOO_MANY_REQUESTS);

    let (rpc_busy_st, rpc_busy_val) = post_json(
        &app,
        "/rpc",
        &json!({
            "jsonrpc": "2.0",
            "id": "busy-audit",
            "method": "zecmetrics.audit"
        }),
    )
    .await;
    assert_eq!(rpc_busy_st, StatusCode::OK);
    assert_eq!(rpc_busy_val["error"]["code"], -32029);
    drop(held_permit);

    // 4. Partial-window `OrchardTurnstileReport`: our synthetic chain starts
    //    post-NU5 (`h0 = NU8_HEIGHT - 2`), so `covers_activation == false`.
    let daily = chain.store.get_daily_stats(None, None).unwrap();
    let turnstile = metrics::build_orchard_turnstile_report(&daily);
    assert!(!turnstile.covers_activation);
    assert!(!turnstile.ever_negative);
    assert!(turnstile.min_balance_zat > 0);
}
