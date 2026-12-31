//! RPC wire types and domain output models for `zec-metrics`.
//!
//! All monetary values are represented internally as signed 64-bit integer
//! zatoshis (`i64`, where `1 ZEC = 100_000_000 zat`). Floating-point ZEC
//! fields returned by legacy RPC endpoints are converted immediately on read
//! via [`crate::consensus::zec_to_zat`], and exact integer `*Zat` fields are
//! always preferred whenever present.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize};

use crate::consensus::{Pool, zec_to_zat};

/// Deserialize either a missing/null field or a concrete value using `Default`.
///
/// Used on `Vec<T>` fields in RPC responses so that an explicit JSON `null`
/// (which nodes occasionally emit for empty collections) parses cleanly as an
/// empty vector rather than failing the whole response.
///
/// Intentionally NOT used on `TxInBlock::value_pool_deltas`, where the
/// distinction between `None` (absent/null — legacy v1–v6 transaction) and
/// `Some(vec![])` (present empty array — V7/NU8 transaction with all-zero
/// deltas) is consensus-significant.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// RPC Wire Types
// ---------------------------------------------------------------------------

/// A single entry in `valuePools` (or `nsmValueBalance`) returned by
/// `getblockchaininfo` and `getblock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValuePoolEntry {
    pub id: String,
    #[serde(rename = "chainValueZat", default)]
    pub chain_value_zat: Option<i64>,
    #[serde(rename = "chainValue", default)]
    pub chain_value: Option<f64>,
    #[serde(default = "default_true")]
    pub monitored: bool,
}

impl Default for ValuePoolEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            chain_value_zat: None,
            chain_value: None,
            monitored: true,
        }
    }
}

impl ValuePoolEntry {
    /// Returns the pool value in integer zatoshis when monitored and present,
    /// preferring exact `chainValueZat` over float `chainValue`. Returns `None`
    /// when `monitored` is `false` or both value fields are absent.
    pub fn amount_zat(&self) -> Option<i64> {
        if !self.monitored {
            return None;
        }
        self.chain_value_zat
            .or_else(|| self.chain_value.map(zec_to_zat))
    }
}

/// Top-level `chainSupply` object returned by `getblockchaininfo` / `getblock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChainSupply {
    #[serde(rename = "chainValueZat", default)]
    pub chain_value_zat: Option<i64>,
    #[serde(rename = "chainValue", default)]
    pub chain_value: Option<f64>,
    #[serde(default = "default_true")]
    pub monitored: bool,
}

impl Default for ChainSupply {
    fn default() -> Self {
        Self {
            chain_value_zat: None,
            chain_value: None,
            monitored: true,
        }
    }
}

impl ChainSupply {
    /// Returns the total chain supply in integer zatoshis when monitored and
    /// present, preferring exact `chainValueZat` over float `chainValue`.
    /// Returns `None` when `monitored` is `false` or both value fields are
    /// absent.
    pub fn amount_zat(&self) -> Option<i64> {
        if !self.monitored {
            return None;
        }
        self.chain_value_zat
            .or_else(|| self.chain_value.map(zec_to_zat))
    }
}

/// Response payload of `getblockchaininfo`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BlockchainInfo {
    pub blocks: u64,
    #[serde(default)]
    pub chain: Option<String>,
    #[serde(default)]
    pub bestblockhash: Option<String>,
    #[serde(default)]
    pub estimatedheight: Option<u64>,
    #[serde(default)]
    pub verificationprogress: Option<f64>,
    #[serde(default)]
    pub difficulty: Option<f64>,
    #[serde(rename = "valuePools", default, deserialize_with = "deserialize_null_default")]
    pub value_pools: Vec<ValuePoolEntry>,
    #[serde(rename = "chainSupply", default)]
    pub chain_supply: Option<ChainSupply>,
    /// Top-level NSM value balance (Zebra 8.0.0+ / NU8). Reported separately
    /// from `valuePools` and `chainSupply`.
    #[serde(rename = "nsmValueBalance", default)]
    pub nsm_value_balance: Option<ValuePoolEntry>,
}

/// Response payload of `getinfo` (or `getnetworkinfo`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct NodeInfo {
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub subversion: Option<String>,
    #[serde(default)]
    pub version: Option<u64>,
    #[serde(default)]
    pub blocks: Option<u64>,
}

impl NodeInfo {
    /// Returns a clean display version string for the node.
    ///
    /// Prefers `build` (e.g. `"v5.0.0"`), falls back to `subversion`
    /// (e.g. `"/Zebra:5.0.0/"`), and finally to numeric `version`.
    pub fn display_version(&self) -> Option<String> {
        self.build
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.subversion.as_deref().filter(|s| !s.is_empty()))
            .map(ToOwned::to_owned)
            .or_else(|| self.version.map(|v| v.to_string()))
    }
}

/// Response payload of `getaddressbalance`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AddressBalance {
    pub balance: i64,
    pub received: i64,
}

/// Response payload of `getblockheader` (verbosity=1).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BlockHeader {
    pub hash: String,
    pub height: i64,
    pub time: i64,
    #[serde(default)]
    pub difficulty: Option<f64>,
}

/// Response payload of `getblock` with verbosity=1 (header + pool summaries,
/// no full transaction objects).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BlockV1 {
    pub hash: String,
    pub height: i64,
    pub time: i64,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub difficulty: f64,
    #[serde(rename = "chainSupply", default)]
    pub chain_supply: Option<ChainSupply>,
    #[serde(rename = "valuePools", default, deserialize_with = "deserialize_null_default")]
    pub value_pools: Vec<ValuePoolEntry>,
}

/// Response payload of `getblock` with verbosity=2 (includes full decoded
/// transactions).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BlockV2 {
    pub hash: String,
    pub height: i64,
    pub time: i64,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub difficulty: f64,
    #[serde(rename = "chainSupply", default)]
    pub chain_supply: Option<ChainSupply>,
    #[serde(rename = "valuePools", default, deserialize_with = "deserialize_null_default")]
    pub value_pools: Vec<ValuePoolEntry>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tx: Vec<TxInBlock>,
}

/// Response payload of `getrawtransaction` (verbosity=1).
///
/// Flattens [`TxInBlock`] and implements [`Deref<Target = TxInBlock>`] so that
/// every field (including `txid`) and every extractor in [`crate::extract`]
/// works directly on a `RawTransaction` or `&raw.tx`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct RawTransaction {
    #[serde(default)]
    pub blockhash: Option<String>,
    #[serde(default)]
    pub height: Option<i64>,
    #[serde(default)]
    pub blocktime: Option<i64>,
    #[serde(default)]
    pub time: Option<i64>,
    #[serde(flatten)]
    pub tx: TxInBlock,
}

impl RawTransaction {
    /// Transaction ID convenience accessor.
    pub fn txid(&self) -> &str {
        &self.tx.txid
    }
}

impl Deref for RawTransaction {
    type Target = TxInBlock;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

/// Legacy transparent input (`vin[]`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TxVin {
    #[serde(default)]
    pub coinbase: Option<String>,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub vout: Option<u32>,
}

/// Transparent output `scriptPubKey` metadata.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ScriptPubKey {
    /// Legacy plural array emitted by `zcashd` and older Zebra versions.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub addresses: Vec<String>,
    /// Singular address emitted by newer Zebra / Bitcoin-Core-style responses.
    #[serde(default)]
    pub address: Option<String>,
    #[serde(rename = "type", default)]
    pub script_type: Option<String>,
}

impl ScriptPubKey {
    /// Returns the first non-empty destination address, checking `addresses[0]`
    /// then singular `address`.
    pub fn primary_address(&self) -> Option<&str> {
        let addr = self
            .addresses
            .first()
            .map(String::as_str)
            .or(self.address.as_deref())?;
        if addr.is_empty() {
            None
        } else {
            Some(addr)
        }
    }
}

/// Legacy transparent output (`vout[]`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TxVout {
    #[serde(default)]
    pub value: f64,
    #[serde(rename = "valueZat", default)]
    pub value_zat: Option<i64>,
    #[serde(default)]
    pub n: Option<u32>,
    #[serde(rename = "scriptPubKey", default)]
    pub script_pub_key: Option<ScriptPubKey>,
}

impl TxVout {
    /// Exact output value in zatoshis, preferring `valueZat` over float `value`.
    pub fn amount_zat(&self) -> i64 {
        self.value_zat.unwrap_or_else(|| zec_to_zat(self.value))
    }
}

/// Post-quantum transparent input (`pqvin[]`, NU7+/NU8).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PqVin {
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub vout: Option<u32>,
}

/// Post-quantum transparent output (`pqvout[]`, NU7+/NU8).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PqVout {
    #[serde(default)]
    pub value: f64,
    #[serde(rename = "valueZat", default)]
    pub value_zat: Option<i64>,
    #[serde(default)]
    pub n: Option<u32>,
    #[serde(rename = "scriptPubKey", default)]
    pub script_pub_key: Option<ScriptPubKey>,
}

impl PqVout {
    /// Exact output value in zatoshis, preferring `valueZat` over float `value`.
    pub fn amount_zat(&self) -> i64 {
        self.value_zat.unwrap_or_else(|| zec_to_zat(self.value))
    }
}

/// Sprout JoinSplit description (`vjoinsplit[]`).
///
/// Convention: `vpub_old` flows INTO Sprout (shielding / absorbing), and
/// `vpub_new` flows OUT OF Sprout (deshielding / releasing).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct JoinSplit {
    #[serde(rename = "vpub_old", default)]
    pub vpub_old: f64,
    #[serde(rename = "vpub_oldZat", default)]
    pub vpub_old_zat: Option<i64>,
    #[serde(rename = "vpub_new", default)]
    pub vpub_new: f64,
    #[serde(rename = "vpub_newZat", default)]
    pub vpub_new_zat: Option<i64>,
}

impl JoinSplit {
    /// Value entering Sprout (shielded) in zatoshis, preferring `vpub_oldZat`.
    pub fn inflow_zat(&self) -> i64 {
        self.vpub_old_zat
            .unwrap_or_else(|| zec_to_zat(self.vpub_old))
    }

    /// Value leaving Sprout (deshielded) in zatoshis, preferring `vpub_newZat`.
    pub fn outflow_zat(&self) -> i64 {
        self.vpub_new_zat
            .unwrap_or_else(|| zec_to_zat(self.vpub_new))
    }
}

/// Shared bundle shape for Orchard (NU5) and Ironwood (NU7).
///
/// Signed value balance convention: positive = value RELEASED by the pool
/// (outflow), negative = value ABSORBED into the pool (inflow).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ActionBundle {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub actions: Vec<serde_json::Value>,
    #[serde(rename = "valueBalance", default)]
    pub value_balance: f64,
    #[serde(rename = "valueBalanceZat", default)]
    pub value_balance_zat: Option<i64>,
}

impl ActionBundle {
    /// Signed bundle balance in zatoshis, preferring `valueBalanceZat`.
    pub fn balance_zat(&self) -> i64 {
        self.value_balance_zat
            .unwrap_or_else(|| zec_to_zat(self.value_balance))
    }
}

/// V7 (NU8) explicit value-pool delta entry (`valuePoolDeltas[]`).
///
/// Standard `bundleType` values:
/// - `0`: transparent (spent − created)
/// - `1`: coinbase
/// - `2`: Sapling
/// - `3`: Orchard
/// - `4`: Ironwood
/// - `5`: fee (negative on non-coinbase, positive fees collected on coinbase)
/// - `6`: NSM (ZIP 233; negative removes value from circulation)
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ValuePoolDelta {
    #[serde(rename = "bundleType")]
    pub bundle_type: u64,
    #[serde(rename = "valueZat")]
    pub value_zat: i64,
}

/// V7 coinbase lockbox deposit entry.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct LockboxDeposit {
    #[serde(rename = "lockboxId", default)]
    pub lockbox_id: u64,
    #[serde(rename = "valueZat", default)]
    pub value_zat: i64,
}

/// V7 (NU8) coinbase bundle object. Present only on V7 coinbase transactions.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct V7Coinbase {
    #[serde(rename = "blockHeight", default)]
    pub block_height: u32,
    #[serde(rename = "blockSubsidyZat", default)]
    pub block_subsidy_zat: i64,
    #[serde(
        rename = "lockboxDeposits",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub lockbox_deposits: Vec<LockboxDeposit>,
}

/// Decoded transaction inside `getblock` verbosity=2 (v1 through v7/NU8).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TxInBlock {
    #[serde(default)]
    pub txid: String,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub vin: Vec<TxVin>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub vout: Vec<TxVout>,
    #[serde(rename = "pqvin", default, deserialize_with = "deserialize_null_default")]
    pub pqvin: Vec<PqVin>,
    #[serde(rename = "pqvout", default, deserialize_with = "deserialize_null_default")]
    pub pqvout: Vec<PqVout>,
    #[serde(rename = "vjoinsplit", default, deserialize_with = "deserialize_null_default")]
    pub vjoinsplit: Vec<JoinSplit>,
    #[serde(
        rename = "vShieldedSpend",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub v_shielded_spend: Vec<serde_json::Value>,
    #[serde(
        rename = "vShieldedOutput",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub v_shielded_output: Vec<serde_json::Value>,
    #[serde(rename = "valueBalance", default)]
    pub value_balance: f64,
    #[serde(rename = "valueBalanceZat", default)]
    pub value_balance_zat: Option<i64>,
    #[serde(default)]
    pub orchard: Option<ActionBundle>,
    #[serde(default)]
    pub ironwood: Option<ActionBundle>,
    /// V7 (NU8) value-pool deltas. `Some` (even `Some(vec![])`) is
    /// authoritative and MUST NOT fall back to legacy bundle balance fields.
    #[serde(rename = "valuePoolDeltas", default)]
    pub value_pool_deltas: Option<Vec<ValuePoolDelta>>,
    /// V7 (NU8) coinbase bundle. Present only on a V7 coinbase transaction.
    #[serde(default)]
    pub coinbase: Option<V7Coinbase>,
}

impl TxInBlock {
    /// Returns `true` if this is a coinbase transaction in any Zcash format:
    /// legacy `vin[0].coinbase`, V7 `coinbase` object, or a `bundleType == 1`
    /// entry in `valuePoolDeltas`.
    pub fn is_coinbase(&self) -> bool {
        self.coinbase.is_some()
            || self
                .value_pool_deltas
                .as_ref()
                .is_some_and(|deltas| deltas.iter().any(|d| d.bundle_type == 1))
            || self.vin.first().and_then(|v| v.coinbase.as_ref()).is_some()
    }

    fn delta(&self, bundle_type: u64) -> Option<i64> {
        self.value_pool_deltas.as_ref().and_then(|deltas| {
            deltas
                .iter()
                .find(|d| d.bundle_type == bundle_type)
                .map(|d| d.value_zat)
        })
    }

    /// Sapling signed value balance in zatoshis (positive = released from
    /// Sapling, negative = absorbed into Sapling).
    ///
    /// When `value_pool_deltas` is `Some` (even empty `[]`), it is
    /// authoritative (`bundleType == 2`) and never falls back to legacy fields.
    pub fn sapling_balance_zat(&self) -> i64 {
        if self.value_pool_deltas.is_some() {
            self.delta(2).unwrap_or(0)
        } else {
            self.value_balance_zat
                .unwrap_or_else(|| zec_to_zat(self.value_balance))
        }
    }

    /// Orchard signed value balance in zatoshis (positive = released from
    /// Orchard, negative = absorbed into Orchard).
    ///
    /// Authoritative on `value_pool_deltas` (`bundleType == 3`) when present.
    pub fn orchard_balance_zat(&self) -> i64 {
        if self.value_pool_deltas.is_some() {
            self.delta(3).unwrap_or(0)
        } else {
            self.orchard.as_ref().map_or(0, ActionBundle::balance_zat)
        }
    }

    /// Ironwood signed value balance in zatoshis (positive = released from
    /// Ironwood, negative = absorbed into Ironwood).
    ///
    /// Authoritative on `value_pool_deltas` (`bundleType == 4`) when present.
    pub fn ironwood_balance_zat(&self) -> i64 {
        if self.value_pool_deltas.is_some() {
            self.delta(4).unwrap_or(0)
        } else {
            self.ironwood.as_ref().map_or(0, ActionBundle::balance_zat)
        }
    }

    /// V7 transparent value-pool delta (`bundleType == 0`), if present.
    pub fn transparent_delta_zat(&self) -> Option<i64> {
        self.delta(0)
    }

    /// V7 explicit fee delta (`bundleType == 5`), if present.
    /// Negative on non-coinbase transactions, positive (fees collected) on
    /// coinbase transactions.
    pub fn fee_delta_zat(&self) -> Option<i64> {
        self.delta(5)
    }

    /// V7 ZIP 233 NSM delta (`bundleType == 6`), if present.
    /// Negative removes value from circulation into the NSM.
    pub fn nsm_delta_zat(&self) -> Option<i64> {
        self.delta(6)
    }

    /// Total value entering the Sprout pool across all JoinSplits (zatoshis).
    pub fn sprout_inflow_zat(&self) -> i64 {
        self.vjoinsplit
            .iter()
            .map(|js| js.inflow_zat() as i128)
            .sum::<i128>()
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// Total value leaving the Sprout pool across all JoinSplits (zatoshis).
    pub fn sprout_outflow_zat(&self) -> i64 {
        self.vjoinsplit
            .iter()
            .map(|js| js.outflow_zat() as i128)
            .sum::<i128>()
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// All non-coinbase transparent input outpoints `(prev_txid, prev_vout)`,
    /// chaining legacy `vin` and post-quantum `pqvin`.
    pub fn transparent_inputs(&self) -> Vec<(String, u32)> {
        self.vin
            .iter()
            .filter(|v| v.coinbase.is_none())
            .filter_map(|v| match (&v.txid, v.vout) {
                (Some(txid), Some(vout)) => Some((txid.clone(), vout)),
                _ => None,
            })
            .chain(self.pqvin.iter().filter_map(|v| match (&v.txid, v.vout) {
                (Some(txid), Some(vout)) => Some((txid.clone(), vout)),
                _ => None,
            }))
            .collect()
    }

    /// Count of non-coinbase transparent inputs (legacy `vin` + `pqvin`) that
    /// name a previous txid.
    pub fn transparent_input_count(&self) -> usize {
        self.vin
            .iter()
            .filter(|v| v.txid.is_some() && v.coinbase.is_none())
            .count()
            + self.pqvin.iter().filter(|v| v.txid.is_some()).count()
    }

    /// All transparent outputs `(outpoint_index, value_zat)`, chaining legacy
    /// `vout` (`n.unwrap_or(i)`) and post-quantum `pqvout`
    /// (`n.unwrap_or(vout.len() + j)`).
    pub fn transparent_outputs(&self) -> Vec<(u32, i64)> {
        let base = self.vout.len() as u32;
        self.vout
            .iter()
            .enumerate()
            .map(|(i, v)| (v.n.unwrap_or(i as u32), v.amount_zat()))
            .chain(
                self.pqvout
                    .iter()
                    .enumerate()
                    .map(|(j, v)| (v.n.unwrap_or(base + j as u32), v.amount_zat())),
            )
            .collect()
    }

    /// Total number of transparent outputs (legacy `vout` + `pqvout`).
    pub fn transparent_output_count(&self) -> usize {
        self.vout.len() + self.pqvout.len()
    }

    /// Total transparent output value in zatoshis across both `vout` and
    /// `pqvout`.
    pub fn transparent_output_value_zat(&self) -> i64 {
        let sum = self
            .vout
            .iter()
            .map(|v| v.amount_zat() as i128)
            .sum::<i128>()
            + self
                .pqvout
                .iter()
                .map(|v| v.amount_zat() as i128)
                .sum::<i128>();
        sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// Returns `true` if any legacy or PQ transparent output carries positive
    /// value.
    pub fn has_transparent_output_value(&self) -> bool {
        self.vout.iter().any(|v| v.amount_zat() > 0)
            || self.pqvout.iter().any(|v| v.amount_zat() > 0)
    }

    /// Number of Orchard actions in this transaction.
    pub fn orchard_action_count(&self) -> i64 {
        self.orchard.as_ref().map_or(0, |o| o.actions.len() as i64)
    }

    /// Number of Ironwood actions in this transaction.
    pub fn ironwood_action_count(&self) -> i64 {
        self.ironwood.as_ref().map_or(0, |i| i.actions.len() as i64)
    }

    /// Returns `true` if the transaction has any shielded component (Sprout
    /// JoinSplits, Sapling spends/outputs, Orchard actions, Ironwood actions,
    /// or non-zero V7 shielded pool deltas for Sapling/Orchard/Ironwood).
    pub fn has_shielded(&self) -> bool {
        !self.vjoinsplit.is_empty()
            || !self.v_shielded_spend.is_empty()
            || !self.v_shielded_output.is_empty()
            || self.orchard_action_count() > 0
            || self.ironwood_action_count() > 0
            || self.value_pool_deltas.as_ref().is_some_and(|ds| {
                ds.iter()
                    .any(|d| matches!(d.bundle_type, 2..=4) && d.value_zat != 0)
            })
    }
}

// ---------------------------------------------------------------------------
// Domain Output Types
// ---------------------------------------------------------------------------

/// Point-in-time value pool balances and total supply (in zatoshis).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolBalances {
    pub transparent_zat: i64,
    pub sprout_zat: i64,
    pub sapling_zat: i64,
    pub orchard_zat: i64,
    pub ironwood_zat: i64,
    pub lockbox_zat: i64,
    pub fdldf_zat: i64,
    pub total_supply_zat: i64,
}

impl PoolBalances {
    /// Total value held across the four shielded pools (Sprout + Sapling +
    /// Orchard + Ironwood). Excludes transparent, lockbox, and FDLDF.
    pub fn shielded_zat(&self) -> i64 {
        let sum = self.sprout_zat as i128
            + self.sapling_zat as i128
            + self.orchard_zat as i128
            + self.ironwood_zat as i128;
        sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// Sum of all seven tracked pools, computed in `i128` and clamped to `i64`.
    pub fn sum_of_pools_zat(&self) -> i64 {
        let sum = self.transparent_zat as i128
            + self.sprout_zat as i128
            + self.sapling_zat as i128
            + self.orchard_zat as i128
            + self.ironwood_zat as i128
            + self.lockbox_zat as i128
            + self.fdldf_zat as i128;
        sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// Percentage of total supply held in shielded pools (`0.0..=100.0`).
    pub fn shielded_pct(&self) -> f64 {
        if self.total_supply_zat > 0 {
            (self.shielded_zat() as f64 / self.total_supply_zat as f64) * 100.0
        } else {
            0.0
        }
    }

    /// Returns `true` when the sum of all tracked pools equals
    /// `total_supply_zat` to the exact zatoshi.
    pub fn is_conserved(&self) -> bool {
        self.sum_of_pools_zat() == self.total_supply_zat
    }

    /// Parses node-reported `valuePools` and optional `chainSupply`, also
    /// returning any unrecognized pool IDs so callers can surface future
    /// protocol upgrades rather than silently dropping value.
    ///
    /// Unmonitored entries (`amount_zat() == None`) are skipped. When
    /// `chain_supply` is absent or unmonitored, `total_supply_zat` remains `0`
    /// rather than fabricating `sum_of_pools_zat()`.
    pub fn from_rpc_pools(
        pools: &[ValuePoolEntry],
        chain_supply: Option<&ChainSupply>,
    ) -> (Self, Vec<String>) {
        let mut out = Self::default();
        let mut unknown = Vec::new();

        for entry in pools {
            let Some(val) = entry.amount_zat() else {
                continue;
            };
            match Pool::from_rpc_id(&entry.id) {
                Some(Pool::Transparent) => out.transparent_zat = val,
                Some(Pool::Sprout) => out.sprout_zat = val,
                Some(Pool::Sapling) => out.sapling_zat = val,
                Some(Pool::Orchard) => out.orchard_zat = val,
                Some(Pool::Ironwood) => out.ironwood_zat = val,
                Some(Pool::Lockbox) => out.lockbox_zat = val,
                Some(Pool::Fdldf) => out.fdldf_zat = val,
                None => unknown.push(entry.id.clone()),
            }
        }

        out.total_supply_zat = chain_supply
            .and_then(ChainSupply::amount_zat)
            .unwrap_or(0);

        (out, unknown)
    }
}

/// Live chain-tip snapshot combining `getblockchaininfo`, optional tip block,
/// optional network hashrate, and optional node version metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TipSnapshot {
    pub height: u64,
    pub best_block_hash: Option<String>,
    pub block_time: Option<i64>,
    pub estimated_height: Option<u64>,
    pub verification_progress: Option<f64>,
    pub pools: PoolBalances,
    pub shielded_supply_zat: i64,
    pub shielded_pct: f64,
    pub nsm_balance_zat: Option<i64>,
    pub rpc_nsm_balance_zat: Option<i64>,
    pub scheduled_subsidy_zat: i64,
    pub halving_index: i64,
    pub next_halving_height: i64,
    pub secs_until_next_halving: Option<i64>,
    pub block_reward_zat: Option<i64>,
    pub network_hashps: Option<f64>,
    pub node_version: Option<String>,
    pub unknown_pools: Vec<String>,
}

/// Per-block extracted on-chain metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BlockStats {
    pub height: i64,
    pub hash: String,
    pub time: i64,
    pub size: i64,
    pub difficulty: f64,
    pub tx_count: i64,
    pub tx_transparent_only: i64,
    pub tx_shielding: i64,
    pub tx_deshielding: i64,
    pub tx_fully_shielded: i64,
    pub tx_mixed: i64,
    pub shielded_tx_count: i64,
    pub transparent_inputs: i64,
    pub transparent_outputs: i64,
    pub transparent_volume_zat: i64,
    pub coinbase_zat: i64,
    pub joinsplit_count: i64,
    pub sapling_spends: i64,
    pub sapling_outputs: i64,
    pub orchard_actions: i64,
    pub orchard_actions_shielded: i64,
    pub ironwood_actions: i64,
    pub total_shielded_actions: i64,
    pub sprout_inflow_zat: i64,
    pub sprout_outflow_zat: i64,
    pub sapling_inflow_zat: i64,
    pub sapling_outflow_zat: i64,
    pub orchard_inflow_zat: i64,
    pub orchard_outflow_zat: i64,
    pub ironwood_inflow_zat: i64,
    pub ironwood_outflow_zat: i64,
    pub round_deshield_count: i64,
    pub total_deshield_count: i64,
    pub end_pools: Option<PoolBalances>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_pools: Vec<String>,
}

/// Direction of a single shielding or deshielding flow event.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    Shield,
    Deshield,
}

impl FlowDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Shield => "shield",
            Self::Deshield => "deshield",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "shield" => Some(Self::Shield),
            "deshield" => Some(Self::Deshield),
            _ => None,
        }
    }
}

impl fmt::Display for FlowDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-transaction shielding or deshielding flow recorded for a block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockFlow {
    pub height: i64,
    pub tx_idx: i64,
    pub flow_idx: i64,
    pub pool: Pool,
    pub direction: FlowDirection,
    pub amount_zat: i64,
}

/// Aggregated per-block value transfer from one flow pool to another.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolTransfer {
    pub height: i64,
    pub from_pool: Pool,
    pub to_pool: Pool,
    pub amount_zat: i64,
}

/// Per-block Ironwood inflow attributed to a specific source pool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IronwoodSourceFlow {
    pub height: i64,
    pub pool: Pool,
    pub inflow_zat: i64,
}

/// Per-transaction Ironwood inflow total.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IronwoodTxFlow {
    pub height: i64,
    pub txid: String,
    pub inflow_zat: i64,
}

/// Daily Ironwood inflow breakdown by source (Orchard, all shielded pools, and
/// total across all pools).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IronwoodDailySourceRow {
    pub date: String,
    pub orchard_zat: i64,
    pub shielded_zat: i64,
    pub total_zat: i64,
}

/// Daily rollup of block statistics and end-of-day pool / NSM snapshots.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DailyStats {
    pub date: String,
    pub block_start: i64,
    pub block_end: i64,
    pub block_count: i64,
    pub total_block_bytes: i64,
    pub avg_difficulty: f64,
    pub tx_count: i64,
    pub tx_transparent_only: i64,
    pub tx_shielding: i64,
    pub tx_deshielding: i64,
    pub tx_fully_shielded: i64,
    pub tx_mixed: i64,
    pub shielded_tx_count: i64,
    pub transparent_inputs: i64,
    pub transparent_outputs: i64,
    pub transparent_volume_zat: i64,
    pub coinbase_zat: i64,
    pub joinsplit_count: i64,
    pub sapling_spends: i64,
    pub sapling_outputs: i64,
    pub orchard_actions: i64,
    pub orchard_actions_shielded: i64,
    pub ironwood_actions: i64,
    pub total_shielded_actions: i64,
    pub sprout_inflow_zat: i64,
    pub sprout_outflow_zat: i64,
    pub sapling_inflow_zat: i64,
    pub sapling_outflow_zat: i64,
    pub orchard_inflow_zat: i64,
    pub orchard_outflow_zat: i64,
    pub ironwood_inflow_zat: i64,
    pub ironwood_outflow_zat: i64,
    pub ironwood_inflow_shielded_zat: i64,
    pub round_deshield_count: i64,
    pub total_deshield_count: i64,
    pub end_pools: PoolBalances,
    pub end_nsm_zat: Option<i64>,
}

/// Daily distribution of transaction fees (in zatoshis).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DailyFeeStats {
    pub date: String,
    pub tx_count: i64,
    pub total_fee_zat: i64,
    pub mean_fee_zat: f64,
    pub min_fee_zat: i64,
    pub p10_fee_zat: i64,
    pub p25_fee_zat: i64,
    pub median_fee_zat: i64,
    pub p75_fee_zat: i64,
    pub p90_fee_zat: i64,
    pub p99_fee_zat: i64,
    pub max_fee_zat: i64,
}

/// Daily count of first-time transparent address sightings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DailyNewAddresses {
    pub date: String,
    pub new_total: i64,
    pub new_p2pkh: i64,
    pub new_p2sh: i64,
    pub new_coinbase: i64,
}

/// Daily FIFO coin-age estimate for a single value pool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DailyPoolCoinAge {
    pub date: String,
    pub pool: Pool,
    pub pool_size_zat: i64,
    pub coin_days: f64,
    pub avg_age_days: f64,
}

/// Daily distribution of shielding fast-hop sizes and dwell times.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DailyShieldHopStats {
    pub date: String,
    pub class: String,
    pub hop_count: i64,
    pub total_zat: i64,
    pub mean_zat: f64,
    pub min_zat: i64,
    pub p10_zat: i64,
    pub p25_zat: i64,
    pub p50_zat: i64,
    pub p75_zat: i64,
    pub p90_zat: i64,
    pub p99_zat: i64,
    pub max_zat: i64,
    pub top_value_zat: i64,
    pub top_value_count: i64,
    pub dwell_p50_secs: i64,
}

/// Daily transparent UTXO age-band snapshot row.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UtxoCohortRow {
    pub date: String,
    pub cohort: String,
    pub total_zat: i64,
    pub utxo_count: i64,
}

/// Tracked Founders' Reward address balance row.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FoundersAddressRow {
    pub address: String,
    pub balance_zat: i64,
    pub received_zat: i64,
    pub updated_at: i64,
}

/// MECE 4-leaf behavioral classification of spent transparent UTXOs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ActivityBucket {
    ShieldedSavings,
    ShieldedFastHop,
    ExchangeShaped,
    OrdinaryTransparent,
}

impl ActivityBucket {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ShieldedSavings => "shielded_savings",
            Self::ShieldedFastHop => "shielded_fast_hop",
            Self::ExchangeShaped => "exchange_shaped",
            Self::OrdinaryTransparent => "ordinary_transparent",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "shielded_savings" => Some(Self::ShieldedSavings),
            "shielded_fast_hop" => Some(Self::ShieldedFastHop),
            "exchange_shaped" => Some(Self::ExchangeShaped),
            "ordinary_transparent" => Some(Self::OrdinaryTransparent),
            _ => None,
        }
    }
}

impl fmt::Display for ActivityBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Raw chain-shape facts recorded for a spent transparent UTXO.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransparentActivityRow {
    pub height: i64,
    pub tx_idx: i64,
    pub vin_idx: i64,
    pub date: String,
    pub value_zat: i64,
    pub dwell_secs: i64,
    pub is_shield: bool,
    pub origin_deshielded: bool,
    pub is_sweep_shaped: bool,
}

/// Transparent output script classification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ScriptKind {
    P2pkh,
    P2sh,
    Other,
}

impl ScriptKind {
    pub fn from_rpc_type(s: Option<&str>) -> Self {
        match s {
            Some("pubkeyhash") => Self::P2pkh,
            Some("scripthash") => Self::P2sh,
            _ => Self::Other,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for ScriptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single transparent address payout extracted from a block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddressOutput {
    pub address: String,
    pub addr_hash: i64,
    pub script_type: ScriptKind,
    pub is_coinbase: bool,
}

/// Summary of whether a transaction shields value into and/or deshields value
/// out of shielded pools (respecting the asymmetric fee threshold).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValueFlow {
    pub shields: bool,
    pub deshields: bool,
}
