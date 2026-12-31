//! Zcash JSON-RPC client trait, production HTTP/1.1 client, and in-memory mock.
//!
//! All production node calls flow through [`RpcClient::call`], a single private
//! choke point enforcing:
//! - a per-client concurrency cap (`max_inflight`)
//! - an optional backfill fairness semaphore (`backfill_max_inflight`)
//! - a serialized inter-request spacing gate (`max_rps`, never a bursty token bucket)
//! - belt-and-suspenders `tokio::time::timeout` around both request send and body read
//! - HTTP Basic authentication from either `user`/`pass` or a `zcashd` `.cookie` file
//! - transparent Zebra height-string `getblock` optimization with automatic
//!   fallback to `getblockhash` + `getblock(hash, verbosity)` on nodes (such as
//!   `zcashd`) that reject stringified heights.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use base64::Engine as _;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::model::{
    AddressBalance, BlockHeader, BlockV1, BlockV2, BlockchainInfo, NodeInfo, RawTransaction,
};

/// Maximum allowed HTTP response body size for a single JSON-RPC call (64 MiB).
pub const MAX_RPC_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Structured RPC error
// ---------------------------------------------------------------------------

/// Structured error returned when the remote Zcash node responds with a
/// non-null JSON-RPC `error` object.
#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("RPC error from {method} (HTTP {status}): {error}")]
    JsonRpc {
        method: String,
        status: u16,
        error: Value,
    },
}

fn is_json_rpc_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<RpcError>().is_some()
}

fn json_rpc_error_parts(err: &anyhow::Error) -> Option<(Option<i64>, String)> {
    let RpcError::JsonRpc { error, .. } = err.downcast_ref::<RpcError>()?;
    let code = error.get("code").and_then(Value::as_i64);
    let msg = error
        .get("message")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| error.to_string());
    Some((code, msg))
}

fn is_height_string_rejection_error(err: &anyhow::Error) -> bool {
    let Some((_code, msg)) = json_rpc_error_parts(err) else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    if lower.contains("out of range") || lower.contains("not found") {
        return false;
    }
    lower.contains("length 64")
        || lower.contains("hex")
        || lower.contains("hash")
        || lower.contains("invalid")
        || lower.contains("string")
        || lower.contains("type")
}

/// Returns `true` when `err` is a structured JSON-RPC error indicating that
/// the remote node does not support the requested method or feature (e.g.,
/// `-32601 Method not found` or disabled address index), as opposed to a
/// transient network or timeout error.
pub fn is_unsupported_rpc_error(err: &anyhow::Error) -> bool {
    let Some((code, msg)) = json_rpc_error_parts(err) else {
        return false;
    };
    if code == Some(-32601) {
        return true;
    }
    let lower = msg.to_ascii_lowercase();
    lower.contains("address index")
        || lower.contains("disabled")
        || lower.contains("not enabled")
        || lower.contains("not supported")
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for [`RpcClient`].
#[derive(Clone)]
pub struct RpcConfig {
    /// JSON-RPC endpoint URL (default `"http://127.0.0.1:8232"`).
    pub url: String,
    /// Optional HTTP Basic Auth username.
    pub user: Option<String>,
    /// Optional HTTP Basic Auth password (redacted in `Debug` output).
    pub pass: Option<String>,
    /// Optional path to a `zcashd`-style `.cookie` file (`user:pass`).
    /// When set, takes precedence over `user`/`pass`.
    pub cookie_path: Option<PathBuf>,
    /// Maximum requests per second across all clones of the client.
    /// Values `<= 0.0` disable rate limiting. Default: `50.0`.
    pub max_rps: f64,
    /// Maximum concurrent in-flight RPC calls. Default: `8`.
    pub max_inflight: usize,
    /// Maximum concurrent backfill slots via [`ZcashRpc::acquire_backfill_permit`].
    /// Default: `4`.
    pub backfill_max_inflight: usize,
    /// Per-phase request timeout in seconds (applied to both send and body read).
    /// Default: `90`.
    pub timeout_secs: u64,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:8232".to_string(),
            user: None,
            pass: None,
            cookie_path: None,
            max_rps: 50.0,
            max_inflight: 8,
            backfill_max_inflight: 4,
            timeout_secs: 90,
        }
    }
}

impl fmt::Debug for RpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcConfig")
            .field("url", &self.url)
            .field("user", &self.user)
            .field("pass", &self.pass.as_ref().map(|_| "<redacted>"))
            .field("cookie_path", &self.cookie_path)
            .field("max_rps", &self.max_rps)
            .field("max_inflight", &self.max_inflight)
            .field("backfill_max_inflight", &self.backfill_max_inflight)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Async RPC Trait
// ---------------------------------------------------------------------------

/// Async interface to a Zcash full node (`zebrad` or `zcashd`).
#[async_trait]
pub trait ZcashRpc: Send + Sync {
    async fn get_blockchain_info(&self) -> Result<BlockchainInfo>;
    async fn get_block_hash(&self, height: u64) -> Result<String>;
    async fn get_block_v2(&self, height: u64) -> Result<BlockV2>;
    async fn get_block_v1(&self, height: u64) -> Result<BlockV1>;
    async fn get_raw_transaction(&self, txid: &str) -> Result<RawTransaction>;
    async fn get_block_header(&self, hash: &str) -> Result<BlockHeader>;
    async fn get_network_hash_ps(&self) -> Result<f64>;
    async fn get_node_info(&self) -> Result<NodeInfo>;
    async fn get_address_balance(&self, address: &str) -> Result<AddressBalance>;
    async fn get_address_txids(&self, address: &str, start: u64, end: u64) -> Result<Vec<String>>;

    /// Acquire a fairness permit for background backfill loops so live tip
    /// synchronization retains head-room within `max_inflight`.
    async fn acquire_backfill_permit(&self) -> Option<OwnedSemaphorePermit> {
        None
    }
}

#[async_trait]
impl<T: ZcashRpc + ?Sized> ZcashRpc for Arc<T> {
    async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        (**self).get_blockchain_info().await
    }

    async fn get_block_hash(&self, height: u64) -> Result<String> {
        (**self).get_block_hash(height).await
    }

    async fn get_block_v2(&self, height: u64) -> Result<BlockV2> {
        (**self).get_block_v2(height).await
    }

    async fn get_block_v1(&self, height: u64) -> Result<BlockV1> {
        (**self).get_block_v1(height).await
    }

    async fn get_raw_transaction(&self, txid: &str) -> Result<RawTransaction> {
        (**self).get_raw_transaction(txid).await
    }

    async fn get_block_header(&self, hash: &str) -> Result<BlockHeader> {
        (**self).get_block_header(hash).await
    }

    async fn get_network_hash_ps(&self) -> Result<f64> {
        (**self).get_network_hash_ps().await
    }

    async fn get_node_info(&self) -> Result<NodeInfo> {
        (**self).get_node_info().await
    }

    async fn get_address_balance(&self, address: &str) -> Result<AddressBalance> {
        (**self).get_address_balance(address).await
    }

    async fn get_address_txids(&self, address: &str, start: u64, end: u64) -> Result<Vec<String>> {
        (**self).get_address_txids(address, start, end).await
    }

    async fn acquire_backfill_permit(&self) -> Option<OwnedSemaphorePermit> {
        (**self).acquire_backfill_permit().await
    }
}

// ---------------------------------------------------------------------------
// Serialized spacing RateGate
// ---------------------------------------------------------------------------

/// Strict inter-request spacing gate, shared across clones of [`RpcClient`].
///
/// Intentionally a serialized spacing queue rather than a bursty token bucket:
/// holding the mutex across the sleep ensures concurrent waiters are released
/// evenly at `1 / max_rps` intervals instead of stampeding the node together.
struct RateGate {
    min_interval: Duration,
    next: Mutex<Instant>,
}

impl RateGate {
    fn new(max_rps: f64) -> Option<Self> {
        if !max_rps.is_finite() || max_rps <= 0.0 {
            return None;
        }
        let secs = 1.0 / max_rps;
        let min_interval = Duration::try_from_secs_f64(secs)
            .ok()
            .filter(|d| !d.is_zero())?;
        Some(Self {
            min_interval,
            next: Mutex::new(Instant::now()),
        })
    }

    async fn acquire(&self) {
        let mut next = self.next.lock().await;
        let now = Instant::now();
        if *next > now {
            tokio::time::sleep(*next - now).await;
        }
        let base = (*next).max(Instant::now());
        *next = base + self.min_interval;
    }
}

// ---------------------------------------------------------------------------
// Production RpcClient
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RpcEnvelope<T> {
    result: Option<T>,
    error: Option<Value>,
}

/// Production HTTP JSON-RPC 1.0 client for `zebrad` and `zcashd`.
///
/// All fields are strictly private so every outgoing request must pass through
/// [`RpcClient::call`], enforcing concurrency limits, spacing, authentication,
/// and timeouts as a structural invariant.
#[derive(Clone)]
pub struct RpcClient {
    url: String,
    client: reqwest::Client,
    auth_header: Option<HeaderValue>,
    inflight: Arc<Semaphore>,
    backfill: Arc<Semaphore>,
    rate: Option<Arc<RateGate>>,
    timeout: Duration,
    max_inflight: usize,
    backfill_max_inflight: usize,
    use_height_string: Arc<AtomicBool>,
}

impl fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcClient")
            .field("url", &self.url)
            .field("has_auth", &self.auth_header.is_some())
            .field("max_inflight", &self.max_inflight)
            .field("backfill_max_inflight", &self.backfill_max_inflight)
            .field("max_rps", &self.max_rps())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl RpcClient {
    /// Construct a new [`RpcClient`] from `config`.
    ///
    /// Reads and encodes HTTP Basic authentication credentials from
    /// `cookie_path` (if set) or `user`/`pass`. Credentials are marked
    /// sensitive and are never logged.
    pub fn new(config: RpcConfig) -> Result<Self> {
        let max_inflight = config.max_inflight.max(1);
        let backfill_max_inflight = config.backfill_max_inflight.max(1);
        let timeout = Duration::from_secs(config.timeout_secs.max(1));
        let auth_header = resolve_auth_header(&config)?;

        let client = reqwest::Client::builder()
            .timeout(timeout)
            .pool_max_idle_per_host(max_inflight.clamp(16, 64))
            .build()
            .context("failed to build reqwest HTTP client")?;

        let rate = RateGate::new(config.max_rps).map(Arc::new);

        Ok(Self {
            url: config.url,
            client,
            auth_header,
            inflight: Arc::new(Semaphore::new(max_inflight)),
            backfill: Arc::new(Semaphore::new(backfill_max_inflight)),
            rate,
            timeout,
            max_inflight,
            backfill_max_inflight,
            use_height_string: Arc::new(AtomicBool::new(true)),
        })
    }

    /// Configured requests-per-second cap, or `None` when rate limiting is disabled.
    pub fn max_rps(&self) -> Option<f64> {
        self.rate
            .as_ref()
            .map(|r| 1.0 / r.min_interval.as_secs_f64())
    }

    /// Configured concurrency limit.
    pub fn max_inflight(&self) -> usize {
        self.max_inflight
    }

    /// Configured backfill concurrency limit.
    pub fn backfill_max_inflight(&self) -> usize {
        self.backfill_max_inflight
    }

    /// Single structural choke point for every JSON-RPC 1.0 call.
    pub async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let _permit = self
            .inflight
            .acquire()
            .await
            .context("RPC inflight semaphore closed")?;

        if let Some(rate) = &self.rate {
            rate.acquire().await;
        }

        let payload = json!({
            "jsonrpc": "1.0",
            "id": "zecstats_core",
            "method": method,
            "params": params,
        });

        let mut req = self.client.post(&self.url).json(&payload);
        if let Some(auth) = &self.auth_header {
            req = req.header(AUTHORIZATION, auth.clone());
        }

        let resp = tokio::time::timeout(self.timeout, req.send())
            .await
            .with_context(|| format!("RPC call to {method} timed out (send)"))?
            .with_context(|| format!("RPC call to {method} failed"))?;

        let status = resp.status();
        let bytes = tokio::time::timeout(
            self.timeout,
            read_bounded_body(resp, method, MAX_RPC_RESPONSE_BYTES),
        )
        .await
        .with_context(|| format!("RPC call to {method} timed out (body)"))??;

        // Parse JSON-RPC envelope even on non-2xx responses because zcashd and
        // bitcoind commonly return structured JSON-RPC errors with HTTP 500.
        match serde_json::from_slice::<RpcEnvelope<T>>(&bytes) {
            Ok(env) => {
                if let Some(error) = env.error.filter(|e| !e.is_null()) {
                    return Err(RpcError::JsonRpc {
                        method: method.to_string(),
                        status: status.as_u16(),
                        error,
                    }
                    .into());
                }
                if !status.is_success() {
                    bail!(
                        "RPC call to {method} returned HTTP {} with empty error",
                        status
                    );
                }
                env.result
                    .ok_or_else(|| anyhow!("RPC call to {method} returned null result"))
            }
            Err(decode_err) => {
                // Check if the body still carries a structured JSON-RPC error
                // (e.g. non-null error alongside an unexpected result type).
                if let Ok(raw_env) = serde_json::from_slice::<RpcEnvelope<Value>>(&bytes)
                    && let Some(error) = raw_env.error.filter(|e| !e.is_null())
                {
                    return Err(RpcError::JsonRpc {
                        method: method.to_string(),
                        status: status.as_u16(),
                        error,
                    }
                    .into());
                }
                if !status.is_success() {
                    let snippet = truncate_body_snippet(&bytes, 256);
                    bail!("RPC call to {method} returned HTTP {status}: {snippet}");
                }
                Err(decode_err)
                    .with_context(|| format!("RPC response from {method} failed to decode"))
            }
        }
    }

    async fn get_block_at<T: DeserializeOwned>(&self, height: u64, verbosity: u8) -> Result<T> {
        if self.use_height_string.load(Ordering::Relaxed) {
            match self
                .call::<T>("getblock", json!([height.to_string(), verbosity]))
                .await
            {
                Ok(block) => return Ok(block),
                Err(err) if is_json_rpc_error(&err) => {
                    let hash = self.get_block_hash(height).await?;
                    let block = self.call::<T>("getblock", json!([hash, verbosity])).await?;
                    // Only disable the height-string shortcut when the error
                    // explicitly indicates the node rejected a height string
                    // (not a transient "not found" or "out of range" error).
                    if is_height_string_rejection_error(&err) {
                        self.use_height_string.store(false, Ordering::Relaxed);
                    }
                    return Ok(block);
                }
                Err(err) => return Err(err),
            }
        }

        let hash = self.get_block_hash(height).await?;
        self.call("getblock", json!([hash, verbosity])).await
    }
}

#[async_trait]
impl ZcashRpc for RpcClient {
    async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        self.call("getblockchaininfo", json!([])).await
    }

    async fn get_block_hash(&self, height: u64) -> Result<String> {
        self.call("getblockhash", json!([height])).await
    }

    async fn get_block_v2(&self, height: u64) -> Result<BlockV2> {
        let block: BlockV2 = self.get_block_at(height, 2).await?;
        verify_block_height(height, block.height, "getblock(v2)")?;
        Ok(block)
    }

    async fn get_block_v1(&self, height: u64) -> Result<BlockV1> {
        let block: BlockV1 = self.get_block_at(height, 1).await?;
        verify_block_height(height, block.height, "getblock(v1)")?;
        Ok(block)
    }

    async fn get_raw_transaction(&self, txid: &str) -> Result<RawTransaction> {
        self.call("getrawtransaction", json!([txid, 1])).await
    }

    async fn get_block_header(&self, hash: &str) -> Result<BlockHeader> {
        self.call("getblockheader", json!([hash, true])).await
    }

    async fn get_network_hash_ps(&self) -> Result<f64> {
        let value: Value = self.call("getnetworkhashps", json!([])).await?;
        parse_hash_ps(&value)
    }

    async fn get_node_info(&self) -> Result<NodeInfo> {
        match self.call::<NodeInfo>("getinfo", json!([])).await {
            Ok(info) => Ok(info),
            Err(err) if is_json_rpc_error(&err) => {
                self.call::<NodeInfo>("getnetworkinfo", json!([])).await
            }
            Err(err) => Err(err),
        }
    }

    async fn get_address_balance(&self, address: &str) -> Result<AddressBalance> {
        let bal: AddressBalance = self
            .call("getaddressbalance", json!([{ "addresses": [address] }]))
            .await?;
        validate_address_balance(address, bal)
    }

    async fn get_address_txids(&self, address: &str, start: u64, end: u64) -> Result<Vec<String>> {
        let txids: Vec<String> = self
            .call(
                "getaddresstxids",
                json!([{ "addresses": [address], "start": start, "end": end }]),
            )
            .await?;
        Ok(dedup_txids_preserve_order(txids))
    }

    async fn acquire_backfill_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.backfill.clone().acquire_owned().await.ok()
    }
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    method: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("RPC response from {method} exceeds maximum size ({len} > {max_bytes} bytes)");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("RPC call to {method} failed reading response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("RPC response from {method} exceeded maximum size limit ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn verify_block_height(expected: u64, actual: i64, method: &str) -> Result<()> {
    let expected_i64 = i64::try_from(expected)
        .with_context(|| format!("{method}: requested height {expected} exceeds i64::MAX"))?;
    if actual != expected_i64 {
        bail!("{method}: block height mismatch (requested {expected_i64}, node returned {actual})");
    }
    Ok(())
}

fn resolve_auth_header(config: &RpcConfig) -> Result<Option<HeaderValue>> {
    let cookie_path = config
        .cookie_path
        .as_ref()
        .filter(|p| !p.to_string_lossy().trim().is_empty());

    let credentials = if let Some(path) = cookie_path {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read RPC cookie file {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.contains(':') {
            bail!(
                "RPC cookie file {} is malformed (expected user:pass)",
                path.display()
            );
        }
        Some(trimmed.to_string())
    } else {
        let user = config.user.as_deref().filter(|s| !s.trim().is_empty());
        let pass = config.pass.as_deref().filter(|s| !s.trim().is_empty());
        if let Some(u) = user
            && u.contains(':')
        {
            bail!("RPC username must not contain ':'");
        }
        match (user, pass) {
            (Some(u), Some(p)) => Some(format!("{u}:{p}")),
            (Some(u), None) => Some(format!("{u}:")),
            (None, Some(p)) => Some(format!(":{p}")),
            (None, None) => None,
        }
    };

    match credentials {
        Some(creds) => {
            let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
            let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))
                .context("failed to build Authorization header")?;
            value.set_sensitive(true);
            Ok(Some(value))
        }
        None => Ok(None),
    }
}

fn truncate_body_snippet(bytes: &[u8], max_len: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() <= max_len {
        trimmed.to_string()
    } else {
        let mut end = max_len;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

fn parse_hash_ps(value: &Value) -> Result<f64> {
    let h = value
        .as_f64()
        .or_else(|| value.as_i64().map(|i| i as f64))
        .or_else(|| value.as_u64().map(|u| u as f64))
        .ok_or_else(|| anyhow!("getnetworkhashps returned non-numeric value: {value}"))?;
    if !h.is_finite() || h < 0.0 {
        bail!("getnetworkhashps returned invalid hashrate: {h}");
    }
    Ok(h)
}

fn validate_address_balance(address: &str, bal: AddressBalance) -> Result<AddressBalance> {
    if bal.balance < 0 || bal.received < 0 {
        bail!(
            "getaddressbalance returned negative values for {address}: balance={}, received={}",
            bal.balance,
            bal.received
        );
    }
    if bal.balance > bal.received {
        bail!(
            "getaddressbalance returned balance > received for {address}: balance={}, received={}",
            bal.balance,
            bal.received
        );
    }
    Ok(bal)
}

fn dedup_txids_preserve_order(txids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::with_capacity(txids.len());
    txids
        .into_iter()
        .filter(|txid| seen.insert(txid.clone()))
        .collect()
}

// ---------------------------------------------------------------------------
// Retry helper
// ---------------------------------------------------------------------------

/// Retry an async RPC operation up to `attempts` times (at least once),
/// waiting `delay` between consecutive failures.
pub async fn call_with_retry<T, F, Fut>(
    attempts: usize,
    delay: Duration,
    mut op: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let total = attempts.max(1);
    let mut last_err = None;
    for attempt in 0..total {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < total && !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(last_err.expect("total >= 1 guarantees at least one attempt"))
}

// ---------------------------------------------------------------------------
// In-memory MockRpc (public for unit and integration tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockRpcState {
    blockchain_info: Option<BlockchainInfo>,
    blocks_v2: HashMap<u64, BlockV2>,
    blocks_v1: HashMap<u64, BlockV1>,
    raw_txs: HashMap<String, RawTransaction>,
    headers: HashMap<String, BlockHeader>,
    address_balances: HashMap<String, AddressBalance>,
    address_txids: HashMap<String, Vec<String>>,
    hashps: Option<f64>,
    node_info: Option<NodeInfo>,
    failed_heights: HashSet<u64>,
    call_counts: HashMap<String, usize>,
}

/// In-memory [`ZcashRpc`] implementation for unit and integration tests.
///
/// Automatically derives `get_block_hash`, `get_block_v1`, `get_block_header`,
/// `get_raw_transaction`, and `get_blockchain_info` from inserted [`BlockV2`]
/// blocks unless explicitly overridden.
#[derive(Clone, Default)]
pub struct MockRpc {
    state: Arc<RwLock<MockRpcState>>,
}

impl fmt::Debug for MockRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read().expect("MockRpc lock poisoned");
        f.debug_struct("MockRpc")
            .field("blocks_v2", &st.blocks_v2.len())
            .field("raw_txs", &st.raw_txs.len())
            .field("headers", &st.headers.len())
            .field("failed_heights", &st.failed_heights)
            .finish()
    }
}

impl MockRpc {
    /// Create an empty [`MockRpc`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the response returned by `get_blockchain_info`.
    pub fn set_blockchain_info(&self, info: BlockchainInfo) -> &Self {
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .blockchain_info = Some(info);
        self
    }

    /// Insert a decoded verbosity-2 block keyed by its height.
    pub fn insert_block_v2(&self, block: BlockV2) -> &Self {
        let height = u64::try_from(block.height).unwrap_or(0);
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .blocks_v2
            .insert(height, block);
        self
    }

    /// Explicitly override a verbosity-1 block response at its height.
    pub fn insert_block_v1(&self, block: BlockV1) -> &Self {
        let height = u64::try_from(block.height).unwrap_or(0);
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .blocks_v1
            .insert(height, block);
        self
    }

    /// Insert a decoded raw transaction keyed by its `txid`.
    pub fn insert_raw_tx(&self, tx: RawTransaction) -> &Self {
        let txid = tx.tx.txid.clone();
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .raw_txs
            .insert(txid, tx);
        self
    }

    /// Explicitly override a block header keyed by its `hash`.
    pub fn insert_header(&self, header: BlockHeader) -> &Self {
        let hash = header.hash.clone();
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .headers
            .insert(hash, header);
        self
    }

    /// Insert an address balance response for `address`.
    pub fn insert_address_balance(
        &self,
        address: impl Into<String>,
        balance: AddressBalance,
    ) -> &Self {
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .address_balances
            .insert(address.into(), balance);
        self
    }

    /// Explicitly override the txid list returned by `get_address_txids` for
    /// `address` (duplicates are removed while preserving order).
    pub fn insert_address_txids(
        &self,
        address: impl Into<String>,
        txids: Vec<String>,
    ) -> &Self {
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .address_txids
            .insert(address.into(), txids);
        self
    }

    /// Set the value returned by `get_network_hash_ps`.
    pub fn set_hashps(&self, hashps: f64) -> &Self {
        self.state.write().expect("MockRpc lock poisoned").hashps = Some(hashps);
        self
    }

    /// Set the response returned by `get_node_info`.
    pub fn set_node_info(&self, info: NodeInfo) -> &Self {
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .node_info = Some(info);
        self
    }

    /// Force `get_block_hash`, `get_block_v1`, and `get_block_v2` to fail for
    /// `height`, useful for testing contiguous-prefix error handling.
    pub fn fail_height(&self, height: u64) -> &Self {
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .failed_heights
            .insert(height);
        self
    }

    /// Remove a previously configured height failure.
    pub fn clear_fail_height(&self, height: u64) -> &Self {
        self.state
            .write()
            .expect("MockRpc lock poisoned")
            .failed_heights
            .remove(&height);
        self
    }

    /// Number of times a given method name was invoked on this mock.
    pub fn call_count(&self, method: &str) -> usize {
        self.state
            .read()
            .expect("MockRpc lock poisoned")
            .call_counts
            .get(method)
            .copied()
            .unwrap_or(0)
    }

    fn record_call(&self, method: &str) {
        let mut st = self.state.write().expect("MockRpc lock poisoned");
        *st.call_counts.entry(method.to_string()).or_insert(0) += 1;
    }
}

#[async_trait]
impl ZcashRpc for MockRpc {
    async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        self.record_call("getblockchaininfo");
        let st = self.state.read().expect("MockRpc lock poisoned");
        if let Some(info) = &st.blockchain_info {
            return Ok(info.clone());
        }
        if let Some((&tip, block)) = st.blocks_v2.iter().max_by_key(|(h, _)| *h) {
            return Ok(BlockchainInfo {
                blocks: tip,
                chain: Some("main".to_string()),
                bestblockhash: Some(block.hash.clone()),
                estimatedheight: Some(tip),
                verificationprogress: Some(1.0),
                difficulty: Some(block.difficulty),
                value_pools: block.value_pools.clone(),
                chain_supply: block.chain_supply.clone(),
                nsm_value_balance: None,
            });
        }
        Ok(BlockchainInfo::default())
    }

    async fn get_block_hash(&self, height: u64) -> Result<String> {
        self.record_call("getblockhash");
        let st = self.state.read().expect("MockRpc lock poisoned");
        if st.failed_heights.contains(&height) {
            bail!("simulated RPC failure at height {height}");
        }
        if let Some(b) = st.blocks_v2.get(&height) {
            return Ok(b.hash.clone());
        }
        if let Some(b) = st.blocks_v1.get(&height) {
            return Ok(b.hash.clone());
        }
        bail!("mock block not found at height {height}")
    }

    async fn get_block_v2(&self, height: u64) -> Result<BlockV2> {
        self.record_call("getblock_v2");
        let st = self.state.read().expect("MockRpc lock poisoned");
        if st.failed_heights.contains(&height) {
            bail!("simulated RPC failure at height {height}");
        }
        st.blocks_v2
            .get(&height)
            .cloned()
            .ok_or_else(|| anyhow!("mock BlockV2 not found at height {height}"))
    }

    async fn get_block_v1(&self, height: u64) -> Result<BlockV1> {
        self.record_call("getblock_v1");
        let st = self.state.read().expect("MockRpc lock poisoned");
        if st.failed_heights.contains(&height) {
            bail!("simulated RPC failure at height {height}");
        }
        if let Some(b) = st.blocks_v1.get(&height) {
            return Ok(b.clone());
        }
        if let Some(b) = st.blocks_v2.get(&height) {
            return Ok(BlockV1 {
                hash: b.hash.clone(),
                height: b.height,
                time: b.time,
                size: b.size,
                difficulty: b.difficulty,
                chain_supply: b.chain_supply.clone(),
                value_pools: b.value_pools.clone(),
            });
        }
        bail!("mock BlockV1 not found at height {height}")
    }

    async fn get_raw_transaction(&self, txid: &str) -> Result<RawTransaction> {
        self.record_call("getrawtransaction");
        let st = self.state.read().expect("MockRpc lock poisoned");
        if let Some(tx) = st.raw_txs.get(txid) {
            return Ok(tx.clone());
        }
        for block in st.blocks_v2.values() {
            if let Some(tx) = block.tx.iter().find(|t| t.txid == txid) {
                return Ok(RawTransaction {
                    blockhash: Some(block.hash.clone()),
                    height: Some(block.height),
                    blocktime: Some(block.time),
                    time: Some(block.time),
                    tx: tx.clone(),
                });
            }
        }
        bail!("mock raw transaction not found: {txid}")
    }

    async fn get_block_header(&self, hash: &str) -> Result<BlockHeader> {
        self.record_call("getblockheader");
        let st = self.state.read().expect("MockRpc lock poisoned");
        if let Some(hdr) = st.headers.get(hash) {
            return Ok(hdr.clone());
        }
        if let Some(block) = st.blocks_v2.values().find(|b| b.hash == hash) {
            return Ok(BlockHeader {
                hash: block.hash.clone(),
                height: block.height,
                time: block.time,
                difficulty: Some(block.difficulty),
            });
        }
        if let Some(block) = st.blocks_v1.values().find(|b| b.hash == hash) {
            return Ok(BlockHeader {
                hash: block.hash.clone(),
                height: block.height,
                time: block.time,
                difficulty: Some(block.difficulty),
            });
        }
        bail!("mock block header not found: {hash}")
    }

    async fn get_network_hash_ps(&self) -> Result<f64> {
        self.record_call("getnetworkhashps");
        let st = self.state.read().expect("MockRpc lock poisoned");
        let h = st
            .hashps
            .ok_or_else(|| anyhow!("mock hashps not configured"))?;
        if !h.is_finite() || h < 0.0 {
            bail!("mock hashps invalid: {h}");
        }
        Ok(h)
    }

    async fn get_node_info(&self) -> Result<NodeInfo> {
        self.record_call("getinfo");
        let st = self.state.read().expect("MockRpc lock poisoned");
        st.node_info
            .clone()
            .ok_or_else(|| anyhow!("mock node info not configured"))
    }

    async fn get_address_balance(&self, address: &str) -> Result<AddressBalance> {
        self.record_call("getaddressbalance");
        let st = self.state.read().expect("MockRpc lock poisoned");
        let bal = st
            .address_balances
            .get(address)
            .cloned()
            .ok_or_else(|| anyhow!("mock address balance not found for {address}"))?;
        validate_address_balance(address, bal)
    }

    async fn get_address_txids(&self, address: &str, start: u64, end: u64) -> Result<Vec<String>> {
        self.record_call("getaddresstxids");
        let st = self.state.read().expect("MockRpc lock poisoned");

        // Map known txid -> height for optional height-window filtering.
        let mut tx_heights: HashMap<&str, u64> = HashMap::new();
        for (&h, blk) in &st.blocks_v2 {
            for tx in &blk.tx {
                if !tx.txid.is_empty() {
                    tx_heights.insert(tx.txid.as_str(), h);
                }
            }
        }
        for (txid, raw) in &st.raw_txs {
            if let Some(h) = raw.height.and_then(|v| u64::try_from(v).ok()) {
                tx_heights.insert(txid.as_str(), h);
            }
        }

        let in_range = |h: u64| -> bool {
            if start == 0 && end == 0 {
                true
            } else {
                h >= start && h <= end
            }
        };

        if let Some(list) = st.address_txids.get(address) {
            let filtered: Vec<String> = list
                .iter()
                .filter(|txid| match tx_heights.get(txid.as_str()) {
                    Some(&h) => in_range(h),
                    None => true,
                })
                .cloned()
                .collect();
            return Ok(dedup_txids_preserve_order(filtered));
        }

        // Derive from inserted blocks_v2 and raw_txs: collect every output paid
        // to `address` across all known txs so spending txs are matched too.
        let spk_matches = |spk: &crate::model::ScriptPubKey| -> bool {
            spk.addresses.iter().any(|a| a == address)
                || spk.address.as_deref() == Some(address)
        };
        let tx_outputs_to_addr = |tx: &crate::model::TxInBlock| -> Vec<u32> {
            let mut out = Vec::new();
            for (idx, vo) in tx.vout.iter().enumerate() {
                if vo.script_pub_key.as_ref().is_some_and(spk_matches) {
                    out.push(vo.n.unwrap_or(idx as u32));
                }
            }
            for (idx, vo) in tx.pqvout.iter().enumerate() {
                if vo.script_pub_key.as_ref().is_some_and(spk_matches) {
                    out.push(vo.n.unwrap_or(idx as u32));
                }
            }
            out
        };

        let mut owned_outpoints: HashSet<(String, u32)> = HashSet::new();
        for blk in st.blocks_v2.values() {
            for tx in &blk.tx {
                for vout_idx in tx_outputs_to_addr(tx) {
                    owned_outpoints.insert((tx.txid.clone(), vout_idx));
                }
            }
        }
        for raw in st.raw_txs.values() {
            for vout_idx in tx_outputs_to_addr(&raw.tx) {
                owned_outpoints.insert((raw.tx.txid.clone(), vout_idx));
            }
        }

        let mut matched_by_height: Vec<(u64, usize, String)> = Vec::new();
        let mut sorted_blocks: Vec<(&u64, &BlockV2)> = st.blocks_v2.iter().collect();
        sorted_blocks.sort_by_key(|(h, _)| **h);
        for (&h, blk) in sorted_blocks {
            if !in_range(h) {
                continue;
            }
            for (tx_idx, tx) in blk.tx.iter().enumerate() {
                let pays = !tx_outputs_to_addr(tx).is_empty();
                let spends = tx
                    .transparent_inputs()
                    .into_iter()
                    .any(|op| owned_outpoints.contains(&op));
                if pays || spends {
                    matched_by_height.push((h, tx_idx, tx.txid.clone()));
                }
            }
        }
        for raw in st.raw_txs.values() {
            let Some(h) = raw.height.and_then(|v| u64::try_from(v).ok()) else {
                continue;
            };
            if !in_range(h) {
                continue;
            }
            let pays = !tx_outputs_to_addr(&raw.tx).is_empty();
            let spends = raw
                .tx
                .transparent_inputs()
                .into_iter()
                .any(|op| owned_outpoints.contains(&op));
            if pays || spends {
                matched_by_height.push((h, usize::MAX, raw.tx.txid.clone()));
            }
        }

        matched_by_height.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let txids: Vec<String> = matched_by_height.into_iter().map(|(_, _, id)| id).collect();
        Ok(dedup_txids_preserve_order(txids))
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::sync::atomic::AtomicUsize;

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};

    use super::*;
    use crate::model::{ChainSupply, TxInBlock, TxVout, ValuePoolEntry};

    type HandlerFn = dyn Fn(&HeaderMap, &Value) -> (StatusCode, String) + Send + Sync;

    struct TestServerState {
        calls: Mutex<Vec<(String, Value, Option<String>)>>,
        handler: Box<HandlerFn>,
    }

    async fn axum_rpc_handler(
        State(st): State<Arc<TestServerState>>,
        headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> (StatusCode, String) {
        let method = req["method"].as_str().unwrap_or("").to_string();
        let params = req["params"].clone();
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        st.calls.lock().await.push((method, params, auth));
        (st.handler)(&headers, &req)
    }

    async fn spawn_test_server(
        handler: impl Fn(&HeaderMap, &Value) -> (StatusCode, String) + Send + Sync + 'static,
    ) -> (String, Arc<TestServerState>) {
        let state = Arc::new(TestServerState {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(handler),
        });
        let app = Router::new()
            .route("/", post(axum_rpc_handler))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state)
    }

    fn json_ok(result: Value) -> (StatusCode, String) {
        (
            StatusCode::OK,
            json!({ "result": result, "error": null, "id": "zecstats_core" }).to_string(),
        )
    }

    fn json_rpc_err(status: StatusCode, code: i64, message: &str) -> (StatusCode, String) {
        (
            status,
            json!({
                "result": null,
                "error": { "code": code, "message": message },
                "id": "zecstats_core"
            })
            .to_string(),
        )
    }

    fn fast_config(url: String) -> RpcConfig {
        RpcConfig {
            url,
            max_rps: 0.0,
            ..RpcConfig::default()
        }
    }

    #[test]
    fn rpc_config_defaults_and_debug_redacts_password() {
        let cfg = RpcConfig::default();
        assert_eq!(cfg.url, "http://127.0.0.1:8232");
        assert_eq!(cfg.max_rps, 50.0);
        assert_eq!(cfg.max_inflight, 8);
        assert_eq!(cfg.backfill_max_inflight, 4);
        assert_eq!(cfg.timeout_secs, 90);
        assert!(cfg.user.is_none());
        assert!(cfg.pass.is_none());
        assert!(cfg.cookie_path.is_none());

        let with_secret = RpcConfig {
            user: Some("alice".to_string()),
            pass: Some("super-secret-password".to_string()),
            ..cfg
        };
        let dbg = format!("{with_secret:?}");
        assert!(!dbg.contains("super-secret-password"));
        assert!(dbg.contains("<redacted>"));
    }

    #[tokio::test]
    async fn real_json_rpc_post_and_blockchain_info_deserialization() {
        let (url, state) = spawn_test_server(|_headers, req| {
            assert_eq!(req["jsonrpc"], "1.0");
            assert_eq!(req["id"], "zecstats_core");
            assert_eq!(req["method"], "getblockchaininfo");
            assert_eq!(req["params"], json!([]));
            json_ok(json!({
                "chain": "main",
                "blocks": 3_685_000u64,
                "bestblockhash": "0000abcd",
                "estimatedheight": 3_685_000u64,
                "verificationprogress": 1.0,
                "difficulty": 42_000_000.5,
                "valuePools": [
                    { "id": "transparent", "chainValueZat": 1_000_000_000i64, "monitored": true },
                    { "id": "orchard", "chainValueZat": 2_500_000_000i64, "monitored": true },
                    { "id": "fdldf", "chainValueZat": 100_000_000i64, "monitored": true }
                ],
                "chainSupply": { "chainValueZat": 3_600_000_000i64, "monitored": true },
                "nsmValueBalance": { "id": "nsm", "chainValueZat": 36_858_445_520i64, "monitored": true }
            }))
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();
        let info = client.get_blockchain_info().await.unwrap();
        assert_eq!(info.blocks, 3_685_000);
        assert_eq!(info.chain.as_deref(), Some("main"));
        assert_eq!(info.bestblockhash.as_deref(), Some("0000abcd"));
        assert_eq!(info.value_pools.len(), 3);
        assert_eq!(
            info.chain_supply.unwrap().chain_value_zat,
            Some(3_600_000_000)
        );
        assert_eq!(
            info.nsm_value_balance.unwrap().chain_value_zat,
            Some(36_858_445_520)
        );
        assert_eq!(state.calls.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn basic_auth_via_user_and_pass() {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("rpcuser:s3cr3t!")
        );
        let expected_clone = expected.clone();

        let (url, state) = spawn_test_server(move |headers, _req| {
            let got = headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if got != expected_clone {
                return (StatusCode::UNAUTHORIZED, "unauthorized".to_string());
            }
            json_ok(json!({ "blocks": 100u64 }))
        })
        .await;

        let ok_client = RpcClient::new(RpcConfig {
            url: url.clone(),
            user: Some("rpcuser".to_string()),
            pass: Some("s3cr3t!".to_string()),
            max_rps: 0.0,
            ..RpcConfig::default()
        })
        .unwrap();
        let info = ok_client.get_blockchain_info().await.unwrap();
        assert_eq!(info.blocks, 100);

        let calls = state.calls.lock().await;
        assert_eq!(calls[0].2.as_deref(), Some(expected.as_str()));
        drop(calls);

        // Wrong password must fail with HTTP 401.
        let bad_client = RpcClient::new(RpcConfig {
            url,
            user: Some("rpcuser".to_string()),
            pass: Some("wrong".to_string()),
            max_rps: 0.0,
            ..RpcConfig::default()
        })
        .unwrap();
        let err = bad_client.get_blockchain_info().await.unwrap_err();
        assert!(err.to_string().contains("401"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn basic_auth_via_cookie_file() {
        let mut cookie = tempfile::NamedTempFile::new().unwrap();
        writeln!(cookie, "__cookie__:a1b2c3d4e5f6").unwrap();

        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("__cookie__:a1b2c3d4e5f6")
        );
        let expected_clone = expected.clone();

        let (url, state) = spawn_test_server(move |headers, _req| {
            let got = headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if got != expected_clone {
                return (StatusCode::UNAUTHORIZED, "bad cookie".to_string());
            }
            json_ok(json!({ "blocks": 777u64 }))
        })
        .await;

        let client = RpcClient::new(RpcConfig {
            url: url.clone(),
            cookie_path: Some(cookie.path().to_path_buf()),
            user: Some("ignored".to_string()),
            pass: Some("ignored".to_string()),
            max_rps: 0.0,
            ..RpcConfig::default()
        })
        .unwrap();

        let info = client.get_blockchain_info().await.unwrap();
        assert_eq!(info.blocks, 777);
        let calls = state.calls.lock().await;
        assert_eq!(calls[0].2.as_deref(), Some(expected.as_str()));

        // Malformed cookie file must fail fast during construction.
        let mut bad_cookie = tempfile::NamedTempFile::new().unwrap();
        writeln!(bad_cookie, "no-colon-here").unwrap();
        let err = RpcClient::new(RpcConfig {
            url,
            cookie_path: Some(bad_cookie.path().to_path_buf()),
            ..RpcConfig::default()
        })
        .unwrap_err();
        assert!(err.to_string().contains("malformed"));
    }

    #[tokio::test]
    async fn height_string_shortcut_avoids_getblockhash_on_zebra() {
        let (url, state) = spawn_test_server(|_headers, req| {
            let method = req["method"].as_str().unwrap_or("");
            match method {
                "getblock" => {
                    let h: i64 = req["params"][0].as_str().unwrap().parse().unwrap();
                    let verbosity = req["params"][1].as_u64().unwrap();
                    let mut body = json!({
                        "hash": format!("hash_{h}"),
                        "height": h,
                        "time": 1_700_000_000i64 + h * 75,
                        "size": 1024u64,
                        "difficulty": 10.0,
                    });
                    if verbosity == 2 {
                        body["tx"] = json!([]);
                    }
                    json_ok(body)
                }
                _ => json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -32601, "unexpected call"),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();
        let b2 = client.get_block_v2(100).await.unwrap();
        assert_eq!(b2.height, 100);
        assert_eq!(b2.hash, "hash_100");

        let b1 = client.get_block_v1(101).await.unwrap();
        assert_eq!(b1.height, 101);
        assert_eq!(b1.hash, "hash_101");

        let calls = state.calls.lock().await;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "getblock");
        assert_eq!(calls[0].1, json!(["100", 2]));
        assert_eq!(calls[1].0, "getblock");
        assert_eq!(calls[1].1, json!(["101", 1]));
    }

    #[tokio::test]
    async fn height_string_rejection_falls_back_to_hash_and_remembers() {
        let (url, state) = spawn_test_server(|_headers, req| {
            let method = req["method"].as_str().unwrap_or("");
            match method {
                "getblock" => {
                    let arg = req["params"][0].as_str().unwrap_or("");
                    // Simulate zcashd: reject height strings, accept only "hash_<h>".
                    if let Some(h_str) = arg.strip_prefix("hash_") {
                        let h: i64 = h_str.parse().unwrap();
                        json_ok(json!({
                            "hash": arg,
                            "height": h,
                            "time": 1_700_000_000i64 + h * 75,
                            "size": 512u64,
                            "difficulty": 5.0,
                            "tx": []
                        }))
                    } else {
                        json_rpc_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            -8,
                            "hash must be of length 64 (not 2)",
                        )
                    }
                }
                "getblockhash" => {
                    let h = req["params"][0].as_u64().unwrap();
                    json_ok(json!(format!("hash_{h}")))
                }
                _ => json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -32601, "unknown"),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();
        let cloned = client.clone();

        // First call probes height string, gets RPC error, falls back to getblockhash + getblock(hash, 2).
        let b42 = client.get_block_v2(42).await.unwrap();
        assert_eq!(b42.height, 42);
        assert_eq!(b42.hash, "hash_42");

        // Second call (even via a clone!) skips the height-string probe entirely.
        let b43 = cloned.get_block_v1(43).await.unwrap();
        assert_eq!(b43.height, 43);
        assert_eq!(b43.hash, "hash_43");

        let calls = state.calls.lock().await;
        let summary: Vec<(&str, &Value)> =
            calls.iter().map(|(m, p, _)| (m.as_str(), p)).collect();
        assert_eq!(
            summary,
            vec![
                ("getblock", &json!(["42", 2])),
                ("getblockhash", &json!([42])),
                ("getblock", &json!(["hash_42", 2])),
                ("getblockhash", &json!([43])),
                ("getblock", &json!(["hash_43", 1])),
            ]
        );
    }

    #[tokio::test]
    async fn rpc_error_propagation_http_500_and_json_rpc_error() {
        let (url, _state) = spawn_test_server(|_headers, req| {
            let method = req["method"].as_str().unwrap_or("");
            match method {
                "plain_500" => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upstream node crashed".to_string(),
                ),
                "json_200_err" => json_rpc_err(StatusCode::OK, -5, "Invalid txid"),
                "json_500_err" => {
                    json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -8, "Height out of range")
                }
                _ => json_ok(json!(true)),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();

        let err1 = client.call::<Value>("plain_500", json!([])).await.unwrap_err();
        assert!(err1.to_string().contains("500"));
        assert!(err1.to_string().contains("upstream node crashed"));
        assert!(err1.downcast_ref::<RpcError>().is_none());

        let err2 = client
            .call::<Value>("json_200_err", json!([]))
            .await
            .unwrap_err();
        assert!(err2.downcast_ref::<RpcError>().is_some());
        assert!(err2.to_string().contains("Invalid txid"));

        let err3 = client
            .call::<Value>("json_500_err", json!([]))
            .await
            .unwrap_err();
        assert!(err3.downcast_ref::<RpcError>().is_some());
        assert!(err3.to_string().contains("Height out of range"));
    }

    #[tokio::test]
    async fn get_network_hash_ps_parses_integer_and_large_float() {
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = counter.clone();

        let (url, _state) = spawn_test_server(move |_headers, _req| {
            let step = counter_clone.fetch_add(1, Ordering::SeqCst);
            match step {
                0 => json_ok(json!(123_456_789i64)),
                1 => json_ok(json!(8.769403294051691e20_f64)),
                2 => json_ok(json!(0)),
                3 => json_ok(json!(-5.0)),
                _ => json_ok(json!("not-a-number")),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();

        let h0 = client.get_network_hash_ps().await.unwrap();
        assert_eq!(h0, 123_456_789.0);

        let h1 = client.get_network_hash_ps().await.unwrap();
        assert!((h1 - 8.769403294051691e20).abs() / 8.769403294051691e20 < 1e-12);

        let h2 = client.get_network_hash_ps().await.unwrap();
        assert_eq!(h2, 0.0);

        assert!(client.get_network_hash_ps().await.is_err());
        assert!(client.get_network_hash_ps().await.is_err());
    }

    #[tokio::test]
    async fn get_address_balance_and_node_info_and_raw_tx_and_header() {
        let (url, _state) = spawn_test_server(|_headers, req| {
            match req["method"].as_str().unwrap_or("") {
                "getaddressbalance" => {
                    let addr = req["params"][0]["addresses"][0].as_str().unwrap();
                    if addr == "t1good" {
                        json_ok(json!({ "balance": 500_000_000i64, "received": 900_000_000i64 }))
                    } else {
                        json_ok(json!({ "balance": -1i64, "received": 100i64 }))
                    }
                }
                "getinfo" => {
                    json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -32601, "Method not found")
                }
                "getnetworkinfo" => {
                    json_ok(json!({ "subversion": "/Zebra:8.0.0/", "version": 170140 }))
                }
                "getrawtransaction" => json_ok(json!({
                    "txid": req["params"][0],
                    "blockhash": "0000cafe",
                    "height": 200,
                    "blocktime": 1_700_000_123i64,
                    "vout": [{ "value": 1.5, "valueZat": 150_000_000i64, "n": 0 }]
                })),
                "getblockheader" => json_ok(json!({
                    "hash": req["params"][0],
                    "height": 200,
                    "time": 1_700_000_123i64,
                    "difficulty": 99.5
                })),
                _ => json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -32601, "unknown"),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();

        let bal = client.get_address_balance("t1good").await.unwrap();
        assert_eq!(bal.balance, 500_000_000);
        assert_eq!(bal.received, 900_000_000);
        assert!(client.get_address_balance("t1bad").await.is_err());

        let node = client.get_node_info().await.unwrap();
        assert_eq!(node.display_version().as_deref(), Some("/Zebra:8.0.0/"));

        let raw_tx = client.get_raw_transaction("tx_abc").await.unwrap();
        assert_eq!(raw_tx.txid(), "tx_abc");
        assert_eq!(raw_tx.height, Some(200));
        assert_eq!(raw_tx.transparent_output_value_zat(), 150_000_000);

        let hdr = client.get_block_header("0000cafe").await.unwrap();
        assert_eq!(hdr.height, 200);
        assert_eq!(hdr.difficulty, Some(99.5));
    }

    #[tokio::test]
    async fn rate_gate_spaces_requests_and_backfill_permit_caps_concurrency() {
        let gate = RateGate::new(50.0).unwrap(); // 20ms interval
        let start = Instant::now();
        for _ in 0..5 {
            gate.acquire().await;
        }
        assert!(
            start.elapsed() >= Duration::from_millis(70),
            "expected >= 70ms for 5 spaced calls at 50 rps, got {:?}",
            start.elapsed()
        );
        assert!(RateGate::new(0.0).is_none());
        assert!(RateGate::new(-10.0).is_none());
        assert!(RateGate::new(f64::NAN).is_none());

        let client = RpcClient::new(RpcConfig {
            backfill_max_inflight: 2,
            ..RpcConfig::default()
        })
        .unwrap();
        let p1 = client.acquire_backfill_permit().await.unwrap();
        let _p2 = client.acquire_backfill_permit().await.unwrap();
        let timed_out = tokio::time::timeout(
            Duration::from_millis(50),
            client.acquire_backfill_permit(),
        )
        .await;
        assert!(timed_out.is_err(), "third backfill permit must block");
        drop(p1);
        let p3 = tokio::time::timeout(
            Duration::from_millis(50),
            client.acquire_backfill_permit(),
        )
        .await
        .expect("permit should be available after drop");
        assert!(p3.is_some());
    }

    #[tokio::test]
    async fn call_with_retry_handles_transient_and_permanent_errors() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = attempts.clone();
        let val = call_with_retry(3, Duration::from_millis(5), move || {
            let n = a.fetch_add(1, Ordering::SeqCst);
            async move {
                if n < 2 {
                    bail!("transient failure #{n}");
                }
                Ok(42u64)
            }
        })
        .await
        .unwrap();
        assert_eq!(val, 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        let err = call_with_retry(2, Duration::from_millis(1), || async {
            Err::<(), _>(anyhow!("permanent failure"))
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("permanent failure"));
    }

    #[tokio::test]
    async fn mock_rpc_derives_responses_and_simulates_height_failures() {
        let mock = MockRpc::new();

        let tx = TxInBlock {
            txid: "tx_coinbase_10".to_string(),
            vout: vec![TxVout {
                value: 3.125,
                value_zat: Some(312_500_000),
                n: Some(0),
                script_pub_key: None,
            }],
            ..TxInBlock::default()
        };

        let block10 = BlockV2 {
            hash: "0000_block_10".to_string(),
            height: 10,
            time: 1_700_000_750,
            size: 2048,
            difficulty: 123.4,
            chain_supply: Some(ChainSupply {
                chain_value_zat: Some(1_000_000_000),
                chain_value: Some(10.0),
                monitored: true,
            }),
            value_pools: vec![ValuePoolEntry {
                id: "orchard".to_string(),
                chain_value_zat: Some(400_000_000),
                chain_value: Some(4.0),
                monitored: true,
            }],
            tx: vec![tx],
        };

        let block11 = BlockV2 {
            hash: "0000_block_11".to_string(),
            height: 11,
            time: 1_700_000_825,
            size: 1024,
            difficulty: 125.0,
            ..BlockV2::default()
        };

        mock.insert_block_v2(block10)
            .insert_block_v2(block11)
            .set_hashps(9_876_543.21)
            .set_node_info(NodeInfo {
                build: Some("v8.0.0".to_string()),
                ..NodeInfo::default()
            })
            .insert_address_balance(
                "t1test",
                AddressBalance {
                    balance: 200_000_000,
                    received: 500_000_000,
                },
            );

        // Derived get_blockchain_info uses highest inserted block.
        let derived_info = mock.get_blockchain_info().await.unwrap();
        assert_eq!(derived_info.blocks, 11);
        assert_eq!(derived_info.bestblockhash.as_deref(), Some("0000_block_11"));

        // Explicit override takes precedence.
        mock.set_blockchain_info(BlockchainInfo {
            blocks: 99,
            bestblockhash: Some("custom_tip".to_string()),
            ..BlockchainInfo::default()
        });
        assert_eq!(mock.get_blockchain_info().await.unwrap().blocks, 99);

        // Derived hash, v1, header, and raw tx from BlockV2.
        assert_eq!(mock.get_block_hash(10).await.unwrap(), "0000_block_10");
        let v1 = mock.get_block_v1(10).await.unwrap();
        assert_eq!(v1.hash, "0000_block_10");
        assert_eq!(v1.size, 2048);
        assert_eq!(v1.value_pools.len(), 1);

        let hdr = mock.get_block_header("0000_block_10").await.unwrap();
        assert_eq!(hdr.height, 10);
        assert_eq!(hdr.time, 1_700_000_750);
        assert_eq!(hdr.difficulty, Some(123.4));

        // Explicit header override takes precedence.
        mock.insert_header(BlockHeader {
            hash: "0000_block_10".to_string(),
            height: 10,
            time: 999,
            difficulty: Some(1.0),
        });
        assert_eq!(mock.get_block_header("0000_block_10").await.unwrap().time, 999);

        // Raw tx derived from block10, plus explicit insert_raw_tx.
        let derived_tx = mock.get_raw_transaction("tx_coinbase_10").await.unwrap();
        assert_eq!(derived_tx.height, Some(10));
        mock.insert_raw_tx(RawTransaction {
            height: Some(55),
            tx: TxInBlock {
                txid: "tx_explicit".to_string(),
                ..TxInBlock::default()
            },
            ..RawTransaction::default()
        });
        assert_eq!(
            mock.get_raw_transaction("tx_explicit").await.unwrap().height,
            Some(55)
        );

        assert_eq!(mock.get_network_hash_ps().await.unwrap(), 9_876_543.21);
        assert_eq!(
            mock.get_node_info().await.unwrap().display_version().as_deref(),
            Some("v8.0.0")
        );
        assert_eq!(
            mock.get_address_balance("t1test").await.unwrap().balance,
            200_000_000
        );

        // Simulated height failure for contiguous-prefix testing.
        mock.fail_height(11);
        assert!(mock.get_block_v2(10).await.is_ok());
        assert!(mock.get_block_v2(11).await.is_err());
        assert!(mock.get_block_v1(11).await.is_err());
        assert!(mock.get_block_hash(11).await.is_err());

        mock.clear_fail_height(11);
        assert!(mock.get_block_v2(11).await.is_ok());
        assert!(mock.call_count("getblock_v2") >= 3);
    }

    #[test]
    fn rate_gate_handles_extreme_rps_without_panic_or_infinity() {
        assert!(RateGate::new(1e-25).is_none());
        assert!(RateGate::new(1e12).is_none());
        assert!(RateGate::new(f64::INFINITY).is_none());
        assert!(RateGate::new(f64::NEG_INFINITY).is_none());

        let client_tiny = RpcClient::new(RpcConfig {
            max_rps: 1e-25,
            ..RpcConfig::default()
        })
        .unwrap();
        assert_eq!(client_tiny.max_rps(), None);

        let client_huge = RpcClient::new(RpcConfig {
            max_rps: 1e12,
            ..RpcConfig::default()
        })
        .unwrap();
        assert_eq!(client_huge.max_rps(), None);
    }

    #[test]
    fn resolve_auth_normalizes_empty_whitespace_and_rejects_colon_in_user() {
        let client = RpcClient::new(RpcConfig {
            cookie_path: Some(PathBuf::from("   ")),
            user: Some("  ".to_string()),
            pass: Some("".to_string()),
            ..RpcConfig::default()
        })
        .unwrap();
        assert!(client.auth_header.is_none());

        let err = RpcClient::new(RpcConfig {
            user: Some("alice:bob".to_string()),
            pass: Some("secret".to_string()),
            ..RpcConfig::default()
        })
        .unwrap_err();
        assert!(err.to_string().contains("':'"));
    }

    #[tokio::test]
    async fn address_balance_rejects_balance_greater_than_received_and_missing_fields() {
        let (url, _state) = spawn_test_server(|_headers, req| {
            match req["method"].as_str().unwrap_or("") {
                "getaddressbalance" => {
                    let addr = req["params"][0]["addresses"][0].as_str().unwrap();
                    match addr {
                        "t1over" => json_ok(json!({ "balance": 500i64, "received": 400i64 })),
                        "t1missing" => json_ok(json!({ "balance": 500i64 })),
                        _ => json_ok(json!({ "balance": 100i64, "received": 100i64 })),
                    }
                }
                "getblockchaininfo" => json_ok(json!({ "chain": "main" })), // missing `blocks`
                _ => json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -32601, "unknown"),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();

        let err_over = client.get_address_balance("t1over").await.unwrap_err();
        assert!(err_over.to_string().contains("balance > received"));

        assert!(client.get_address_balance("t1missing").await.is_err());
        assert!(client.get_blockchain_info().await.is_err());
        assert!(serde_json::from_value::<crate::model::ValuePoolDelta>(json!({"bundleType": 3})).is_err());
        assert!(serde_json::from_value::<crate::model::ValuePoolDelta>(json!({"valueZat": 10})).is_err());
    }

    #[tokio::test]
    async fn get_block_rejects_height_mismatch_and_not_found_does_not_downgrade() {
        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_clone = probe_calls.clone();

        let (url, state) = spawn_test_server(move |_headers, req| {
            match req["method"].as_str().unwrap_or("") {
                "getblock" => {
                    let arg = req["params"][0].as_str().unwrap_or("");
                    if arg == "999" {
                        // Return wrong height!
                        return json_ok(json!({
                            "hash": "hash_wrong",
                            "height": 998,
                            "time": 1_700_000_000i64,
                            "size": 100u64,
                            "difficulty": 1.0,
                            "tx": []
                        }));
                    }
                    if arg == "50" {
                        let n = probe_clone.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            // Transient "not found" on first height-string attempt
                            return json_rpc_err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                -5,
                                "Block not found",
                            );
                        }
                        return json_ok(json!({
                            "hash": "hash_50",
                            "height": 50,
                            "time": 1_700_000_000i64,
                            "size": 100u64,
                            "difficulty": 1.0,
                            "tx": []
                        }));
                    }
                    if arg == "hash_50" {
                        return json_ok(json!({
                            "hash": "hash_50",
                            "height": 50,
                            "time": 1_700_000_000i64,
                            "size": 100u64,
                            "difficulty": 1.0,
                            "tx": []
                        }));
                    }
                    json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -5, "Block not found")
                }
                "getblockhash" => {
                    let h = req["params"][0].as_u64().unwrap();
                    json_ok(json!(format!("hash_{h}")))
                }
                _ => json_rpc_err(StatusCode::INTERNAL_SERVER_ERROR, -32601, "unknown"),
            }
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();

        // Height mismatch must fail cleanly on both v2 and v1.
        let mismatch_v2 = client.get_block_v2(999).await.unwrap_err();
        assert!(mismatch_v2.to_string().contains("height mismatch"));
        let mismatch_v1 = client.get_block_v1(999).await.unwrap_err();
        assert!(mismatch_v1.to_string().contains("height mismatch"));

        // First call at height 50 sees "Block not found" -> falls back for this call,
        // but MUST NOT flip use_height_string to false.
        let b50_first = client.get_block_v2(50).await.unwrap();
        assert_eq!(b50_first.height, 50);
        assert!(client.use_height_string.load(Ordering::Relaxed));

        // Second call at height 50 still uses the height-string shortcut directly!
        let b50_second = client.get_block_v2(50).await.unwrap();
        assert_eq!(b50_second.height, 50);
        let calls = state.calls.lock().await;
        assert_eq!(calls.last().unwrap().0, "getblock");
        assert_eq!(calls.last().unwrap().1, json!(["50", 2]));
    }

    #[test]
    fn is_unsupported_rpc_error_classifies_accurately() {
        let make_rpc_err = |code: i64, message: &str| -> anyhow::Error {
            RpcError::JsonRpc {
                method: "getaddressbalance".into(),
                status: 500,
                error: json!({ "code": code, "message": message }),
            }
            .into()
        };

        assert!(is_unsupported_rpc_error(&make_rpc_err(-32601, "Method not found")));
        assert!(is_unsupported_rpc_error(&make_rpc_err(
            -1,
            "Address index is not enabled"
        )));
        assert!(is_unsupported_rpc_error(&make_rpc_err(
            -1,
            "feature disabled in configuration"
        )));
        assert!(is_unsupported_rpc_error(&make_rpc_err(
            -1,
            "RPC method not supported"
        )));
        assert!(!is_unsupported_rpc_error(&make_rpc_err(
            -8,
            "Block height out of range"
        )));
        assert!(!is_unsupported_rpc_error(&anyhow!("connection reset by peer")));
    }

    #[tokio::test]
    async fn read_bounded_body_enforces_response_size_limit() {
        let app = Router::new().route(
            "/",
            post(|| async { (StatusCode::OK, "x".repeat(2048)) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let http = reqwest::Client::new();
        let resp = http.post(format!("http://{addr}")).send().await.unwrap();
        let err = read_bounded_body(resp, "test_method", 1024)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("maximum size"));

        let resp_ok = http.post(format!("http://{addr}")).send().await.unwrap();
        let bytes = read_bounded_body(resp_ok, "test_method", 4096)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 2048);
    }

    #[tokio::test]
    async fn get_address_txids_preserves_order_deduplicates_and_derives_in_mock() {
        let (url, state) = spawn_test_server(|_headers, req| {
            assert_eq!(req["method"], "getaddresstxids");
            assert_eq!(
                req["params"],
                json!([{ "addresses": ["t1watch"], "start": 10u64, "end": 50u64 }])
            );
            // tx_self appears twice because it both spends and pays t1watch.
            json_ok(json!(["tx_1", "tx_self", "tx_self", "tx_2", "tx_1"]))
        })
        .await;

        let client = RpcClient::new(fast_config(url)).unwrap();
        let txids = client.get_address_txids("t1watch", 10, 50).await.unwrap();
        assert_eq!(txids, vec!["tx_1", "tx_self", "tx_2"]);
        assert_eq!(state.calls.lock().await.len(), 1);

        // MockRpc explicit override deduplicates while preserving order.
        let mock = MockRpc::new();
        mock.insert_address_txids(
            "t1explicit",
            vec![
                "tx_a".into(),
                "tx_b".into(),
                "tx_a".into(),
                "tx_c".into(),
                "tx_b".into(),
            ],
        );
        assert_eq!(
            mock.get_address_txids("t1explicit", 1, 100).await.unwrap(),
            vec!["tx_a", "tx_b", "tx_c"]
        );

        // MockRpc derived from blocks_v2 tracks receives, spends, self-spends, and height bounds.
        let b10 = BlockV2 {
            hash: "h10".into(),
            height: 10,
            time: 1_700_000_000,
            tx: vec![TxInBlock {
                txid: "tx_recv".into(),
                vout: vec![TxVout {
                    value_zat: Some(500),
                    n: Some(0),
                    script_pub_key: Some(crate::model::ScriptPubKey {
                        addresses: vec!["t1derived".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let b20 = BlockV2 {
            hash: "h20".into(),
            height: 20,
            time: 1_700_000_100,
            tx: vec![TxInBlock {
                txid: "tx_spend_and_change".into(),
                vin: vec![crate::model::TxVin {
                    txid: Some("tx_recv".into()),
                    vout: Some(0),
                    ..Default::default()
                }],
                vout: vec![
                    TxVout {
                        value_zat: Some(300),
                        n: Some(0),
                        script_pub_key: Some(crate::model::ScriptPubKey {
                            addresses: vec!["t1other".into()],
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    TxVout {
                        value_zat: Some(190),
                        n: Some(1),
                        script_pub_key: Some(crate::model::ScriptPubKey {
                            address: Some("t1derived".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        mock.insert_block_v2(b10).insert_block_v2(b20);

        assert_eq!(
            mock.get_address_txids("t1derived", 1, 100).await.unwrap(),
            vec!["tx_recv", "tx_spend_and_change"]
        );
        assert_eq!(
            mock.get_address_txids("t1derived", 11, 20).await.unwrap(),
            vec!["tx_spend_and_change"]
        );
        assert!(
            mock.get_address_txids("t1derived", 21, 30)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
