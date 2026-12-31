//! Axum HTTP REST (`/v1/*`) and JSON-RPC 2.0 (`POST /rpc`) server with an
//! optional background indexing loop.
//!
//! Concurrency & safety invariants:
//! - Every synchronous [`Store`] query is executed inside
//!   [`tokio::task::spawn_blocking`] so Tokio I/O worker threads are never
//!   blocked by SQLite reads.
//! - Request bodies are bounded to 2 MiB (`DefaultBodyLimit`), with permissive
//!   CORS and transparent gzip response compression via `tower_http`.
//! - [`serve`] binds the TCP listener before spawning the background sync loop
//!   so `/health` responds immediately during initial synchronization.
//! - Verification requests (`POST /v1/verify` and `zecmetrics.verify`) validate
//!   URL schemes (`http://` or `https://`) and clamp sampling/mismatch budgets.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{NaiveDate, Utc};
use futures::future::join_all;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};

use crate::extract;
use crate::indexer::{self, SyncOptions};
use crate::metrics::{
    self, DevFundReport, FoundersReport, IronwoodReport, MetricSnapshot, NsmReport,
    OrchardTurnstileReport,
};
use crate::model::{
    BlockStats, DailyFeeStats, DailyNewAddresses, DailyPoolCoinAge, DailyShieldHopStats,
    DailyStats, PoolTransfer, TipSnapshot, UtxoCohortRow,
};
use crate::rpc::ZcashRpc;
use crate::store::{DailyPoolTransfer, Store, StoreStatus};
use crate::verify::{self, SelfAuditReport, VerificationReport, VerifyMode, VerifyOptions};

/// Maximum HTTP request body size accepted by the server (2 MiB).
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Minimum allowed interval between background sync iterations (seconds).
const MIN_SYNC_INTERVAL_SECS: u64 = 5;

/// Maximum number of requests allowed in a single JSON-RPC 2.0 batch.
const MAX_RPC_BATCH_SIZE: usize = 64;

/// Upper bound on `sample_pool_blocks` accepted by `/v1/verify` and
/// `zecmetrics.verify`.
const MAX_VERIFY_SAMPLE_BLOCKS: usize = 100;

/// Upper bound on `max_mismatches_per_endpoint` accepted by `/v1/verify` and
/// `zecmetrics.verify`.
const MAX_VERIFY_MISMATCHES: usize = 500;

/// Upper bound on per-request HTTP timeout for `/v1/verify` and
/// `zecmetrics.verify`.
const MAX_VERIFY_TIMEOUT_SECS: u64 = 120;

// JSON-RPC 2.0 standard & server-defined error codes.
const RPC_PARSE_ERROR: i64 = -32700;
const RPC_INVALID_REQUEST: i64 = -32600;
const RPC_METHOD_NOT_FOUND: i64 = -32601;
const RPC_INVALID_PARAMS: i64 = -32602;
const RPC_INTERNAL_ERROR: i64 = -32603;
const RPC_NOT_FOUND: i64 = -32004;
const RPC_TOO_MANY_REQUESTS: i64 = -32029;

/// Default allowed target origin for `/v1/verify` and `zecmetrics.verify`.
pub const DEFAULT_ALLOWED_VERIFY_ORIGIN: &str = "https://zecstats.com";

// ---------------------------------------------------------------------------
// Public Configuration, State, and DTO Types
// ---------------------------------------------------------------------------

/// Configuration for [`serve`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Socket address to bind (default `"127.0.0.1:8080"`).
    pub bind: String,
    /// Interval in seconds between background sync iterations (default `60`;
    /// clamped to at least `5` seconds at runtime).
    pub sync_interval_secs: u64,
    /// Whether to spawn the background [`indexer::sync_all`] task
    /// (default `true`).
    pub enable_sync: bool,
    /// Options passed to [`indexer::sync_all`] on every background tick.
    pub sync_options: SyncOptions,
    /// When `false` (default), `/v1/verify` and `zecmetrics.verify` only allow
    /// origins listed in `allowed_verify_origins` and reject private/loopback
    /// targets to prevent SSRF.
    pub allow_any_verify_target: bool,
    /// Allowed `scheme://host[:port]` origins when `allow_any_verify_target` is
    /// `false` (default `["https://zecstats.com"]`).
    pub allowed_verify_origins: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".to_string(),
            sync_interval_secs: 60,
            enable_sync: true,
            sync_options: SyncOptions::default(),
            allow_any_verify_target: false,
            allowed_verify_origins: vec![DEFAULT_ALLOWED_VERIFY_ORIGIN.to_string()],
        }
    }
}

/// Shared application state injected into every Axum handler.
#[derive(Clone)]
pub struct AppState {
    pub rpc: Arc<dyn ZcashRpc>,
    pub store: Store,
    /// Single-permit concurrency gate serializing heavy `audit` / `verify` calls.
    pub heavy_op_gate: Arc<Semaphore>,
    /// Allow arbitrary remote verification targets (disables origin allowlist
    /// and private-IP SSRF checks; intended for local testing or trusted LANs).
    pub allow_any_verify_target: bool,
    /// Allowed `scheme://host[:port]` origins when `allow_any_verify_target` is
    /// `false`.
    pub allowed_verify_origins: Vec<String>,
}

impl AppState {
    /// Construct an [`AppState`] with the default concurrency gate (1 permit)
    /// and safe SSRF verification policy (`https://zecstats.com` only).
    pub fn new(rpc: Arc<dyn ZcashRpc>, store: Store) -> Self {
        Self {
            rpc,
            store,
            heavy_op_gate: Arc::new(Semaphore::new(1)),
            allow_any_verify_target: false,
            allowed_verify_origins: vec![DEFAULT_ALLOWED_VERIFY_ORIGIN.to_string()],
        }
    }

    /// Override the remote verification SSRF/origin policy.
    pub fn with_verify_policy(
        mut self,
        allow_any_verify_target: bool,
        allowed_verify_origins: Vec<String>,
    ) -> Self {
        self.allow_any_verify_target = allow_any_verify_target;
        self.allowed_verify_origins = allowed_verify_origins;
        self
    }
}

/// Response body returned by `GET /health`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
}

/// Response body returned by `GET /v1/block/{height}` and `zecmetrics.block`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockResponse {
    pub stats: BlockStats,
    pub pool_transfers: Vec<PoolTransfer>,
}

/// Optional request payload for `POST /v1/verify` and `zecmetrics.verify`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyRequest {
    #[serde(default, alias = "target_url")]
    pub base_url: Option<String>,
    #[serde(default)]
    pub mode: Option<VerifyMode>,
    #[serde(default)]
    pub sample_pool_blocks: Option<usize>,
    #[serde(default)]
    pub from_date: Option<String>,
    #[serde(default)]
    pub to_date: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_mismatches_per_endpoint: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct DateRangeQuery {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct PoolTransfersQuery {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    days: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ShieldHopsQuery {
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

// ---------------------------------------------------------------------------
// Router & Server Entry Points
// ---------------------------------------------------------------------------

/// Build the Axum [`Router`] exposing all `/v1/*` REST endpoints, `GET /health`,
/// and the JSON-RPC 2.0 `POST /rpc` endpoint.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/v1/status", get(handle_status))
        .route("/v1/tip", get(handle_tip))
        .route("/v1/block/{height}", get(handle_block))
        .route("/v1/daily-stats", get(handle_daily_stats))
        .route("/v1/tx-by-pool.csv", get(handle_tx_by_pool_csv))
        .route("/v1/nsm", get(handle_nsm))
        .route("/v1/dev-fund", get(handle_dev_fund))
        .route("/v1/pool-transfers", get(handle_pool_transfers))
        .route("/v1/ironwood", get(handle_ironwood))
        .route("/v1/fees", get(handle_fees))
        .route("/v1/new-addresses", get(handle_new_addresses))
        .route("/v1/shield-hops", get(handle_shield_hops))
        .route("/v1/coin-age", get(handle_coin_age))
        .route("/v1/utxo-cohorts", get(handle_utxo_cohorts))
        .route("/v1/founders", get(handle_founders))
        .route("/v1/orchard-turnstile", get(handle_orchard_turnstile))
        .route("/v1/metrics", get(handle_metrics))
        .route("/v1/audit", get(handle_audit))
        .route("/v1/verify", post(handle_verify))
        .route("/rpc", post(handle_jsonrpc))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(CompressionLayer::new())
        .layer(
            CorsLayer::new()
                .allow_methods([Method::GET, Method::OPTIONS])
                .allow_origin(Any),
        )
        .with_state(state)
}

/// Bind `config.bind`, optionally spawn the background sync loop, and serve the
/// HTTP REST + JSON-RPC 2.0 API until `Ctrl+C`.
pub async fn serve(
    rpc: Arc<dyn ZcashRpc>,
    store: Store,
    config: ServerConfig,
) -> anyhow::Result<()> {
    // Bind first so readiness/health probes succeed immediately.
    let listener = tokio::net::TcpListener::bind(&config.bind)
        .await
        .with_context(|| format!("failed to bind listener on {}", config.bind))?;
    let local_addr = listener.local_addr().ok();
    let interval_secs = config.sync_interval_secs.max(MIN_SYNC_INTERVAL_SECS);

    tracing::info!(
        bind = %config.bind,
        local_addr = ?local_addr,
        enable_sync = config.enable_sync,
        sync_interval_secs = interval_secs,
        "zecstats_core server listening"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let sync_handle = if config.enable_sync {
        let sync_rpc = Arc::clone(&rpc);
        let sync_store = store.clone();
        let sync_opts = config.sync_options.clone();
        let mut rx = shutdown_rx;

        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        match indexer::sync_all(sync_rpc.as_ref(), &sync_store, &sync_opts).await {
                            Ok(report) => {
                                tracing::info!(
                                    chain_tip = report.chain_tip,
                                    blocks_synced = report.blocks_synced,
                                    days_aggregated = report.days_aggregated,
                                    reorg_repaired = report.reorg_repaired,
                                    "background sync pass completed"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "background sync pass failed");
                            }
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            tracing::info!("background sync loop shutting down");
                            break;
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let state = AppState::new(rpc, store).with_verify_policy(
        config.allow_any_verify_target,
        config.allowed_verify_origins.clone(),
    );
    let app = router(state);
    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server exited with error");

    let _ = shutdown_tx.send(true);
    if let Some(handle) = sync_handle {
        handle.abort();
    }

    serve_result
}

async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %err, "failed to install Ctrl+C shutdown handler");
    } else {
        tracing::info!("received Ctrl+C, initiating graceful shutdown");
    }
}

// ---------------------------------------------------------------------------
// Error Mapping & Blocking Helper
// ---------------------------------------------------------------------------

enum ApiError {
    BadRequest(String),
    NotFound(String),
    TooManyRequests(String),
    Internal(anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(msg) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
            }
            Self::NotFound(msg) => {
                (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
            }
            Self::TooManyRequests(msg) => {
                (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": msg }))).into_response()
            }
            Self::Internal(err) => {
                tracing::warn!(error = %err, "API request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": err.to_string() })),
                )
                    .into_response()
            }
        }
    }
}

async fn run_store<T, F>(store: Store, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> anyhow::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(&store))
        .await
        .map_err(|err| ApiError::Internal(anyhow!("store worker task failed: {err}")))?
        .map_err(ApiError::Internal)
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn validate_date(field: &str, value: &str) -> Result<NaiveDate, String> {
    if value.len() != 10 {
        return Err(format!(
            "invalid {field} date '{value}' (expected YYYY-MM-DD)"
        ));
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|_| format!("invalid {field} date '{value}' (expected YYYY-MM-DD)"))
}

fn parse_date_range(q: DateRangeQuery) -> Result<(Option<String>, Option<String>), String> {
    let from = non_empty(q.from);
    let to = non_empty(q.to);
    if let Some(ref f) = from {
        validate_date("from", f)?;
    }
    if let Some(ref t) = to {
        validate_date("to", t)?;
    }
    Ok((from, to))
}

fn parse_pool_transfers_range(
    q: PoolTransfersQuery,
) -> Result<(Option<String>, Option<String>), String> {
    let from = non_empty(q.from);
    let to = non_empty(q.to);

    if let Some(ref f) = from {
        validate_date("from", f)?;
    }
    let to_parsed = match &to {
        Some(t) => Some(validate_date("to", t)?),
        None => None,
    };

    let effective_from = match (from, q.days) {
        (Some(f), _) => Some(f),
        (None, Some(days)) => {
            let anchor = to_parsed.unwrap_or_else(|| Utc::now().date_naive());
            let span = i64::from(days.max(1).saturating_sub(1));
            let start = anchor - chrono::Duration::days(span);
            Some(start.format("%Y-%m-%d").to_string())
        }
        (None, None) => None,
    };

    Ok((effective_from, to))
}

fn is_non_global_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || oct[0] == 0
        // Carrier-grade NAT 100.64.0.0/10
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
}

fn is_non_global_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_global_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Addresses fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-Local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
}

fn is_disallowed_ssrf_host(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let lower = host.to_ascii_lowercase();
    let unbracketed = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(lower.as_str());

    if unbracketed == "localhost"
        || unbracketed.ends_with(".localhost")
        || unbracketed.ends_with(".local")
        || unbracketed.ends_with(".internal")
    {
        return true;
    }

    if let Ok(v4) = unbracketed.parse::<Ipv4Addr>() {
        return is_non_global_ipv4(v4);
    }
    if let Ok(v6) = unbracketed.parse::<Ipv6Addr>() {
        return is_non_global_ipv6(v6);
    }

    false
}

fn normalized_origin(url: &reqwest::Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    match url.port() {
        Some(port) => Some(format!("{}://{host}:{port}", url.scheme())),
        None => Some(format!("{}://{host}", url.scheme())),
    }
}

fn build_verify_options(req: VerifyRequest, state: &AppState) -> Result<VerifyOptions, String> {
    let mut opts = VerifyOptions::default();

    let raw_target = req
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&opts.base_url);

    let parsed = verify::validate_remote_base_url(raw_target).map_err(|e| e.to_string())?;

    if !state.allow_any_verify_target {
        if is_disallowed_ssrf_host(&parsed) {
            return Err(format!(
                "verify target host '{}' is private, loopback, or link-local (forbidden unless --allow-any-verify-target is set)",
                parsed.host_str().unwrap_or("")
            ));
        }
        let target_origin = normalized_origin(&parsed)
            .ok_or_else(|| "verify target URL must include a valid origin".to_string())?;
        let allowed = state.allowed_verify_origins.iter().any(|allowed_raw| {
            verify::validate_remote_base_url(allowed_raw)
                .ok()
                .and_then(|u| normalized_origin(&u))
                .is_some_and(|o| o == target_origin)
        });
        if !allowed {
            return Err(format!(
                "verify target origin '{target_origin}' is not in allowed_verify_origins (pass --allow-any-verify-target to allow arbitrary hosts)"
            ));
        }
    }

    opts.base_url = parsed.as_str().trim_end_matches('/').to_string();

    if let Some(mode) = req.mode {
        opts.mode = mode;
    }

    opts.sample_pool_blocks = req
        .sample_pool_blocks
        .unwrap_or(opts.sample_pool_blocks)
        .clamp(1, MAX_VERIFY_SAMPLE_BLOCKS);

    opts.max_mismatches_per_endpoint = req
        .max_mismatches_per_endpoint
        .unwrap_or(opts.max_mismatches_per_endpoint)
        .clamp(1, MAX_VERIFY_MISMATCHES);

    if let Some(timeout) = req.timeout_secs {
        opts.timeout_secs = timeout.clamp(1, MAX_VERIFY_TIMEOUT_SECS);
    }

    let from_date = non_empty(req.from_date);
    if let Some(ref f) = from_date {
        validate_date("from_date", f)?;
    }
    opts.from_date = from_date;

    let to_date = non_empty(req.to_date);
    if let Some(ref t) = to_date {
        validate_date("to_date", t)?;
    }
    opts.to_date = to_date;

    Ok(opts)
}

// ---------------------------------------------------------------------------
// Shared Domain Services (Backing Both REST and JSON-RPC 2.0)
// ---------------------------------------------------------------------------

async fn svc_status(state: &AppState) -> Result<StoreStatus, ApiError> {
    run_store(state.store.clone(), Store::status).await
}

async fn svc_tip(state: &AppState) -> Result<TipSnapshot, ApiError> {
    indexer::fetch_tip_snapshot(state.rpc.as_ref())
        .await
        .map_err(ApiError::Internal)
}

async fn svc_block(state: &AppState, height: u64) -> Result<BlockResponse, ApiError> {
    let height_i64 = i64::try_from(height)
        .map_err(|_| ApiError::BadRequest(format!("block height out of range: {height}")))?;

    let cached = run_store(state.store.clone(), move |store| {
        if let Some(stats) = store.get_block_stats(height_i64)? {
            let pool_transfers = store.get_pool_transfers_for_block(height_i64)?;
            Ok(Some(BlockResponse {
                stats,
                pool_transfers,
            }))
        } else {
            Ok(None)
        }
    })
    .await?;

    if let Some(resp) = cached {
        return Ok(resp);
    }

    let block = state.rpc.get_block_v2(height).await.map_err(|err| {
        let lower = err.to_string().to_ascii_lowercase();
        if lower.contains("not found") || lower.contains("out of range") {
            ApiError::NotFound(format!("block {height} not found: {err}"))
        } else {
            ApiError::Internal(err)
        }
    })?;

    let (stats, _flows) = extract::extract_block_stats(&block);
    let pool_transfers = extract::decompose_block_pool_transfers(&block);
    Ok(BlockResponse {
        stats,
        pool_transfers,
    })
}

async fn svc_daily_stats(
    state: &AppState,
    q: DateRangeQuery,
) -> Result<Vec<DailyStats>, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_daily_stats(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_tx_by_pool_csv(state: &AppState, q: DateRangeQuery) -> Result<String, ApiError> {
    let daily = svc_daily_stats(state, q).await?;
    Ok(metrics::build_tx_by_pool_csv(&daily))
}

async fn svc_nsm(state: &AppState, q: DateRangeQuery) -> Result<NsmReport, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        // Always compute NSM over the full daily history first so day-over-day
        // burns have their exact prior-day balance before applying date filters.
        let daily = store.get_daily_stats(None, None)?;
        let latest = store.latest_block()?;
        let block_24h = match &latest {
            Some(b) => store.block_at_or_before_time(b.time - 86_400)?,
            None => None,
        };
        let mut report = metrics::build_nsm_report(&daily, latest.as_ref(), block_24h.as_ref());
        if from.is_some() || to.is_some() {
            report.days.retain(|d| {
                from.as_deref().is_none_or(|f| d.date.as_str() >= f)
                    && to.as_deref().is_none_or(|t| d.date.as_str() <= t)
            });
        }
        Ok(report)
    })
    .await
}

async fn svc_dev_fund(state: &AppState) -> Result<DevFundReport, ApiError> {
    run_store(state.store.clone(), |store| {
        let daily = store.get_daily_stats(None, None)?;
        Ok(metrics::build_dev_fund_report(&daily))
    })
    .await
}

async fn svc_pool_transfers(
    state: &AppState,
    q: PoolTransfersQuery,
) -> Result<Vec<DailyPoolTransfer>, ApiError> {
    let (from, to) = parse_pool_transfers_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_daily_pool_transfers(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_ironwood(state: &AppState) -> Result<IronwoodReport, ApiError> {
    run_store(state.store.clone(), Store::load_ironwood_report).await
}

async fn svc_fees(state: &AppState, q: DateRangeQuery) -> Result<Vec<DailyFeeStats>, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_daily_fee_stats(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_new_addresses(
    state: &AppState,
    q: DateRangeQuery,
) -> Result<Vec<DailyNewAddresses>, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_daily_new_addresses(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_shield_hops(
    state: &AppState,
    q: ShieldHopsQuery,
) -> Result<Vec<DailyShieldHopStats>, ApiError> {
    let class = non_empty(q.class);
    let (from, to) = parse_date_range(DateRangeQuery {
        from: q.from,
        to: q.to,
    })
    .map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_shield_hop_daily(class.as_deref(), from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_coin_age(
    state: &AppState,
    q: DateRangeQuery,
) -> Result<Vec<DailyPoolCoinAge>, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_pool_coin_ages(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_utxo_cohorts(
    state: &AppState,
    q: DateRangeQuery,
) -> Result<Vec<UtxoCohortRow>, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_utxo_cohorts(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_founders(state: &AppState) -> Result<FoundersReport, ApiError> {
    run_store(state.store.clone(), |store| {
        let daily = store.get_daily_stats(None, None)?;
        let addrs = store.get_founders_addresses()?;
        let tip_supply_zat = store
            .latest_block()?
            .and_then(|b| b.end_pools)
            .map(|p| p.total_supply_zat)
            .filter(|&s| s > 0)
            .or_else(|| {
                daily
                    .last()
                    .map(|d| d.end_pools.total_supply_zat)
                    .filter(|&s| s > 0)
            });
        Ok(metrics::build_founders_report(&daily, &addrs, tip_supply_zat))
    })
    .await
}

async fn svc_orchard_turnstile(state: &AppState) -> Result<OrchardTurnstileReport, ApiError> {
    run_store(state.store.clone(), |store| {
        let daily = store.get_daily_stats(None, None)?;
        Ok(metrics::build_orchard_turnstile_report(&daily))
    })
    .await
}

async fn svc_metrics(state: &AppState) -> Result<Vec<MetricSnapshot>, ApiError> {
    run_store(state.store.clone(), |store| {
        let daily = store.get_daily_stats(None, None)?;
        let fees = store.get_daily_fee_stats(None, None)?;
        let addrs = store.get_daily_new_addresses(None, None)?;
        Ok(metrics::build_metric_summary(&daily, &fees, &addrs))
    })
    .await
}

async fn svc_audit(state: &AppState) -> Result<SelfAuditReport, ApiError> {
    let _permit = state.heavy_op_gate.clone().try_acquire_owned().map_err(|_| {
        ApiError::TooManyRequests(
            "another audit or verification operation is already running".to_string(),
        )
    })?;
    verify::audit_local(Some(state.rpc.as_ref()), Some(&state.store))
        .await
        .map_err(ApiError::Internal)
}

async fn svc_verify(
    state: &AppState,
    req: VerifyRequest,
) -> Result<VerificationReport, ApiError> {
    let opts = build_verify_options(req, state).map_err(ApiError::BadRequest)?;
    let _permit = state.heavy_op_gate.clone().try_acquire_owned().map_err(|_| {
        ApiError::TooManyRequests(
            "another audit or verification operation is already running".to_string(),
        )
    })?;
    verify::verify_remote(state.rpc.as_ref(), &state.store, &opts)
        .await
        .map_err(ApiError::Internal)
}

// ---------------------------------------------------------------------------
// REST Handlers
// ---------------------------------------------------------------------------

async fn handle_health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        service: "zecstats_core".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn handle_status(State(state): State<AppState>) -> Result<Json<StoreStatus>, ApiError> {
    Ok(Json(svc_status(&state).await?))
}

async fn handle_tip(State(state): State<AppState>) -> Result<Json<TipSnapshot>, ApiError> {
    Ok(Json(svc_tip(&state).await?))
}

async fn handle_block(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> Result<Json<BlockResponse>, ApiError> {
    Ok(Json(svc_block(&state, height).await?))
}

async fn handle_daily_stats(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<Vec<DailyStats>>, ApiError> {
    Ok(Json(svc_daily_stats(&state, q).await?))
}

async fn handle_tx_by_pool_csv(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Response, ApiError> {
    let csv = svc_tx_by_pool_csv(&state, q).await?;
    let mut resp = (StatusCode::OK, csv).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    Ok(resp)
}

async fn handle_nsm(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<NsmReport>, ApiError> {
    Ok(Json(svc_nsm(&state, q).await?))
}

async fn handle_dev_fund(State(state): State<AppState>) -> Result<Json<DevFundReport>, ApiError> {
    Ok(Json(svc_dev_fund(&state).await?))
}

async fn handle_pool_transfers(
    State(state): State<AppState>,
    Query(q): Query<PoolTransfersQuery>,
) -> Result<Json<Vec<DailyPoolTransfer>>, ApiError> {
    Ok(Json(svc_pool_transfers(&state, q).await?))
}

async fn handle_ironwood(State(state): State<AppState>) -> Result<Json<IronwoodReport>, ApiError> {
    Ok(Json(svc_ironwood(&state).await?))
}

async fn handle_fees(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<Vec<DailyFeeStats>>, ApiError> {
    Ok(Json(svc_fees(&state, q).await?))
}

async fn handle_new_addresses(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<Vec<DailyNewAddresses>>, ApiError> {
    Ok(Json(svc_new_addresses(&state, q).await?))
}

async fn handle_shield_hops(
    State(state): State<AppState>,
    Query(q): Query<ShieldHopsQuery>,
) -> Result<Json<Vec<DailyShieldHopStats>>, ApiError> {
    Ok(Json(svc_shield_hops(&state, q).await?))
}

async fn handle_coin_age(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<Vec<DailyPoolCoinAge>>, ApiError> {
    Ok(Json(svc_coin_age(&state, q).await?))
}

async fn handle_utxo_cohorts(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<Vec<UtxoCohortRow>>, ApiError> {
    Ok(Json(svc_utxo_cohorts(&state, q).await?))
}

async fn handle_founders(State(state): State<AppState>) -> Result<Json<FoundersReport>, ApiError> {
    Ok(Json(svc_founders(&state).await?))
}

async fn handle_orchard_turnstile(
    State(state): State<AppState>,
) -> Result<Json<OrchardTurnstileReport>, ApiError> {
    Ok(Json(svc_orchard_turnstile(&state).await?))
}

async fn handle_metrics(
    State(state): State<AppState>,
) -> Result<Json<Vec<MetricSnapshot>>, ApiError> {
    Ok(Json(svc_metrics(&state).await?))
}

async fn handle_audit(State(state): State<AppState>) -> Result<Json<SelfAuditReport>, ApiError> {
    Ok(Json(svc_audit(&state).await?))
}

async fn handle_verify(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<VerificationReport>, ApiError> {
    let req = if body.iter().all(u8::is_ascii_whitespace) {
        VerifyRequest::default()
    } else {
        serde_json::from_slice::<VerifyRequest>(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid verify JSON payload: {e}")))?
    };
    Ok(Json(svc_verify(&state, req).await?))
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 Implementation (`POST /rpc`)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct JsonRpcErrorObject {
    code: i64,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObject>,
    id: Value,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            result: Some(result),
            error: None,
            id,
        }
    }

    fn err(id: Value, code: i64, message: &'static str, data: Option<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            result: None,
            error: Some(JsonRpcErrorObject {
                code,
                message,
                data: data.map(Value::String),
            }),
            id,
        }
    }
}

async fn handle_jsonrpc(State(state): State<AppState>, body: Bytes) -> Response {
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::OK,
                Json(JsonRpcResponse::err(
                    Value::Null,
                    RPC_PARSE_ERROR,
                    "Parse error",
                    Some(err.to_string()),
                )),
            )
                .into_response();
        }
    };

    match payload {
        Value::Object(_) => match process_rpc_item(&state, payload).await {
            Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        },
        Value::Array(items) => {
            if items.is_empty() {
                return (
                    StatusCode::OK,
                    Json(JsonRpcResponse::err(
                        Value::Null,
                        RPC_INVALID_REQUEST,
                        "Invalid Request",
                        Some("batch array must not be empty".to_string()),
                    )),
                )
                    .into_response();
            }
            if items.len() > MAX_RPC_BATCH_SIZE {
                return (
                    StatusCode::OK,
                    Json(JsonRpcResponse::err(
                        Value::Null,
                        RPC_INVALID_REQUEST,
                        "Invalid Request",
                        Some(format!(
                            "batch size {} exceeds maximum of {MAX_RPC_BATCH_SIZE}",
                            items.len()
                        )),
                    )),
                )
                    .into_response();
            }

            let responses: Vec<JsonRpcResponse> = join_all(
                items
                    .into_iter()
                    .map(|item| process_rpc_item(&state, item)),
            )
            .await
            .into_iter()
            .flatten()
            .collect();

            if responses.is_empty() {
                StatusCode::NO_CONTENT.into_response()
            } else {
                (StatusCode::OK, Json(responses)).into_response()
            }
        }
        _ => (
            StatusCode::OK,
            Json(JsonRpcResponse::err(
                Value::Null,
                RPC_INVALID_REQUEST,
                "Invalid Request",
                Some("JSON-RPC payload must be an object or non-empty array".to_string()),
            )),
        )
            .into_response(),
    }
}

fn is_valid_rpc_id(v: &Value) -> bool {
    matches!(v, Value::String(_) | Value::Number(_) | Value::Null)
}

async fn process_rpc_item(state: &AppState, item: Value) -> Option<JsonRpcResponse> {
    let mut obj = match item {
        Value::Object(map) => map,
        _ => {
            return Some(JsonRpcResponse::err(
                Value::Null,
                RPC_INVALID_REQUEST,
                "Invalid Request",
                Some("request item must be a JSON object".to_string()),
            ));
        }
    };

    // Determine whether this is a notification (absent "id") or a request, and
    // validate the "id" type per JSON-RPC 2.0 Section 4.
    let id_opt = match obj.remove("id") {
        None => None,
        Some(v) if is_valid_rpc_id(&v) => Some(v),
        Some(_) => {
            return Some(JsonRpcResponse::err(
                Value::Null,
                RPC_INVALID_REQUEST,
                "Invalid Request",
                Some("id must be a string, number, or null".to_string()),
            ));
        }
    };

    // Validate `jsonrpc == "2.0"`.
    match obj.get("jsonrpc").and_then(Value::as_str) {
        Some("2.0") => {}
        _ => {
            return Some(JsonRpcResponse::err(
                id_opt.unwrap_or(Value::Null),
                RPC_INVALID_REQUEST,
                "Invalid Request",
                Some("jsonrpc field must be \"2.0\"".to_string()),
            ));
        }
    }

    // Validate `method` is a string.
    let method = match obj.remove("method") {
        Some(Value::String(m)) if !m.is_empty() => m,
        _ => {
            return Some(JsonRpcResponse::err(
                id_opt.unwrap_or(Value::Null),
                RPC_INVALID_REQUEST,
                "Invalid Request",
                Some("method must be a non-empty string".to_string()),
            ));
        }
    };

    // JSON-RPC 2.0 Section 4.1: notifications MUST NOT receive a response.
    // Short-circuit BEFORE dispatching so unauthenticated notifications cannot
    // trigger expensive operations (like `zecmetrics.verify` / `audit`).
    let id = id_opt?;

    let params = obj.remove("params");

    // Dispatch the method.
    let outcome = dispatch_rpc_method(state, &method, params).await;

    Some(match outcome {
        Ok(val) => JsonRpcResponse::ok(id, val),
        Err(RpcDispatchError::MethodNotFound(m)) => JsonRpcResponse::err(
            id,
            RPC_METHOD_NOT_FOUND,
            "Method not found",
            Some(format!("unknown method '{m}'")),
        ),
        Err(RpcDispatchError::InvalidParams(msg)) => {
            JsonRpcResponse::err(id, RPC_INVALID_PARAMS, "Invalid params", Some(msg))
        }
        Err(RpcDispatchError::NotFound(msg)) => {
            JsonRpcResponse::err(id, RPC_NOT_FOUND, "Not found", Some(msg))
        }
        Err(RpcDispatchError::TooManyRequests(msg)) => {
            JsonRpcResponse::err(id, RPC_TOO_MANY_REQUESTS, "Too many requests", Some(msg))
        }
        Err(RpcDispatchError::Internal(msg)) => {
            JsonRpcResponse::err(id, RPC_INTERNAL_ERROR, "Internal error", Some(msg))
        }
    })
}

enum RpcDispatchError {
    MethodNotFound(String),
    InvalidParams(String),
    NotFound(String),
    TooManyRequests(String),
    Internal(String),
}

impl From<ApiError> for RpcDispatchError {
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::BadRequest(msg) => Self::InvalidParams(msg),
            ApiError::NotFound(msg) => Self::NotFound(msg),
            ApiError::TooManyRequests(msg) => Self::TooManyRequests(msg),
            ApiError::Internal(e) => Self::Internal(e.to_string()),
        }
    }
}

fn ensure_no_params(params: Option<Value>) -> Result<(), RpcDispatchError> {
    match params {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(arr)) if arr.is_empty() => Ok(()),
        Some(Value::Object(map)) if map.is_empty() => Ok(()),
        Some(_) => Err(RpcDispatchError::InvalidParams(
            "method does not accept parameters".to_string(),
        )),
    }
}

fn parse_optional_params<T: Default + DeserializeOwned>(
    params: Option<Value>,
) -> Result<T, RpcDispatchError> {
    match params {
        None | Some(Value::Null) => Ok(T::default()),
        Some(Value::Array(arr)) if arr.is_empty() => Ok(T::default()),
        Some(Value::Object(map)) => serde_json::from_value(Value::Object(map))
            .map_err(|e| RpcDispatchError::InvalidParams(format!("invalid params: {e}"))),
        Some(_) => Err(RpcDispatchError::InvalidParams(
            "params must be a JSON object".to_string(),
        )),
    }
}

fn parse_block_height_params(params: Option<Value>) -> Result<u64, RpcDispatchError> {
    let val = params.ok_or_else(|| {
        RpcDispatchError::InvalidParams("missing required parameter 'height'".to_string())
    })?;
    match val {
        Value::Object(map) => map
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                RpcDispatchError::InvalidParams(
                    "parameter 'height' must be a non-negative integer".to_string(),
                )
            }),
        Value::Array(arr) => {
            if arr.len() != 1 {
                return Err(RpcDispatchError::InvalidParams(
                    "positional params for zecmetrics.block must be [height]".to_string(),
                ));
            }
            arr[0].as_u64().ok_or_else(|| {
                RpcDispatchError::InvalidParams(
                    "parameter 'height' must be a non-negative integer".to_string(),
                )
            })
        }
        _ => Err(RpcDispatchError::InvalidParams(
            "params must be {\"height\": u64} or [height]".to_string(),
        )),
    }
}

fn to_rpc_value<T: Serialize>(val: T) -> Result<Value, RpcDispatchError> {
    serde_json::to_value(val)
        .map_err(|e| RpcDispatchError::Internal(format!("serialization error: {e}")))
}

async fn dispatch_rpc_method(
    state: &AppState,
    method: &str,
    params: Option<Value>,
) -> Result<Value, RpcDispatchError> {
    match method {
        "zecmetrics.status" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_status(state).await?)
        }
        "zecmetrics.tip" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_tip(state).await?)
        }
        "zecmetrics.block" => {
            let height = parse_block_height_params(params)?;
            to_rpc_value(svc_block(state, height).await?)
        }
        "zecmetrics.dailyStats" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_daily_stats(state, q).await?)
        }
        "zecmetrics.nsm" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_nsm(state, q).await?)
        }
        "zecmetrics.devFund" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_dev_fund(state).await?)
        }
        "zecmetrics.poolTransfers" => {
            let q: PoolTransfersQuery = parse_optional_params(params)?;
            to_rpc_value(svc_pool_transfers(state, q).await?)
        }
        "zecmetrics.ironwood" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_ironwood(state).await?)
        }
        "zecmetrics.fees" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_fees(state, q).await?)
        }
        "zecmetrics.newAddresses" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_new_addresses(state, q).await?)
        }
        "zecmetrics.shieldHops" => {
            let q: ShieldHopsQuery = parse_optional_params(params)?;
            to_rpc_value(svc_shield_hops(state, q).await?)
        }
        "zecmetrics.coinAge" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_coin_age(state, q).await?)
        }
        "zecmetrics.utxoCohorts" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_utxo_cohorts(state, q).await?)
        }
        "zecmetrics.founders" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_founders(state).await?)
        }
        "zecmetrics.orchardTurnstile" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_orchard_turnstile(state).await?)
        }
        "zecmetrics.metrics" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_metrics(state).await?)
        }
        "zecmetrics.audit" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_audit(state).await?)
        }
        "zecmetrics.verify" => {
            let req: VerifyRequest = parse_optional_params(params)?;
            to_rpc_value(svc_verify(state, req).await?)
        }
        other => Err(RpcDispatchError::MethodNotFound(other.to_string())),
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use crate::consensus::{
        INITIAL_NSM_BALANCE_ZAT, NU7_HEIGHT, Pool, ZATOSHIS_PER_ZEC,
        cumulative_scheduled_issuance_zat,
    };
    use crate::model::{
        ActionBundle, BlockV2, BlockchainInfo, ChainSupply, NodeInfo, TxInBlock, TxVin, TxVout,
        ValuePoolEntry,
    };
    use crate::rpc::MockRpc;

    const ZAT: i64 = ZATOSHIS_PER_ZEC;

    fn make_nu7_block(height: i64, time: i64, supply_zat: i64, orchard_inflow_zat: i64) -> BlockV2 {
        let coinbase = TxInBlock {
            txid: format!("cb_{height}"),
            vin: vec![TxVin {
                coinbase: Some("03abcdef".into()),
                ..Default::default()
            }],
            vout: vec![TxVout {
                value_zat: Some(52_083_333),
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut txs = vec![coinbase];
        if orchard_inflow_zat > 0 {
            txs.push(TxInBlock {
                txid: format!("shield_{height}"),
                vin: vec![TxVin {
                    txid: Some(format!("prev_{height}")),
                    vout: Some(0),
                    ..Default::default()
                }],
                orchard: Some(ActionBundle {
                    actions: vec![json!({}), json!({})],
                    value_balance: -(orchard_inflow_zat as f64 / ZAT as f64),
                    value_balance_zat: Some(-orchard_inflow_zat),
                }),
                ..Default::default()
            });
        }

        let orchard_bal = 3_000_000 * ZAT + orchard_inflow_zat;
        let lockbox_bal = 100_000 * ZAT;
        let transparent_bal = supply_zat - orchard_bal - lockbox_bal;

        BlockV2 {
            hash: format!("0000hash{height}"),
            height,
            time,
            size: 4_096,
            difficulty: 50_000.0,
            chain_supply: Some(ChainSupply {
                chain_value_zat: Some(supply_zat),
                chain_value: None,
                monitored: true,
            }),
            value_pools: vec![
                ValuePoolEntry {
                    id: "transparent".into(),
                    chain_value_zat: Some(transparent_bal),
                    ..Default::default()
                },
                ValuePoolEntry {
                    id: "orchard".into(),
                    chain_value_zat: Some(orchard_bal),
                    ..Default::default()
                },
                ValuePoolEntry {
                    id: "lockbox".into(),
                    chain_value_zat: Some(lockbox_bal),
                    ..Default::default()
                },
            ],
            tx: txs,
        }
    }

    async fn build_seeded_app() -> (Router, AppState, i64, i64) {
        let store = Store::open_in_memory().expect("open in-memory store");
        let rpc = MockRpc::new();

        // Day 1: 2026-11-06 (NU7 activation day)
        let h1 = NU7_HEIGHT;
        let t1 = 1_793_923_200; // 2026-11-06T00:00:00Z
        let s1 = cumulative_scheduled_issuance_zat(h1) - INITIAL_NSM_BALANCE_ZAT - 10_000;
        let b1 = make_nu7_block(h1, t1, s1, 5 * ZAT);

        // Day 2: 2026-11-07
        let h2 = NU7_HEIGHT + 1;
        let t2 = 1_794_009_600; // 2026-11-07T00:00:00Z
        let s2 = cumulative_scheduled_issuance_zat(h2) - INITIAL_NSM_BALANCE_ZAT - 25_000;
        let b2 = make_nu7_block(h2, t2, s2, 8 * ZAT);

        // Uncached live block at h3 (not synced into store, served live from RPC)
        let h3 = NU7_HEIGHT + 2;
        let t3 = 1_794_009_625;
        let s3 = cumulative_scheduled_issuance_zat(h3) - INITIAL_NSM_BALANCE_ZAT - 30_000;
        let b3 = make_nu7_block(h3, t3, s3, 3 * ZAT);

        rpc.insert_block_v2(b1)
            .insert_block_v2(b2)
            .insert_block_v2(b3.clone())
            .set_hashps(12_345_678.0)
            .set_node_info(NodeInfo {
                build: Some("v5.0.0".into()),
                ..Default::default()
            })
            .set_blockchain_info(BlockchainInfo {
                blocks: h3 as u64,
                chain: Some("main".into()),
                bestblockhash: Some(b3.hash.clone()),
                estimatedheight: Some(h3 as u64),
                verificationprogress: Some(1.0),
                difficulty: Some(50_000.0),
                value_pools: b3.value_pools.clone(),
                chain_supply: b3.chain_supply.clone(),
                nsm_value_balance: Some(ValuePoolEntry {
                    id: "nsm".into(),
                    chain_value_zat: Some(INITIAL_NSM_BALANCE_ZAT + 30_000),
                    ..Default::default()
                }),
            });

        // Sync h1..=h2 into SQLite, leaving h3 uncached.
        indexer::sync_blocks(&rpc, &store, h1, h2, 8)
            .await
            .expect("sync h1..=h2");
        indexer::aggregate_dirty_days(&store).expect("aggregate dirty days");

        let state = AppState::new(Arc::new(rpc), store);
        let app = router(state.clone());
        (app, state, h1, h3)
    }

    async fn send_get(app: &Router, uri: &str) -> (StatusCode, String, Option<String>) {
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = axum::body::to_bytes(resp.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (status, text, content_type)
    }

    async fn send_post(app: &Router, uri: &str, body: &str) -> (StatusCode, String) {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (status, text)
    }

    // --- REST Endpoint Tests ---

    #[tokio::test]
    async fn rest_health_status_tip_and_blocks() {
        let (app, _state, h1, h3) = build_seeded_app().await;

        // GET /health
        let (status, body, _) = send_get(&app, "/health").await;
        assert_eq!(status, StatusCode::OK);
        let health: HealthResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(health.status, "ok");
        assert_eq!(health.service, "zecstats_core");
        assert_eq!(health.version, env!("CARGO_PKG_VERSION"));

        // GET /v1/status
        let (status, body, _) = send_get(&app, "/v1/status").await;
        assert_eq!(status, StatusCode::OK);
        let st: StoreStatus = serde_json::from_str(&body).unwrap();
        assert_eq!(st.block_count, 2);
        assert_eq!(st.daily_count, 2);
        assert_eq!(st.min_height, Some(h1));
        assert_eq!(st.max_height, Some(h1 + 1));

        // GET /v1/tip
        let (status, body, _) = send_get(&app, "/v1/tip").await;
        assert_eq!(status, StatusCode::OK);
        let tip: TipSnapshot = serde_json::from_str(&body).unwrap();
        assert_eq!(tip.height, h3 as u64);
        assert_eq!(tip.network_hashps, Some(12_345_678.0));
        assert_eq!(tip.node_version.as_deref(), Some("v5.0.0"));

        // GET /v1/block/{height} (cached in Store)
        let (status, body, _) = send_get(&app, &format!("/v1/block/{h1}")).await;
        assert_eq!(status, StatusCode::OK);
        let blk_cached: BlockResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(blk_cached.stats.height, h1);
        assert_eq!(blk_cached.stats.orchard_inflow_zat, 5 * ZAT);
        assert_eq!(blk_cached.pool_transfers.len(), 1);
        assert_eq!(blk_cached.pool_transfers[0].from_pool, Pool::Transparent);
        assert_eq!(blk_cached.pool_transfers[0].to_pool, Pool::Orchard);
        assert_eq!(blk_cached.pool_transfers[0].amount_zat, 5 * ZAT);

        // GET /v1/block/{height} (live RPC fallback for uncached h3)
        let (status, body, _) = send_get(&app, &format!("/v1/block/{h3}")).await;
        assert_eq!(status, StatusCode::OK);
        let blk_live: BlockResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(blk_live.stats.height, h3);
        assert_eq!(blk_live.stats.orchard_inflow_zat, 3 * ZAT);
        assert_eq!(blk_live.pool_transfers.len(), 1);
        assert_eq!(blk_live.pool_transfers[0].amount_zat, 3 * ZAT);

        // GET /v1/block/{height} (nonexistent -> 404)
        let (status, _, _) = send_get(&app, "/v1/block/999999999").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rest_daily_stats_csv_nsm_metrics_audit_and_reports() {
        let (app, _state, _h1, _h3) = build_seeded_app().await;

        // GET /v1/daily-stats (full + filtered)
        let (status, body, _) = send_get(&app, "/v1/daily-stats").await;
        assert_eq!(status, StatusCode::OK);
        let daily: Vec<DailyStats> = serde_json::from_str(&body).unwrap();
        assert_eq!(daily.len(), 2);
        assert_eq!(daily[0].date, "2026-11-06");
        assert_eq!(daily[1].date, "2026-11-07");

        let (status, body, _) =
            send_get(&app, "/v1/daily-stats?from=2026-11-07&to=2026-11-07").await;
        assert_eq!(status, StatusCode::OK);
        let filtered: Vec<DailyStats> = serde_json::from_str(&body).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].date, "2026-11-07");

        // GET /v1/tx-by-pool.csv
        let (status, body, ct) = send_get(&app, "/v1/tx-by-pool.csv").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ct.as_deref(), Some("text/csv; charset=utf-8"));
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(
            lines[0],
            "date,transparent,shielding,deshielding,fully_shielded,mixed,total_tx"
        );
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("2026-11-06,"));

        // GET /v1/nsm
        let (status, body, _) = send_get(&app, "/v1/nsm").await;
        assert_eq!(status, StatusCode::OK);
        let nsm: NsmReport = serde_json::from_str(&body).unwrap();
        assert_eq!(nsm.seed_zat, INITIAL_NSM_BALANCE_ZAT);
        assert_eq!(nsm.days.len(), 2);
        assert_eq!(nsm.days[0].burned_zat, 10_000);
        assert_eq!(nsm.days[1].burned_zat, 15_000);
        assert!(nsm.now.is_some());

        // GET /v1/dev-fund
        let (status, body, _) = send_get(&app, "/v1/dev-fund").await;
        assert_eq!(status, StatusCode::OK);
        let dev: DevFundReport = serde_json::from_str(&body).unwrap();
        assert_eq!(dev.days.len(), 2);

        // GET /v1/pool-transfers (with ?days=1&to=2026-11-07)
        let (status, body, _) =
            send_get(&app, "/v1/pool-transfers?to=2026-11-07&days=1").await;
        assert_eq!(status, StatusCode::OK);
        let pts: Vec<DailyPoolTransfer> = serde_json::from_str(&body).unwrap();
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].date, "2026-11-07");
        assert_eq!(pts[0].amount_zat, 8 * ZAT);

        // GET /v1/metrics
        let (status, body, _) = send_get(&app, "/v1/metrics").await;
        assert_eq!(status, StatusCode::OK);
        let metrics_rows: Vec<MetricSnapshot> = serde_json::from_str(&body).unwrap();
        assert_eq!(metrics_rows.len(), 23);
        assert_eq!(metrics_rows[0].as_of, "2026-11-06");

        // GET /v1/audit
        let (status, body, _) = send_get(&app, "/v1/audit").await;
        assert_eq!(status, StatusCode::OK);
        let audit: SelfAuditReport = serde_json::from_str(&body).unwrap();
        assert!(audit.ok, "expected clean self-audit, got: {audit:?}");
        assert!(audit.passed >= 8);

        // Secondary report endpoints return 200 OK cleanly
        for ep in [
            "/v1/ironwood",
            "/v1/fees",
            "/v1/new-addresses",
            "/v1/shield-hops?class=all",
            "/v1/coin-age",
            "/v1/utxo-cohorts",
            "/v1/founders",
            "/v1/orchard-turnstile",
        ] {
            let (st, _, _) = send_get(&app, ep).await;
            assert_eq!(st, StatusCode::OK, "endpoint {ep} failed");
        }
    }

    #[tokio::test]
    async fn rest_verify_validates_url_scheme_ssrf_and_clamps_options() {
        let (app, state, _h1, _h3) = build_seeded_app().await;

        let (status, body) = send_post(
            &app,
            "/v1/verify",
            r#"{"base_url":"ftp://example.com","sample_pool_blocks":999}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("http://"));

        // SSRF protection: loopback, metadata IP, and unlisted origin rejected by default
        for bad_target in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://169.254.169.254",
            "http://[::1]:8080",
            "https://evil.example.com",
            "https://user:pass@zecstats.com",
            "https://zecstats.com?x=1",
            "https://zecstats.com#frag",
        ] {
            let (st, _) = send_post(
                &app,
                "/v1/verify",
                &format!(r#"{{"base_url":"{bad_target}"}}"#),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "expected 400 SSRF/validation rejection for {bad_target}"
            );
        }

        // Direct validation + clamping checks on build_verify_options
        let opts = build_verify_options(
            VerifyRequest {
                base_url: Some("https://zecstats.com".into()),
                mode: Some(VerifyMode::Full),
                sample_pool_blocks: Some(500),
                from_date: Some("2026-11-06".into()),
                to_date: Some("2026-11-07".into()),
                timeout_secs: Some(999),
                max_mismatches_per_endpoint: Some(9_999),
            },
            &state,
        )
        .unwrap();
        assert_eq!(opts.sample_pool_blocks, 100);
        assert_eq!(opts.max_mismatches_per_endpoint, 500);
        assert_eq!(opts.timeout_secs, 120);
        assert_eq!(opts.mode, VerifyMode::Full);

        let min_opts = build_verify_options(
            VerifyRequest {
                sample_pool_blocks: Some(0),
                max_mismatches_per_endpoint: Some(0),
                ..Default::default()
            },
            &state,
        )
        .unwrap();
        assert_eq!(min_opts.sample_pool_blocks, 1);
        assert_eq!(min_opts.max_mismatches_per_endpoint, 1);

        assert!(
            build_verify_options(
                VerifyRequest {
                    base_url: Some("file:///etc/passwd".into()),
                    ..Default::default()
                },
                &state,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn rest_nsm_date_filter_preserves_prior_day_burn_and_heavy_gate_returns_429() {
        let (app, state, _h1, _h3) = build_seeded_app().await;

        // Filtered NSM on day 2 must keep its true day-over-day burn (15,000 zat), not 0!
        let (status, body, _) = send_get(&app, "/v1/nsm?from=2026-11-07&to=2026-11-07").await;
        assert_eq!(status, StatusCode::OK);
        let nsm: NsmReport = serde_json::from_str(&body).unwrap();
        assert_eq!(nsm.days.len(), 1);
        assert_eq!(nsm.days[0].date, "2026-11-07");
        assert_eq!(nsm.days[0].burned_zat, 15_000);

        // Hold the heavy_op_gate permit -> /v1/audit returns 429 and JSON-RPC returns -32029
        let _held = state.heavy_op_gate.clone().try_acquire_owned().unwrap();
        let (st, _, _) = send_get(&app, "/v1/audit").await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

        let (rpc_st, rpc_body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.audit","id":99}"#,
        )
        .await;
        assert_eq!(rpc_st, StatusCode::OK);
        let v: Value = serde_json::from_str(&rpc_body).unwrap();
        assert_eq!(v["error"]["code"], RPC_TOO_MANY_REQUESTS);
    }

    // --- JSON-RPC 2.0 Tests ---

    #[tokio::test]
    async fn jsonrpc_single_request_and_block_param_forms() {
        let (app, _state, h1, h3) = build_seeded_app().await;

        // Single request: zecmetrics.status
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.status","id":1}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 1);
        assert!(v["error"].is_null());
        assert_eq!(v["result"]["block_count"], 2);

        // Object params: zecmetrics.block
        let (status, body) = send_post(
            &app,
            "/rpc",
            &format!(
                r#"{{"jsonrpc":"2.0","method":"zecmetrics.block","params":{{"height":{h1}}},"id":"blk-obj"}}"#
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["id"], "blk-obj");
        assert_eq!(v["result"]["stats"]["height"], h1);

        // Positional array params: zecmetrics.block (live fallback)
        let (status, body) = send_post(
            &app,
            "/rpc",
            &format!(
                r#"{{"jsonrpc":"2.0","method":"zecmetrics.block","params":[{h3}],"id":"blk-arr"}}"#
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["id"], "blk-arr");
        assert_eq!(v["result"]["stats"]["height"], h3);
    }

    #[tokio::test]
    async fn jsonrpc_batch_and_notifications() {
        let (app, _state, _h1, _h3) = build_seeded_app().await;

        // Single notification -> 204 No Content
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.status"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(body.is_empty());

        // Batch containing 2 requests + 1 notification -> array of 2 responses
        let batch = r#"[
            {"jsonrpc":"2.0","method":"zecmetrics.status","id":10},
            {"jsonrpc":"2.0","method":"zecmetrics.tip"},
            {"jsonrpc":"2.0","method":"zecmetrics.nsm","id":11}
        ]"#;
        let (status, body) = send_post(&app, "/rpc", batch).await;
        assert_eq!(status, StatusCode::OK);
        let arr: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 10);
        assert_eq!(arr[0]["result"]["daily_count"], 2);
        assert_eq!(arr[1]["id"], 11);
        assert_eq!(arr[1]["result"]["seed_zat"], INITIAL_NSM_BALANCE_ZAT);

        // Batch of ONLY notifications -> 204 No Content
        let notif_batch = r#"[
            {"jsonrpc":"2.0","method":"zecmetrics.status"},
            {"jsonrpc":"2.0","method":"zecmetrics.metrics"}
        ]"#;
        let (status, body) = send_post(&app, "/rpc", notif_batch).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(body.is_empty());

        // Empty batch `[]` -> Invalid Request (-32600)
        let (status, body) = send_post(&app, "/rpc", "[]").await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_REQUEST);
        assert_eq!(v["id"], Value::Null);
    }

    #[tokio::test]
    async fn jsonrpc_standard_error_codes() {
        let (app, _state, _h1, _h3) = build_seeded_app().await;

        // Parse error (-32700)
        let (status, body) = send_post(&app, "/rpc", "{not valid json").await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_PARSE_ERROR);
        assert_eq!(v["id"], Value::Null);

        // Invalid Request (-32600): wrong jsonrpc version
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"1.0","method":"zecmetrics.status","id":2}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_REQUEST);
        assert_eq!(v["id"], 2);

        // Method not found (-32601)
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.doesNotExist","id":3}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_METHOD_NOT_FOUND);
        assert_eq!(v["id"], 3);

        // Invalid params (-32602): missing height in zecmetrics.block
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.block","params":{},"id":4}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_PARAMS);
        assert_eq!(v["id"], 4);

        // Invalid params (-32602): bad URL scheme in zecmetrics.verify (both base_url and target_url)
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.verify","params":{"target_url":"gopher://bad"},"id":5}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_PARAMS);
        assert_eq!(v["id"], 5);

        // Invalid params (-32602): malformed date filter
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.dailyStats","params":{"from":"2026-99-99"},"id":6}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_PARAMS);
        assert_eq!(v["id"], 6);

        // Not found (-32004): missing block height
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.block","params":{"height":999999999},"id":7}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_NOT_FOUND);
        assert_eq!(v["id"], 7);

        // Invalid Request (-32600): boolean id is forbidden by JSON-RPC 2.0
        let (status, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.status","id":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_REQUEST);
        assert_eq!(v["id"], Value::Null);

        // Invalid Request (-32600): batch exceeding MAX_RPC_BATCH_SIZE (64)
        let oversized: Vec<Value> = (0..=MAX_RPC_BATCH_SIZE)
            .map(|i| json!({"jsonrpc": "2.0", "method": "zecmetrics.status", "id": i}))
            .collect();
        let (status, body) = send_post(&app, "/rpc", &serde_json::to_string(&oversized).unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_REQUEST);
    }

    #[tokio::test]
    async fn jsonrpc_all_query_and_report_methods_succeed() {
        let (app, _state, h1, _h3) = build_seeded_app().await;

        let batch = json!([
            {"jsonrpc":"2.0","method":"zecmetrics.status","id":1},
            {"jsonrpc":"2.0","method":"zecmetrics.tip","id":2},
            {"jsonrpc":"2.0","method":"zecmetrics.block","params":{"height": h1},"id":3},
            {"jsonrpc":"2.0","method":"zecmetrics.dailyStats","params":{"from":"2026-11-06"},"id":4},
            {"jsonrpc":"2.0","method":"zecmetrics.nsm","id":5},
            {"jsonrpc":"2.0","method":"zecmetrics.devFund","id":6},
            {"jsonrpc":"2.0","method":"zecmetrics.poolTransfers","params":{"from":"2026-11-06","to":"2026-11-07"},"id":7},
            {"jsonrpc":"2.0","method":"zecmetrics.ironwood","id":8},
            {"jsonrpc":"2.0","method":"zecmetrics.fees","id":9},
            {"jsonrpc":"2.0","method":"zecmetrics.newAddresses","id":10},
            {"jsonrpc":"2.0","method":"zecmetrics.shieldHops","params":{"class":"all"},"id":11},
            {"jsonrpc":"2.0","method":"zecmetrics.coinAge","id":12},
            {"jsonrpc":"2.0","method":"zecmetrics.utxoCohorts","id":13},
            {"jsonrpc":"2.0","method":"zecmetrics.founders","id":14},
            {"jsonrpc":"2.0","method":"zecmetrics.orchardTurnstile","id":15},
            {"jsonrpc":"2.0","method":"zecmetrics.metrics","id":16},
            {"jsonrpc":"2.0","method":"zecmetrics.audit","id":17}
        ]);

        let (status, body) = send_post(&app, "/rpc", &batch.to_string()).await;
        assert_eq!(status, StatusCode::OK);
        let responses: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(responses.len(), 17);
        for (idx, resp) in responses.iter().enumerate() {
            assert_eq!(resp["jsonrpc"], "2.0");
            assert_eq!(resp["id"], idx + 1);
            assert!(
                resp["error"].is_null(),
                "method id {} returned error: {:?}",
                idx + 1,
                resp["error"]
            );
            assert!(!resp["result"].is_null());
        }
    }

    #[test]
    fn server_config_defaults() {
        let cfg = ServerConfig::default();
        assert_eq!(cfg.bind, "127.0.0.1:8080");
        assert_eq!(cfg.sync_interval_secs, 60);
        assert!(cfg.enable_sync);
        assert!(!cfg.allow_any_verify_target);
        assert_eq!(
            cfg.allowed_verify_origins,
            vec![DEFAULT_ALLOWED_VERIFY_ORIGIN.to_string()]
        );
    }
}
