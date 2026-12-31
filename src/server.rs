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
use tokio::sync::{Mutex, RwLock, Semaphore};
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};

use crate::consensus::{FoundersDayInput, LAST_FR_HEIGHT};
use crate::extract;
use crate::indexer::{self, SyncOptions};
use crate::metrics::{
    self, DevFundReport, FoundersReport, IronwoodReport, MetricDoc, MetricSnapshot, NsmReport,
    OrchardTurnstileReport,
};
use crate::model::{
    BlockStats, DailyFeeStats, DailyNewAddresses, DailyPoolCoinAge, DailyShieldHopStats,
    DailyStats, FlowDirection, PoolTransfer, TipSnapshot, UtxoCohortRow,
};
use crate::prices::{
    ConfigurablePriceClient, DailyPrice, PriceConfig, PriceDisclosure, PriceProvider,
    PriceSourceKind, SpotPrice,
};
use crate::privacy::{
    self, AmountSuggestReport, BlockPace, NewsEvent, OrchardForensicsReport,
    PrivacySuggestionsReport, ShameIncident,
};
use crate::rpc::ZcashRpc;
use crate::store::{
    ActivityReport, AddrWatchSummary, DailyPoolTransfer, LargestWalletsReport, Store, StoreStatus,
    TxValueDailyRow, UtxoDepthRow, UtxoSurvivalRow,
};
use crate::valuation::{
    self, AdoptionReport, DcaFrequency, FoundersValuationSummary, PoolCostBasisReport,
    PoolPnlReport, RealizedReport, TransparentPnlReport, TxValueHistInput,
    TxValueUsdDistribution, ValuationResponse, ZecDcaReport,
};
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

/// Plain-English error message returned (HTTP 404 / JSON-RPC `-32004`) by
/// hybrid on-chain + ZEC/USD endpoints when no prices are cached.
const NO_CACHED_PRICES_MSG: &str =
    "no ZEC/USD prices cached; configure --price-source and run 'zecstats_core sync --prices'";

/// Number of recent shield/deshield samples included in `/v1/privacy-suggestions`.
const PRIVACY_SUGGESTIONS_RECENT_LIMIT: usize = 100;

/// Latest acceptable starting UTC date for full genesis-cumulative history
/// (`daily_stats` and `daily_prices`).
const PARTIAL_HISTORY_GENESIS_CUTOFF: &str = "2016-11-05";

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
    /// Optional external ZEC/USD price feed configuration (default
    /// [`PriceSourceKind::None`], pure on-chain mode).
    pub price_config: PriceConfig,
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
            price_config: PriceConfig::default(),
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
    /// Optional external ZEC/USD price feed provider.
    pub price_provider: Option<Arc<dyn PriceProvider>>,
    /// Single-permit concurrency gate serializing heavy `audit` / `verify` calls.
    pub heavy_op_gate: Arc<Semaphore>,
    /// Allow arbitrary remote verification targets (disables origin allowlist
    /// and private-IP SSRF checks; intended for local testing or trusted LANs).
    pub allow_any_verify_target: bool,
    /// Allowed `scheme://host[:port]` origins when `allow_any_verify_target` is
    /// `false`.
    pub allowed_verify_origins: Vec<String>,
    /// Height-keyed cache for `/v1/privacy-suggestions` (`(max_block_height, report)`).
    pub privacy_suggestions_cache: Arc<RwLock<Option<(i64, PrivacySuggestionsReport)>>>,
    /// Single-flight rebuild guard for `/v1/privacy-suggestions`.
    pub privacy_suggestions_rebuild: Arc<Mutex<()>>,
    /// Height-keyed cache for `/v1/orchard-forensics` (`(max_block_height, report)`).
    pub orchard_forensics_cache: Arc<RwLock<Option<(i64, OrchardForensicsReport)>>>,
    /// Single-flight rebuild guard for `/v1/orchard-forensics`.
    pub orchard_forensics_rebuild: Arc<Mutex<()>>,
}

impl AppState {
    /// Construct an [`AppState`] with the default concurrency gate (1 permit)
    /// and safe SSRF verification policy (`https://zecstats.com` only).
    pub fn new(rpc: Arc<dyn ZcashRpc>, store: Store) -> Self {
        Self {
            rpc,
            store,
            price_provider: None,
            heavy_op_gate: Arc::new(Semaphore::new(1)),
            allow_any_verify_target: false,
            allowed_verify_origins: vec![DEFAULT_ALLOWED_VERIFY_ORIGIN.to_string()],
            privacy_suggestions_cache: Arc::new(RwLock::new(None)),
            privacy_suggestions_rebuild: Arc::new(Mutex::new(())),
            orchard_forensics_cache: Arc::new(RwLock::new(None)),
            orchard_forensics_rebuild: Arc::new(Mutex::new(())),
        }
    }

    /// Attach a ZEC/USD [`PriceProvider`] to this application state.
    pub fn with_price_provider(mut self, p: Arc<dyn PriceProvider>) -> Self {
        self.price_provider = Some(p);
        self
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

/// Response body returned by `GET /v1/tx-values` and `zecmetrics.txValues`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TxValuesResponse {
    pub class: String,
    pub days: Vec<TxValueDailyRow>,
    pub usd_distribution: Option<TxValueUsdDistribution>,
}

/// Response body returned by `GET /v1/prices` and `zecmetrics.prices`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PricesResponse {
    pub disclosure: PriceDisclosure,
    pub spot: Option<SpotPrice>,
    pub daily: Vec<DailyPrice>,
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

#[derive(Debug, Clone, Default, Deserialize)]
struct ActivityQuery {
    #[serde(default)]
    window: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct TxValuesQuery {
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct UtxoSurvivalQuery {
    #[serde(default, deserialize_with = "deserialize_opt_bool_flexible")]
    latest: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct LimitQuery {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct AmountSuggestQuery {
    #[serde(default)]
    amount: Option<f64>,
    #[serde(default, alias = "direction")]
    dir: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct NewsQuery {
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct DcaQuery {
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    amount: Option<f64>,
    #[serde(default)]
    freq: Option<String>,
}

fn deserialize_opt_bool_flexible<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct FlexibleBoolVisitor;

    impl<'de> serde::de::Visitor<'de> for FlexibleBoolVisitor {
        type Value = Option<bool>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a boolean, 0/1 integer, or true/false/0/1 string")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                _ => Err(E::custom(format!("expected 0 or 1, got {v}"))),
            }
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                _ => Err(E::custom(format!("expected 0 or 1, got {v}"))),
            }
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            match v.trim().to_ascii_lowercase().as_str() {
                "" => Ok(None),
                "1" | "true" | "yes" => Ok(Some(true)),
                "0" | "false" | "no" => Ok(Some(false)),
                other => Err(E::custom(format!("invalid boolean value '{other}'"))),
            }
        }
    }

    deserializer.deserialize_option(FlexibleBoolVisitor)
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
        .route("/v1/catalog", get(handle_catalog))
        .route("/v1/block-pace", get(handle_block_pace))
        .route("/v1/activity", get(handle_activity))
        .route("/v1/tx-values", get(handle_tx_values))
        .route("/v1/utxo-survival", get(handle_utxo_survival))
        .route("/v1/utxo-depth", get(handle_utxo_depth))
        .route("/v1/largest-wallets", get(handle_largest_wallets))
        .route("/v1/orchard-forensics", get(handle_orchard_forensics))
        .route("/v1/amount-suggest", get(handle_amount_suggest))
        .route("/v1/privacy-suggestions", get(handle_privacy_suggestions))
        .route("/v1/wall-of-shame", get(handle_wall_of_shame))
        .route("/v1/news", get(handle_news))
        .route("/v1/address-history/{address}", get(handle_address_history))
        .route("/v1/prices", get(handle_prices))
        .route("/v1/pool-cost-basis", get(handle_pool_cost_basis))
        .route("/v1/realized", get(handle_realized))
        .route("/v1/valuation", get(handle_valuation))
        .route("/v1/pnl", get(handle_pnl))
        .route("/v1/pool-pnl", get(handle_pool_pnl))
        .route("/v1/founders-valuation", get(handle_founders_valuation))
        .route("/v1/adoption", get(handle_adoption))
        .route("/v1/dca", get(handle_dca))
        .route("/v1/audit", get(handle_audit))
        .route("/v1/verify", post(handle_verify))
        .route("/rpc", post(handle_jsonrpc))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(CompressionLayer::new())
        .layer(
            CorsLayer::new()
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::ACCEPT])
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
    let price_provider: Option<Arc<dyn PriceProvider>> =
        if config.price_config.source != PriceSourceKind::None {
            Some(Arc::new(
                ConfigurablePriceClient::new(config.price_config.clone())
                    .context("failed to initialize ZEC/USD price provider")?,
            ))
        } else {
            None
        };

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
        price_source = %config.price_config.source,
        "zecstats_core server listening"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let sync_handle = if config.enable_sync {
        let sync_rpc = Arc::clone(&rpc);
        let sync_store = store.clone();
        let sync_opts = config.sync_options.clone();
        let sync_prices_provider = price_provider.clone();
        let mut rx = shutdown_rx;

        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Some(ref provider) = sync_prices_provider {
                            match indexer::sync_prices(provider.as_ref(), &sync_store, None, None).await {
                                Ok(written) => {
                                    tracing::info!(
                                        source = provider.source_name(),
                                        prices_written = written,
                                        "background price sync completed"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        source = provider.source_name(),
                                        error = %err,
                                        "background price sync failed"
                                    );
                                }
                            }
                        }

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

    let mut state = AppState::new(rpc, store).with_verify_policy(
        config.allow_any_verify_target,
        config.allowed_verify_origins.clone(),
    );
    if let Some(provider) = price_provider {
        state = state.with_price_provider(provider);
    }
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
                tracing::warn!(error = %err, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "internal server error" })),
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

async fn run_store_result<T, F>(store: Store, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T, ApiError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(&store))
        .await
        .map_err(|err| ApiError::Internal(anyhow!("store worker task failed: {err}")))?
}

fn require_cached_prices(
    store: &Store,
) -> Result<(std::collections::BTreeMap<String, f64>, String), ApiError> {
    let (prices, source) = store.get_daily_price_map().map_err(ApiError::Internal)?;
    if prices.is_empty() {
        return Err(ApiError::NotFound(NO_CACHED_PRICES_MSG.to_string()));
    }
    Ok((prices, source))
}

/// Resolve the reference ZEC/USD spot price, using the cached spot quote only
/// when it comes from the same `daily_source` and its UTC date is at least as
/// recent as the newest cached daily close; otherwise falls back to the newest
/// positive close in `prices` paired with `daily_source`.
pub fn resolve_spot_or_latest_close(
    store: &Store,
    prices: &std::collections::BTreeMap<String, f64>,
    daily_source: &str,
) -> anyhow::Result<Option<(f64, String)>> {
    let latest_daily_date = prices.keys().next_back().map(String::as_str);
    if let Some(spot) = store.get_spot_price()?
        && spot.zec_usd.is_finite()
        && spot.zec_usd > 0.0
        && spot.source == daily_source
        && spot.timestamp.get(..10) >= latest_daily_date
    {
        return Ok(Some((spot.zec_usd, spot.source)));
    }
    let latest = prices
        .values()
        .rev()
        .copied()
        .find(|p| p.is_finite() && *p > 0.0);
    Ok(latest.map(|p| (p, daily_source.to_string())))
}

fn append_partial_history_warning(
    disclosure: &mut PriceDisclosure,
    daily: &[DailyStats],
    prices: &std::collections::BTreeMap<String, f64>,
) {
    let first_daily = daily.first().map(|d| d.date.as_str());
    let first_price = prices.keys().next().map(String::as_str);
    let daily_partial = first_daily.is_none_or(|d| d > PARTIAL_HISTORY_GENESIS_CUTOFF);
    let price_partial = first_price.is_none_or(|d| d > PARTIAL_HISTORY_GENESIS_CUTOFF);
    if daily_partial || price_partial {
        disclosure.note.push_str(&format!(
            " WARNING: partial local history (daily_stats starts {}, daily_prices starts {}); genesis-cumulative cost-basis, valuation, and P&L metrics require full history starting on or before {PARTIAL_HISTORY_GENESIS_CUTOFF}.",
            first_daily.unwrap_or("none"),
            first_price.unwrap_or("none"),
        ));
    }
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
    if let (Some(f), Some(t)) = (&from, &to)
        && f > t
    {
        return Err(format!("invalid date range: from ({f}) is after to ({t})"));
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

    if let (Some(f), Some(t)) = (&effective_from, &to)
        && f > t
    {
        return Err(format!("invalid date range: from ({f}) is after to ({t})"));
    }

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

    if let (Some(f), Some(t)) = (&opts.from_date, &opts.to_date)
        && f > t
    {
        return Err(format!(
            "invalid date range: from_date ({f}) is after to_date ({t})"
        ));
    }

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

fn svc_catalog() -> Vec<MetricDoc> {
    metrics::METRIC_CATALOG.to_vec()
}

async fn svc_block_pace(state: &AppState) -> Result<Option<BlockPace>, ApiError> {
    run_store(state.store.clone(), Store::get_block_pace_24h).await
}

async fn svc_activity(state: &AppState, q: ActivityQuery) -> Result<ActivityReport, ApiError> {
    let window = match non_empty(q.window) {
        None => "weekly",
        Some(w) => match w.to_ascii_lowercase().as_str() {
            "daily" => "daily",
            "weekly" => "weekly",
            "monthly" => "monthly",
            other => {
                return Err(ApiError::BadRequest(format!(
                    "invalid window '{other}' (expected daily, weekly, or monthly)"
                )));
            }
        },
    };
    run_store(state.store.clone(), move |store| {
        store.load_activity_report(window)
    })
    .await
}

async fn svc_tx_values(state: &AppState, q: TxValuesQuery) -> Result<TxValuesResponse, ApiError> {
    let class = match non_empty(q.class) {
        None => "all".to_string(),
        Some(c) => match c.to_ascii_lowercase().as_str() {
            "transparent" => "transparent".to_string(),
            "deshield" => "deshield".to_string(),
            "all" => "all".to_string(),
            other => {
                return Err(ApiError::BadRequest(format!(
                    "invalid class '{other}' (expected transparent, deshield, or all)"
                )));
            }
        },
    };
    let (from, to) = parse_date_range(DateRangeQuery {
        from: q.from,
        to: q.to,
    })
    .map_err(ApiError::BadRequest)?;

    run_store(state.store.clone(), move |store| {
        let days = store.get_tx_value_daily(Some(&class), from.as_deref(), to.as_deref())?;
        let (price_map, price_source) = store.get_daily_price_map()?;
        let usd_distribution = if !price_map.is_empty() {
            let hist = store.get_tx_value_hist(Some(&class), from.as_deref(), to.as_deref())?;
            let inputs: Vec<TxValueHistInput> = hist.iter().map(TxValueHistInput::from).collect();
            Some(valuation::rebin_tx_values_usd(
                &inputs,
                &price_map,
                &price_source,
            ))
        } else {
            None
        };
        Ok(TxValuesResponse {
            class,
            days,
            usd_distribution,
        })
    })
    .await
}

async fn svc_utxo_survival(
    state: &AppState,
    q: UtxoSurvivalQuery,
) -> Result<Vec<UtxoSurvivalRow>, ApiError> {
    let latest_only = q.latest.unwrap_or(false);
    run_store(state.store.clone(), move |store| {
        store.get_utxo_survival(latest_only)
    })
    .await
}

async fn svc_utxo_depth(state: &AppState, q: DateRangeQuery) -> Result<Vec<UtxoDepthRow>, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store(state.store.clone(), move |store| {
        store.get_utxo_depth(from.as_deref(), to.as_deref())
    })
    .await
}

async fn svc_largest_wallets(
    state: &AppState,
    q: LimitQuery,
) -> Result<LargestWalletsReport, ApiError> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    run_store(state.store.clone(), move |store| {
        store.load_largest_wallets(limit)
    })
    .await
}

async fn svc_orchard_forensics(state: &AppState) -> Result<OrchardForensicsReport, ApiError> {
    let tip_h = run_store(state.store.clone(), |store| {
        Ok(store.min_max_block_height()?.map(|(_, hi)| hi).unwrap_or(-1))
    })
    .await?;

    if let Some((cached_h, ref rep)) = *state.orchard_forensics_cache.read().await
        && cached_h == tip_h
    {
        return Ok(rep.clone());
    }

    let _guard = state.orchard_forensics_rebuild.lock().await;
    if let Some((cached_h, ref rep)) = *state.orchard_forensics_cache.read().await
        && cached_h == tip_h
    {
        return Ok(rep.clone());
    }

    let rep = run_store(state.store.clone(), Store::load_orchard_forensics).await?;
    *state.orchard_forensics_cache.write().await = Some((tip_h, rep.clone()));
    Ok(rep)
}

async fn svc_amount_suggest(
    state: &AppState,
    q: AmountSuggestQuery,
) -> Result<AmountSuggestReport, ApiError> {
    let amount = q
        .amount
        .ok_or_else(|| ApiError::BadRequest("missing required parameter 'amount'".to_string()))?;
    let direction = match non_empty(q.dir) {
        None => FlowDirection::Shield,
        Some(d) => match d.to_ascii_lowercase().as_str() {
            "shield" => FlowDirection::Shield,
            "deshield" => FlowDirection::Deshield,
            other => {
                return Err(ApiError::BadRequest(format!(
                    "invalid dir '{other}' (expected 'shield' or 'deshield')"
                )));
            }
        },
    };
    run_store_result(state.store.clone(), move |store| {
        let usage = store.get_amount_usage().map_err(ApiError::Internal)?;
        privacy::suggest_amounts(&usage, amount, direction)
            .map_err(|e| ApiError::BadRequest(e.to_string()))
    })
    .await
}

async fn svc_privacy_suggestions(state: &AppState) -> Result<PrivacySuggestionsReport, ApiError> {
    let tip_h = run_store(state.store.clone(), |store| {
        Ok(store.min_max_block_height()?.map(|(_, hi)| hi).unwrap_or(-1))
    })
    .await?;

    if let Some((cached_h, ref rep)) = *state.privacy_suggestions_cache.read().await
        && cached_h == tip_h
    {
        return Ok(rep.clone());
    }

    let _guard = state.privacy_suggestions_rebuild.lock().await;
    if let Some((cached_h, ref rep)) = *state.privacy_suggestions_cache.read().await
        && cached_h == tip_h
    {
        return Ok(rep.clone());
    }

    let rep = run_store(state.store.clone(), |store| {
        store.load_privacy_suggestions(PRIVACY_SUGGESTIONS_RECENT_LIMIT)
    })
    .await?;
    *state.privacy_suggestions_cache.write().await = Some((tip_h, rep.clone()));
    Ok(rep)
}

async fn svc_wall_of_shame(
    state: &AppState,
    q: LimitQuery,
) -> Result<Vec<ShameIncident>, ApiError> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    run_store(state.store.clone(), move |store| {
        store.get_wall_of_shame(limit)
    })
    .await
}

async fn svc_news(state: &AppState, q: NewsQuery) -> Result<Vec<NewsEvent>, ApiError> {
    let theme = non_empty(q.theme);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    run_store(state.store.clone(), move |store| {
        store.get_news_events(theme.as_deref(), limit)
    })
    .await
}

async fn svc_address_history(
    state: &AppState,
    address: String,
) -> Result<AddrWatchSummary, ApiError> {
    let addr = address.trim().to_string();
    if addr.is_empty() {
        return Err(ApiError::BadRequest(
            "parameter 'address' must not be empty".to_string(),
        ));
    }
    run_store_result(state.store.clone(), move |store| {
        if store
            .get_addr_watch_progress(&addr)
            .map_err(ApiError::Internal)?
            .is_none()
        {
            return Err(ApiError::NotFound(format!(
                "address '{addr}' is not synced in addr_watch_progress"
            )));
        }
        store
            .load_addr_watch_history(&addr)
            .map_err(ApiError::Internal)
    })
    .await
}

async fn svc_prices(state: &AppState, q: DateRangeQuery) -> Result<PricesResponse, ApiError> {
    let (from, to) = parse_date_range(q).map_err(ApiError::BadRequest)?;
    run_store_result(state.store.clone(), move |store| {
        let spot = store.get_spot_price().map_err(ApiError::Internal)?;
        let (all_prices, daily_source) = store.get_daily_price_map().map_err(ApiError::Internal)?;
        if spot.is_none() && all_prices.is_empty() {
            return Err(ApiError::NotFound(NO_CACHED_PRICES_MSG.to_string()));
        }
        let daily = store
            .get_daily_prices(from.as_deref(), to.as_deref())
            .map_err(ApiError::Internal)?;
        let source = if !daily_source.is_empty() {
            daily_source
        } else {
            spot.as_ref()
                .map(|s| s.source.clone())
                .unwrap_or_else(|| "external".to_string())
        };
        Ok(PricesResponse {
            disclosure: PriceDisclosure::new(source),
            spot,
            daily,
        })
    })
    .await
}

async fn svc_pool_cost_basis(state: &AppState) -> Result<PoolCostBasisReport, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, source) = require_cached_prices(store)?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let inputs = store
            .load_cost_basis_inputs(&daily)
            .map_err(ApiError::Internal)?;
        let series = valuation::cost_basis_series(&inputs, &prices);
        let mut report = valuation::build_pool_cost_basis(&series, &source);
        append_partial_history_warning(&mut report.disclosure, &daily, &prices);
        Ok(report)
    })
    .await
}

async fn svc_realized(state: &AppState) -> Result<RealizedReport, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, source) = require_cached_prices(store)?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let inputs = store
            .load_cost_basis_inputs(&daily)
            .map_err(ApiError::Internal)?;
        let series = valuation::cost_basis_series(&inputs, &prices);
        let mut report = valuation::build_realized_report(&series, &source);
        append_partial_history_warning(&mut report.disclosure, &daily, &prices);
        Ok(report)
    })
    .await
}

async fn svc_valuation(state: &AppState) -> Result<ValuationResponse, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, source) = require_cached_prices(store)?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let inputs = store
            .load_cost_basis_inputs(&daily)
            .map_err(ApiError::Internal)?;
        let series = valuation::cost_basis_series(&inputs, &prices);
        let mut report = valuation::build_valuation_report(&series, &source);
        append_partial_history_warning(&mut report.disclosure, &daily, &prices);
        Ok(report)
    })
    .await
}

async fn svc_pnl(state: &AppState) -> Result<TransparentPnlReport, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, daily_source) = require_cached_prices(store)?;
        let (price_now, source) = resolve_spot_or_latest_close(store, &prices, &daily_source)
            .map_err(ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(NO_CACHED_PRICES_MSG.to_string()))?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let cohorts = store.get_utxo_pnl_cohorts().map_err(ApiError::Internal)?;
        let mut report = valuation::build_transparent_pnl(&cohorts, &prices, price_now, &source)
            .ok_or_else(|| {
                ApiError::NotFound(
                    "no priced transparent UTXO cohorts available; run 'zecstats_core sync --utxo --derived'"
                        .to_string(),
                )
            })?;
        append_partial_history_warning(&mut report.disclosure, &daily, &prices);
        Ok(report)
    })
    .await
}

async fn svc_pool_pnl(state: &AppState) -> Result<PoolPnlReport, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, daily_source) = require_cached_prices(store)?;
        let (price_now, source) = resolve_spot_or_latest_close(store, &prices, &daily_source)
            .map_err(ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(NO_CACHED_PRICES_MSG.to_string()))?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let cohorts = store.get_utxo_pnl_cohorts().map_err(ApiError::Internal)?;
        let mut report = valuation::build_pool_pnl(&daily, &cohorts, &prices, price_now, &source)
            .ok_or_else(|| ApiError::NotFound(NO_CACHED_PRICES_MSG.to_string()))?;
        append_partial_history_warning(&mut report.disclosure, &daily, &prices);
        Ok(report)
    })
    .await
}

async fn svc_founders_valuation(state: &AppState) -> Result<FoundersValuationSummary, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, source) = require_cached_prices(store)?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let inputs: Vec<FoundersDayInput> = daily
            .iter()
            .filter(|d| d.block_start <= LAST_FR_HEIGHT)
            .map(|d| FoundersDayInput {
                date: d.date.clone(),
                block_start: d.block_start,
                block_end: d.block_end,
            })
            .collect();
        Ok(valuation::value_founders_reward(&inputs, &prices, &source))
    })
    .await
}

async fn svc_adoption(state: &AppState) -> Result<AdoptionReport, ApiError> {
    run_store_result(state.store.clone(), |store| {
        let (prices, source) = require_cached_prices(store)?;
        let daily = store
            .get_daily_stats(None, None)
            .map_err(ApiError::Internal)?;
        let addresses = store
            .get_daily_new_addresses(None, None)
            .map_err(ApiError::Internal)?;
        let include_new_addresses = !addresses.is_empty();
        let inputs = valuation::build_adoption_inputs(&daily, &addresses, &prices);
        Ok(valuation::build_adoption_report(
            &inputs,
            include_new_addresses,
            &source,
        ))
    })
    .await
}

async fn svc_dca(state: &AppState, q: DcaQuery) -> Result<ZecDcaReport, ApiError> {
    let start = match non_empty(q.start) {
        Some(s) => validate_date("start", &s).map_err(ApiError::BadRequest)?,
        None => valuation::zec_launch_date(),
    };
    let amount = q.amount.unwrap_or(100.0);
    if !amount.is_finite() || amount <= 0.0 || amount > 1e12 {
        return Err(ApiError::BadRequest(
            "invalid amount (expected finite number > 0 and <= 1e12)".to_string(),
        ));
    }
    let freq = match non_empty(q.freq) {
        None => DcaFrequency::Monthly,
        Some(f) => match f.to_ascii_lowercase().as_str() {
            "daily" => DcaFrequency::Daily,
            "weekly" => DcaFrequency::Weekly,
            "monthly" => DcaFrequency::Monthly,
            "quarterly" => DcaFrequency::Quarterly,
            other => {
                return Err(ApiError::BadRequest(format!(
                    "invalid freq '{other}' (expected daily, weekly, monthly, or quarterly)"
                )));
            }
        },
    };

    run_store_result(state.store.clone(), move |store| {
        let (prices, source) = require_cached_prices(store)?;
        let end = prices
            .keys()
            .rev()
            .find_map(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
            .ok_or_else(|| ApiError::NotFound(NO_CACHED_PRICES_MSG.to_string()))?;
        Ok(valuation::build_zec_dca_report(
            &prices, start, end, amount, freq, &source,
        ))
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

async fn handle_catalog() -> Json<Vec<MetricDoc>> {
    Json(svc_catalog())
}

async fn handle_block_pace(
    State(state): State<AppState>,
) -> Result<Json<Option<BlockPace>>, ApiError> {
    Ok(Json(svc_block_pace(&state).await?))
}

async fn handle_activity(
    State(state): State<AppState>,
    Query(q): Query<ActivityQuery>,
) -> Result<Json<ActivityReport>, ApiError> {
    Ok(Json(svc_activity(&state, q).await?))
}

async fn handle_tx_values(
    State(state): State<AppState>,
    Query(q): Query<TxValuesQuery>,
) -> Result<Json<TxValuesResponse>, ApiError> {
    Ok(Json(svc_tx_values(&state, q).await?))
}

async fn handle_utxo_survival(
    State(state): State<AppState>,
    Query(q): Query<UtxoSurvivalQuery>,
) -> Result<Json<Vec<UtxoSurvivalRow>>, ApiError> {
    Ok(Json(svc_utxo_survival(&state, q).await?))
}

async fn handle_utxo_depth(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<Vec<UtxoDepthRow>>, ApiError> {
    Ok(Json(svc_utxo_depth(&state, q).await?))
}

async fn handle_largest_wallets(
    State(state): State<AppState>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<LargestWalletsReport>, ApiError> {
    Ok(Json(svc_largest_wallets(&state, q).await?))
}

async fn handle_orchard_forensics(
    State(state): State<AppState>,
) -> Result<Json<OrchardForensicsReport>, ApiError> {
    Ok(Json(svc_orchard_forensics(&state).await?))
}

async fn handle_amount_suggest(
    State(state): State<AppState>,
    Query(q): Query<AmountSuggestQuery>,
) -> Result<Json<AmountSuggestReport>, ApiError> {
    Ok(Json(svc_amount_suggest(&state, q).await?))
}

async fn handle_privacy_suggestions(
    State(state): State<AppState>,
) -> Result<Json<PrivacySuggestionsReport>, ApiError> {
    Ok(Json(svc_privacy_suggestions(&state).await?))
}

async fn handle_wall_of_shame(
    State(state): State<AppState>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<Vec<ShameIncident>>, ApiError> {
    Ok(Json(svc_wall_of_shame(&state, q).await?))
}

async fn handle_news(
    State(state): State<AppState>,
    Query(q): Query<NewsQuery>,
) -> Result<Json<Vec<NewsEvent>>, ApiError> {
    Ok(Json(svc_news(&state, q).await?))
}

async fn handle_address_history(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Json<AddrWatchSummary>, ApiError> {
    Ok(Json(svc_address_history(&state, address).await?))
}

async fn handle_prices(
    State(state): State<AppState>,
    Query(q): Query<DateRangeQuery>,
) -> Result<Json<PricesResponse>, ApiError> {
    Ok(Json(svc_prices(&state, q).await?))
}

async fn handle_pool_cost_basis(
    State(state): State<AppState>,
) -> Result<Json<PoolCostBasisReport>, ApiError> {
    Ok(Json(svc_pool_cost_basis(&state).await?))
}

async fn handle_realized(State(state): State<AppState>) -> Result<Json<RealizedReport>, ApiError> {
    Ok(Json(svc_realized(&state).await?))
}

async fn handle_valuation(
    State(state): State<AppState>,
) -> Result<Json<ValuationResponse>, ApiError> {
    Ok(Json(svc_valuation(&state).await?))
}

async fn handle_pnl(State(state): State<AppState>) -> Result<Json<TransparentPnlReport>, ApiError> {
    Ok(Json(svc_pnl(&state).await?))
}

async fn handle_pool_pnl(State(state): State<AppState>) -> Result<Json<PoolPnlReport>, ApiError> {
    Ok(Json(svc_pool_pnl(&state).await?))
}

async fn handle_founders_valuation(
    State(state): State<AppState>,
) -> Result<Json<FoundersValuationSummary>, ApiError> {
    Ok(Json(svc_founders_valuation(&state).await?))
}

async fn handle_adoption(State(state): State<AppState>) -> Result<Json<AdoptionReport>, ApiError> {
    Ok(Json(svc_adoption(&state).await?))
}

async fn handle_dca(
    State(state): State<AppState>,
    Query(q): Query<DcaQuery>,
) -> Result<Json<ZecDcaReport>, ApiError> {
    Ok(Json(svc_dca(&state, q).await?))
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
        Err(RpcDispatchError::Internal) => {
            JsonRpcResponse::err(id, RPC_INTERNAL_ERROR, "Internal error", None)
        }
    })
}

enum RpcDispatchError {
    MethodNotFound(String),
    InvalidParams(String),
    NotFound(String),
    TooManyRequests(String),
    Internal,
}

impl From<ApiError> for RpcDispatchError {
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::BadRequest(msg) => Self::InvalidParams(msg),
            ApiError::NotFound(msg) => Self::NotFound(msg),
            ApiError::TooManyRequests(msg) => Self::TooManyRequests(msg),
            ApiError::Internal(e) => {
                tracing::warn!(error = %e, "internal server error");
                Self::Internal
            }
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

fn parse_address_params(params: Option<Value>) -> Result<String, RpcDispatchError> {
    let val = params.ok_or_else(|| {
        RpcDispatchError::InvalidParams("missing required parameter 'address'".to_string())
    })?;
    let raw = match val {
        Value::Object(map) => map
            .get("address")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                RpcDispatchError::InvalidParams(
                    "parameter 'address' must be a non-empty string".to_string(),
                )
            })?,
        Value::Array(arr) => {
            if arr.len() != 1 {
                return Err(RpcDispatchError::InvalidParams(
                    "positional params for zecmetrics.addressHistory must be [address]".to_string(),
                ));
            }
            arr[0]
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    RpcDispatchError::InvalidParams(
                        "parameter 'address' must be a non-empty string".to_string(),
                    )
                })?
        }
        _ => {
            return Err(RpcDispatchError::InvalidParams(
                "params must be {\"address\": \"...\"} or [\"...\"]".to_string(),
            ));
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RpcDispatchError::InvalidParams(
            "parameter 'address' must be a non-empty string".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn to_rpc_value<T: Serialize>(val: T) -> Result<Value, RpcDispatchError> {
    serde_json::to_value(val).map_err(|e| {
        tracing::warn!(error = %e, "JSON-RPC serialization error");
        RpcDispatchError::Internal
    })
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
        "zecmetrics.catalog" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_catalog())
        }
        "zecmetrics.blockPace" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_block_pace(state).await?)
        }
        "zecmetrics.activity" => {
            let q: ActivityQuery = parse_optional_params(params)?;
            to_rpc_value(svc_activity(state, q).await?)
        }
        "zecmetrics.txValues" => {
            let q: TxValuesQuery = parse_optional_params(params)?;
            to_rpc_value(svc_tx_values(state, q).await?)
        }
        "zecmetrics.utxoSurvival" => {
            let q: UtxoSurvivalQuery = parse_optional_params(params)?;
            to_rpc_value(svc_utxo_survival(state, q).await?)
        }
        "zecmetrics.utxoDepth" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_utxo_depth(state, q).await?)
        }
        "zecmetrics.largestWallets" => {
            let q: LimitQuery = parse_optional_params(params)?;
            to_rpc_value(svc_largest_wallets(state, q).await?)
        }
        "zecmetrics.orchardForensics" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_orchard_forensics(state).await?)
        }
        "zecmetrics.amountSuggest" => {
            let q: AmountSuggestQuery = parse_optional_params(params)?;
            to_rpc_value(svc_amount_suggest(state, q).await?)
        }
        "zecmetrics.privacySuggestions" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_privacy_suggestions(state).await?)
        }
        "zecmetrics.wallOfShame" => {
            let q: LimitQuery = parse_optional_params(params)?;
            to_rpc_value(svc_wall_of_shame(state, q).await?)
        }
        "zecmetrics.news" => {
            let q: NewsQuery = parse_optional_params(params)?;
            to_rpc_value(svc_news(state, q).await?)
        }
        "zecmetrics.addressHistory" => {
            let address = parse_address_params(params)?;
            to_rpc_value(svc_address_history(state, address).await?)
        }
        "zecmetrics.prices" => {
            let q: DateRangeQuery = parse_optional_params(params)?;
            to_rpc_value(svc_prices(state, q).await?)
        }
        "zecmetrics.poolCostBasis" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_pool_cost_basis(state).await?)
        }
        "zecmetrics.realized" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_realized(state).await?)
        }
        "zecmetrics.valuation" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_valuation(state).await?)
        }
        "zecmetrics.pnl" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_pnl(state).await?)
        }
        "zecmetrics.poolPnl" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_pool_pnl(state).await?)
        }
        "zecmetrics.foundersValuation" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_founders_valuation(state).await?)
        }
        "zecmetrics.adoption" => {
            ensure_no_params(params)?;
            to_rpc_value(svc_adoption(state).await?)
        }
        "zecmetrics.dca" => {
            let q: DcaQuery = parse_optional_params(params)?;
            to_rpc_value(svc_dca(state, q).await?)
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
        assert_eq!(cfg.price_config.source, PriceSourceKind::None);
        assert!(!cfg.allow_any_verify_target);
        assert_eq!(
            cfg.allowed_verify_origins,
            vec![DEFAULT_ALLOWED_VERIFY_ORIGIN.to_string()]
        );
    }

    async fn seed_extended_analytics(state: &AppState, h1: i64) {
        use std::collections::HashMap;

        use crate::model::TransparentActivityRow;
        use crate::privacy::AmountUsageRow;
        use crate::store::{
            AddrWatchTxDelta, LargestWalletRow, SurvivalCohortCounts, TxTransparentValueRow,
        };

        let store = &state.store;

        // Add a second block within 24h on 2026-11-07 so /v1/block-pace returns Some(BlockPace).
        let t_extra = 1_794_009_600 + 25;
        let h_extra = h1 + 10;
        let s_extra =
            cumulative_scheduled_issuance_zat(h_extra) - INITIAL_NSM_BALANCE_ZAT - 26_000;
        let b_extra = make_nu7_block(h_extra, t_extra, s_extra, 2 * ZAT);
        let (stats_extra, flows_extra) = extract::extract_block_stats(&b_extra);
        let transfers_extra = extract::decompose_block_pool_transfers(&b_extra);
        store
            .write_block_batch(
                &[crate::store::BlockBatchEntry {
                    stats: stats_extra,
                    flows: flows_extra,
                    pool_transfers: transfers_extra,
                    ironwood_sources: Vec::new(),
                    ironwood_txs: Vec::new(),
                    date: "2026-11-07".to_string(),
                }],
                None,
            )
            .unwrap();
        indexer::aggregate_dirty_days(store).unwrap();

        // Activity & rollup
        store
            .write_activity_batch(
                &[
                    TransparentActivityRow {
                        height: h1,
                        tx_idx: 1,
                        vin_idx: 0,
                        date: "2026-11-06".to_string(),
                        value_zat: 5 * ZAT,
                        dwell_secs: crate::consensus::SAVINGS_MIN_SECS + 100,
                        is_shield: true,
                        origin_deshielded: false,
                        is_sweep_shaped: false,
                    },
                    TransparentActivityRow {
                        height: h1 + 1,
                        tx_idx: 1,
                        vin_idx: 0,
                        date: "2026-11-07".to_string(),
                        value_zat: 8 * ZAT,
                        dwell_secs: 300,
                        is_shield: false,
                        origin_deshielded: false,
                        is_sweep_shaped: true,
                    },
                ],
                None,
                Some(h1 + 1),
            )
            .unwrap();
        store.recompute_activity_rollup_for_date("2026-11-06").unwrap();
        store.recompute_activity_rollup_for_date("2026-11-07").unwrap();

        // Tx values
        store
            .write_tx_value_batch(
                &[
                    TxTransparentValueRow {
                        height: h1,
                        tx_idx: 1,
                        date: "2026-11-06".to_string(),
                        value_zat: 5 * ZAT,
                        t_inputs: 1,
                        t_outputs: 1,
                        shields: false,
                        deshields: false,
                    },
                    TxTransparentValueRow {
                        height: h1 + 1,
                        tx_idx: 1,
                        date: "2026-11-07".to_string(),
                        value_zat: 12 * ZAT,
                        t_inputs: 0,
                        t_outputs: 1,
                        shields: false,
                        deshields: true,
                    },
                ],
                None,
                Some(h1 + 1),
            )
            .unwrap();
        store.recompute_tx_values_for_date("2026-11-06").unwrap();
        store.recompute_tx_values_for_date("2026-11-07").unwrap();

        // UTXO survival (2 snapshots so ?latest=1 filters cleanly)
        store
            .write_survival_snapshot(
                "2026-11-02",
                &[(
                    "2026-10-26".to_string(),
                    SurvivalCohortCounts {
                        original_count: 10,
                        original_zat: 100 * ZAT,
                        surviving_count: 8,
                        surviving_zat: 80 * ZAT,
                    },
                )],
            )
            .unwrap();
        store
            .write_survival_snapshot(
                "2026-11-09",
                &[(
                    "2026-10-26".to_string(),
                    SurvivalCohortCounts {
                        original_count: 10,
                        original_zat: 100 * ZAT,
                        surviving_count: 6,
                        surviving_zat: 60 * ZAT,
                    },
                )],
            )
            .unwrap();

        // UTXO depth
        let mut depth_map = HashMap::new();
        depth_map.insert((1u64, 0u32), (0u8, 50 * ZAT));
        depth_map.insert((2u64, 0u32), (1u8, 25 * ZAT));
        store.write_depth_snapshot("2026-11-07", &depth_map).unwrap();

        // Live UTXOs + P&L cohorts
        store
            .apply_utxo_batch(
                &[],
                &[
                    ("utxo_tx_1".to_string(), 0, 10 * ZAT, h1),
                    ("utxo_tx_2".to_string(), 0, 20 * ZAT, h1 + 1),
                ],
                h1 + 1,
            )
            .unwrap();
        store.rebuild_pnl_cohorts().unwrap();

        // Largest wallets
        store
            .replace_largest_wallets(&[
                LargestWalletRow {
                    address: "t1WhaleAlpha".to_string(),
                    script_type: "pubkeyhash".to_string(),
                    balance_zat: 500 * ZAT,
                    utxo_count: 3,
                    updated_at: "2026-11-07T00:00:00Z".to_string(),
                },
                LargestWalletRow {
                    address: "t1WhaleBeta".to_string(),
                    script_type: "scripthash".to_string(),
                    balance_zat: 200 * ZAT,
                    utxo_count: 1,
                    updated_at: "2026-11-07T00:00:00Z".to_string(),
                },
            ])
            .unwrap();

        // Amount usage
        store
            .replace_amount_usage(&[
                AmountUsageRow {
                    rounded_zat: 5 * ZAT,
                    shield_count: 12,
                    deshield_count: 4,
                },
                AmountUsageRow {
                    rounded_zat: 10 * ZAT,
                    shield_count: 30,
                    deshield_count: 9,
                },
            ])
            .unwrap();

        // Wall of Shame
        store
            .replace_wall_of_shame(&[
                ShameIncident {
                    shield_height: h1,
                    shield_time: 1_793_923_200,
                    shield_pool: Pool::Orchard,
                    deshield_height: h1 + 1,
                    deshield_time: 1_794_009_600,
                    deshield_pool: Pool::Orchard,
                    amount_zat: 133_742_000_000,
                    deshield_zat: 133_740_000_000,
                    shield_usd: None,
                    deshield_usd: None,
                    mode: "zec".to_string(),
                    match_pct: 0.0015,
                    gap_seconds: 86_400,
                },
                ShameIncident {
                    shield_height: h1,
                    shield_time: 1_793_923_200,
                    shield_pool: Pool::Sapling,
                    deshield_height: h1 + 1,
                    deshield_time: 1_794_009_600,
                    deshield_pool: Pool::Sapling,
                    amount_zat: 42_190_000_000,
                    deshield_zat: 42_190_000_000,
                    shield_usd: None,
                    deshield_usd: None,
                    mode: "zec".to_string(),
                    match_pct: 0.0,
                    gap_seconds: 86_400,
                },
            ])
            .unwrap();

        // News events
        store
            .replace_news_events(&[
                NewsEvent {
                    date: "2026-11-07".to_string(),
                    event_type: "tx_volume_spike".to_string(),
                    theme: "tx".to_string(),
                    severity: "major".to_string(),
                    importance: 88.0,
                    headline: "Transaction spike".to_string(),
                    body: "Daily tx count jumped.".to_string(),
                    chart_id: "tx".to_string(),
                    metric_value: 25_000.0,
                    z_score: 4.1,
                },
                NewsEvent {
                    date: "2026-11-06".to_string(),
                    event_type: "shielding_milestone".to_string(),
                    theme: "shielded".to_string(),
                    severity: "major".to_string(),
                    importance: 85.0,
                    headline: "Shielding milestone".to_string(),
                    body: "Shielded share crossed 25%.".to_string(),
                    chart_id: "shielding-rate".to_string(),
                    metric_value: 25.4,
                    z_score: 0.0,
                },
            ])
            .unwrap();

        // Watched address history
        store
            .apply_addr_watch_chunk(
                "t1WatchedAddress123",
                &[AddrWatchTxDelta {
                    txid: "watch_tx_1".to_string(),
                    height: h1,
                    time: 1_793_923_200,
                    outputs: vec![(0, 7 * ZAT)],
                    spends: vec![],
                }],
            )
            .unwrap();
        store
            .update_addr_watch_progress("t1WatchedAddress123", h1 + 1, Some(true))
            .unwrap();
    }

    #[tokio::test]
    async fn rest_new_pure_node_endpoints_and_missing_price_404s() {
        let (app, state, h1, _h3) = build_seeded_app().await;
        seed_extended_analytics(&state, h1).await;

        // 1. GET /v1/catalog
        let (st, body, _) = send_get(&app, "/v1/catalog").await;
        assert_eq!(st, StatusCode::OK);
        let catalog: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(catalog.len(), metrics::METRIC_CATALOG.len());
        assert!(catalog.iter().any(|m| m["requires_price"] == false));
        assert!(catalog.iter().any(|m| m["requires_price"] == true));

        // 2. GET /v1/block-pace
        let (st, body, _) = send_get(&app, "/v1/block-pace").await;
        assert_eq!(st, StatusCode::OK);
        let pace: Option<BlockPace> = serde_json::from_str(&body).unwrap();
        let pace = pace.expect("expected 24h block pace");
        assert_eq!(pace.blocks_24h, 2);
        assert_eq!(pace.median_gap_secs, 25);

        // 3. GET /v1/activity
        let (st, body, _) = send_get(&app, "/v1/activity").await;
        assert_eq!(st, StatusCode::OK);
        let act: ActivityReport = serde_json::from_str(&body).unwrap();
        assert_eq!(act.window, "weekly");
        assert_eq!(act.buckets.shielded_savings.last_7d.value_zat, 5 * ZAT);
        assert_eq!(act.buckets.exchanges.last_7d.value_zat, 8 * ZAT);

        let (st, body, _) = send_get(&app, "/v1/activity?window=daily").await;
        assert_eq!(st, StatusCode::OK);
        let act_daily: ActivityReport = serde_json::from_str(&body).unwrap();
        assert_eq!(act_daily.window, "daily");

        let (st, _, _) = send_get(&app, "/v1/activity?window=invalid").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 4. GET /v1/tx-values (without prices -> usd_distribution is None)
        let (st, body, _) = send_get(&app, "/v1/tx-values?class=all").await;
        assert_eq!(st, StatusCode::OK);
        let txv: TxValuesResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(txv.class, "all");
        assert_eq!(txv.days.len(), 2);
        assert!(txv.usd_distribution.is_none());

        // 5. GET /v1/utxo-survival (?latest=1 vs full)
        let (st, body, _) = send_get(&app, "/v1/utxo-survival").await;
        assert_eq!(st, StatusCode::OK);
        let surv_all: Vec<UtxoSurvivalRow> = serde_json::from_str(&body).unwrap();
        assert_eq!(surv_all.len(), 2);

        let (st, body, _) = send_get(&app, "/v1/utxo-survival?latest=1").await;
        assert_eq!(st, StatusCode::OK);
        let surv_latest: Vec<UtxoSurvivalRow> = serde_json::from_str(&body).unwrap();
        assert_eq!(surv_latest.len(), 1);
        assert_eq!(surv_latest[0].snapshot_week, "2026-11-09");

        // 6. GET /v1/utxo-depth
        let (st, body, _) =
            send_get(&app, "/v1/utxo-depth?from=2026-11-07&to=2026-11-07").await;
        assert_eq!(st, StatusCode::OK);
        let depth: Vec<UtxoDepthRow> = serde_json::from_str(&body).unwrap();
        assert_eq!(depth.len(), 2);
        assert_eq!(depth[0].depth_bucket, "coinbase");

        // 7. GET /v1/largest-wallets (?limit=1)
        let (st, body, _) = send_get(&app, "/v1/largest-wallets?limit=1").await;
        assert_eq!(st, StatusCode::OK);
        let wallets: LargestWalletsReport = serde_json::from_str(&body).unwrap();
        assert_eq!(wallets.wallet_count, 1);
        assert_eq!(wallets.wallets[0].address, "t1WhaleAlpha");

        // 8. GET /v1/orchard-forensics
        let (st, body, _) = send_get(&app, "/v1/orchard-forensics").await;
        assert_eq!(st, StatusCode::OK);
        let forensics: OrchardForensicsReport = serde_json::from_str(&body).unwrap();
        assert!(!forensics.turnstile.ever_negative);

        // 9. GET /v1/amount-suggest
        let (st, body, _) = send_get(&app, "/v1/amount-suggest?amount=5&dir=shield").await;
        assert_eq!(st, StatusCode::OK);
        let suggest: AmountSuggestReport = serde_json::from_str(&body).unwrap();
        assert_eq!(suggest.direction, FlowDirection::Shield);
        assert_eq!(suggest.yours.unwrap().count, 12);

        let (st, _, _) = send_get(&app, "/v1/amount-suggest").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send_get(&app, "/v1/amount-suggest?amount=5&dir=bogus").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 10. GET /v1/privacy-suggestions
        let (st, body, _) = send_get(&app, "/v1/privacy-suggestions").await;
        assert_eq!(st, StatusCode::OK);
        let priv_sug: PrivacySuggestionsReport = serde_json::from_str(&body).unwrap();
        assert!(priv_sug.shield_total >= 2);

        // 11. GET /v1/wall-of-shame
        let (st, body, _) = send_get(&app, "/v1/wall-of-shame?limit=1").await;
        assert_eq!(st, StatusCode::OK);
        let shame: Vec<ShameIncident> = serde_json::from_str(&body).unwrap();
        assert_eq!(shame.len(), 1);
        assert_eq!(shame[0].mode, "zec");

        // 12. GET /v1/news
        let (st, body, _) = send_get(&app, "/v1/news?theme=tx&limit=10").await;
        assert_eq!(st, StatusCode::OK);
        let news: Vec<NewsEvent> = serde_json::from_str(&body).unwrap();
        assert_eq!(news.len(), 1);
        assert_eq!(news[0].theme, "tx");

        // 13. GET /v1/address-history/{address} (synced -> 200, unsynced -> 404)
        let (st, body, _) = send_get(&app, "/v1/address-history/t1WatchedAddress123").await;
        assert_eq!(st, StatusCode::OK);
        let hist: AddrWatchSummary = serde_json::from_str(&body).unwrap();
        assert_eq!(hist.current_balance_zat, 7 * ZAT);
        assert_eq!(hist.matches_node, Some(true));

        let (st, _, _) = send_get(&app, "/v1/address-history/t1NotSynced").await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // 14. GET /v1/prices returns 404 when no spot or daily prices are cached
        let (st, body, _) = send_get(&app, "/v1/prices").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert!(body.contains(NO_CACHED_PRICES_MSG));

        // 15..22. ALL hybrid ZEC/USD endpoints return 404 with clear message when prices empty
        for ep in [
            "/v1/pool-cost-basis",
            "/v1/realized",
            "/v1/valuation",
            "/v1/pnl",
            "/v1/pool-pnl",
            "/v1/founders-valuation",
            "/v1/adoption",
            "/v1/dca?start=2026-11-06&amount=100&freq=daily",
        ] {
            let (st, body, _) = send_get(&app, ep).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "expected 404 for {ep}");
            assert!(
                body.contains(NO_CACHED_PRICES_MSG),
                "missing clear no-price message on {ep}: {body}"
            );
        }

        // JSON-RPC matching hybrid methods return -32004 with clear message when prices empty
        let hybrid_rpc_batch = json!([
            {"jsonrpc":"2.0","method":"zecmetrics.poolCostBasis","id":1},
            {"jsonrpc":"2.0","method":"zecmetrics.realized","id":2},
            {"jsonrpc":"2.0","method":"zecmetrics.valuation","id":3},
            {"jsonrpc":"2.0","method":"zecmetrics.pnl","id":4},
            {"jsonrpc":"2.0","method":"zecmetrics.poolPnl","id":5},
            {"jsonrpc":"2.0","method":"zecmetrics.foundersValuation","id":6},
            {"jsonrpc":"2.0","method":"zecmetrics.adoption","id":7},
            {"jsonrpc":"2.0","method":"zecmetrics.dca","params":{"start":"2026-11-06","amount":100,"freq":"daily"},"id":8}
        ]);
        let (st, body) = send_post(&app, "/rpc", &hybrid_rpc_batch.to_string()).await;
        assert_eq!(st, StatusCode::OK);
        let resps: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(resps.len(), 8);
        for r in &resps {
            assert_eq!(r["error"]["code"], RPC_NOT_FOUND);
            assert!(
                r["error"]["data"]
                    .as_str()
                    .unwrap_or("")
                    .contains(NO_CACHED_PRICES_MSG)
            );
        }
    }

    #[tokio::test]
    async fn rest_and_jsonrpc_hybrid_endpoints_with_prices_and_disclosure() {
        use crate::prices::MockPriceProvider;

        let (_app, state, h1, _h3) = build_seeded_app().await;
        seed_extended_analytics(&state, h1).await;

        let provider = Arc::new(MockPriceProvider::from_daily(
            "coinmetrics",
            vec![
                DailyPrice {
                    date: "2026-11-06".to_string(),
                    zec_usd: 50.0,
                    source: "coinmetrics".to_string(),
                },
                DailyPrice {
                    date: "2026-11-07".to_string(),
                    zec_usd: 60.0,
                    source: "coinmetrics".to_string(),
                },
            ],
        ));
        provider.set_spot(SpotPrice {
            timestamp: "2026-11-07T12:00:00Z".to_string(),
            zec_usd: 65.0,
            source: "coinmetrics".to_string(),
        });

        let state = state.with_price_provider(provider.clone());
        assert!(state.price_provider.is_some());
        let written = indexer::sync_prices(provider.as_ref(), &state.store, None, None)
            .await
            .unwrap();
        assert_eq!(written, 2);

        let app = router(state.clone());

        // GET /v1/prices returns disclosure + spot + daily
        let (st, body, _) = send_get(&app, "/v1/prices?from=2026-11-07").await;
        assert_eq!(st, StatusCode::OK);
        let prices_resp: PricesResponse = serde_json::from_str(&body).unwrap();
        assert!(prices_resp.disclosure.requires_external_price);
        assert_eq!(prices_resp.disclosure.price_source, "coinmetrics");
        assert_eq!(prices_resp.spot.unwrap().zec_usd, 65.0);
        assert_eq!(prices_resp.daily.len(), 1);
        assert_eq!(prices_resp.daily[0].zec_usd, 60.0);

        // GET /v1/tx-values now populates usd_distribution with PriceDisclosure
        let (st, body, _) = send_get(&app, "/v1/tx-values?class=all").await;
        assert_eq!(st, StatusCode::OK);
        let txv: TxValuesResponse = serde_json::from_str(&body).unwrap();
        let usd = txv.usd_distribution.expect("expected USD rebinning");
        assert!(usd.disclosure.requires_external_price);
        assert_eq!(usd.disclosure.price_source, "coinmetrics");
        assert_eq!(usd.total_tx, 2);
        assert!(usd.total_usd > 0.0);

        // Every hybrid REST endpoint succeeds with PriceDisclosure
        let hybrid_endpoints = [
            "/v1/pool-cost-basis",
            "/v1/realized",
            "/v1/valuation",
            "/v1/pnl",
            "/v1/pool-pnl",
            "/v1/founders-valuation",
            "/v1/adoption",
            "/v1/dca?start=2026-11-06&amount=250&freq=daily",
        ];
        for ep in hybrid_endpoints {
            let (st, body, _) = send_get(&app, ep).await;
            assert_eq!(st, StatusCode::OK, "hybrid endpoint {ep} failed: {body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                v["disclosure"]["requires_external_price"], true,
                "missing requires_external_price disclosure on {ep}"
            );
            assert_eq!(
                v["disclosure"]["price_source"], "coinmetrics",
                "wrong price_source disclosure on {ep}"
            );
        }

        // Verify /v1/pnl used cached spot price ($65.0) and carries partial-history warning
        let (st, body, _) = send_get(&app, "/v1/pnl").await;
        assert_eq!(st, StatusCode::OK);
        let pnl: TransparentPnlReport = serde_json::from_str(&body).unwrap();
        assert_eq!(pnl.price_now, 65.0);
        assert_eq!(pnl.utxo_count, 2);
        assert!(pnl.disclosure.note.contains("WARNING: partial local history"));

        // Verify /v1/dca validation rejects invalid freq
        let (st, _, _) = send_get(&app, "/v1/dca?freq=hourly").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Verify ALL 22 new JSON-RPC 2.0 methods succeed in a single batch
        let batch = json!([
            {"jsonrpc":"2.0","method":"zecmetrics.catalog","id":1},
            {"jsonrpc":"2.0","method":"zecmetrics.blockPace","id":2},
            {"jsonrpc":"2.0","method":"zecmetrics.activity","params":{"window":"monthly"},"id":3},
            {"jsonrpc":"2.0","method":"zecmetrics.txValues","params":{"class":"all"},"id":4},
            {"jsonrpc":"2.0","method":"zecmetrics.utxoSurvival","params":{"latest":true},"id":5},
            {"jsonrpc":"2.0","method":"zecmetrics.utxoDepth","id":6},
            {"jsonrpc":"2.0","method":"zecmetrics.largestWallets","params":{"limit":10},"id":7},
            {"jsonrpc":"2.0","method":"zecmetrics.orchardForensics","id":8},
            {"jsonrpc":"2.0","method":"zecmetrics.amountSuggest","params":{"amount":10.0,"dir":"shield"},"id":9},
            {"jsonrpc":"2.0","method":"zecmetrics.privacySuggestions","id":10},
            {"jsonrpc":"2.0","method":"zecmetrics.wallOfShame","params":{"limit":5},"id":11},
            {"jsonrpc":"2.0","method":"zecmetrics.news","params":{"theme":"shielded","limit":5},"id":12},
            {"jsonrpc":"2.0","method":"zecmetrics.addressHistory","params":{"address":"t1WatchedAddress123"},"id":13},
            {"jsonrpc":"2.0","method":"zecmetrics.prices","id":14},
            {"jsonrpc":"2.0","method":"zecmetrics.poolCostBasis","id":15},
            {"jsonrpc":"2.0","method":"zecmetrics.realized","id":16},
            {"jsonrpc":"2.0","method":"zecmetrics.valuation","id":17},
            {"jsonrpc":"2.0","method":"zecmetrics.pnl","id":18},
            {"jsonrpc":"2.0","method":"zecmetrics.poolPnl","id":19},
            {"jsonrpc":"2.0","method":"zecmetrics.foundersValuation","id":20},
            {"jsonrpc":"2.0","method":"zecmetrics.adoption","id":21},
            {"jsonrpc":"2.0","method":"zecmetrics.dca","params":{"start":"2026-11-06","amount":100,"freq":"daily"},"id":22}
        ]);
        let (st, body) = send_post(&app, "/rpc", &batch.to_string()).await;
        assert_eq!(st, StatusCode::OK);
        let responses: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(responses.len(), 22);
        for (idx, resp) in responses.iter().enumerate() {
            assert_eq!(resp["jsonrpc"], "2.0");
            assert_eq!(resp["id"], idx + 1);
            assert!(
                resp["error"].is_null(),
                "new RPC method id {} returned error: {:?}",
                idx + 1,
                resp["error"]
            );
            assert!(!resp["result"].is_null());
        }

        // Verify hybrid RPC methods (ids 15..=22) carry PriceDisclosure
        for resp in &responses[14..22] {
            assert_eq!(resp["result"]["disclosure"]["requires_external_price"], true);
            assert_eq!(resp["result"]["disclosure"]["price_source"], "coinmetrics");
        }

        // Positional addressHistory and unsynced address -> -32004
        let (st, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.addressHistory","params":["t1WatchedAddress123"],"id":100}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["current_balance_zat"], 7 * ZAT);

        let (st, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.addressHistory","params":{"address":"t1Missing"},"id":101}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_NOT_FOUND);
    }

    #[tokio::test]
    async fn server_rejects_inverted_dates_sanitizes_internal_errors_and_resolves_spot_safely() {
        let (app, state, _h1, _h3) = build_seeded_app().await;

        // 1. Inverted date range -> 400 Bad Request on REST, -32602 on JSON-RPC
        let (st, body, _) =
            send_get(&app, "/v1/daily-stats?from=2026-11-10&to=2026-11-01").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid date range"));

        let (st, body) = send_post(
            &app,
            "/rpc",
            r#"{"jsonrpc":"2.0","method":"zecmetrics.dailyStats","params":{"from":"2026-11-10","to":"2026-11-01"},"id":1}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], RPC_INVALID_PARAMS);

        // Inverted date range on /v1/verify -> 400 Bad Request
        let (st, body) = send_post(
            &app,
            "/v1/verify",
            r#"{"from_date":"2026-11-10","to_date":"2026-11-01"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid date range"));

        // 2. Unified spot resolution: ignores spot from mismatched source or stale date
        let mut prices = std::collections::BTreeMap::new();
        prices.insert("2026-11-06".to_string(), 50.0);
        prices.insert("2026-11-07".to_string(), 60.0);

        // Mismatched source -> falls back to daily close (60.0, "coinmetrics")
        state
            .store
            .save_spot_price(&SpotPrice {
                timestamp: "2026-11-08T00:00:00Z".into(),
                zec_usd: 99.0,
                source: "kraken".into(),
            })
            .unwrap();
        let resolved =
            resolve_spot_or_latest_close(&state.store, &prices, "coinmetrics").unwrap();
        assert_eq!(resolved, Some((60.0, "coinmetrics".to_string())));

        // Stale spot from same source -> falls back to newer daily close
        state
            .store
            .save_spot_price(&SpotPrice {
                timestamp: "2026-11-05T12:00:00Z".into(),
                zec_usd: 45.0,
                source: "coinmetrics".into(),
            })
            .unwrap();
        let resolved =
            resolve_spot_or_latest_close(&state.store, &prices, "coinmetrics").unwrap();
        assert_eq!(resolved, Some((60.0, "coinmetrics".to_string())));

        // Fresh spot from same source -> uses spot
        state
            .store
            .save_spot_price(&SpotPrice {
                timestamp: "2026-11-07T18:00:00Z".into(),
                zec_usd: 64.5,
                source: "coinmetrics".into(),
            })
            .unwrap();
        let resolved =
            resolve_spot_or_latest_close(&state.store, &prices, "coinmetrics").unwrap();
        assert_eq!(resolved, Some((64.5, "coinmetrics".to_string())));

        // 3. ApiError::Internal never leaks internal error string in HTTP body
        let resp = ApiError::Internal(anyhow!("/secret/sqlite/path: disk error")).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(resp.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("/secret/sqlite/path"));
        assert!(text.contains("internal server error"));
    }
}
