//! Configurable, explicitly-disclosed ZEC/USD price feed abstraction.
//!
//! Pure on-chain Zcash metrics in `zecstats_core` are derived solely from a
//! local Zcash full node (`zebrad` or `zcashd`) and never require an external
//! price oracle. Whenever USD valuations are requested (such as market cap,
//! realized cap, or USD-denominated flows), this module provides an explicit
//! [`PriceDisclosure`] alongside a pluggable [`PriceProvider`] trait supporting:
//!
//! - [`PriceSourceKind::None`] — disabled (default; pure on-chain mode)
//! - [`PriceSourceKind::CoinMetrics`] — Coin Metrics Community API (free, full ZEC/USD daily history)
//! - [`PriceSourceKind::Kraken`] — Kraken public Ticker & daily OHLC
//! - [`PriceSourceKind::Coinbase`] — Coinbase v2 spot & Coinbase Exchange daily candles
//! - [`PriceSourceKind::CoinGecko`] — CoinGecko simple price & daily market chart (optional demo API key)
//! - [`PriceSourceKind::Zecstats`] — `zecstats.com` (or custom base URL) `/api/daily-prices` & `/api/prices`
//! - [`PriceSourceKind::Custom`] — user-supplied HTTP(S) JSON endpoint(s)
//! - [`PriceSourceKind::Csv`] — local `date,zec_usd` CSV file (100% offline & reproducible)

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Bound;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum allowed HTTP response (or local CSV) body size for a price feed
/// request (16 MiB).
pub const MAX_PRICE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default base URL for [`PriceSourceKind::Zecstats`].
pub const DEFAULT_ZECSTATS_BASE_URL: &str = "https://zecstats.com";

const USER_AGENT: &str = concat!("zecstats_core/", env!("CARGO_PKG_VERSION"));
const COINMETRICS_BASE_URL: &str = "https://community-api.coinmetrics.io";
const KRAKEN_BASE_URL: &str = "https://api.kraken.com";
const COINBASE_SPOT_BASE_URL: &str = "https://api.coinbase.com";
const COINBASE_EXCHANGE_BASE_URL: &str = "https://api.exchange.coinbase.com";
const COINGECKO_BASE_URL: &str = "https://api.coingecko.com";

const MAX_COINMETRICS_PAGES: usize = 20;
const COINBASE_WINDOW_DAYS: i64 = 300;
const MAX_COINBASE_WINDOWS: usize = 25;

const NO_SOURCE_ERROR: &str = "no ZEC/USD price source configured; pass --price-source <coinmetrics|kraken|coinbase|coingecko|zecstats|custom|csv>";

// ---------------------------------------------------------------------------
// Explicit Disclosure & Price Data Types
// ---------------------------------------------------------------------------

/// Explicit provenance disclosure embedded in every hybrid on-chain + USD
/// report so consumers can always distinguish consensus-verified node data
/// from external ZEC/USD price feeds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PriceDisclosure {
    pub requires_external_price: bool,
    pub price_source: String,
    pub note: String,
}

impl PriceDisclosure {
    /// Construct an explicit disclosure for a report using external ZEC/USD
    /// prices from `source`.
    pub fn new(source: impl Into<String>) -> Self {
        let price_source = source.into();
        let note = format!(
            "USD figures combine consensus-verified Zcash node data with external ZEC/USD price data from '{price_source}'. Pure on-chain ZEC amounts remain independently verifiable from the Zcash node alone."
        );
        Self {
            requires_external_price: true,
            price_source,
            note,
        }
    }
}

/// One UTC day's ZEC/USD closing or reference price.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DailyPrice {
    /// UTC calendar date (`YYYY-MM-DD`).
    pub date: String,
    /// Positive, finite USD price per 1 ZEC.
    pub zec_usd: f64,
    /// Source identifier that supplied this price point.
    pub source: String,
}

/// A point-in-time ZEC/USD spot price quote.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpotPrice {
    /// UTC timestamp (RFC 3339 or ISO-8601 string).
    pub timestamp: String,
    /// Positive, finite USD price per 1 ZEC.
    pub zec_usd: f64,
    /// Source identifier that supplied this quote.
    pub source: String,
}

// ---------------------------------------------------------------------------
// Configurable Price Sources
// ---------------------------------------------------------------------------

/// Supported external (or local CSV) ZEC/USD price feed backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PriceSourceKind {
    #[default]
    None,
    CoinMetrics,
    Kraken,
    Coinbase,
    CoinGecko,
    Zecstats,
    Custom,
    Csv,
}

impl PriceSourceKind {
    /// Canonical lowercase identifier for this price source.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CoinMetrics => "coinmetrics",
            Self::Kraken => "kraken",
            Self::Coinbase => "coinbase",
            Self::CoinGecko => "coingecko",
            Self::Zecstats => "zecstats",
            Self::Custom => "custom",
            Self::Csv => "csv",
        }
    }
}

impl fmt::Display for PriceSourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PriceSourceKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "coinmetrics" => Ok(Self::CoinMetrics),
            "kraken" => Ok(Self::Kraken),
            "coinbase" => Ok(Self::Coinbase),
            "coingecko" => Ok(Self::CoinGecko),
            "zecstats" => Ok(Self::Zecstats),
            "custom" => Ok(Self::Custom),
            "csv" => Ok(Self::Csv),
            other => bail!(
                "unknown price source '{other}'; expected one of: none, coinmetrics, kraken, coinbase, coingecko, zecstats, custom, csv"
            ),
        }
    }
}

/// Configuration for [`ConfigurablePriceClient`].
#[derive(Clone)]
pub struct PriceConfig {
    /// Selected price feed backend (default: [`PriceSourceKind::None`]).
    pub source: PriceSourceKind,
    /// Optional API key (e.g. CoinGecko demo key). Redacted in `Debug` output.
    pub api_key: Option<String>,
    /// Daily history URL for [`PriceSourceKind::Custom`], or base URL for
    /// [`PriceSourceKind::Zecstats`] (default [`DEFAULT_ZECSTATS_BASE_URL`]).
    pub custom_url: Option<String>,
    /// Optional separate spot URL for [`PriceSourceKind::Custom`] or
    /// [`PriceSourceKind::CoinMetrics`].
    pub spot_url: Option<String>,
    /// Path to a local `date,zec_usd` CSV file for [`PriceSourceKind::Csv`].
    pub csv_path: Option<PathBuf>,
    /// Per-phase HTTP timeout in seconds (default: `30`).
    pub timeout_secs: u64,
}

impl Default for PriceConfig {
    fn default() -> Self {
        Self {
            source: PriceSourceKind::None,
            api_key: None,
            custom_url: None,
            spot_url: None,
            csv_path: None,
            timeout_secs: 30,
        }
    }
}

impl fmt::Debug for PriceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PriceConfig")
            .field("source", &self.source)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("custom_url", &self.custom_url.as_deref().map(redact_url))
            .field("spot_url", &self.spot_url.as_deref().map(redact_url))
            .field("csv_path", &self.csv_path)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Async Trait PriceProvider
// ---------------------------------------------------------------------------

/// Async interface for fetching ZEC/USD spot and historical daily prices.
#[async_trait]
pub trait PriceProvider: Send + Sync {
    /// Canonical name of the configured price source (e.g. `"coinmetrics"`,
    /// `"csv"`, or `"none"`).
    fn source_name(&self) -> &str;

    /// Returns `true` when a real price source is configured (i.e. not `"none"`).
    fn is_enabled(&self) -> bool {
        self.source_name() != "none"
    }

    /// Fetch the latest ZEC/USD spot price.
    async fn fetch_spot_usd(&self) -> Result<SpotPrice>;

    /// Fetch daily ZEC/USD prices sorted ascending by UTC `YYYY-MM-DD` date,
    /// optionally bounded inclusively by `from_date` and/or `to_date`.
    async fn fetch_daily_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>>;
}

#[async_trait]
impl<T: PriceProvider + ?Sized> PriceProvider for Arc<T> {
    fn source_name(&self) -> &str {
        (**self).source_name()
    }

    fn is_enabled(&self) -> bool {
        (**self).is_enabled()
    }

    async fn fetch_spot_usd(&self) -> Result<SpotPrice> {
        (**self).fetch_spot_usd().await
    }

    async fn fetch_daily_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        (**self).fetch_daily_history(from_date, to_date).await
    }
}

// ---------------------------------------------------------------------------
// Production ConfigurablePriceClient
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ProviderEndpoints {
    coinmetrics_base: String,
    coinmetrics_allowed_prefix: String,
    kraken_base: String,
    coinbase_spot_base: String,
    coinbase_exchange_base: String,
    coingecko_base: String,
}

impl Default for ProviderEndpoints {
    fn default() -> Self {
        Self {
            coinmetrics_base: COINMETRICS_BASE_URL.to_string(),
            coinmetrics_allowed_prefix: format!("{COINMETRICS_BASE_URL}/"),
            kraken_base: KRAKEN_BASE_URL.to_string(),
            coinbase_spot_base: COINBASE_SPOT_BASE_URL.to_string(),
            coinbase_exchange_base: COINBASE_EXCHANGE_BASE_URL.to_string(),
            coingecko_base: COINGECKO_BASE_URL.to_string(),
        }
    }
}

/// Production [`PriceProvider`] supporting all [`PriceSourceKind`] backends.
///
/// Enforces:
/// - `reqwest` with `rustls-tls` and `User-Agent: zecstats_core/0.1`
/// - `reqwest::redirect::Policy::none()` (no automatic redirects)
/// - Coin Metrics `next_page_url` pagination strictly restricted to
///   `https://community-api.coinmetrics.io/...` and capped at 20 pages
/// - Bounded response body reads (`MAX_PRICE_RESPONSE_BYTES` = 16 MiB)
/// - Belt-and-suspenders `tokio::time::timeout` around both send and body read
/// - Strict validation rejecting malformed dates, non-finite, or `<= 0.0` prices
#[derive(Clone)]
pub struct ConfigurablePriceClient {
    config: PriceConfig,
    client: reqwest::Client,
    timeout: Duration,
    max_response_bytes: usize,
    endpoints: ProviderEndpoints,
}

impl fmt::Debug for ConfigurablePriceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigurablePriceClient")
            .field("config", &self.config)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl ConfigurablePriceClient {
    /// Build a new [`ConfigurablePriceClient`] from `config`.
    pub fn new(config: PriceConfig) -> Result<Self> {
        Self::build(config, ProviderEndpoints::default(), MAX_PRICE_RESPONSE_BYTES)
    }

    fn build(
        config: PriceConfig,
        endpoints: ProviderEndpoints,
        max_response_bytes: usize,
    ) -> Result<Self> {
        if let Some(url) = config.custom_url.as_deref().filter(|s| !s.trim().is_empty()) {
            validate_http_url(url, "custom_url")?;
        }
        if let Some(url) = config.spot_url.as_deref().filter(|s| !s.trim().is_empty()) {
            validate_http_url(url, "spot_url")?;
        }

        let timeout = Duration::from_secs(config.timeout_secs.max(1));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build reqwest HTTP client for price provider")?;

        Ok(Self {
            config,
            client,
            timeout,
            max_response_bytes,
            endpoints,
        })
    }

    /// Borrow the underlying [`PriceConfig`].
    pub fn config(&self) -> &PriceConfig {
        &self.config
    }

    /// Build a [`PriceDisclosure`] describing this client's configured source.
    pub fn disclosure(&self) -> PriceDisclosure {
        PriceDisclosure::new(self.source_name())
    }

    async fn get_json(&self, url: &str, extra_headers: &[(HeaderName, HeaderValue)]) -> Result<Value> {
        validate_http_url(url, "price request URL")?;
        let safe_url = redact_url(url);

        let mut req = self.client.get(url);
        for (name, value) in extra_headers {
            req = req.header(name, value.clone());
        }

        let resp = tokio::time::timeout(self.timeout, req.send())
            .await
            .with_context(|| format!("price request to {safe_url} timed out (send)"))?
            .with_context(|| format!("price request to {safe_url} failed"))?;

        let status = resp.status();
        let bytes = tokio::time::timeout(
            self.timeout,
            read_bounded_body(resp, &safe_url, self.max_response_bytes),
        )
        .await
        .with_context(|| format!("price request to {safe_url} timed out (body)"))??;

        if !status.is_success() {
            let snippet = truncate_body_snippet(&bytes, 256);
            bail!("price request to {safe_url} returned HTTP {status}: {snippet}");
        }

        serde_json::from_slice(&bytes)
            .with_context(|| format!("price response from {safe_url} is not valid JSON"))
    }

    // -- CoinMetrics --------------------------------------------------------

    async fn fetch_coinmetrics_raw(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<(String, String, f64)>> {
        let base = self.endpoints.coinmetrics_base.trim_end_matches('/');
        let mut next_url = format!(
            "{base}/v4/timeseries/asset-metrics?assets=zec&metrics=PriceUSD&frequency=1d&page_size=10000"
        );
        if let Some(from) = from_date {
            validate_date_str(from)?;
            next_url.push_str("&start_time=");
            next_url.push_str(from);
        }
        if let Some(to) = to_date {
            validate_date_str(to)?;
            next_url.push_str("&end_time=");
            next_url.push_str(to);
        }

        let mut rows = Vec::new();
        for page in 0..MAX_COINMETRICS_PAGES {
            if page > 0 && !next_url.starts_with(&self.endpoints.coinmetrics_allowed_prefix) {
                bail!(
                    "CoinMetrics pagination URL '{}' is outside allowed origin '{}'",
                    redact_url(&next_url),
                    self.endpoints.coinmetrics_allowed_prefix
                );
            }

            let body = self.get_json(&next_url, &[]).await?;
            if let Some(err) = body.get("error").filter(|v| !v.is_null()) {
                bail!("CoinMetrics API returned error: {err}");
            }

            let data = body
                .get("data")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("CoinMetrics response missing 'data' array"))?;

            for entry in data {
                let Some(price_val) = entry.get("PriceUSD").filter(|v| !v.is_null()) else {
                    continue;
                };
                if let Some(s) = price_val.as_str()
                    && s.trim().is_empty()
                {
                    continue;
                }
                let time = entry
                    .get("time")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("CoinMetrics row missing 'time' string"))?;
                if time.len() < 10 {
                    bail!("CoinMetrics row has malformed 'time': '{time}'");
                }
                let date = &time[..10];
                validate_date_str(date)?;
                let price = parse_positive_f64(price_val, "CoinMetrics PriceUSD")?;
                rows.push((date.to_string(), time.to_string(), price));
            }

            match body
                .get("next_page_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(url) => next_url = url.to_string(),
                None => break,
            }
        }

        Ok(rows)
    }

    async fn fetch_coinmetrics_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let raw = self.fetch_coinmetrics_raw(from_date, to_date).await?;
        let daily: Vec<DailyPrice> = raw
            .into_iter()
            .map(|(date, _time, zec_usd)| DailyPrice {
                date,
                zec_usd,
                source: PriceSourceKind::CoinMetrics.as_str().to_string(),
            })
            .collect();
        finalize_daily_prices(daily, from_date, to_date)
    }

    async fn fetch_coinmetrics_spot(&self) -> Result<SpotPrice> {
        if let Some(spot_url) = self
            .config
            .spot_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self
                .fetch_custom_spot_url(spot_url, PriceSourceKind::CoinMetrics.as_str())
                .await;
        }

        let start = (Utc::now().date_naive() - ChronoDuration::days(7))
            .format("%Y-%m-%d")
            .to_string();
        let raw = self.fetch_coinmetrics_raw(Some(&start), None).await?;
        let (date, time, zec_usd) = raw
            .into_iter()
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
            .ok_or_else(|| anyhow!("CoinMetrics returned no ZEC/USD prices in the last 7 days"))?;
        let timestamp = if time.is_empty() {
            format!("{date}T00:00:00Z")
        } else {
            time
        };
        Ok(SpotPrice {
            timestamp,
            zec_usd,
            source: PriceSourceKind::CoinMetrics.as_str().to_string(),
        })
    }

    // -- Kraken -------------------------------------------------------------

    fn check_kraken_error(body: &Value) -> Result<()> {
        if let Some(errs) = body.get("error").and_then(Value::as_array)
            && !errs.is_empty()
        {
            let joined: Vec<String> = errs
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| v.to_string())
                })
                .collect();
            bail!("Kraken API error: {}", joined.join("; "));
        }
        Ok(())
    }

    async fn fetch_kraken_spot(&self) -> Result<SpotPrice> {
        let base = self.endpoints.kraken_base.trim_end_matches('/');
        let url = format!("{base}/0/public/Ticker?pair=ZECUSD");
        let body = self.get_json(&url, &[]).await?;
        Self::check_kraken_error(&body)?;

        let result = body
            .get("result")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("Kraken Ticker response missing 'result' object"))?;
        let (_, pair_val) = result
            .iter()
            .next()
            .ok_or_else(|| anyhow!("Kraken Ticker 'result' object is empty"))?;
        let close_val = pair_val
            .pointer("/c/0")
            .ok_or_else(|| anyhow!("Kraken Ticker missing last trade closed price at /c/0"))?;
        let zec_usd = parse_positive_f64(close_val, "Kraken Ticker /c/0")?;

        Ok(SpotPrice {
            timestamp: Utc::now().to_rfc3339(),
            zec_usd,
            source: PriceSourceKind::Kraken.as_str().to_string(),
        })
    }

    async fn fetch_kraken_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        if let Some(to) = to_date {
            validate_date_str(to)?;
        }
        let base = self.endpoints.kraken_base.trim_end_matches('/');
        let mut url = format!("{base}/0/public/OHLC?pair=ZECUSD&interval=1440");
        if let Some(from) = from_date {
            let dt = validate_date_str(from)?;
            let since = dt
                .and_hms_opt(0, 0, 0)
                .ok_or_else(|| anyhow!("invalid midnight timestamp for {from}"))?
                .and_utc()
                .timestamp();
            url.push_str(&format!("&since={since}"));
        }

        let body = self.get_json(&url, &[]).await?;
        Self::check_kraken_error(&body)?;

        let result = body
            .get("result")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("Kraken OHLC response missing 'result' object"))?;
        let candles = result
            .iter()
            .find(|(k, v)| k.as_str() != "last" && v.is_array())
            .and_then(|(_, v)| v.as_array())
            .ok_or_else(|| anyhow!("Kraken OHLC response missing candle array"))?;

        let mut stamped = Vec::with_capacity(candles.len());
        for row in candles {
            let arr = row
                .as_array()
                .ok_or_else(|| anyhow!("Kraken OHLC candle entry is not an array"))?;
            if arr.len() < 5 {
                bail!(
                    "Kraken OHLC candle entry has {} fields (expected at least 5)",
                    arr.len()
                );
            }
            let ts = parse_unix_secs(&arr[0], "Kraken OHLC timestamp")?;
            let date = unix_secs_to_utc_date(ts)?;
            let close = parse_positive_f64(&arr[4], "Kraken OHLC close")?;
            stamped.push((date, ts, close));
        }
        stamped.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let daily: Vec<DailyPrice> = stamped
            .into_iter()
            .map(|(date, _ts, zec_usd)| DailyPrice {
                date,
                zec_usd,
                source: PriceSourceKind::Kraken.as_str().to_string(),
            })
            .collect();
        finalize_daily_prices(daily, from_date, to_date)
    }

    // -- Coinbase -----------------------------------------------------------

    async fn fetch_coinbase_spot(&self) -> Result<SpotPrice> {
        let base = self.endpoints.coinbase_spot_base.trim_end_matches('/');
        let url = format!("{base}/v2/prices/ZEC-USD/spot");
        let body = self.get_json(&url, &[]).await?;
        let amount = body
            .pointer("/data/amount")
            .ok_or_else(|| anyhow!("Coinbase spot response missing /data/amount"))?;
        let zec_usd = parse_positive_f64(amount, "Coinbase /data/amount")?;
        Ok(SpotPrice {
            timestamp: Utc::now().to_rfc3339(),
            zec_usd,
            source: PriceSourceKind::Coinbase.as_str().to_string(),
        })
    }

    async fn fetch_coinbase_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let from_naive = from_date.map(validate_date_str).transpose()?;
        let to_naive = to_date.map(validate_date_str).transpose()?;

        let base = self.endpoints.coinbase_exchange_base.trim_end_matches('/');
        let start = from_naive
            .unwrap_or_else(|| NaiveDate::from_ymd_opt(2016, 10, 28).expect("valid genesis date"));
        let end = to_naive.unwrap_or_else(|| Utc::now().date_naive());
        if start > end {
            return Ok(Vec::new());
        }

        let mut urls = Vec::new();
        let mut cursor = start;
        for _ in 0..MAX_COINBASE_WINDOWS {
            if cursor > end {
                break;
            }
            let win_end = (cursor + ChronoDuration::days(COINBASE_WINDOW_DAYS - 1)).min(end);
            urls.push(format!(
                "{base}/products/ZEC-USD/candles?granularity=86400&start={}T00:00:00Z&end={}T23:59:59Z",
                cursor.format("%Y-%m-%d"),
                win_end.format("%Y-%m-%d")
            ));
            cursor = win_end + ChronoDuration::days(1);
        }

        let mut stamped = Vec::new();
        for url in urls {
            let body = self.get_json(&url, &[]).await?;
            let candles = body
                .as_array()
                .ok_or_else(|| anyhow!("Coinbase candles response is not an array"))?;
            for row in candles {
                let arr = row
                    .as_array()
                    .ok_or_else(|| anyhow!("Coinbase candle entry is not an array"))?;
                if arr.len() < 5 {
                    bail!(
                        "Coinbase candle entry has {} fields (expected at least 5)",
                        arr.len()
                    );
                }
                let ts = parse_unix_secs(&arr[0], "Coinbase candle timestamp")?;
                let date = unix_secs_to_utc_date(ts)?;
                let close = parse_positive_f64(&arr[4], "Coinbase candle close")?;
                stamped.push((date, ts, close));
            }
        }

        // Coinbase returns newest-first within each window; sort chronologically
        // so latest timestamp per UTC date wins during deduplication.
        stamped.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let daily: Vec<DailyPrice> = stamped
            .into_iter()
            .map(|(date, _ts, zec_usd)| DailyPrice {
                date,
                zec_usd,
                source: PriceSourceKind::Coinbase.as_str().to_string(),
            })
            .collect();
        finalize_daily_prices(daily, from_date, to_date)
    }

    // -- CoinGecko ----------------------------------------------------------

    fn coingecko_headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>> {
        let mut headers = Vec::new();
        if let Some(key) = self
            .config
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut val = HeaderValue::from_str(key)
                .context("invalid characters in CoinGecko API key header")?;
            val.set_sensitive(true);
            headers.push((HeaderName::from_static("x-cg-demo-api-key"), val));
        }
        Ok(headers)
    }

    async fn fetch_coingecko_spot(&self) -> Result<SpotPrice> {
        let base = self.endpoints.coingecko_base.trim_end_matches('/');
        let url = format!("{base}/api/v3/simple/price?ids=zcash&vs_currencies=usd");
        let headers = self.coingecko_headers()?;
        let body = self.get_json(&url, &headers).await?;
        let usd = body
            .pointer("/zcash/usd")
            .ok_or_else(|| anyhow!("CoinGecko simple/price response missing /zcash/usd"))?;
        let zec_usd = parse_positive_f64(usd, "CoinGecko /zcash/usd")?;
        Ok(SpotPrice {
            timestamp: Utc::now().to_rfc3339(),
            zec_usd,
            source: PriceSourceKind::CoinGecko.as_str().to_string(),
        })
    }

    async fn fetch_coingecko_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let base = self.endpoints.coingecko_base.trim_end_matches('/');
        let url = format!(
            "{base}/api/v3/coins/zcash/market_chart?vs_currency=usd&days=365&interval=daily"
        );
        let headers = self.coingecko_headers()?;
        let body = self.get_json(&url, &headers).await?;
        let prices = body
            .get("prices")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("CoinGecko market_chart response missing 'prices' array"))?;

        let mut daily = Vec::with_capacity(prices.len());
        for entry in prices {
            let arr = entry
                .as_array()
                .ok_or_else(|| anyhow!("CoinGecko prices entry is not an array"))?;
            if arr.len() < 2 {
                bail!("CoinGecko prices entry must have [timestamp_ms, price]");
            }
            let ms = parse_unix_millis(&arr[0], "CoinGecko timestamp_ms")?;
            let date = unix_secs_to_utc_date(ms.div_euclid(1_000))?;
            let zec_usd = parse_positive_f64(&arr[1], "CoinGecko market_chart price")?;
            daily.push(DailyPrice {
                date,
                zec_usd,
                source: PriceSourceKind::CoinGecko.as_str().to_string(),
            });
        }

        finalize_daily_prices(daily, from_date, to_date)
    }

    // -- Zecstats -----------------------------------------------------------

    fn zecstats_base_url(&self) -> Result<&str> {
        let base = self
            .config
            .custom_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_ZECSTATS_BASE_URL)
            .trim_end_matches('/');
        let parsed = validate_http_url(base, "zecstats base URL")?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!(
                "zecstats base URL must not contain embedded credentials (got '{}')",
                redact_url(base)
            );
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            bail!(
                "zecstats base URL must not contain a query string or fragment (got '{}')",
                redact_url(base)
            );
        }
        Ok(base)
    }

    async fn fetch_zecstats_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let base = self.zecstats_base_url()?;
        let url = format!("{base}/api/daily-prices");
        let body = self.get_json(&url, &[]).await?;
        let arr = body
            .as_array()
            .ok_or_else(|| anyhow!("zecstats /api/daily-prices response is not an array"))?;

        let mut daily = Vec::with_capacity(arr.len());
        for item in arr {
            let date = item
                .get("date")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("zecstats daily price row missing 'date'"))?;
            validate_date_str(date)?;
            let price_val = item
                .get("zec_usd")
                .ok_or_else(|| anyhow!("zecstats daily price row missing 'zec_usd'"))?;
            let zec_usd = parse_positive_f64(price_val, "zecstats zec_usd")?;
            daily.push(DailyPrice {
                date: date.to_string(),
                zec_usd,
                source: PriceSourceKind::Zecstats.as_str().to_string(),
            });
        }

        finalize_daily_prices(daily, from_date, to_date)
    }

    async fn fetch_zecstats_spot(&self) -> Result<SpotPrice> {
        let base = self.zecstats_base_url()?;
        let url = format!("{base}/api/prices");
        let body = self.get_json(&url, &[]).await?;
        let arr = body
            .as_array()
            .ok_or_else(|| anyhow!("zecstats /api/prices response is not an array"))?;

        if let Some(last) = arr.last() {
            let timestamp = last
                .get("timestamp")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| Utc::now().to_rfc3339());
            let price_val = last
                .get("price_usd")
                .or_else(|| last.get("zec_usd"))
                .ok_or_else(|| anyhow!("zecstats /api/prices row missing 'price_usd'"))?;
            let zec_usd = parse_positive_f64(price_val, "zecstats /api/prices price_usd")?;
            return Ok(SpotPrice {
                timestamp,
                zec_usd,
                source: PriceSourceKind::Zecstats.as_str().to_string(),
            });
        }

        // Fall back to the newest /api/daily-prices row when /api/prices is empty.
        let history = self.fetch_zecstats_history(None, None).await?;
        let newest = history.last().ok_or_else(|| {
            anyhow!("zecstats /api/prices and /api/daily-prices both returned empty data")
        })?;
        Ok(SpotPrice {
            timestamp: format!("{}T00:00:00Z", newest.date),
            zec_usd: newest.zec_usd,
            source: PriceSourceKind::Zecstats.as_str().to_string(),
        })
    }

    // -- Custom -------------------------------------------------------------

    async fn fetch_custom_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let url = self
            .config
            .custom_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("custom price source requires custom_url to be set"))?;
        validate_http_url(url, "custom_url")?;
        let body = self.get_json(url, &[]).await?;
        let rows = parse_custom_history_json(&body, PriceSourceKind::Custom.as_str())?;
        finalize_daily_prices(rows, from_date, to_date)
    }

    async fn fetch_custom_spot_url(&self, url: &str, source: &str) -> Result<SpotPrice> {
        validate_http_url(url, "spot_url")?;
        let body = self.get_json(url, &[]).await?;
        parse_custom_spot_json(&body, source)
    }

    async fn fetch_custom_spot(&self) -> Result<SpotPrice> {
        if let Some(url) = self
            .config
            .spot_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self
                .fetch_custom_spot_url(url, PriceSourceKind::Custom.as_str())
                .await;
        }

        let history = self.fetch_custom_history(None, None).await?;
        let newest = history
            .last()
            .ok_or_else(|| anyhow!("custom price endpoint returned no daily price rows"))?;
        Ok(SpotPrice {
            timestamp: format!("{}T00:00:00Z", newest.date),
            zec_usd: newest.zec_usd,
            source: PriceSourceKind::Custom.as_str().to_string(),
        })
    }

    // -- CSV ----------------------------------------------------------------

    async fn read_csv_daily(&self) -> Result<Vec<DailyPrice>> {
        let path = self
            .config
            .csv_path
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow!("csv price source requires csv_path to be set"))?;
        let meta = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("failed to stat CSV price file {}", path.display()))?;
        if meta.len() > self.max_response_bytes as u64 {
            bail!(
                "CSV price file {} exceeds maximum size ({} > {} bytes)",
                path.display(),
                meta.len(),
                self.max_response_bytes
            );
        }
        let text = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read CSV price file {}", path.display()))?;
        parse_price_csv(&text, PriceSourceKind::Csv.as_str())
    }

    async fn fetch_csv_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        let rows = self.read_csv_daily().await?;
        finalize_daily_prices(rows, from_date, to_date)
    }

    async fn fetch_csv_spot(&self) -> Result<SpotPrice> {
        let rows = self.read_csv_daily().await?;
        let newest = rows
            .last()
            .ok_or_else(|| anyhow!("CSV price file contains no valid price rows"))?;
        Ok(SpotPrice {
            timestamp: format!("{}T00:00:00Z", newest.date),
            zec_usd: newest.zec_usd,
            source: PriceSourceKind::Csv.as_str().to_string(),
        })
    }
}

#[async_trait]
impl PriceProvider for ConfigurablePriceClient {
    fn source_name(&self) -> &str {
        self.config.source.as_str()
    }

    async fn fetch_spot_usd(&self) -> Result<SpotPrice> {
        match self.config.source {
            PriceSourceKind::None => bail!("{NO_SOURCE_ERROR}"),
            PriceSourceKind::CoinMetrics => self.fetch_coinmetrics_spot().await,
            PriceSourceKind::Kraken => self.fetch_kraken_spot().await,
            PriceSourceKind::Coinbase => self.fetch_coinbase_spot().await,
            PriceSourceKind::CoinGecko => self.fetch_coingecko_spot().await,
            PriceSourceKind::Zecstats => self.fetch_zecstats_spot().await,
            PriceSourceKind::Custom => self.fetch_custom_spot().await,
            PriceSourceKind::Csv => self.fetch_csv_spot().await,
        }
    }

    async fn fetch_daily_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        match self.config.source {
            PriceSourceKind::None => bail!("{NO_SOURCE_ERROR}"),
            PriceSourceKind::CoinMetrics => self.fetch_coinmetrics_history(from_date, to_date).await,
            PriceSourceKind::Kraken => self.fetch_kraken_history(from_date, to_date).await,
            PriceSourceKind::Coinbase => self.fetch_coinbase_history(from_date, to_date).await,
            PriceSourceKind::CoinGecko => self.fetch_coingecko_history(from_date, to_date).await,
            PriceSourceKind::Zecstats => self.fetch_zecstats_history(from_date, to_date).await,
            PriceSourceKind::Custom => self.fetch_custom_history(from_date, to_date).await,
            PriceSourceKind::Csv => self.fetch_csv_history(from_date, to_date).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Pure Price Parsing & Lookup Helpers
// ---------------------------------------------------------------------------

/// Parse a `date,zec_usd` CSV string into ascending, deduplicated
/// [`DailyPrice`] rows.
///
/// Rules:
/// - Ignores blank lines and `#` comment lines.
/// - Skips an optional header row whose first column is `"date"` (case-insensitive).
/// - Validates strict `YYYY-MM-DD` calendar dates and finite `> 0.0` prices.
/// - Deduplicates duplicate dates keeping the latest row in the file.
pub fn parse_price_csv(csv_text: &str, source: &str) -> Result<Vec<DailyPrice>> {
    let text = csv_text.strip_prefix('\u{feff}').unwrap_or(csv_text);
    let mut rows = Vec::new();
    let mut seen_non_empty = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line
            .split(',')
            .map(|p| p.trim().trim_matches('"').trim())
            .collect();

        if !seen_non_empty {
            seen_non_empty = true;
            if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("date") {
                continue;
            }
        }

        if parts.len() != 2 {
            bail!(
                "CSV line {line_no}: expected 2 columns (date,zec_usd), found {}",
                parts.len()
            );
        }

        let date = parts[0];
        validate_date_str(date).with_context(|| format!("CSV line {line_no}: invalid date"))?;
        let zec_usd: f64 = parts[1].parse().with_context(|| {
            format!(
                "CSV line {line_no}: invalid ZEC/USD price '{}'",
                parts[1]
            )
        })?;
        validate_positive_f64(zec_usd, &format!("CSV line {line_no} price"))?;

        rows.push(DailyPrice {
            date: date.to_string(),
            zec_usd,
            source: source.to_string(),
        });
    }

    finalize_daily_prices(rows, None, None)
}

/// Convert a slice of [`DailyPrice`] rows into a sorted `date -> zec_usd` map,
/// retaining only finite positive prices (latest entry wins on duplicate dates).
pub fn prices_to_map(rows: &[DailyPrice]) -> BTreeMap<String, f64> {
    let mut map = BTreeMap::new();
    for row in rows {
        if row.zec_usd.is_finite() && row.zec_usd > 0.0 {
            map.insert(row.date.clone(), row.zec_usd);
        }
    }
    map
}

/// Return the nearest positive ZEC/USD price with key `<= date` (matching
/// `SELECT zec_usd FROM daily_prices WHERE date <= ?1 AND zec_usd > 0 ORDER BY date DESC LIMIT 1`).
pub fn price_at_or_before(prices: &BTreeMap<String, f64>, date: &str) -> Option<f64> {
    prices
        .range::<str, _>((Bound::Unbounded, Bound::Included(date)))
        .rev()
        .find_map(|(_, &p)| (p.is_finite() && p > 0.0).then_some(p))
}

// ---------------------------------------------------------------------------
// Internal Validation, Parsing & HTTP Helpers
// ---------------------------------------------------------------------------

/// Strip embedded credentials (`user:pass@`), `?query` parameters, and
/// `#fragment` from `raw`, returning `scheme://host[:port]/path` so API keys
/// or secrets embedded in URLs are never leaked in debug output or error logs.
pub fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = reqwest::Url::parse(trimmed) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    let before_qf = trimmed.split(&['?', '#'][..]).next().unwrap_or(trimmed);
    if let Some(scheme_pos) = before_qf.find("://") {
        let after_scheme = &before_qf[scheme_pos + 3..];
        let path_start = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..path_start];
        if let Some(at_pos) = authority.rfind('@') {
            return format!(
                "{}{}{}",
                &before_qf[..scheme_pos + 3],
                &authority[at_pos + 1..],
                &after_scheme[path_start..]
            );
        }
    }
    before_qf.to_string()
}

fn validate_http_url(url: &str, label: &str) -> Result<reqwest::Url> {
    let trimmed = url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| anyhow!("{label} is not a valid URL ('{}'): {err}", redact_url(trimmed)))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!(
            "{label} must use http:// or https:// scheme (got '{}')",
            redact_url(trimmed)
        );
    }
    if !parsed.has_host() || parsed.host_str().is_none_or(str::is_empty) {
        bail!("{label} is missing a host (got '{}')", redact_url(trimmed));
    }
    Ok(parsed)
}

fn validate_date_str(date: &str) -> Result<NaiveDate> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' || !date.is_ascii() {
        bail!("invalid UTC date '{date}' (expected YYYY-MM-DD)");
    }
    NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .with_context(|| format!("invalid UTC calendar date '{date}'"))
}

fn validate_positive_f64(value: f64, label: &str) -> Result<f64> {
    if !value.is_finite() || value <= 0.0 {
        bail!("{label} must be finite and > 0.0 (got {value})");
    }
    Ok(value)
}

fn parse_positive_f64(val: &Value, label: &str) -> Result<f64> {
    let num = if let Some(n) = val.as_f64() {
        n
    } else if let Some(s) = val.as_str() {
        s.trim()
            .parse::<f64>()
            .with_context(|| format!("{label}: failed to parse '{s}' as f64"))?
    } else {
        bail!("{label}: expected number or numeric string, got {val}");
    };
    validate_positive_f64(num, label)
}

fn parse_unix_secs(val: &Value, label: &str) -> Result<i64> {
    if let Some(i) = val.as_i64() {
        Ok(i)
    } else if let Some(u) = val.as_u64() {
        i64::try_from(u).with_context(|| format!("{label}: unix timestamp overflow ({u})"))
    } else if let Some(f) = val.as_f64() {
        if !f.is_finite() {
            bail!("{label}: non-finite timestamp {f}");
        }
        Ok(f.floor() as i64)
    } else if let Some(s) = val.as_str() {
        s.trim()
            .parse::<i64>()
            .with_context(|| format!("{label}: invalid unix timestamp string '{s}'"))
    } else {
        bail!("{label}: expected unix timestamp, got {val}")
    }
}

fn parse_unix_millis(val: &Value, label: &str) -> Result<i64> {
    parse_unix_secs(val, label)
}

fn unix_secs_to_utc_date(secs: i64) -> Result<String> {
    let dt = DateTime::<Utc>::from_timestamp(secs, 0)
        .ok_or_else(|| anyhow!("unix timestamp {secs} is out of UTC datetime range"))?;
    Ok(dt.format("%Y-%m-%d").to_string())
}

fn finalize_daily_prices(
    rows: Vec<DailyPrice>,
    from_date: Option<&str>,
    to_date: Option<&str>,
) -> Result<Vec<DailyPrice>> {
    if let Some(from) = from_date {
        validate_date_str(from)?;
    }
    if let Some(to) = to_date {
        validate_date_str(to)?;
    }

    let mut deduped: BTreeMap<String, DailyPrice> = BTreeMap::new();
    for row in rows {
        validate_date_str(&row.date)?;
        validate_positive_f64(row.zec_usd, &format!("price on {}", row.date))?;

        if let Some(from) = from_date
            && row.date.as_str() < from
        {
            continue;
        }
        if let Some(to) = to_date
            && row.date.as_str() > to
        {
            continue;
        }
        // Later entries overwrite earlier ones for the same UTC date.
        deduped.insert(row.date.clone(), row);
    }

    Ok(deduped.into_values().collect())
}

fn parse_custom_history_array(arr: &[Value], source: &str) -> Result<Vec<DailyPrice>> {
    let mut rows = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(obj) = item.as_object() {
            let date = obj
                .get("date")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("custom history item missing 'date' string"))?;
            validate_date_str(date)?;
            let price_val = obj
                .get("zec_usd")
                .or_else(|| obj.get("price_usd"))
                .or_else(|| obj.get("usd"))
                .or_else(|| obj.get("price"))
                .ok_or_else(|| {
                    anyhow!(
                        "custom history item on {date} missing 'zec_usd' or 'price_usd' field"
                    )
                })?;
            let zec_usd = parse_positive_f64(price_val, "custom history price")?;
            rows.push(DailyPrice {
                date: date.to_string(),
                zec_usd,
                source: source.to_string(),
            });
        } else if let Some(pair) = item.as_array() {
            if pair.len() < 2 {
                bail!("custom history array entry must have at least 2 elements");
            }
            let date = if let Some(s) = pair[0].as_str() {
                validate_date_str(s)?;
                s.to_string()
            } else {
                let raw = parse_unix_millis(&pair[0], "custom history timestamp")?;
                // Heuristic: values >= 10^11 are milliseconds, smaller are seconds.
                let secs = if raw.abs() >= 100_000_000_000 {
                    raw.div_euclid(1_000)
                } else {
                    raw
                };
                unix_secs_to_utc_date(secs)?
            };
            let zec_usd = parse_positive_f64(&pair[1], "custom history pair price")?;
            rows.push(DailyPrice {
                date,
                zec_usd,
                source: source.to_string(),
            });
        } else {
            bail!("custom history array item must be an object or [date_or_ts, price] pair");
        }
    }
    Ok(rows)
}

fn parse_custom_history_json(body: &Value, source: &str) -> Result<Vec<DailyPrice>> {
    match body {
        Value::Array(arr) => parse_custom_history_array(arr, source),
        Value::Object(map) => {
            if let Some(Value::Array(arr)) = map.get("prices") {
                return parse_custom_history_array(arr, source);
            }
            let mut rows = Vec::with_capacity(map.len());
            for (date, val) in map {
                validate_date_str(date)?;
                let zec_usd = parse_positive_f64(val, &format!("custom map price for {date}"))?;
                rows.push(DailyPrice {
                    date: date.clone(),
                    zec_usd,
                    source: source.to_string(),
                });
            }
            Ok(rows)
        }
        _ => bail!(
            "custom history response must be a JSON array, {{\"prices\":[...]}}, or {{\"YYYY-MM-DD\": price}} object"
        ),
    }
}

fn parse_custom_spot_json(body: &Value, source: &str) -> Result<SpotPrice> {
    let obj = body
        .as_object()
        .ok_or_else(|| anyhow!("custom spot response must be a JSON object"))?;
    let price_val = obj
        .get("zec_usd")
        .or_else(|| obj.get("price_usd"))
        .or_else(|| obj.get("usd"))
        .or_else(|| obj.get("price"))
        .ok_or_else(|| {
            anyhow!("custom spot response missing 'zec_usd', 'price_usd', 'usd', or 'price' field")
        })?;
    let zec_usd = parse_positive_f64(price_val, "custom spot price")?;
    let timestamp = obj
        .get("timestamp")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    Ok(SpotPrice {
        timestamp,
        zec_usd,
        source: source.to_string(),
    })
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("price response from {url} exceeds maximum size ({len} > {max_bytes} bytes)");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("price request to {url} failed reading response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("price response from {url} exceeded maximum size limit ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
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

// ---------------------------------------------------------------------------
// In-memory MockPriceProvider (public for unit and integration tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockPriceState {
    spot: Option<SpotPrice>,
    history: Vec<DailyPrice>,
}

/// In-memory [`PriceProvider`] for unit and integration tests.
///
/// Automatically derives [`PriceProvider::fetch_spot_usd`] from the newest
/// daily history entry unless explicitly overridden via
/// [`MockPriceProvider::set_spot`].
#[derive(Clone)]
pub struct MockPriceProvider {
    source: String,
    state: Arc<RwLock<MockPriceState>>,
}

impl Default for MockPriceProvider {
    fn default() -> Self {
        Self::new("mock")
    }
}

impl fmt::Debug for MockPriceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read().expect("MockPriceProvider lock poisoned");
        f.debug_struct("MockPriceProvider")
            .field("source", &self.source)
            .field("has_spot", &st.spot.is_some())
            .field("history_len", &st.history.len())
            .finish()
    }
}

impl MockPriceProvider {
    /// Create an empty [`MockPriceProvider`] reporting `source` as its
    /// [`PriceProvider::source_name`].
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            state: Arc::new(RwLock::new(MockPriceState::default())),
        }
    }

    /// Construct a [`MockPriceProvider`] pre-populated with daily history rows.
    pub fn from_daily(source: impl Into<String>, rows: Vec<DailyPrice>) -> Self {
        let provider = Self::new(source);
        provider.set_history(rows);
        provider
    }

    /// Override the spot quote returned by [`PriceProvider::fetch_spot_usd`].
    pub fn set_spot(&self, spot: SpotPrice) -> &Self {
        self.state
            .write()
            .expect("MockPriceProvider lock poisoned")
            .spot = Some(spot);
        self
    }

    /// Replace the daily history rows returned by
    /// [`PriceProvider::fetch_daily_history`].
    pub fn set_history(&self, rows: Vec<DailyPrice>) -> &Self {
        self.state
            .write()
            .expect("MockPriceProvider lock poisoned")
            .history = rows;
        self
    }
}

#[async_trait]
impl PriceProvider for MockPriceProvider {
    fn source_name(&self) -> &str {
        &self.source
    }

    async fn fetch_spot_usd(&self) -> Result<SpotPrice> {
        if !self.is_enabled() {
            bail!("{NO_SOURCE_ERROR}");
        }
        let st = self.state.read().expect("MockPriceProvider lock poisoned");
        if let Some(spot) = &st.spot {
            validate_positive_f64(spot.zec_usd, "mock spot price")?;
            return Ok(spot.clone());
        }
        let history = finalize_daily_prices(st.history.clone(), None, None)?;
        let newest = history
            .last()
            .ok_or_else(|| anyhow!("mock spot price not configured and history is empty"))?;
        Ok(SpotPrice {
            timestamp: format!("{}T00:00:00Z", newest.date),
            zec_usd: newest.zec_usd,
            source: self.source.clone(),
        })
    }

    async fn fetch_daily_history(
        &self,
        from_date: Option<&str>,
        to_date: Option<&str>,
    ) -> Result<Vec<DailyPrice>> {
        if !self.is_enabled() {
            bail!("{NO_SOURCE_ERROR}");
        }
        let rows = self
            .state
            .read()
            .expect("MockPriceProvider lock poisoned")
            .history
            .clone();
        finalize_daily_prices(rows, from_date, to_date)
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::{OriginalUri, State};
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;

    use super::*;

    type GetHandler = dyn Fn(&str, &HeaderMap) -> (StatusCode, HeaderMap, String) + Send + Sync;

    struct MockHttpState {
        hits: AtomicUsize,
        handler: Box<GetHandler>,
    }

    async fn axum_get_handler(
        State(st): State<Arc<MockHttpState>>,
        OriginalUri(uri): OriginalUri,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        st.hits.fetch_add(1, Ordering::SeqCst);
        let pq = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or(uri.path());
        let (status, resp_headers, body) = (st.handler)(pq, &headers);
        (status, resp_headers, body)
    }

    async fn spawn_http_mock(
        handler: impl Fn(&str, &HeaderMap) -> (StatusCode, HeaderMap, String) + Send + Sync + 'static,
    ) -> (String, Arc<MockHttpState>) {
        let state = Arc::new(MockHttpState {
            hits: AtomicUsize::new(0),
            handler: Box::new(handler),
        });
        let app = Router::new()
            .fallback(get(axum_get_handler))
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

    fn json_resp(body: Value) -> (StatusCode, HeaderMap, String) {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        (StatusCode::OK, h, body.to_string())
    }

    fn client_with_base(config: PriceConfig, base: &str) -> ConfigurablePriceClient {
        let base_trimmed = base.trim_end_matches('/').to_string();
        let endpoints = ProviderEndpoints {
            coinmetrics_base: base_trimmed.clone(),
            coinmetrics_allowed_prefix: format!("{base_trimmed}/"),
            kraken_base: base_trimmed.clone(),
            coinbase_spot_base: base_trimmed.clone(),
            coinbase_exchange_base: base_trimmed.clone(),
            coingecko_base: base_trimmed,
        };
        ConfigurablePriceClient::build(config, endpoints, MAX_PRICE_RESPONSE_BYTES).unwrap()
    }

    #[test]
    fn disclosure_source_kind_and_config_debug_redaction() {
        let disc = PriceDisclosure::new("coinmetrics");
        assert!(disc.requires_external_price);
        assert_eq!(disc.price_source, "coinmetrics");
        assert!(disc.note.contains("coinmetrics"));
        assert!(disc.note.to_ascii_lowercase().contains("external"));

        let kinds = [
            ("none", PriceSourceKind::None),
            ("coinmetrics", PriceSourceKind::CoinMetrics),
            ("kraken", PriceSourceKind::Kraken),
            ("coinbase", PriceSourceKind::Coinbase),
            ("coingecko", PriceSourceKind::CoinGecko),
            ("zecstats", PriceSourceKind::Zecstats),
            ("custom", PriceSourceKind::Custom),
            ("csv", PriceSourceKind::Csv),
        ];
        for (s, expected) in kinds {
            assert_eq!(PriceSourceKind::from_str(s).unwrap(), expected);
            assert_eq!(
                PriceSourceKind::from_str(&s.to_ascii_uppercase()).unwrap(),
                expected
            );
            assert_eq!(expected.to_string(), s);
            let serialized = serde_json::to_string(&expected).unwrap();
            assert_eq!(serialized, format!("\"{s}\""));
            let roundtrip: PriceSourceKind = serde_json::from_str(&serialized).unwrap();
            assert_eq!(roundtrip, expected);
        }
        assert!(PriceSourceKind::from_str("unknown").is_err());

        let def = PriceConfig::default();
        assert_eq!(def.source, PriceSourceKind::None);
        assert_eq!(def.timeout_secs, 30);
        assert!(def.api_key.is_none());

        let with_secret = PriceConfig {
            source: PriceSourceKind::CoinGecko,
            api_key: Some("CG-super-secret-demo-key".to_string()),
            ..def
        };
        let dbg = format!("{with_secret:?}");
        assert!(!dbg.contains("CG-super-secret-demo-key"));
        assert!(dbg.contains("<redacted>"));
    }

    #[tokio::test]
    async fn none_source_is_disabled_and_errors_clearly() {
        let client = ConfigurablePriceClient::new(PriceConfig::default()).unwrap();
        assert_eq!(client.source_name(), "none");
        assert!(!client.is_enabled());

        let spot_err = client.fetch_spot_usd().await.unwrap_err().to_string();
        assert!(spot_err.contains("--price-source"));
        let hist_err = client
            .fetch_daily_history(None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(hist_err.contains("--price-source"));
    }

    #[tokio::test]
    async fn coinmetrics_pagination_and_spot_and_origin_guard() {
        let (base, state) = spawn_http_mock({
            move |pq, headers| {
                assert_eq!(
                    headers
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok()),
                    Some(USER_AGENT)
                );
                let host = headers
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap();
                if pq.contains("page=3") {
                    json_resp(json!({
                        "data": [
                            {"time": "2025-01-03T00:00:00.000000000Z", "PriceUSD": "55.25"}
                        ]
                    }))
                } else if pq.contains("page=2") {
                    json_resp(json!({
                        "data": [
                            {"time": "2025-01-02T00:00:00.000000000Z", "PriceUSD": "52.00"},
                            {"time": "2025-01-02T12:00:00.000000000Z", "PriceUSD": "52.50"}
                        ],
                        "next_page_url": format!("http://{host}/v4/timeseries/asset-metrics?page=3")
                    }))
                } else if pq.contains("start_time=") && !pq.contains("2025-01-01") {
                    // Spot fetch (last 7 days)
                    let today = Utc::now().date_naive().format("%Y-%m-%d").to_string();
                    json_resp(json!({
                        "data": [
                            {"time": format!("{today}T00:00:00.000000000Z"), "PriceUSD": "61.75"}
                        ]
                    }))
                } else {
                    json_resp(json!({
                        "data": [
                            {"time": "2025-01-01T00:00:00.000000000Z", "PriceUSD": null},
                            {"time": "2025-01-01T00:00:00.000000000Z", "PriceUSD": "50.00"}
                        ],
                        "next_page_url": format!("http://{host}/v4/timeseries/asset-metrics?page=2")
                    }))
                }
            }
        })
        .await;

        let cfg = PriceConfig {
            source: PriceSourceKind::CoinMetrics,
            ..PriceConfig::default()
        };
        let client = client_with_base(cfg, &base);
        assert!(client.is_enabled());
        assert_eq!(client.source_name(), "coinmetrics");

        let rows = client
            .fetch_daily_history(Some("2025-01-01"), Some("2025-01-03"))
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].date, "2025-01-01");
        assert_eq!(rows[0].zec_usd, 50.0);
        // Latest entry for 2025-01-02 wins
        assert_eq!(rows[1].date, "2025-01-02");
        assert_eq!(rows[1].zec_usd, 52.5);
        assert_eq!(rows[2].date, "2025-01-03");
        assert_eq!(rows[2].zec_usd, 55.25);
        assert_eq!(state.hits.load(Ordering::SeqCst), 3);

        let spot = client.fetch_spot_usd().await.unwrap();
        assert_eq!(spot.zec_usd, 61.75);
        assert_eq!(spot.source, "coinmetrics");

        // Verify CoinMetrics rejects cross-origin next_page_url
        let (evil_base, _) = spawn_http_mock(|_pq, _h| {
            json_resp(json!({
                "data": [{"time": "2025-01-01T00:00:00Z", "PriceUSD": "50.0"}],
                "next_page_url": "https://evil.example.com/v4/steal"
            }))
        })
        .await;
        let evil_client = client_with_base(
            PriceConfig {
                source: PriceSourceKind::CoinMetrics,
                ..PriceConfig::default()
            },
            &evil_base,
        );
        let err = evil_client
            .fetch_daily_history(None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("outside allowed origin"));

        // Verify CoinMetrics pagination caps at 20 pages
        let (loop_base, loop_state) = spawn_http_mock(|_pq, headers| {
            let host = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap();
            json_resp(json!({
                "data": [{"time": "2025-01-01T00:00:00Z", "PriceUSD": "50.0"}],
                "next_page_url": format!("http://{host}/v4/timeseries/asset-metrics?next=loop")
            }))
        })
        .await;
        let loop_client = client_with_base(
            PriceConfig {
                source: PriceSourceKind::CoinMetrics,
                ..PriceConfig::default()
            },
            &loop_base,
        );
        let capped = loop_client.fetch_daily_history(None, None).await.unwrap();
        assert_eq!(capped.len(), 1);
        assert_eq!(loop_state.hits.load(Ordering::SeqCst), MAX_COINMETRICS_PAGES);
    }

    #[tokio::test]
    async fn kraken_ticker_and_ohlc() {
        let (base, _) = spawn_http_mock(|pq, _headers| {
            if pq.starts_with("/0/public/Ticker?pair=ZECUSD") {
                json_resp(json!({
                    "error": [],
                    "result": {
                        "XZECZUSD": {
                            "c": ["48.95000", "1.25000000"]
                        }
                    }
                }))
            } else if pq.starts_with("/0/public/OHLC?pair=ZECUSD&interval=1440") {
                assert!(pq.contains("&since=1735689600"));
                json_resp(json!({
                    "error": [],
                    "result": {
                        "last": 1735862400,
                        "XZECZUSD": [
                            [1735689600, "45.0", "47.0", "44.5", "46.25", "46.0", "100.0", 50],
                            [1735776000, "46.25", "49.0", "46.0", "48.10", "47.5", "200.0", 80],
                            [1735862400, "48.10", "50.0", "47.5", "49.90", "48.8", "150.0", 60]
                        ]
                    }
                }))
            } else {
                (StatusCode::NOT_FOUND, HeaderMap::new(), "not found".into())
            }
        })
        .await;

        let client = client_with_base(
            PriceConfig {
                source: PriceSourceKind::Kraken,
                ..PriceConfig::default()
            },
            &base,
        );

        let spot = client.fetch_spot_usd().await.unwrap();
        assert_eq!(spot.zec_usd, 48.95);
        assert_eq!(spot.source, "kraken");

        let hist = client
            .fetch_daily_history(Some("2025-01-01"), Some("2025-01-02"))
            .await
            .unwrap();
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].date, "2025-01-01");
        assert_eq!(hist[0].zec_usd, 46.25);
        assert_eq!(hist[1].date, "2025-01-02");
        assert_eq!(hist[1].zec_usd, 48.10);
    }

    #[tokio::test]
    async fn coinbase_spot_and_windowed_candles() {
        let (base, state) = spawn_http_mock(|pq, _headers| {
            if pq == "/v2/prices/ZEC-USD/spot" {
                json_resp(json!({
                    "data": { "base": "ZEC", "currency": "USD", "amount": "53.42" }
                }))
            } else if pq.starts_with("/products/ZEC-USD/candles?granularity=86400") {
                if pq.contains("start=2024-01-01") {
                    // Coinbase returns newest first: [time, low, high, open, close, volume]
                    json_resp(json!([
                        [1704153600, 29.0, 31.0, 30.0, 30.5, 1000.0],
                        [1704067200, 28.0, 30.5, 28.5, 29.75, 900.0]
                    ]))
                } else {
                    // Second 300-day window starting 2024-10-27
                    json_resp(json!([
                        [1730419200, 39.0, 42.0, 40.0, 41.25, 1200.0]
                    ]))
                }
            } else {
                (StatusCode::NOT_FOUND, HeaderMap::new(), "not found".into())
            }
        })
        .await;

        let client = client_with_base(
            PriceConfig {
                source: PriceSourceKind::Coinbase,
                ..PriceConfig::default()
            },
            &base,
        );

        let spot = client.fetch_spot_usd().await.unwrap();
        assert_eq!(spot.zec_usd, 53.42);
        assert_eq!(spot.source, "coinbase");

        // Span > 300 days -> should issue 2 chunked candle windows
        let hist = client
            .fetch_daily_history(Some("2024-01-01"), Some("2024-11-10"))
            .await
            .unwrap();
        assert_eq!(hist.len(), 3);
        assert_eq!(hist[0].date, "2024-01-01");
        assert_eq!(hist[0].zec_usd, 29.75);
        assert_eq!(hist[1].date, "2024-01-02");
        assert_eq!(hist[1].zec_usd, 30.5);
        assert_eq!(hist[2].date, "2024-11-01");
        assert_eq!(hist[2].zec_usd, 41.25);
        // 1 spot + 2 candle windows = 3 total hits
        assert_eq!(state.hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn coingecko_spot_history_and_api_key_header() {
        let (base, _) = spawn_http_mock(|pq, headers| {
            assert_eq!(
                headers
                    .get("x-cg-demo-api-key")
                    .and_then(|v| v.to_str().ok()),
                Some("demo-key-123")
            );
            if pq == "/api/v3/simple/price?ids=zcash&vs_currencies=usd" {
                json_resp(json!({ "zcash": { "usd": 44.8 } }))
            } else if pq.starts_with("/api/v3/coins/zcash/market_chart?") {
                // Two entries on 2025-01-02 -> last value wins
                json_resp(json!({
                    "prices": [
                        [1735689600000_i64, 42.0],
                        [1735776000000_i64, 43.0],
                        [1735819200000_i64, 44.5]
                    ]
                }))
            } else {
                (StatusCode::NOT_FOUND, HeaderMap::new(), "not found".into())
            }
        })
        .await;

        let client = client_with_base(
            PriceConfig {
                source: PriceSourceKind::CoinGecko,
                api_key: Some("demo-key-123".to_string()),
                ..PriceConfig::default()
            },
            &base,
        );

        let spot = client.fetch_spot_usd().await.unwrap();
        assert_eq!(spot.zec_usd, 44.8);
        assert_eq!(spot.source, "coingecko");

        let hist = client.fetch_daily_history(None, None).await.unwrap();
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].date, "2025-01-01");
        assert_eq!(hist[0].zec_usd, 42.0);
        assert_eq!(hist[1].date, "2025-01-02");
        assert_eq!(hist[1].zec_usd, 44.5);
    }

    #[tokio::test]
    async fn zecstats_daily_prices_ignores_btc_and_spot_falls_back() {
        let (base, _) = spawn_http_mock(|pq, _headers| {
            if pq == "/api/daily-prices" {
                json_resp(json!([
                    {"date": "2025-01-01", "zec_usd": 51.0, "btc_usd": 95000.0},
                    {"date": "2025-01-02", "zec_usd": 52.5, "btc_usd": 96000.0}
                ]))
            } else if pq == "/api/prices" {
                json_resp(json!([
                    {"timestamp": "2025-01-02T10:00:00Z", "price_usd": 52.1},
                    {"timestamp": "2025-01-02T11:00:00Z", "price_usd": 53.3}
                ]))
            } else {
                (StatusCode::NOT_FOUND, HeaderMap::new(), "not found".into())
            }
        })
        .await;

        let client = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Zecstats,
            custom_url: Some(base),
            ..PriceConfig::default()
        })
        .unwrap();

        let hist = client.fetch_daily_history(None, None).await.unwrap();
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].zec_usd, 51.0);
        assert_eq!(hist[1].zec_usd, 52.5);

        let spot = client.fetch_spot_usd().await.unwrap();
        assert_eq!(spot.timestamp, "2025-01-02T11:00:00Z");
        assert_eq!(spot.zec_usd, 53.3);
        assert_eq!(spot.source, "zecstats");

        // Empty /api/prices falls back to newest /api/daily-prices
        let (fb_base, _) = spawn_http_mock(|pq, _headers| {
            if pq == "/api/prices" {
                json_resp(json!([]))
            } else {
                json_resp(json!([
                    {"date": "2025-01-05", "zec_usd": 59.0, "btc_usd": 100000.0}
                ]))
            }
        })
        .await;
        let fb_client = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Zecstats,
            custom_url: Some(fb_base),
            ..PriceConfig::default()
        })
        .unwrap();
        let fb_spot = fb_client.fetch_spot_usd().await.unwrap();
        assert_eq!(fb_spot.timestamp, "2025-01-05T00:00:00Z");
        assert_eq!(fb_spot.zec_usd, 59.0);
    }

    #[tokio::test]
    async fn custom_json_variants_and_scheme_validation() {
        let (base, _) = spawn_http_mock(|pq, _headers| match pq {
            "/hist-zec" => json_resp(json!([
                {"date": "2025-02-02", "zec_usd": 62.0},
                {"date": "2025-02-01", "zec_usd": 60.0}
            ])),
            "/hist-price" => json_resp(json!([
                {"date": "2025-02-01", "price_usd": 61.5}
            ])),
            "/hist-wrapped" => json_resp(json!({
                "prices": [
                    {"date": "2025-02-01", "zec_usd": 63.0},
                    {"date": "2025-02-02", "price_usd": 64.0}
                ]
            })),
            "/hist-map" => json_resp(json!({
                "2025-02-01": 65.0,
                "2025-02-02": 66.5
            })),
            "/spot-zec" => json_resp(json!({"zec_usd": 70.1, "timestamp": "2025-02-03T01:02:03Z"})),
            "/spot-price-usd" => json_resp(json!({"price_usd": 71.2})),
            "/spot-usd" => json_resp(json!({"usd": 72.3})),
            "/spot-price" => json_resp(json!({"price": 73.4})),
            "/redirect" => {
                let mut h = HeaderMap::new();
                h.insert(
                    header::LOCATION,
                    HeaderValue::from_static("http://127.0.0.1/spot-usd"),
                );
                (StatusCode::FOUND, h, String::new())
            }
            _ => (StatusCode::NOT_FOUND, HeaderMap::new(), "not found".into()),
        })
        .await;

        // Invalid URL scheme rejected
        assert!(
            ConfigurablePriceClient::new(PriceConfig {
                source: PriceSourceKind::Custom,
                custom_url: Some("file:///etc/passwd".to_string()),
                ..PriceConfig::default()
            })
            .is_err()
        );

        // 1. Array with zec_usd + fallback spot when spot_url is None
        let c1 = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            custom_url: Some(format!("{base}/hist-zec")),
            ..PriceConfig::default()
        })
        .unwrap();
        let h1 = c1.fetch_daily_history(None, None).await.unwrap();
        assert_eq!(h1.len(), 2);
        assert_eq!(h1[0].date, "2025-02-01");
        assert_eq!(h1[1].zec_usd, 62.0);
        let s1 = c1.fetch_spot_usd().await.unwrap();
        assert_eq!(s1.zec_usd, 62.0);
        assert_eq!(s1.timestamp, "2025-02-02T00:00:00Z");

        // 2. Array with price_usd + spot-zec
        let c2 = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            custom_url: Some(format!("{base}/hist-price")),
            spot_url: Some(format!("{base}/spot-zec")),
            ..PriceConfig::default()
        })
        .unwrap();
        assert_eq!(c2.fetch_daily_history(None, None).await.unwrap()[0].zec_usd, 61.5);
        let s2 = c2.fetch_spot_usd().await.unwrap();
        assert_eq!(s2.zec_usd, 70.1);
        assert_eq!(s2.timestamp, "2025-02-03T01:02:03Z");

        // 3. {"prices": [...]} + spot-price-usd
        let c3 = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            custom_url: Some(format!("{base}/hist-wrapped")),
            spot_url: Some(format!("{base}/spot-price-usd")),
            ..PriceConfig::default()
        })
        .unwrap();
        let h3 = c3.fetch_daily_history(None, None).await.unwrap();
        assert_eq!(h3.len(), 2);
        assert_eq!(h3[1].zec_usd, 64.0);
        assert_eq!(c3.fetch_spot_usd().await.unwrap().zec_usd, 71.2);

        // 4. {"YYYY-MM-DD": N} + spot-usd + spot-price
        let c4 = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            custom_url: Some(format!("{base}/hist-map")),
            spot_url: Some(format!("{base}/spot-usd")),
            ..PriceConfig::default()
        })
        .unwrap();
        let h4 = c4.fetch_daily_history(None, None).await.unwrap();
        assert_eq!(h4.len(), 2);
        assert_eq!(h4[0].zec_usd, 65.0);
        assert_eq!(h4[1].zec_usd, 66.5);
        assert_eq!(c4.fetch_spot_usd().await.unwrap().zec_usd, 72.3);

        let c5 = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            spot_url: Some(format!("{base}/spot-price")),
            ..PriceConfig::default()
        })
        .unwrap();
        assert_eq!(c5.fetch_spot_usd().await.unwrap().zec_usd, 73.4);

        // Redirects must NOT be followed
        let c_redir = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            spot_url: Some(format!("{base}/redirect")),
            ..PriceConfig::default()
        })
        .unwrap();
        assert!(c_redir.fetch_spot_usd().await.is_err());
    }

    #[tokio::test]
    async fn csv_parsing_file_loading_and_malformed_rejection() {
        let csv_content = "\
# ZEC/USD daily close CSV
date,zec_usd

2025-01-03,55.0
2025-01-01,50.0
2025-01-02,51.0
# duplicate date: latest value wins
2025-01-02,52.25
";
        let parsed = parse_price_csv(csv_content, "csv").unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].date, "2025-01-01");
        assert_eq!(parsed[0].zec_usd, 50.0);
        assert_eq!(parsed[1].date, "2025-01-02");
        assert_eq!(parsed[1].zec_usd, 52.25);
        assert_eq!(parsed[2].date, "2025-01-03");
        assert_eq!(parsed[2].zec_usd, 55.0);

        // Without header
        let no_hdr = parse_price_csv("2025-01-01,42.5\n", "csv").unwrap();
        assert_eq!(no_hdr.len(), 1);
        assert_eq!(no_hdr[0].zec_usd, 42.5);

        // Malformed inputs rejected
        assert!(parse_price_csv("2025-13-01,50.0", "csv").is_err());
        assert!(parse_price_csv("2025-1-1,50.0", "csv").is_err());
        assert!(parse_price_csv("2025-01-01,0.0", "csv").is_err());
        assert!(parse_price_csv("2025-01-01,-12.5", "csv").is_err());
        assert!(parse_price_csv("2025-01-01,NaN", "csv").is_err());
        assert!(parse_price_csv("2025-01-01,inf", "csv").is_err());
        assert!(parse_price_csv("2025-01-01", "csv").is_err());
        assert!(parse_price_csv("2025-01-01,1,200.0", "csv").is_err());

        // End-to-end temp file test via ConfigurablePriceClient
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, "{csv_content}").unwrap();
        let client = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Csv,
            csv_path: Some(tmp.path().to_path_buf()),
            ..PriceConfig::default()
        })
        .unwrap();
        assert_eq!(client.source_name(), "csv");
        assert!(client.is_enabled());

        let filtered = client
            .fetch_daily_history(Some("2025-01-02"), Some("2025-01-03"))
            .await
            .unwrap();
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].zec_usd, 52.25);

        let spot = client.fetch_spot_usd().await.unwrap();
        assert_eq!(spot.timestamp, "2025-01-03T00:00:00Z");
        assert_eq!(spot.zec_usd, 55.0);
        assert_eq!(spot.source, "csv");
    }

    #[test]
    fn price_at_or_before_and_prices_to_map() {
        let rows = vec![
            DailyPrice {
                date: "2025-01-01".into(),
                zec_usd: 40.0,
                source: "csv".into(),
            },
            DailyPrice {
                date: "2025-01-03".into(),
                zec_usd: 45.0,
                source: "csv".into(),
            },
            DailyPrice {
                date: "2025-01-03".into(),
                zec_usd: 46.5,
                source: "csv".into(),
            },
            DailyPrice {
                date: "2025-01-05".into(),
                zec_usd: 0.0,
                source: "csv".into(),
            },
        ];
        let mut map = prices_to_map(&rows);
        assert_eq!(map.len(), 2);
        assert_eq!(map.get("2025-01-03"), Some(&46.5));

        // Manually inject a non-positive entry to ensure price_at_or_before skips it
        map.insert("2025-01-04".into(), 0.0);
        map.insert("2025-01-05".into(), -1.0);
        map.insert("2025-01-06".into(), f64::NAN);

        assert_eq!(price_at_or_before(&map, "2024-12-31"), None);
        assert_eq!(price_at_or_before(&map, "2025-01-01"), Some(40.0));
        assert_eq!(price_at_or_before(&map, "2025-01-02"), Some(40.0));
        assert_eq!(price_at_or_before(&map, "2025-01-03"), Some(46.5));
        assert_eq!(price_at_or_before(&map, "2025-01-06"), Some(46.5));
    }

    #[tokio::test]
    async fn mock_price_provider_and_arc_blanket_impl() {
        let mock = Arc::new(MockPriceProvider::from_daily(
            "mock-feed",
            vec![
                DailyPrice {
                    date: "2025-03-02".into(),
                    zec_usd: 35.0,
                    source: "mock-feed".into(),
                },
                DailyPrice {
                    date: "2025-03-01".into(),
                    zec_usd: 30.0,
                    source: "mock-feed".into(),
                },
            ],
        ));

        let dyn_provider: Arc<dyn PriceProvider> = mock.clone();
        assert_eq!(dyn_provider.source_name(), "mock-feed");
        assert!(dyn_provider.is_enabled());

        // Auto-derived spot from newest daily row
        let auto_spot = dyn_provider.fetch_spot_usd().await.unwrap();
        assert_eq!(auto_spot.zec_usd, 35.0);
        assert_eq!(auto_spot.timestamp, "2025-03-02T00:00:00Z");

        // Explicit spot override
        mock.set_spot(SpotPrice {
            timestamp: "2025-03-02T15:00:00Z".into(),
            zec_usd: 37.25,
            source: "mock-feed".into(),
        });
        let explicit_spot = dyn_provider.fetch_spot_usd().await.unwrap();
        assert_eq!(explicit_spot.zec_usd, 37.25);

        // Filtered history
        let hist = dyn_provider
            .fetch_daily_history(Some("2025-03-02"), Some("2025-03-02"))
            .await
            .unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].zec_usd, 35.0);

        // Disabled mock ("none")
        let disabled = MockPriceProvider::new("none");
        assert!(!disabled.is_enabled());
        assert!(disabled.fetch_spot_usd().await.is_err());
        assert!(disabled.fetch_daily_history(None, None).await.is_err());
    }

    #[tokio::test]
    async fn bounded_response_body_enforced() {
        let (base, _) = spawn_http_mock(|_pq, _h| {
            let huge = format!("{{\"zec_usd\": 50.0, \"pad\": \"{}\"}}", "x".repeat(4096));
            (StatusCode::OK, HeaderMap::new(), huge)
        })
        .await;

        let client = ConfigurablePriceClient::build(
            PriceConfig {
                source: PriceSourceKind::Custom,
                spot_url: Some(format!("{base}/spot")),
                ..PriceConfig::default()
            },
            ProviderEndpoints::default(),
            256,
        )
        .unwrap();

        let err = client.fetch_spot_usd().await.unwrap_err().to_string();
        assert!(err.contains("exceeds maximum size") || err.contains("exceeded maximum size"));
    }

    #[tokio::test]
    async fn coinbase_unbounded_history_paginates_from_genesis_in_300d_chunks() {
        let seen_starts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_starts);
        let (base, state) = spawn_http_mock(move |pq, _headers| {
            assert!(
                pq.contains("start=") && pq.contains("end="),
                "expected explicit paginated start/end chunk query, got {pq}"
            );
            seen_clone.lock().unwrap().push(pq.to_string());
            if pq.contains("start=2016-10-28") {
                json_resp(json!([[1477699200, 300.0, 400.0, 350.0, 380.0, 100.0]]))
            } else if pq.contains("start=2025-") || pq.contains("start=2026-") {
                json_resp(json!([[1735689600, 45.0, 55.0, 50.0, 52.0, 500.0]]))
            } else {
                json_resp(json!([]))
            }
        })
        .await;

        let client = client_with_base(
            PriceConfig {
                source: PriceSourceKind::Coinbase,
                ..PriceConfig::default()
            },
            &base,
        );

        let rows = client.fetch_daily_history(None, None).await.unwrap();
        let hits = state.hits.load(Ordering::SeqCst);
        // 2016-10-28 to >= 2026 is > 3,300 days -> at least 12 chunks, well under MAX_COINBASE_WINDOWS (25).
        assert!(
            (12..=MAX_COINBASE_WINDOWS).contains(&hits),
            "unexpected chunk count: {hits}"
        );
        let queries = seen_starts.lock().unwrap();
        assert!(queries[0].contains("start=2016-10-28T00:00:00Z"));
        assert_eq!(rows[0].date, "2016-10-29");
        assert_eq!(rows[0].zec_usd, 380.0);
    }

    #[tokio::test]
    async fn redact_url_strips_secrets_and_zecstats_base_url_rejects_query_fragment_and_userinfo() {
        assert_eq!(
            redact_url("https://alice:topsecret@prices.example.com:8443/v1/zec?api_key=my_secret_key#section"),
            "https://prices.example.com:8443/v1/zec"
        );
        assert_eq!(
            redact_url("http://127.0.0.1:9000/feed?token=abc123"),
            "http://127.0.0.1:9000/feed"
        );
        assert_eq!(
            redact_url("not-a-valid-url?api_key=secret#frag"),
            "not-a-valid-url"
        );

        // PriceConfig::Debug must redact query-embedded keys and credentials in custom_url & spot_url.
        let cfg = PriceConfig {
            source: PriceSourceKind::Custom,
            api_key: Some("header-secret".into()),
            custom_url: Some("https://u:pw@example.com/hist?api_key=hist_secret#h".into()),
            spot_url: Some("https://example.com/spot?api_key=spot_secret".into()),
            ..PriceConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("header-secret"));
        assert!(!dbg.contains("hist_secret"));
        assert!(!dbg.contains("spot_secret"));
        assert!(!dbg.contains("u:pw"));
        assert!(dbg.contains("https://example.com/hist"));
        assert!(dbg.contains("https://example.com/spot"));

        // get_json error messages must redact query-embedded API keys.
        let (err_base, _) = spawn_http_mock(|_pq, _h| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                "boom".to_string(),
            )
        })
        .await;
        let err_client = ConfigurablePriceClient::new(PriceConfig {
            source: PriceSourceKind::Custom,
            spot_url: Some(format!("{err_base}/spot?api_key=super_secret_token")),
            ..PriceConfig::default()
        })
        .unwrap();
        let err_msg = err_client.fetch_spot_usd().await.unwrap_err().to_string();
        assert!(
            !err_msg.contains("super_secret_token"),
            "error message leaked secret query param: {err_msg}"
        );

        // zecstats_base_url rejects query, fragment, and embedded userinfo.
        for bad_base in [
            "https://zecstats.com?api_key=123",
            "https://zecstats.com#frag",
            "https://user:pass@zecstats.com",
            "https://user@zecstats.com",
        ] {
            let client = ConfigurablePriceClient::new(PriceConfig {
                source: PriceSourceKind::Zecstats,
                custom_url: Some(bad_base.to_string()),
                ..PriceConfig::default()
            })
            .unwrap();
            assert!(
                client.fetch_daily_history(None, None).await.is_err(),
                "expected zecstats_base_url to reject '{bad_base}'"
            );
        }
    }
}
