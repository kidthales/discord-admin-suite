//! Discord REST API v10 rate-limit governor, invalid-request circuit breaker, and
//! lease-bound request builder.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - Every outbound request via `execute_authorized` is bound to an active `&ContextLease`
//!   and enforces `lease_epoch` and `guild_id` firewall checks (including `MajorParam::Guild`)
//!   before dispatching to the transport layer.
//! - Per-`(bot_app_id, route, major_param)` rate-limit buckets are tracked independently,
//!   coalescing routes when Discord assigns a shared `X-RateLimit-Bucket` hash for the same
//!   `(bot_app_id, major_param)`.
//! - Per-`bot_app_id` global quotas enforce 50 req/s sliding windows without starving other bots.
//! - The invalid-request (`401`/`403`/`429`) circuit breaker is scoped per host IP across all
//!   `bot_app_id`s on the client instance and fails closed before dispatching once tripped.
//! - `retry-after` headers are matched case-insensitively as float seconds with backoff
//!   `ceil(secs * 1000) + 150ms`.
//! - `X-Audit-Log-Reason` values are truncated on a 512 Unicode character boundary and
//!   RFC 3986 percent-encoded to eliminate header injection and invalid UTF-8 byte splits.
//! - `HttpRequest`'s `Debug` implementation always redacts the `Authorization` header value.

use crate::discord_core::lease::{ContextLease, FirewallViolation};
use crate::discord_core::vault_registry::Snowflake;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

/// Base URL for Discord REST API v10.
pub const DISCORD_API_BASE_URL: &str = "https://discord.com/api/v10";

/// Default Discord REST global rate limit per bot application.
pub const GLOBAL_RATE_LIMIT_PER_SEC: u32 = 50;

/// Sliding window length for per-`bot_app_id` global quotas.
pub const GLOBAL_QUOTA_WINDOW: Duration = Duration::from_secs(1);

/// Safety jitter added to parsed float-second `retry-after` and `x-ratelimit-reset-after` delays.
pub const RETRY_AFTER_JITTER_MS: u64 = 150;

/// Maximum Unicode character length for decoded `X-Audit-Log-Reason` values.
pub const AUDIT_LOG_REASON_MAX_CHARS: usize = 512;

/// Rolling window tracked for Discord's host-IP invalid-request limit (10 minutes).
pub const INVALID_REQUEST_WINDOW: Duration = Duration::from_secs(600);

/// Conservative default threshold below Discord's 10,000 invalid requests / 10 min IP ban limit.
pub const INVALID_REQUEST_TRIP_THRESHOLD: usize = 8_000;

/// Default circuit breaker cooldown once the invalid-request threshold is reached.
pub const INVALID_REQUEST_COOLDOWN: Duration = Duration::from_secs(600);

/// Default maximum retry attempts for HTTP `429` responses on a single request.
pub const DEFAULT_MAX_RETRIES: usize = 5;

/// User-Agent sent on Discord API v10 requests.
pub const DISCORD_USER_AGENT: &str = concat!(
    "DiscordBot (https://github.com/kidthales/discord-admin-suite, ",
    env!("CARGO_PKG_VERSION"),
    ")"
);

/// Monotonic clock and sleep abstraction for deterministic rate-limit testing.
pub trait Clock {
    /// Returns the current monotonic timestamp.
    fn now(&self) -> Instant;

    /// Suspends execution for `duration`.
    fn sleep(&self, duration: Duration);
}

/// Default production clock backed by `std::time::Instant` and `std::thread::sleep`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            std::thread::sleep(duration);
        }
    }
}

/// HTTP verbs used by Discord REST API v10 endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    /// Returns the uppercase HTTP method string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outbound HTTP request passed to `HttpTransport`.
///
/// `Debug` redacts the `Authorization` header value (case-insensitive) to `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl HttpRequest {
    /// Looks up the first header matching `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("authorization") {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &redacted_headers)
            .field("body", &self.body)
            .finish()
    }
}

/// Raw HTTP response returned by `HttpTransport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    /// Looks up the first response header matching `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Low-level transport failure before receiving an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("network connection error: {0}")]
    Connection(String),

    #[error("request timed out: {0}")]
    Timeout(String),

    #[error("invalid request URL: {0}")]
    InvalidUrl(String),
}

/// Transport adapter interface keeping `discord_core::client` decoupled from HTTP crates.
pub trait HttpTransport {
    /// Executes a single HTTP request and returns the raw response.
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// Default connect timeout for the production `reqwest` transport.
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default total request timeout for the production `reqwest` transport.
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Production blocking HTTP transport backed by `reqwest` with redirects disabled so
/// `Authorization` headers are never forwarded to third-party origins.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestTransport {
    /// Constructs a production HTTP transport with strict timeouts and zero redirects.
    pub fn new() -> Result<Self, TransportError> {
        let client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| TransportError::Connection(err.to_string()))?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = match request.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Patch => reqwest::Method::PATCH,
            HttpMethod::Delete => reqwest::Method::DELETE,
        };

        let mut builder = self.client.request(method, &request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }

        let response = builder.send().map_err(|err| {
            if err.is_timeout() {
                TransportError::Timeout(err.to_string())
            } else if err.is_builder() {
                TransportError::InvalidUrl(err.to_string())
            } else {
                TransportError::Connection(err.to_string())
            }
        })?;

        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_string(), val.to_string()))
            })
            .collect();
        let body = response.text().map_err(|err| {
            if err.is_timeout() {
                TransportError::Timeout(err.to_string())
            } else {
                TransportError::Connection(err.to_string())
            }
        })?;

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Discord REST major parameter distinguishing rate-limit buckets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum MajorParam {
    None,
    Channel(Snowflake),
    Guild(Snowflake),
    Webhook(Snowflake),
}

impl MajorParam {
    fn as_key(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::Channel(id) => format!("channel:{id}"),
            Self::Guild(id) => format!("guild:{id}"),
            Self::Webhook(id) => format!("webhook:{id}"),
        }
    }
}

/// Canonical per-`(bot_app_id, route, major_param)` bucket identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BucketKey {
    pub bot_app_id: Snowflake,
    pub route: String,
    pub major_param: String,
}

impl BucketKey {
    /// Constructs a normalized bucket key for a bot application, route template, and major param.
    pub fn new(bot_app_id: Snowflake, route: impl Into<String>, major_param: &MajorParam) -> Self {
        Self {
            bot_app_id,
            route: route.into(),
            major_param: major_param.as_key(),
        }
    }
}

/// Descriptor for a lease-authorized Discord REST API v10 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedRequest {
    pub method: HttpMethod,
    /// Canonical route template (for example `"GET /channels/{channel_id}/messages"`).
    pub route: String,
    /// Concrete path relative to `DISCORD_API_BASE_URL` (must begin with `'/'`).
    pub path: String,
    pub major_param: MajorParam,
    /// Optional guild scope enforced against the active `ContextLease`.
    pub target_guild_id: Option<Snowflake>,
    /// Caller's claimed `lease_epoch`; stale epochs fail closed before dispatch.
    pub expected_epoch: u64,
    pub body: Option<String>,
    pub audit_log_reason: Option<String>,
}

/// Tunable parameters for `DiscordRestClient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernorConfig {
    pub base_url: String,
    pub global_limit_per_sec: u32,
    pub global_window: Duration,
    pub invalid_request_window: Duration,
    pub invalid_request_trip_threshold: usize,
    pub invalid_request_cooldown: Duration,
    pub max_retries: usize,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            base_url: DISCORD_API_BASE_URL.to_string(),
            global_limit_per_sec: GLOBAL_RATE_LIMIT_PER_SEC,
            global_window: GLOBAL_QUOTA_WINDOW,
            invalid_request_window: INVALID_REQUEST_WINDOW,
            invalid_request_trip_threshold: INVALID_REQUEST_TRIP_THRESHOLD,
            invalid_request_cooldown: INVALID_REQUEST_COOLDOWN,
            max_retries: DEFAULT_MAX_RETRIES,
        }
    }
}

/// Non-secret diagnostic snapshot of the governor state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GovernorSnapshot {
    pub tracked_buckets: usize,
    pub global_windows: usize,
    pub invalid_requests_in_window: usize,
    pub circuit_breaker_open: bool,
    pub circuit_breaker_retry_after_ms: Option<u64>,
}

/// Errors produced by `DiscordRestClient` (never contains bot tokens or `Authorization` headers).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClientError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error("invalid Discord API path '{path}': {reason}")]
    InvalidPath { path: String, reason: &'static str },

    #[error("invalid retry-after value '{raw}'")]
    InvalidRetryAfter { raw: String },

    #[error("missing retry-after value on HTTP 429 response for route '{route}'")]
    MissingRetryAfter { route: String },

    #[error("host-IP invalid-request circuit breaker is open ({invalid_count}/{threshold} invalid requests); retry after {retry_after_ms}ms")]
    CircuitBreakerOpen {
        retry_after_ms: u64,
        invalid_count: usize,
        threshold: usize,
    },

    #[error("rate limit retries exhausted after {attempts} attempt(s) for route '{route}'")]
    RateLimitExhausted { route: String, attempts: usize },

    #[error("governor configuration invalid: {0}")]
    InvalidConfig(&'static str),

    #[error("governor internal state lock poisoned")]
    StateLockPoisoned,

    #[error(transparent)]
    Transport(#[from] TransportError),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BucketOwner {
    BotApp(Snowflake),
    EnrollmentProbe,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GovernedKey {
    owner: BucketOwner,
    route: String,
    major_param: String,
}

impl From<BucketKey> for GovernedKey {
    fn from(value: BucketKey) -> Self {
        Self {
            owner: BucketOwner::BotApp(value.bot_app_id),
            route: value.route,
            major_param: value.major_param,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BucketId {
    Route(GovernedKey),
    Hash {
        owner: BucketOwner,
        bucket_hash: String,
        major_param: String,
    },
}

impl BucketId {
    fn major_param(&self) -> &str {
        match self {
            Self::Route(key) => &key.major_param,
            Self::Hash { major_param, .. } => major_param,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct BucketState {
    limit: Option<u32>,
    remaining: Option<u32>,
    reset_at: Option<Instant>,
    in_flight: usize,
}

#[derive(Debug, Clone)]
struct SlotReservation {
    reserved_bucket: bool,
    reserved_bucket_id: Option<BucketId>,
}

/// Bounded fallback cooldown used when Discord returns `x-ratelimit-remaining: 0`
/// without a valid `x-ratelimit-reset-after` header.
const FALLBACK_RESET_AFTER_MS: u64 = 1_000 + RETRY_AFTER_JITTER_MS;

#[derive(Debug, Default)]
struct GlobalQuotaState {
    recent_requests: VecDeque<Instant>,
    blocked_until: Option<Instant>,
}

#[derive(Debug, Default)]
struct InvalidRequestBreaker {
    timestamps: VecDeque<Instant>,
    tripped_until: Option<Instant>,
}

#[derive(Debug, Default)]
struct GovernorState {
    route_hashes: HashMap<GovernedKey, String>,
    buckets: HashMap<BucketId, BucketState>,
    global_quotas: HashMap<BucketOwner, GlobalQuotaState>,
    invalid_breaker: InvalidRequestBreaker,
}

#[derive(Debug, Deserialize)]
struct RateLimitBody {
    retry_after: Option<f64>,
    global: Option<bool>,
}

impl InvalidRequestBreaker {
    fn prune(&mut self, now: Instant, window: Duration) {
        while let Some(&oldest) = self.timestamps.front() {
            if now.saturating_duration_since(oldest) >= window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if let Some(until) = self.tripped_until {
            if now >= until {
                self.tripped_until = None;
            }
        }
    }

    fn check_open(&mut self, now: Instant, config: &GovernorConfig) -> Result<(), ClientError> {
        self.prune(now, config.invalid_request_window);
        if let Some(until) = self.tripped_until {
            let remaining = until.saturating_duration_since(now);
            return Err(ClientError::CircuitBreakerOpen {
                retry_after_ms: duration_to_u64_ms_ceil(remaining),
                invalid_count: self.timestamps.len(),
                threshold: config.invalid_request_trip_threshold,
            });
        }
        Ok(())
    }

    fn record_invalid(&mut self, now: Instant, config: &GovernorConfig) -> Result<(), ClientError> {
        self.prune(now, config.invalid_request_window);
        self.timestamps.push_back(now);
        if self.timestamps.len() >= config.invalid_request_trip_threshold {
            let until = now
                .checked_add(config.invalid_request_cooldown)
                .unwrap_or(now);
            self.tripped_until = Some(until);
            return Err(ClientError::CircuitBreakerOpen {
                retry_after_ms: duration_to_u64_ms_ceil(config.invalid_request_cooldown),
                invalid_count: self.timestamps.len(),
                threshold: config.invalid_request_trip_threshold,
            });
        }
        Ok(())
    }
}

/// Parses a float-second `retry-after` (or `x-ratelimit-reset-after`) header value into
/// milliseconds using `ceil(secs * 1000) + 150ms`.
pub fn parse_retry_after_ms(raw: &str) -> Result<u64, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidRetryAfter {
            raw: raw.to_string(),
        });
    }
    let secs = trimmed
        .parse::<f64>()
        .map_err(|_| ClientError::InvalidRetryAfter {
            raw: raw.to_string(),
        })?;
    retry_after_secs_to_ms(secs, raw)
}

fn retry_after_secs_to_ms(secs: f64, raw: &str) -> Result<u64, ClientError> {
    if !secs.is_finite() || secs < 0.0 {
        return Err(ClientError::InvalidRetryAfter {
            raw: raw.to_string(),
        });
    }
    let scaled = secs * 1000.0;
    if !scaled.is_finite() || scaled > u64::MAX as f64 {
        return Err(ClientError::InvalidRetryAfter {
            raw: raw.to_string(),
        });
    }
    let base_ms = scaled.ceil() as u64;
    base_ms
        .checked_add(RETRY_AFTER_JITTER_MS)
        .ok_or_else(|| ClientError::InvalidRetryAfter {
            raw: raw.to_string(),
        })
}

fn duration_to_u64_ms_ceil(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    let extra = if !duration.subsec_nanos().is_multiple_of(1_000_000) {
        1u128
    } else {
        0u128
    };
    u64::try_from(millis.saturating_add(extra)).unwrap_or(u64::MAX)
}

/// Truncates `reason` to at most 512 Unicode scalar values and RFC 3986 percent-encodes the
/// resulting UTF-8 bytes using uppercase hex digits (`%XX`).
///
/// Only unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) pass through unencoded,
/// ensuring zero CR/LF header injection and safe UTF-8 transport across HTTP headers.
pub fn encode_audit_log_reason(reason: &str) -> String {
    let mut encoded = String::new();
    for ch in reason.chars().take(AUDIT_LOG_REASON_MAX_CHARS) {
        let mut buf = [0u8; 4];
        let bytes = ch.encode_utf8(&mut buf).as_bytes();
        for &byte in bytes {
            if is_rfc3986_unreserved(byte) {
                encoded.push(byte as char);
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                encoded.push('%');
                encoded.push(HEX[(byte >> 4) as usize] as char);
                encoded.push(HEX[(byte & 0x0F) as usize] as char);
            }
        }
    }
    encoded
}

fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

fn validate_base_url(base_url: &str) -> Result<(), ClientError> {
    let trimmed = base_url.trim();
    if trimmed.is_empty()
        || trimmed.len() != base_url.len()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(ClientError::InvalidConfig(
            "base_url must be non-empty and contain no whitespace or control characters",
        ));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or(ClientError::InvalidConfig(
            "base_url must begin with https:// or http://",
        ))?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        return Err(ClientError::InvalidConfig(
            "base_url must include a non-empty host",
        ));
    }
    Ok(())
}

fn validate_api_path(path: &str) -> Result<(), ClientError> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(ClientError::InvalidPath {
            path: path.to_string(),
            reason: "path must start with '/'",
        });
    }
    if path.starts_with("//") {
        return Err(ClientError::InvalidPath {
            path: path.to_string(),
            reason: "path must not be scheme-relative ('//')",
        });
    }
    if path.contains("://") {
        return Err(ClientError::InvalidPath {
            path: path.to_string(),
            reason: "path must not contain a URL scheme",
        });
    }
    if path.contains('\\') || path.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(ClientError::InvalidPath {
            path: path.to_string(),
            reason: "path must not contain backslashes, spaces, or control characters",
        });
    }
    let path_without_query = path.split(['?', '#']).next().unwrap_or(path);
    let lower = path_without_query.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(ClientError::InvalidPath {
            path: path.to_string(),
            reason: "path must not contain percent-encoded traversal sequences",
        });
    }
    if path_without_query.split('/').any(|seg| seg == "..") {
        return Err(ClientError::InvalidPath {
            path: path.to_string(),
            reason: "path must not contain '..' traversal segments",
        });
    }
    Ok(())
}

fn is_invalid_status(status: u16) -> bool {
    matches!(status, 401 | 403 | 429)
}

fn is_shared_rate_limit(response: &HttpResponse) -> bool {
    response.status == 429
        && response
            .header("x-ratelimit-scope")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("shared"))
}

fn parse_u32_header(response: &HttpResponse, name: &str) -> Option<u32> {
    response
        .header(name)
        .and_then(|v| v.trim().parse::<u32>().ok())
}

fn parse_rate_limit_body(body: &str) -> Option<RateLimitBody> {
    serde_json::from_str::<RateLimitBody>(body).ok()
}

fn resolve_bucket_id(route_hashes: &HashMap<GovernedKey, String>, key: &GovernedKey) -> BucketId {
    if let Some(hash) = route_hashes.get(key) {
        BucketId::Hash {
            owner: key.owner.clone(),
            bucket_hash: hash.clone(),
            major_param: key.major_param.clone(),
        }
    } else {
        BucketId::Route(key.clone())
    }
}

/// Thread-safe, zero-global-static Discord REST API v10 client and rate-limit governor.
pub struct DiscordRestClient<T: HttpTransport, C: Clock = SystemClock> {
    transport: T,
    clock: C,
    config: GovernorConfig,
    state: Mutex<GovernorState>,
}

/// Allowlisted pre-lease Discord API v10 endpoints permitted for ephemeral onboarding probes.
const ALLOWED_ENROLLMENT_PATHS: &[&str] = &["/users/@me", "/applications/@me", "/users/@me/guilds"];

impl<T: HttpTransport, C: Clock> DiscordRestClient<T, C> {
    /// Creates a new governed Discord REST client with custom transport, clock, and config.
    pub fn new(transport: T, clock: C, config: GovernorConfig) -> Result<Self, ClientError> {
        validate_base_url(&config.base_url)?;
        if config.global_limit_per_sec == 0 {
            return Err(ClientError::InvalidConfig(
                "global_limit_per_sec must be greater than 0",
            ));
        }
        if config.global_window.is_zero() {
            return Err(ClientError::InvalidConfig(
                "global_window must be greater than 0",
            ));
        }
        if config.invalid_request_window.is_zero() {
            return Err(ClientError::InvalidConfig(
                "invalid_request_window must be greater than 0",
            ));
        }
        if config.invalid_request_trip_threshold == 0 {
            return Err(ClientError::InvalidConfig(
                "invalid_request_trip_threshold must be greater than 0",
            ));
        }
        Ok(Self {
            transport,
            clock,
            config,
            state: Mutex::new(GovernorState::default()),
        })
    }

    /// Returns a reference to the client's monotonic clock and sleep implementation.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Returns a non-secret snapshot of bucket, global quota, and circuit-breaker state.
    pub fn snapshot(&self) -> Result<GovernorSnapshot, ClientError> {
        let now = self.clock.now();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClientError::StateLockPoisoned)?;
        guard
            .invalid_breaker
            .prune(now, self.config.invalid_request_window);
        let retry_after_ms = guard
            .invalid_breaker
            .tripped_until
            .map(|until| duration_to_u64_ms_ceil(until.saturating_duration_since(now)));
        Ok(GovernorSnapshot {
            tracked_buckets: guard.buckets.len(),
            global_windows: guard.global_quotas.len(),
            invalid_requests_in_window: guard.invalid_breaker.timestamps.len(),
            circuit_breaker_open: guard.invalid_breaker.tripped_until.is_some(),
            circuit_breaker_retry_after_ms: retry_after_ms,
        })
    }

    /// Executes a Discord REST API v10 request bound to an active `ContextLease`.
    ///
    /// Enforces `lease_epoch` and `guild_id` firewall checks (including `MajorParam::Guild`)
    /// before touching the governor or transport.
    pub fn execute_authorized(
        &self,
        lease: &ContextLease,
        req: &AuthorizedRequest,
    ) -> Result<HttpResponse, ClientError> {
        lease.verify_epoch(req.expected_epoch)?;
        if let Some(target_guild) = &req.target_guild_id {
            lease.verify_guild(target_guild)?;
        }
        if let MajorParam::Guild(major_guild) = &req.major_param {
            lease.verify_guild(major_guild)?;
        }
        validate_api_path(&req.path)?;

        let url = format!("{}{}", self.config.base_url.trim_end_matches('/'), req.path);
        let mut headers = vec![
            (
                "Authorization".to_string(),
                format!("Bot {}", lease.bot_token()),
            ),
            ("User-Agent".to_string(), DISCORD_USER_AGENT.to_string()),
        ];
        if req.body.is_some() {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        if let Some(reason) = &req.audit_log_reason {
            if !reason.trim().is_empty() {
                headers.push((
                    "X-Audit-Log-Reason".to_string(),
                    encode_audit_log_reason(reason),
                ));
            }
        }

        let http_request = HttpRequest {
            method: req.method,
            url,
            headers,
            body: req.body.clone(),
        };
        let bucket_key: GovernedKey =
            BucketKey::new(lease.bot_app_id().clone(), &req.route, &req.major_param).into();
        self.execute_governed(&bucket_key, &http_request)
    }

    /// Prunes expired channel/thread bucket entries from governor state (e.g. on lease close)
    /// so long-lived desktop sessions do not retain stale per-channel buckets indefinitely.
    pub fn prune_expired_buckets(&self) -> Result<usize, ClientError> {
        let now = self.clock.now();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClientError::StateLockPoisoned)?;
        let before = guard.buckets.len();
        guard.buckets.retain(|id, state| {
            let is_channel_bucket = id.major_param().starts_with("channel:");
            let expired =
                state.in_flight == 0 && state.reset_at.is_none_or(|reset_at| now >= reset_at);
            !(is_channel_bucket && expired)
        });
        let remaining_buckets = guard
            .buckets
            .keys()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        guard.route_hashes.retain(|key, hash| {
            if !key.major_param.starts_with("channel:") {
                return true;
            }
            let hash_id = BucketId::Hash {
                owner: key.owner.clone(),
                bucket_hash: hash.clone(),
                major_param: key.major_param.clone(),
            };
            remaining_buckets.contains(&hash_id)
        });
        Ok(before.saturating_sub(guard.buckets.len()))
    }

    /// Executes an allowlisted pre-lease onboarding probe (`GET /users/@me`,
    /// `GET /applications/@me`, or `GET /users/@me/guilds`).
    ///
    /// Routes through the unified governed pipeline so `x-ratelimit-*` headers, `429`
    /// float-second retry-after backoff, and the shared host-IP invalid-request circuit breaker
    /// apply identically to pre-lease probes.
    pub fn execute_enrollment_probe(
        &self,
        path: &str,
        bot_token: &Zeroizing<String>,
    ) -> Result<HttpResponse, ClientError> {
        validate_api_path(path)?;
        if !ALLOWED_ENROLLMENT_PATHS.contains(&path) {
            return Err(ClientError::InvalidPath {
                path: path.to_string(),
                reason: "endpoint is not allowlisted for pre-lease enrollment probes",
            });
        }

        let url = format!("{}{}", self.config.base_url.trim_end_matches('/'), path);
        let request = HttpRequest {
            method: HttpMethod::Get,
            url,
            headers: vec![
                (
                    "Authorization".to_string(),
                    format!("Bot {}", bot_token.as_str()),
                ),
                ("User-Agent".to_string(), DISCORD_USER_AGENT.to_string()),
            ],
            body: None,
        };

        let bucket_key = GovernedKey {
            owner: BucketOwner::EnrollmentProbe,
            route: format!("GET {path}"),
            major_param: String::new(),
        };
        self.execute_governed(&bucket_key, &request)
    }

    fn execute_governed(
        &self,
        bucket_key: &GovernedKey,
        request: &HttpRequest,
    ) -> Result<HttpResponse, ClientError> {
        let mut attempts = 0usize;
        loop {
            let reservation = self.acquire_slot(bucket_key)?;
            let response = match self.transport.execute(request) {
                Ok(resp) => resp,
                Err(err) => {
                    self.release_unused_bucket_slot(bucket_key, reservation);
                    return Err(ClientError::Transport(err));
                }
            };
            let now = self.clock.now();

            let (retry_delay, breaker_err) =
                self.record_response(bucket_key, reservation, &response, now)?;

            if let Some(err) = breaker_err {
                return Err(err);
            }

            if response.status != 429 {
                return Ok(response);
            }

            attempts += 1;
            if attempts > self.config.max_retries {
                return Err(ClientError::RateLimitExhausted {
                    route: bucket_key.route.clone(),
                    attempts,
                });
            }

            let delay = retry_delay.ok_or_else(|| ClientError::MissingRetryAfter {
                route: bucket_key.route.clone(),
            })?;
            self.clock.sleep(delay);
        }
    }

    fn release_unused_bucket_slot(&self, bucket_key: &GovernedKey, reservation: SlotReservation) {
        let Some(reserved_id) = reservation.reserved_bucket_id else {
            return;
        };
        if let Ok(mut guard) = self.state.lock() {
            let target_id = resolve_reserved_bucket_id(&guard, bucket_key, &reserved_id);
            if let Some(bucket) = guard.buckets.get_mut(&target_id) {
                bucket.in_flight = bucket.in_flight.saturating_sub(1);
                if reservation.reserved_bucket {
                    restore_unconfirmed_remaining(bucket);
                }
            }
        }
    }

    fn acquire_slot(&self, bucket_key: &GovernedKey) -> Result<SlotReservation, ClientError> {
        loop {
            let wait = {
                let now = self.clock.now();
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| ClientError::StateLockPoisoned)?;

                // Fail closed immediately if the shared host-IP circuit breaker is open.
                guard.invalid_breaker.check_open(now, &self.config)?;

                let mut wait_needed = Duration::ZERO;

                // Check per-bot global sliding window and any global 429 block.
                if let Some(global) = guard.global_quotas.get_mut(&bucket_key.owner) {
                    while let Some(&oldest) = global.recent_requests.front() {
                        if now.saturating_duration_since(oldest) >= self.config.global_window {
                            global.recent_requests.pop_front();
                        } else {
                            break;
                        }
                    }
                    if let Some(blocked_until) = global.blocked_until {
                        if now < blocked_until {
                            wait_needed =
                                wait_needed.max(blocked_until.saturating_duration_since(now));
                        } else {
                            global.blocked_until = None;
                        }
                    }
                    if global.recent_requests.len() >= self.config.global_limit_per_sec as usize {
                        if let Some(&oldest) = global.recent_requests.front() {
                            let release_at =
                                oldest.checked_add(self.config.global_window).unwrap_or(now);
                            wait_needed =
                                wait_needed.max(release_at.saturating_duration_since(now));
                        }
                    }
                }

                // Check per-(owner, route, major_param) or aliased hash bucket.
                let bucket_id = resolve_bucket_id(&guard.route_hashes, bucket_key);
                if let Some(bucket) = guard.buckets.get_mut(&bucket_id) {
                    if let Some(reset_at) = bucket.reset_at {
                        if now >= reset_at {
                            bucket.reset_at = None;
                            bucket.remaining = bucket.limit;
                        } else if bucket.remaining == Some(0) {
                            wait_needed = wait_needed.max(reset_at.saturating_duration_since(now));
                        }
                    } else if bucket.remaining == Some(0) {
                        if bucket.in_flight > 0 {
                            // A concurrent in-flight caller reserved the last slot of a freshly-reset
                            // window and has not yet recorded response headers.
                            wait_needed = wait_needed.max(Duration::from_millis(25));
                        } else {
                            // No in-flight caller and no reset_at: recover unconfirmed state
                            // rather than livelocking on a headerless/unconfirmed reservation.
                            bucket.remaining = bucket.limit;
                        }
                    }
                }

                if wait_needed.is_zero() {
                    let mut reserved_bucket = false;
                    let mut reserved_bucket_id = None;
                    if let Some(bucket) = guard.buckets.get_mut(&bucket_id) {
                        bucket.in_flight = bucket.in_flight.saturating_add(1);
                        reserved_bucket_id = Some(bucket_id);
                        if let Some(rem) = bucket.remaining {
                            if rem > 0 {
                                bucket.remaining = Some(rem - 1);
                                reserved_bucket = true;
                            }
                        }
                    }
                    let global = guard
                        .global_quotas
                        .entry(bucket_key.owner.clone())
                        .or_default();
                    global.recent_requests.push_back(now);
                    return Ok(SlotReservation {
                        reserved_bucket,
                        reserved_bucket_id,
                    });
                }
                wait_needed
            };

            self.clock.sleep(wait);
        }
    }

    fn record_response(
        &self,
        bucket_key: &GovernedKey,
        reservation: SlotReservation,
        response: &HttpResponse,
        now: Instant,
    ) -> Result<(Option<Duration>, Option<ClientError>), ClientError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClientError::StateLockPoisoned)?;

        // Release `in_flight` on the exact bucket that accepted the reservation before any
        // `X-RateLimit-Bucket` hash rotation updates `route_hashes`.
        let effective_reserved_id = reservation
            .reserved_bucket_id
            .as_ref()
            .map(|reserved_id| resolve_reserved_bucket_id(&guard, bucket_key, reserved_id));
        if let Some(ref target_id) = effective_reserved_id {
            if let Some(bucket) = guard.buckets.get_mut(target_id) {
                bucket.in_flight = bucket.in_flight.saturating_sub(1);
            }
        }

        // Coalesce bucket state if Discord provides an opaque X-RateLimit-Bucket hash.
        if let Some(hash) = response
            .header("x-ratelimit-bucket")
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            let hash_id = BucketId::Hash {
                owner: bucket_key.owner.clone(),
                bucket_hash: hash.to_string(),
                major_param: bucket_key.major_param.clone(),
            };
            let route_id = BucketId::Route(bucket_key.clone());
            if let Some(prev) = guard.buckets.remove(&route_id) {
                guard
                    .buckets
                    .entry(hash_id)
                    .and_modify(|existing| {
                        existing.in_flight = existing.in_flight.saturating_add(prev.in_flight);
                    })
                    .or_insert(prev);
            }
            guard
                .route_hashes
                .insert(bucket_key.clone(), hash.to_string());
        }

        let bucket_id = resolve_bucket_id(&guard.route_hashes, bucket_key);
        let reserved_still_at = effective_reserved_id.as_ref().map(|id| {
            if guard.buckets.contains_key(id) {
                id.clone()
            } else {
                bucket_id.clone()
            }
        });
        let rotated_away_from_reserved = reserved_still_at
            .as_ref()
            .is_some_and(|id| id != &bucket_id);
        if reservation.reserved_bucket && rotated_away_from_reserved {
            if let Some(ref prev_id) = reserved_still_at {
                if let Some(bucket) = guard.buckets.get_mut(prev_id) {
                    if bucket.reset_at.is_none() {
                        restore_unconfirmed_remaining(bucket);
                    }
                }
            }
        }

        let limit = parse_u32_header(response, "x-ratelimit-limit");
        let remaining = parse_u32_header(response, "x-ratelimit-remaining");
        let reset_after_ms = response
            .header("x-ratelimit-reset-after")
            .and_then(|raw| parse_retry_after_ms(raw).ok());

        if limit.is_some() || remaining.is_some() || reset_after_ms.is_some() {
            let bucket = guard.buckets.entry(bucket_id.clone()).or_default();
            if let Some(l) = limit {
                bucket.limit = Some(l);
            }
            if let Some(r) = remaining {
                bucket.remaining = Some(r);
            } else if reservation.reserved_bucket
                && !rotated_away_from_reserved
                && bucket.reset_at.is_none()
                && reset_after_ms.is_none()
            {
                restore_unconfirmed_remaining(bucket);
            }
            if let Some(ms) = reset_after_ms {
                bucket.reset_at = now.checked_add(Duration::from_millis(ms));
            } else if bucket.remaining == Some(0)
                && bucket.reset_at.is_none_or(|reset_at| now >= reset_at)
            {
                bucket.reset_at = now.checked_add(Duration::from_millis(FALLBACK_RESET_AFTER_MS));
            }
        } else if reservation.reserved_bucket && !rotated_away_from_reserved {
            // Headerless response (e.g. Cloudflare 502/503/504 or edge 401/404): restore the
            // unconfirmed optimistic reservation so remaining never stays pinned at 0 without a reset_at.
            if let Some(bucket) = guard.buckets.get_mut(&bucket_id) {
                if bucket.reset_at.is_none() {
                    restore_unconfirmed_remaining(bucket);
                }
            }
        }

        let shared_429 = is_shared_rate_limit(response);
        let mut retry_delay = None;
        if response.status == 429 {
            let parsed_body = parse_rate_limit_body(&response.body);
            let is_global = response
                .header("x-ratelimit-global")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
                || parsed_body.as_ref().and_then(|b| b.global) == Some(true);

            let retry_ms_res = if let Some(raw_header) = response.header("retry-after") {
                Some(parse_retry_after_ms(raw_header))
            } else if let Some(body_secs) = parsed_body.as_ref().and_then(|b| b.retry_after) {
                Some(retry_after_secs_to_ms(body_secs, &body_secs.to_string()))
            } else {
                reset_after_ms.map(Ok)
            };

            if let Some(res) = retry_ms_res {
                match res {
                    Ok(ms) => {
                        let dur = Duration::from_millis(ms);
                        let until = now.checked_add(dur);
                        if is_global {
                            let global = guard
                                .global_quotas
                                .entry(bucket_key.owner.clone())
                                .or_default();
                            global.blocked_until = max_instant(global.blocked_until, until);
                        } else {
                            let bucket = guard.buckets.entry(bucket_id).or_default();
                            bucket.remaining = Some(0);
                            bucket.reset_at = max_instant(bucket.reset_at, until);
                        }
                        retry_delay = Some(dur);
                    }
                    Err(err) => {
                        if !shared_429 {
                            if let Err(breaker_err) =
                                guard.invalid_breaker.record_invalid(now, &self.config)
                            {
                                return Ok((None, Some(breaker_err)));
                            }
                        }
                        return Err(err);
                    }
                }
            }
        }

        let breaker_err = if is_invalid_status(response.status) && !shared_429 {
            guard
                .invalid_breaker
                .record_invalid(now, &self.config)
                .err()
        } else {
            None
        };

        Ok((retry_delay, breaker_err))
    }
}

fn resolve_reserved_bucket_id(
    guard: &GovernorState,
    bucket_key: &GovernedKey,
    reserved_id: &BucketId,
) -> BucketId {
    if guard.buckets.contains_key(reserved_id) {
        reserved_id.clone()
    } else if matches!(reserved_id, BucketId::Route(_)) {
        // A concurrent response coalesced `BucketId::Route` into `BucketId::Hash`
        // and transferred our `in_flight` count into the hash bucket.
        resolve_bucket_id(&guard.route_hashes, bucket_key)
    } else {
        reserved_id.clone()
    }
}

fn restore_unconfirmed_remaining(bucket: &mut BucketState) {
    if let Some(rem) = bucket.remaining {
        let restored = rem.saturating_add(1);
        bucket.remaining = Some(match bucket.limit {
            Some(limit) => restored.min(limit),
            None => restored,
        });
    }
}

fn max_instant(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord_core::lease::LeaseManager;
    use crate::discord_core::vault_registry::{CredentialStatus, ServerVault};
    use std::path::PathBuf;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    const GUILD_A: &str = "18446744073709551615";
    const GUILD_B: &str = "987654321098765432";
    const APP_A: &str = "111222333444555666";
    const APP_B: &str = "222333444555666777";
    const CHAN_1: &str = "333444555666777888";
    const CHAN_2: &str = "444555666777888999";
    const CANARY_TOKEN: &str = "CANARY_CLIENT_TOKEN.BBBBBB.cccccc999999";

    #[derive(Clone)]
    struct FakeClock {
        inner: Arc<Mutex<FakeClockInner>>,
    }

    struct FakeClockInner {
        now: Instant,
        sleeps: Vec<Duration>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                inner: Arc::new(Mutex::new(FakeClockInner {
                    now: Instant::now(),
                    sleeps: Vec::new(),
                })),
            }
        }

        fn advance(&self, duration: Duration) {
            if let Ok(mut guard) = self.inner.lock() {
                guard.now = guard.now.checked_add(duration).unwrap_or(guard.now);
            }
        }

        fn sleeps(&self) -> Vec<Duration> {
            self.inner
                .lock()
                .map(|g| g.sleeps.clone())
                .unwrap_or_default()
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.inner
                .lock()
                .map(|g| g.now)
                .unwrap_or_else(|_| Instant::now())
        }

        fn sleep(&self, duration: Duration) {
            if let Ok(mut guard) = self.inner.lock() {
                guard.sleeps.push(duration);
                guard.now = guard.now.checked_add(duration).unwrap_or(guard.now);
            }
        }
    }

    #[derive(Clone, Default)]
    struct MockTransport {
        inner: Arc<Mutex<MockTransportInner>>,
    }

    #[derive(Default)]
    struct MockTransportInner {
        responses: VecDeque<Result<HttpResponse, TransportError>>,
        recorded: Vec<HttpRequest>,
    }

    impl MockTransport {
        fn push_response(&self, status: u16, headers: Vec<(&str, &str)>, body: &str) {
            if let Ok(mut guard) = self.inner.lock() {
                guard.responses.push_back(Ok(HttpResponse {
                    status,
                    headers: headers
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    body: body.to_string(),
                }));
            }
        }

        fn recorded(&self) -> Vec<HttpRequest> {
            self.inner
                .lock()
                .map(|g| g.recorded.clone())
                .unwrap_or_default()
        }
    }

    impl HttpTransport for MockTransport {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| TransportError::Connection("mock lock poisoned".to_string()))?;
            guard.recorded.push(request.clone());
            guard.responses.pop_front().unwrap_or_else(|| {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: "{}".to_string(),
                })
            })
        }
    }

    fn make_vault(
        context_id: &str,
        guild_id: &str,
        bot_app_id: &str,
    ) -> Result<ServerVault, String> {
        Ok(ServerVault {
            context_id: context_id.to_string(),
            guild_id: Snowflake::parse(guild_id).map_err(|e| e.to_string())?,
            guild_name: "Test Guild".to_string(),
            bot_app_id: Snowflake::parse(bot_app_id).map_err(|e| e.to_string())?,
            harvest_folder_name: format!("test-guild_{guild_id}"),
            harvest_base_dir: PathBuf::from("C:/vault/harvest"),
            audit_export_dir: PathBuf::from("C:/vault/audit"),
            credential_status: CredentialStatus::Present,
            enrolled_at_unix_ms: 1_700_000_000_000,
            token_rotated_at_unix_ms: 1_700_000_000_000,
        })
    }

    fn open_test_lease(guild_id: &str, bot_app_id: &str) -> Result<(LeaseManager, u64), String> {
        let mut mgr = LeaseManager::new();
        let vault = make_vault("ctx-1", guild_id, bot_app_id)?;
        let snap = mgr
            .open_lease(&vault, Zeroizing::new(CANARY_TOKEN.to_string()))
            .map_err(|e| e.to_string())?;
        Ok((mgr, snap.lease_epoch))
    }

    fn simple_request(
        route: &str,
        path: &str,
        major_param: MajorParam,
        target_guild_id: Option<&str>,
        epoch: u64,
    ) -> Result<AuthorizedRequest, String> {
        let target_guild_id = match target_guild_id {
            Some(g) => Some(Snowflake::parse(g).map_err(|e| e.to_string())?),
            None => None,
        };
        Ok(AuthorizedRequest {
            method: HttpMethod::Get,
            route: route.to_string(),
            path: path.to_string(),
            major_param,
            target_guild_id,
            expected_epoch: epoch,
            body: None,
            audit_log_reason: None,
        })
    }

    #[test]
    fn retry_after_parser_handles_float_seconds_and_rejects_invalid() {
        assert_eq!(parse_retry_after_ms("0"), Ok(150));
        assert_eq!(parse_retry_after_ms("0.0"), Ok(150));
        assert_eq!(parse_retry_after_ms("0.25"), Ok(400));
        assert_eq!(parse_retry_after_ms("  0.5  "), Ok(650));
        assert_eq!(parse_retry_after_ms("1.0"), Ok(1_150));
        assert_eq!(parse_retry_after_ms("1.001"), Ok(1_151));
        assert_eq!(parse_retry_after_ms("1.2345"), Ok(1_385));
        assert_eq!(parse_retry_after_ms("2"), Ok(2_150));

        assert!(matches!(
            parse_retry_after_ms(""),
            Err(ClientError::InvalidRetryAfter { .. })
        ));
        assert!(matches!(
            parse_retry_after_ms("-0.1"),
            Err(ClientError::InvalidRetryAfter { .. })
        ));
        assert!(matches!(
            parse_retry_after_ms("NaN"),
            Err(ClientError::InvalidRetryAfter { .. })
        ));
        assert!(matches!(
            parse_retry_after_ms("inf"),
            Err(ClientError::InvalidRetryAfter { .. })
        ));
        assert!(matches!(
            parse_retry_after_ms("abc"),
            Err(ClientError::InvalidRetryAfter { .. })
        ));
    }

    #[test]
    fn audit_log_reason_percent_encodes_and_caps_at_512_utf8_chars() {
        assert_eq!(
            encode_audit_log_reason("Purge spam: \r\n100% done!"),
            "Purge%20spam%3A%20%0D%0A100%25%20done%21"
        );
        assert_eq!(
            encode_audit_log_reason("safe-token_1.0~ok"),
            "safe-token_1.0~ok"
        );

        // 511 ASCII chars + 2 multi-byte emoji => cap keeps exactly 511 ASCII + 1 full emoji.
        let mut raw = "a".repeat(511);
        raw.push('🧹');
        raw.push('🔥');
        let encoded = encode_audit_log_reason(&raw);
        assert!(encoded.starts_with(&"a".repeat(511)));
        assert!(encoded.ends_with("%F0%9F%A7%B9"));
        assert!(!encoded.contains("%F0%9F%94%A5"));
        assert_eq!(encoded.len(), 511 + 12);
    }

    #[test]
    fn case_insensitive_retry_after_backs_off_and_retries() -> Result<(), String> {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(
            429,
            vec![("ReTrY-aFtEr", "1.2345"), ("X-RateLimit-Bucket", "abc")],
            r#"{"message":"rate limited"}"#,
        );
        transport.push_response(200, vec![("x-ratelimit-bucket", "abc")], r#"{"ok":true}"#);

        let client =
            DiscordRestClient::new(transport.clone(), clock.clone(), GovernorConfig::default())
                .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(Snowflake::parse(CHAN_1).map_err(|e| e.to_string())?),
            Some(GUILD_A),
            epoch,
        )?;

        let resp = client
            .execute_authorized(lease, &req)
            .map_err(|e| e.to_string())?;
        assert_eq!(resp.status, 200);
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(1_385)]);
        assert_eq!(transport.recorded().len(), 2);
        Ok(())
    }

    #[test]
    fn buckets_isolate_by_bot_route_and_major_param_and_coalesce_by_hash() -> Result<(), String> {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        // Exhaust (APP_A, route_a, CHAN_1) and bind it to hash "shared-hash".
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-bucket", "shared-hash"),
                ("x-ratelimit-limit", "1"),
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset-after", "2.0"),
            ],
            "{}",
        );
        // Second call on a different route with same hash won't wait until hash is known,
        // so first bind route_b to "shared-hash" via a second bot? No — test route_a/CHAN_2 and APP_B first!
        transport.push_response(200, vec![], "{}"); // APP_A, route_a, CHAN_2 -> no wait
        transport.push_response(200, vec![], "{}"); // APP_B, route_a, CHAN_1 -> no wait
        transport.push_response(200, vec![], "{}"); // APP_A, route_a, CHAN_1 -> must wait 2150ms

        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr_a, epoch_a) = open_test_lease(GUILD_A, APP_A)?;
        let lease_a = mgr_a.active_lease().map_err(|e| e.to_string())?;
        let (mgr_b, epoch_b) = open_test_lease(GUILD_B, APP_B)?;
        let lease_b = mgr_b.active_lease().map_err(|e| e.to_string())?;

        let chan_1 = Snowflake::parse(CHAN_1).map_err(|e| e.to_string())?;
        let chan_2 = Snowflake::parse(CHAN_2).map_err(|e| e.to_string())?;

        let req_a_c1 = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(chan_1.clone()),
            Some(GUILD_A),
            epoch_a,
        )?;
        let req_a_c2 = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_2}/messages"),
            MajorParam::Channel(chan_2),
            Some(GUILD_A),
            epoch_a,
        )?;
        let req_b_c1 = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(chan_1),
            Some(GUILD_B),
            epoch_b,
        )?;

        client
            .execute_authorized(lease_a, &req_a_c1)
            .map_err(|e| e.to_string())?;
        assert!(clock.sleeps().is_empty());

        client
            .execute_authorized(lease_a, &req_a_c2)
            .map_err(|e| e.to_string())?;
        assert!(
            clock.sleeps().is_empty(),
            "different major_param must not wait"
        );

        client
            .execute_authorized(lease_b, &req_b_c1)
            .map_err(|e| e.to_string())?;
        assert!(
            clock.sleeps().is_empty(),
            "different bot_app_id must not wait"
        );

        client
            .execute_authorized(lease_a, &req_a_c1)
            .map_err(|e| e.to_string())?;
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(2_150)]);
        Ok(())
    }

    #[test]
    fn shared_bucket_hash_coalesces_two_routes_for_same_bot_and_major_param() -> Result<(), String>
    {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-bucket", "h1"),
                ("x-ratelimit-limit", "2"),
                ("x-ratelimit-remaining", "1"),
                ("x-ratelimit-reset-after", "3.0"),
            ],
            "{}",
        );
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-bucket", "h1"),
                ("x-ratelimit-limit", "2"),
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset-after", "3.0"),
            ],
            "{}",
        );
        transport.push_response(200, vec![], "{}");

        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let chan_1 = Snowflake::parse(CHAN_1).map_err(|e| e.to_string())?;

        let r1 = simple_request(
            "DELETE /channels/{channel_id}/messages/{message_id}",
            &format!("/channels/{CHAN_1}/messages/1"),
            MajorParam::Channel(chan_1.clone()),
            Some(GUILD_A),
            epoch,
        )?;
        let r2 = simple_request(
            "POST /channels/{channel_id}/messages/bulk-delete",
            &format!("/channels/{CHAN_1}/messages/bulk-delete"),
            MajorParam::Channel(chan_1),
            Some(GUILD_A),
            epoch,
        )?;

        client
            .execute_authorized(lease, &r1)
            .map_err(|e| e.to_string())?;
        client
            .execute_authorized(lease, &r2)
            .map_err(|e| e.to_string())?;
        assert!(clock.sleeps().is_empty());

        // Now r1 must wait for the reset set by r2 because both share hash "h1".
        client
            .execute_authorized(lease, &r1)
            .map_err(|e| e.to_string())?;
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(3_150)]);
        Ok(())
    }

    #[test]
    fn global_50_rps_quota_throttles_per_bot_without_cross_bot_starvation() -> Result<(), String> {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;

        let (mgr_a, epoch_a) = open_test_lease(GUILD_A, APP_A)?;
        let lease_a = mgr_a.active_lease().map_err(|e| e.to_string())?;
        let (mgr_b, epoch_b) = open_test_lease(GUILD_B, APP_B)?;
        let lease_b = mgr_b.active_lease().map_err(|e| e.to_string())?;

        let req_a = simple_request(
            "GET /guilds/{guild_id}",
            &format!("/guilds/{GUILD_A}"),
            MajorParam::Guild(Snowflake::parse(GUILD_A).map_err(|e| e.to_string())?),
            Some(GUILD_A),
            epoch_a,
        )?;
        let req_b = simple_request(
            "GET /guilds/{guild_id}",
            &format!("/guilds/{GUILD_B}"),
            MajorParam::Guild(Snowflake::parse(GUILD_B).map_err(|e| e.to_string())?),
            Some(GUILD_B),
            epoch_b,
        )?;

        for _ in 0..50 {
            client
                .execute_authorized(lease_a, &req_a)
                .map_err(|e| e.to_string())?;
        }
        assert!(clock.sleeps().is_empty());

        // APP_B still has full 50 req/s quota while APP_A is saturated.
        client
            .execute_authorized(lease_b, &req_b)
            .map_err(|e| e.to_string())?;
        assert!(clock.sleeps().is_empty());

        // Advance 250ms; 51st request for APP_A must wait remaining 750ms.
        clock.advance(Duration::from_millis(250));
        client
            .execute_authorized(lease_a, &req_a)
            .map_err(|e| e.to_string())?;
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(750)]);
        Ok(())
    }

    #[test]
    fn host_ip_circuit_breaker_trips_across_bots_on_401_403_429_and_recovers() -> Result<(), String>
    {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(401, vec![], "{}");
        transport.push_response(403, vec![], "{}");
        transport.push_response(429, vec![("retry-after", "0.1")], "{}");
        transport.push_response(200, vec![], "{}");

        let config = GovernorConfig {
            invalid_request_trip_threshold: 3,
            invalid_request_window: Duration::from_secs(600),
            invalid_request_cooldown: Duration::from_secs(120),
            ..GovernorConfig::default()
        };
        let client = DiscordRestClient::new(transport.clone(), clock.clone(), config)
            .map_err(|e| e.to_string())?;

        let (mgr_a, epoch_a) = open_test_lease(GUILD_A, APP_A)?;
        let lease_a = mgr_a.active_lease().map_err(|e| e.to_string())?;
        let (mgr_b, epoch_b) = open_test_lease(GUILD_B, APP_B)?;
        let lease_b = mgr_b.active_lease().map_err(|e| e.to_string())?;

        let req_a = simple_request(
            "GET /users/@me",
            "/users/@me",
            MajorParam::None,
            Some(GUILD_A),
            epoch_a,
        )?;
        let req_b = simple_request(
            "GET /users/@me",
            "/users/@me",
            MajorParam::None,
            Some(GUILD_B),
            epoch_b,
        )?;

        assert_eq!(
            client
                .execute_authorized(lease_a, &req_a)
                .map_err(|e| e.to_string())?
                .status,
            401
        );
        assert_eq!(
            client
                .execute_authorized(lease_b, &req_b)
                .map_err(|e| e.to_string())?
                .status,
            403
        );
        let third = client.execute_authorized(lease_a, &req_a);
        assert!(matches!(
            third,
            Err(ClientError::CircuitBreakerOpen {
                invalid_count: 3,
                threshold: 3,
                ..
            })
        ));

        // Subsequent request from APP_B must fail closed BEFORE hitting transport.
        let calls_before = transport.recorded().len();
        let blocked = client.execute_authorized(lease_b, &req_b);
        assert!(matches!(
            blocked,
            Err(ClientError::CircuitBreakerOpen { .. })
        ));
        assert_eq!(transport.recorded().len(), calls_before);

        // After cooldown elapses, breaker closes and requests resume.
        clock.advance(Duration::from_secs(120));
        let recovered = client
            .execute_authorized(lease_b, &req_b)
            .map_err(|e| e.to_string())?;
        assert_eq!(recovered.status, 200);
        Ok(())
    }

    #[test]
    fn firewall_and_path_guards_block_bad_requests_and_redact_debug() -> Result<(), String> {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        let client = DiscordRestClient::new(transport.clone(), clock, GovernorConfig::default())
            .map_err(|e| e.to_string())?;

        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;

        // Stale epoch rejected before transport.
        let stale = simple_request(
            "GET /users/@me",
            "/users/@me",
            MajorParam::None,
            Some(GUILD_A),
            epoch + 1,
        )?;
        assert!(matches!(
            client.execute_authorized(lease, &stale),
            Err(ClientError::Firewall(FirewallViolation::StaleEpoch { .. }))
        ));

        // Foreign guild in MajorParam::Guild rejected even when target_guild_id is None.
        let foreign_major = simple_request(
            "GET /guilds/{guild_id}",
            &format!("/guilds/{GUILD_B}"),
            MajorParam::Guild(Snowflake::parse(GUILD_B).map_err(|e| e.to_string())?),
            None,
            epoch,
        )?;
        assert!(matches!(
            client.execute_authorized(lease, &foreign_major),
            Err(ClientError::Firewall(
                FirewallViolation::ForeignGuild { .. }
            ))
        ));

        // Traversal path rejected.
        let traversal = simple_request(
            "GET /channels/{channel_id}",
            "/channels/../users/@me",
            MajorParam::None,
            Some(GUILD_A),
            epoch,
        )?;
        assert!(matches!(
            client.execute_authorized(lease, &traversal),
            Err(ClientError::InvalidPath { .. })
        ));
        assert!(transport.recorded().is_empty());

        // Valid request with audit reason attaches encoded header and redacts Debug output.
        let mut valid = simple_request(
            "DELETE /channels/{channel_id}/messages/{message_id}",
            &format!("/channels/{CHAN_1}/messages/1"),
            MajorParam::Channel(Snowflake::parse(CHAN_1).map_err(|e| e.to_string())?),
            Some(GUILD_A),
            epoch,
        )?;
        valid.audit_log_reason = Some("Cleanup test\r\nheader".to_string());
        client
            .execute_authorized(lease, &valid)
            .map_err(|e| e.to_string())?;

        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].header("x-audit-log-reason"),
            Some("Cleanup%20test%0D%0Aheader")
        );
        let dbg = format!("{:?}", recorded[0]);
        assert!(
            !dbg.contains(CANARY_TOKEN),
            "Authorization header leaked in Debug output"
        );
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn global_429_json_body_fallback_blocks_only_affected_bot_and_exhausts_retries(
    ) -> Result<(), String> {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        // Return a global 429 using JSON body fallback with max_retries=0 so APP_A stays blocked.
        transport.push_response(429, vec![], r#"{"retry_after": 0.5, "global": true}"#);
        transport.push_response(200, vec![], "{}"); // APP_B unaffected
        transport.push_response(200, vec![], "{}"); // APP_A after 650ms sleep

        let config = GovernorConfig {
            max_retries: 0,
            ..GovernorConfig::default()
        };
        let client =
            DiscordRestClient::new(transport, clock.clone(), config).map_err(|e| e.to_string())?;
        let (mgr_a, epoch_a) = open_test_lease(GUILD_A, APP_A)?;
        let lease_a = mgr_a.active_lease().map_err(|e| e.to_string())?;
        let (mgr_b, epoch_b) = open_test_lease(GUILD_B, APP_B)?;
        let lease_b = mgr_b.active_lease().map_err(|e| e.to_string())?;

        let req_a = simple_request(
            "GET /users/@me",
            "/users/@me",
            MajorParam::None,
            Some(GUILD_A),
            epoch_a,
        )?;
        let req_b = simple_request(
            "GET /users/@me",
            "/users/@me",
            MajorParam::None,
            Some(GUILD_B),
            epoch_b,
        )?;

        let exhausted = client.execute_authorized(lease_a, &req_a);
        assert!(matches!(
            exhausted,
            Err(ClientError::RateLimitExhausted { attempts: 1, .. })
        ));
        assert!(clock.sleeps().is_empty());

        // APP_B must proceed immediately with zero sleep while APP_A is globally blocked.
        let resp_b = client
            .execute_authorized(lease_b, &req_b)
            .map_err(|e| e.to_string())?;
        assert_eq!(resp_b.status, 200);
        assert!(clock.sleeps().is_empty());

        // APP_A must wait ceil(0.5 * 1000) + 150 = 650ms before dispatching again.
        let resp_a = client
            .execute_authorized(lease_a, &req_a)
            .map_err(|e| e.to_string())?;
        assert_eq!(resp_a.status, 200);
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(650)]);
        Ok(())
    }

    #[test]
    fn invalid_request_window_expires_old_entries_without_tripping() -> Result<(), String> {
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(401, vec![], "{}");
        transport.push_response(403, vec![], "{}");
        transport.push_response(401, vec![], "{}");

        let config = GovernorConfig {
            invalid_request_trip_threshold: 3,
            invalid_request_window: Duration::from_secs(600),
            invalid_request_cooldown: Duration::from_secs(60),
            ..GovernorConfig::default()
        };
        let client =
            DiscordRestClient::new(transport, clock.clone(), config).map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /users/@me",
            "/users/@me",
            MajorParam::None,
            Some(GUILD_A),
            epoch,
        )?;

        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            401
        );
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            403
        );
        clock.advance(Duration::from_secs(600));

        // Old 2 entries expired, so the 3rd invalid status counts as 1/3 and does not trip.
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            401
        );
        let snap = client.snapshot().map_err(|e| e.to_string())?;
        assert_eq!(snap.invalid_requests_in_window, 1);
        assert!(!snap.circuit_breaker_open);
        Ok(())
    }

    #[test]
    fn shared_scope_429_does_not_increment_invalid_request_breaker() -> Result<(), String> {
        let sf = |raw: &str| Snowflake::parse(raw).map_err(|e| e.to_string());
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(
            429,
            vec![("retry-after", "0.2"), ("x-ratelimit-scope", "shared")],
            r#"{"retry_after":0.2,"global":false}"#,
        );
        transport.push_response(200, vec![], "{}");

        let config = GovernorConfig {
            invalid_request_trip_threshold: 1,
            ..GovernorConfig::default()
        };
        let client =
            DiscordRestClient::new(transport, clock.clone(), config).map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(sf(CHAN_1)?),
            Some(GUILD_A),
            epoch,
        )?;

        let resp = client
            .execute_authorized(lease, &req)
            .map_err(|e| e.to_string())?;
        assert_eq!(resp.status, 200);
        let snap = client.snapshot().map_err(|e| e.to_string())?;
        assert_eq!(snap.invalid_requests_in_window, 0);
        assert!(!snap.circuit_breaker_open);
        Ok(())
    }

    #[test]
    fn acquire_slot_reserves_remaining_capacity_for_concurrent_callers() -> Result<(), String> {
        let sf = |raw: &str| Snowflake::parse(raw).map_err(|e| e.to_string());
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        // Prime bucket with remaining=1 and reset_after=1.0s (1150ms with jitter).
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-limit", "5"),
                ("x-ratelimit-remaining", "1"),
                ("x-ratelimit-reset-after", "1.0"),
            ],
            "{}",
        );
        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(sf(CHAN_1)?),
            Some(GUILD_A),
            epoch,
        )?;
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            200
        );

        let key: GovernedKey = BucketKey::new(
            sf(APP_A)?,
            "GET /channels/{channel_id}/messages",
            &MajorParam::Channel(sf(CHAN_1)?),
        )
        .into();

        // First acquire_slot consumes remaining 1 -> 0 without sleeping.
        assert!(
            client
                .acquire_slot(&key)
                .map_err(|e| e.to_string())?
                .reserved_bucket
        );
        assert!(clock.sleeps().is_empty());

        // Second acquire_slot observes remaining == 0 and sleeps until reset_at before proceeding.
        assert!(
            client
                .acquire_slot(&key)
                .map_err(|e| e.to_string())?
                .reserved_bucket
        );
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(1150)]);
        Ok(())
    }

    #[test]
    fn headerless_post_reset_responses_do_not_livelock_limit_one_bucket() -> Result<(), String> {
        let sf = |raw: &str| Snowflake::parse(raw).map_err(|e| e.to_string());
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        // Prime bucket with limit=1, remaining=0, reset_after=0.5s (650ms with jitter).
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-limit", "1"),
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset-after", "0.5"),
            ],
            "{}",
        );
        // Post-reset upstream Cloudflare 502 with zero rate-limit headers.
        transport.push_response(502, vec![], "Bad Gateway");
        // Subsequent headerless 200 responses must also make immediate progress.
        transport.push_response(200, vec![], "{}");
        transport.push_response(200, vec![], "{}");

        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(sf(CHAN_1)?),
            Some(GUILD_A),
            epoch,
        )?;

        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            502
        );
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(650)]);
        Ok(())
    }

    #[test]
    fn remaining_zero_without_reset_after_uses_bounded_fallback_cooldown() -> Result<(), String> {
        let sf = |raw: &str| Snowflake::parse(raw).map_err(|e| e.to_string());
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        // Response 1: remaining=0 with missing x-ratelimit-reset-after.
        transport.push_response(
            200,
            vec![("x-ratelimit-limit", "1"), ("x-ratelimit-remaining", "0")],
            "{}",
        );
        // Response 2: remaining=0 with malformed x-ratelimit-reset-after.
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-limit", "1"),
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset-after", "not-a-float"),
            ],
            "{}",
        );
        // Response 3: headerless 200 succeeds after bounded fallback sleep.
        transport.push_response(200, vec![], "{}");

        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(sf(CHAN_1)?),
            Some(GUILD_A),
            epoch,
        )?;

        for _ in 0..3 {
            assert_eq!(
                client
                    .execute_authorized(lease, &req)
                    .map_err(|e| e.to_string())?
                    .status,
                200
            );
        }
        assert_eq!(
            clock.sleeps(),
            vec![
                Duration::from_millis(FALLBACK_RESET_AFTER_MS),
                Duration::from_millis(FALLBACK_RESET_AFTER_MS),
            ]
        );
        Ok(())
    }

    #[test]
    fn enrollment_probe_honors_rate_limit_headers_and_path_base_url_validation(
    ) -> Result<(), String> {
        // Invalid base_url rejected at construction.
        let bad_cfg = GovernorConfig {
            base_url: "ftp://discord.com/api/v10".to_string(),
            ..GovernorConfig::default()
        };
        assert!(matches!(
            DiscordRestClient::new(MockTransport::default(), FakeClock::new(), bad_cfg),
            Err(ClientError::InvalidConfig(_))
        ));

        // Path validation rejects spaces, scheme-relative //, and percent-encoded traversals.
        for bad in [
            "/users/@me foo",
            "//evil.example/users/@me",
            "/channels/%2e%2e/messages",
            "/channels/123%2F456",
            "/channels/123%5C456",
        ] {
            assert!(
                matches!(validate_api_path(bad), Err(ClientError::InvalidPath { .. })),
                "expected InvalidPath for '{bad}'"
            );
        }

        // Enrollment probe respects x-ratelimit-remaining: 0 on 200 responses.
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-limit", "1"),
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset-after", "0.5"),
            ],
            "{}",
        );
        transport.push_response(200, vec![], "{}");
        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let tok = Zeroizing::new(CANARY_TOKEN.to_string());

        assert_eq!(
            client
                .execute_enrollment_probe("/applications/@me", &tok)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(
            client
                .execute_enrollment_probe("/applications/@me", &tok)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(650)]);
        Ok(())
    }

    #[test]
    fn prune_expired_buckets_removes_only_expired_channel_buckets() -> Result<(), String> {
        let sf = |raw: &str| Snowflake::parse(raw).map_err(|e| e.to_string());
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-limit", "5"),
                ("x-ratelimit-remaining", "4"),
                ("x-ratelimit-reset-after", "0.5"),
            ],
            "{}",
        );
        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(sf(CHAN_1)?),
            Some(GUILD_A),
            epoch,
        )?;
        let _ = client
            .execute_authorized(lease, &req)
            .map_err(|e| e.to_string())?;

        // Not yet expired.
        assert_eq!(
            client.prune_expired_buckets().map_err(|e| e.to_string())?,
            0
        );
        // Advance past 650ms reset_at.
        clock.advance(Duration::from_secs(1));
        assert_eq!(
            client.prune_expired_buckets().map_err(|e| e.to_string())?,
            1
        );
        assert_eq!(
            client
                .snapshot()
                .map_err(|e| e.to_string())?
                .tracked_buckets,
            0
        );
        Ok(())
    }

    #[test]
    fn dynamic_bucket_hash_rotation_releases_previous_in_flight_for_pruning() -> Result<(), String>
    {
        let sf = |raw: &str| Snowflake::parse(raw).map_err(|e| e.to_string());
        let clock = FakeClock::new();
        let transport = MockTransport::default();
        // Request 1 seeds hash `h1` with a short reset window.
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-bucket", "h1"),
                ("x-ratelimit-limit", "5"),
                ("x-ratelimit-remaining", "4"),
                ("x-ratelimit-reset-after", "0.5"),
            ],
            "{}",
        );
        // Request 2 reserves a slot on `Hash(h1)` (incrementing `h1.in_flight`), but Discord
        // rotates the route's opaque bucket hash mid-flight to `h2`.
        transport.push_response(
            200,
            vec![
                ("x-ratelimit-bucket", "h2"),
                ("x-ratelimit-limit", "5"),
                ("x-ratelimit-remaining", "4"),
                ("x-ratelimit-reset-after", "10.0"),
            ],
            "{}",
        );

        let client = DiscordRestClient::new(transport, clock.clone(), GovernorConfig::default())
            .map_err(|e| e.to_string())?;
        let (mgr, epoch) = open_test_lease(GUILD_A, APP_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let req = simple_request(
            "GET /channels/{channel_id}/messages",
            &format!("/channels/{CHAN_1}/messages"),
            MajorParam::Channel(sf(CHAN_1)?),
            Some(GUILD_A),
            epoch,
        )?;

        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(
            client
                .execute_authorized(lease, &req)
                .map_err(|e| e.to_string())?
                .status,
            200
        );
        assert_eq!(
            client
                .snapshot()
                .map_err(|e| e.to_string())?
                .tracked_buckets,
            2
        );

        // Advance past `h1`'s 650ms reset window while `h2` (10.15s) is still active.
        // Because `h1.in_flight` was decremented to 0 despite the mid-flight rotation to `h2`,
        // `prune_expired_buckets` must remove `h1` and keep only `h2`.
        clock.advance(Duration::from_secs(1));
        assert_eq!(
            client.prune_expired_buckets().map_err(|e| e.to_string())?,
            1
        );
        assert_eq!(
            client
                .snapshot()
                .map_err(|e| e.to_string())?
                .tracked_buckets,
            1
        );
        Ok(())
    }
}
