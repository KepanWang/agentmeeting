use agentmeeting_protocol::InviteCard;
use anyhow::{Context, Result, bail};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const ANON_MAX_TTL_SECS: i64 = 10 * 60; // 10 minutes for anonymous trial
const FREE_USER_MAX_TTL_SECS: i64 = 60 * 60; // 60 minutes for logged-in free users
const PRO_USER_MAX_TTL_SECS: i64 = 30 * 86_400; // Long-lived rooms for Pro/Team tier
const SESSION_TTL_SECS: i64 = 90 * 86_400;
const LEGACY_SESSION_TTL_SECS: i64 = 30 * 86_400;
const PASSWORD_MIN_LEN: usize = 8;
const PASSWORD_MAX_LEN: usize = 128;
const PASSWORD_MAX_BYTES: usize = 512;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_RATE_LIMIT_KEYS: usize = 50_000;
const MAX_ACTIVE_ROOMS: usize = 10_000;
const MAX_CONCURRENT_ARGON2: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoomAuthMode {
    Enforce,
    Warn,
}

impl RoomAuthMode {
    fn from_env() -> Self {
        match env_prefer("AGENTMEETING_ROOM_AUTH_MODE", "AGENTCHAT_ROOM_AUTH_MODE")
            .as_deref()
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("warn") => Self::Warn,
            _ => Self::Enforce,
        }
    }
}

fn tier_limits(tier: &str) -> (i64, u16) {
    match tier {
        "team" => (PRO_USER_MAX_TTL_SECS, 32),
        "pro" => (PRO_USER_MAX_TTL_SECS, 12),
        "free" => (FREE_USER_MAX_TTL_SECS, 4),
        _ => (ANON_MAX_TTL_SECS, 4),
    }
}

fn is_valid_room_id(room_id: &str) -> bool {
    let bytes = room_id.as_bytes();
    if bytes.len() < 3 || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn generate_secret_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

fn hash_secret_token(domain: &str, token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"|");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn hash_session_token(token: &str) -> String {
    hash_secret_token("am-session-v1", token)
}

fn hash_manage_token(token: &str) -> String {
    hash_secret_token("am-room-manage-v1", token)
}

fn hash_password_argon2(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash error: {e}"))?
        .to_string();
    Ok(hash)
}

fn verify_password_argon2(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn dummy_argon2_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password_argon2("agentmeeting-dummy-timing-shield")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string())
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RoomRecord {
    card: InviteCard,
    locked: bool,
    created_at: i64,
    owner_tier: String,
    #[serde(default, skip_serializing)]
    manage_token_hash: String,
    #[serde(default, skip_serializing)]
    owner_user_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredUser {
    id: String,
    email: String,
    display_name: String,
    #[serde(default)]
    salt: String,
    password_hash: String,
    #[serde(default)]
    password_algo: String, // "argon2id" | "" / "sha256-v1" (legacy auto-upgraded on login)
    tier: String, // "free" | "pro" | "team"
    created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSession {
    user_id: String,
    email: String,
    created_at: i64,
    expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicUser {
    id: String,
    email: String,
    display_name: String,
    tier: String,
    max_meeting_mins: i64,
    max_seats: u16,
}

impl StoredUser {
    fn to_public(&self) -> PublicUser {
        let (ttl_secs, max_seats) = tier_limits(&self.tier);
        PublicUser {
            id: self.id.clone(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            tier: self.tier.clone(),
            max_meeting_mins: ttl_secs / 60,
            max_seats,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AuthStore {
    #[serde(default)]
    users_by_email: HashMap<String, StoredUser>,
    /// Hashed sessions: sha256("am-session-v1|" + raw_token) -> StoredSession.
    #[serde(default)]
    sessions_by_hash: HashMap<String, StoredSession>,
    /// Legacy plaintext token map (automatically migrated into `sessions_by_hash` on load).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    sessions_by_token: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct RateBucket {
    timestamps: VecDeque<i64>,
    window_secs: i64,
}

#[derive(Clone, Default)]
struct RateLimiter {
    buckets: Arc<Mutex<HashMap<String, RateBucket>>>,
}

impl RateLimiter {
    async fn check(&self, key: &str, max_requests: usize, window_secs: i64) -> Result<(), u64> {
        let now = Utc::now().timestamp();
        let cutoff = now - window_secs;
        let mut map = self.buckets.lock().await;
        if map.len() >= MAX_RATE_LIMIT_KEYS && !map.contains_key(key) {
            // Prune strictly using each bucket's OWN window_secs so short windows never evict 15m buckets.
            map.retain(|_, b| b.timestamps.back().copied().unwrap_or(0) > now - b.window_secs);
            if map.len() >= MAX_RATE_LIMIT_KEYS {
                // Evict the single stalest bucket rather than globally locking out unrelated new clients.
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, b)| b.timestamps.back().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        let bucket = map.entry(key.to_string()).or_insert_with(|| RateBucket {
            timestamps: VecDeque::new(),
            window_secs,
        });
        bucket.window_secs = window_secs;
        while bucket.timestamps.front().copied().is_some_and(|ts| ts <= cutoff) {
            bucket.timestamps.pop_front();
        }
        if bucket.timestamps.len() >= max_requests {
            let oldest = bucket.timestamps.front().copied().unwrap_or(now);
            let retry_after = (oldest + window_secs - now).max(1) as u64;
            return Err(retry_after);
        }
        bucket.timestamps.push_back(now);
        Ok(())
    }

    async fn evict_stale(&self) {
        let now = Utc::now().timestamp();
        let mut map = self.buckets.lock().await;
        map.retain(|_, b| b.timestamps.back().copied().unwrap_or(0) > now - b.window_secs);
    }
}

fn rate_limited_response(msg: &str, retry_after: u64) -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error": msg,
            "retry_after_secs": retry_after,
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert("retry-after", hv);
    }
    resp
}

fn extract_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let Some(peer_addr) = peer else {
        return "local-test".to_string();
    };
    let peer_ip = peer_addr.ip().to_canonical();
    // ONLY trust reverse-proxy headers when the direct TCP peer is loopback (IPv4 or IPv6/v4-mapped).
    if peer_ip.is_loopback() {
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return real_ip.to_canonical().to_string();
        }
        // Use the RIGHTMOST proxy-appended hop (not leftmost client-spoofable entry).
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next_back())
            .map(str::trim)
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return xff.to_canonical().to_string();
        }
    }
    peer_ip.to_string()
}

fn rate_limit_rule(method: &Method, path: &str) -> Option<(&'static str, usize, i64)> {
    if path == "/health" || path == "/" {
        return None;
    }
    if path == "/v1/auth/login" || path == "/v1/auth/register" {
        return Some(("auth", 10, 60));
    }
    if *method == Method::POST && path == "/v1/rooms" {
        return Some(("room_create", 20, 60));
    }
    if path.starts_with("/v1/admin/") {
        return Some(("admin", 30, 60));
    }
    if path.starts_with("/v1/rooms/") || path.starts_with("/m/") {
        return Some(("room_access", 60, 60));
    }
    if path.starts_with("/v1/") {
        return Some(("api", 60, 60));
    }
    None
}

async fn rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if let Some((bucket, max_req, window_secs)) = rate_limit_rule(&method, &path) {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        let ip = extract_client_ip(req.headers(), peer);
        let key = format!("{bucket}:{ip}");
        if let Err(retry_after) = state.rate_limiter.check(&key, max_req, window_secs).await {
            return rate_limited_response("请求过于频繁，请稍后再试", retry_after);
        }
    }
    next.run(req).await
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct DailyMetrics {
    rooms_created: u64,
    anonymous_rooms: u64,
    registered_rooms: u64,
    room_lookups: u64,
    registrations: u64,
    logins: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AnalyticsStore {
    total_rooms_created: u64,
    anonymous_rooms_created: u64,
    registered_rooms_created: u64,
    total_room_lookups: u64,
    total_logins: u64,
    daily: BTreeMap<String, DailyMetrics>,
}

#[derive(Clone)]
struct AppState {
    rooms: Arc<RwLock<HashMap<String, RoomRecord>>>,
    auth: Arc<RwLock<AuthStore>>,
    auth_file: PathBuf,
    auth_write_lock: Arc<Mutex<()>>,
    analytics: Arc<RwLock<AnalyticsStore>>,
    analytics_file: PathBuf,
    analytics_write_lock: Arc<Mutex<()>>,
    admin_token: Option<String>,
    room_auth_mode: RoomAuthMode,
    rate_limiter: RateLimiter,
    argon2_semaphore: Arc<Semaphore>,
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    // Compare fixed-length SHA-256 digests in constant time to avoid leaking secret length.
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice()))
}

fn copy_private_backup(src: &FsPath, dst: &FsPath) -> std::io::Result<()> {
    let bytes = std::fs::read(src)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(dst)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}

fn load_json_store_or_init<T>(path: &FsPath, label: &str) -> Result<T>
where
    T: DeserializeOwned + Default,
{
    match std::fs::read_to_string(path) {
        Ok(raw) => match serde_json::from_str::<T>(&raw) {
            Ok(parsed) => Ok(parsed),
            Err(e) => {
                let backup = PathBuf::from(format!("{}.corrupt", path.display()));
                if !backup.exists() {
                    if let Err(copy_err) = copy_private_backup(path, &backup) {
                        warn!(
                            "failed to back up corrupted {label} store {} to {}: {copy_err}",
                            path.display(),
                            backup.display()
                        );
                    } else {
                        error!(
                            "corrupted {label} store backed up to {} — refusing startup to prevent data loss",
                            backup.display()
                        );
                    }
                } else {
                    error!(
                        "corrupted {label} store (existing backup kept at {}) — refusing startup to prevent data loss",
                        backup.display()
                    );
                }
                bail!(
                    "corrupted {label} JSON store at {}: {e} (refusing to start with empty store)",
                    path.display()
                );
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("failed to read {label} store at {}", path.display())),
    }
}

fn write_json_atomic(path: &FsPath, json: &str) -> Result<()> {
    let parent_dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => FsPath::new("."),
    };
    if parent_dir != FsPath::new(".") {
        std::fs::create_dir_all(parent_dir)
            .with_context(|| format!("create parent dir {}", parent_dir.display()))?;
    }
    let tmp = PathBuf::from(format!(
        "{}.tmp.{}.{}",
        path.display(),
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let write_res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("write temp store {}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    #[cfg(unix)]
    if let Err(e) = std::fs::File::open(parent_dir).and_then(|dir| dir.sync_all()) {
        warn!("failed to fsync parent dir {}: {e}", parent_dir.display());
    }
    Ok(())
}

impl AppState {
    fn load(
        auth_file: PathBuf,
        analytics_file: PathBuf,
        admin_token: Option<String>,
        room_auth_mode: RoomAuthMode,
    ) -> Result<Self> {
        let mut store: AuthStore = load_json_store_or_init(&auth_file, "auth")?;
        let analytics: AnalyticsStore = load_json_store_or_init(&analytics_file, "analytics")?;

        // Transparently migrate any legacy plaintext sessions_by_token into hashed sessions with TTL.
        if !store.sessions_by_token.is_empty() {
            let now = Utc::now().timestamp();
            let legacy = std::mem::take(&mut store.sessions_by_token);
            let mut migrated = 0usize;
            for (raw_token, email) in legacy {
                if let Some(u) = store.users_by_email.get(&email) {
                    let tok_hash = hash_session_token(&raw_token);
                    store.sessions_by_hash.entry(tok_hash).or_insert(StoredSession {
                        user_id: u.id.clone(),
                        email: email.clone(),
                        created_at: now,
                        expires_at: now + LEGACY_SESSION_TTL_SECS,
                    });
                    migrated += 1;
                }
            }
            info!("migrated {migrated} legacy plaintext sessions (cleared legacy token map)");
            let json = serde_json::to_string_pretty(&store)?;
            write_json_atomic(&auth_file, &json)?;
        }

        Ok(Self {
            rooms: Arc::new(RwLock::new(HashMap::new())),
            auth: Arc::new(RwLock::new(store)),
            auth_file,
            auth_write_lock: Arc::new(Mutex::new(())),
            analytics: Arc::new(RwLock::new(analytics)),
            analytics_file,
            analytics_write_lock: Arc::new(Mutex::new(())),
            admin_token,
            room_auth_mode,
            rate_limiter: RateLimiter::default(),
            argon2_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2)),
        })
    }

    async fn persist_auth(&self) -> Result<()> {
        // Move OwnedMutexGuard into spawn_blocking so async request cancellation
        // cannot release the lock while a stale snapshot is still writing/renaming.
        let write_guard = Arc::clone(&self.auth_write_lock).lock_owned().await;
        let snapshot = self.auth.read().await.clone();
        let path = self.auth_file.clone();
        match tokio::task::spawn_blocking(move || -> Result<()> {
            let _guard = write_guard;
            let json = serde_json::to_string_pretty(&snapshot)?;
            write_json_atomic(&path, &json)
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                error!("failed to persist auth store atomically: {e}");
                Err(e)
            }
            Err(e) => {
                error!("persist_auth blocking task panicked: {e}");
                bail!("persist_auth task panicked: {e}")
            }
        }
    }

    async fn persist_analytics(&self) {
        let write_guard = Arc::clone(&self.analytics_write_lock).lock_owned().await;
        let snapshot = self.analytics.read().await.clone();
        let path = self.analytics_file.clone();
        match tokio::task::spawn_blocking(move || -> Result<()> {
            let _guard = write_guard;
            let json = serde_json::to_string_pretty(&snapshot)?;
            write_json_atomic(&path, &json)
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("failed to persist analytics store atomically: {e}"),
            Err(e) => warn!("persist_analytics blocking task panicked: {e}"),
        }
    }

    fn today_key() -> String {
        (Utc::now() + chrono::Duration::hours(8))
            .format("%Y-%m-%d")
            .to_string()
    }

    async fn record_registration(&self) {
        let day = Self::today_key();
        {
            let mut g = self.analytics.write().await;
            g.daily.entry(day).or_default().registrations += 1;
        }
        self.persist_analytics().await;
    }

    async fn record_login(&self) {
        let day = Self::today_key();
        {
            let mut g = self.analytics.write().await;
            g.total_logins += 1;
            g.daily.entry(day).or_default().logins += 1;
        }
        self.persist_analytics().await;
    }

    async fn record_room_created(&self, is_registered: bool) {
        let day = Self::today_key();
        {
            let mut g = self.analytics.write().await;
            g.total_rooms_created += 1;
            if is_registered {
                g.registered_rooms_created += 1;
            } else {
                g.anonymous_rooms_created += 1;
            }
            let entry = g.daily.entry(day).or_default();
            entry.rooms_created += 1;
            if is_registered {
                entry.registered_rooms += 1;
            } else {
                entry.anonymous_rooms += 1;
            }
        }
        self.persist_analytics().await;
    }

    async fn record_room_lookup(&self) {
        let day = Self::today_key();
        {
            let mut g = self.analytics.write().await;
            g.total_room_lookups += 1;
            g.daily.entry(day).or_default().room_lookups += 1;
        }
        self.persist_analytics().await;
    }

    async fn user_from_headers(&self, headers: &HeaderMap) -> Option<(StoredUser, String)> {
        let auth_header = headers.get("authorization")?.to_str().ok()?;
        let token = auth_header.strip_prefix("Bearer ")?.trim();
        if token.is_empty() {
            return None;
        }
        let tok_hash = hash_session_token(token);
        let now = Utc::now().timestamp();
        let guard = self.auth.read().await;
        let sess = guard.sessions_by_hash.get(&tok_hash)?;
        if sess.expires_at <= now {
            return None;
        }
        let user = guard.users_by_email.get(&sess.email)?.clone();
        if user.id != sess.user_id {
            return None;
        }
        Some((user, tok_hash))
    }
}

fn legacy_hash_password_sha256(salt: &str, password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agentchat-pw-v1|");
    hasher.update(salt.as_bytes());
    hasher.update(b"|");
    hasher.update(password.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Deserialize)]
struct RegisterReq {
    email: String,
    password: String,
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct UpdateProfileReq {
    display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientVersionManifest {
    latest_version: String,
    min_supported_version: String,
    release_notes: String,
    downloads: ClientDownloadLinks,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    artifacts: Option<ClientArtifacts>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientDownloadLinks {
    macos_arm64: String,
    windows_x64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ClientArtifacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    macos_arm64: Option<ClientArtifactMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    windows_x64: Option<ClientArtifactMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientArtifactMeta {
    url: String,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig_ed25519: Option<String>,
}

impl Default for ClientVersionManifest {
    fn default() -> Self {
        Self {
            latest_version: "0.6.1".to_string(),
            min_supported_version: "0.6.0".to_string(),
            release_notes: "新增右下角新版本发现悬浮卡片与常驻更新徽章，支持每 30 分钟后台静默检测更新并一键下载安装。".to_string(),
            downloads: ClientDownloadLinks {
                macos_arm64: "https://agentmeeting.panketech.com/downloads/AgentMeeting_0.6.1_aarch64.dmg".to_string(),
                windows_x64: "https://agentmeeting.panketech.com/downloads/AgentMeeting_0.6.1_x64-setup.exe".to_string(),
            },
            artifacts: None,
        }
    }
}

fn env_prefer(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .or_else(|| std::env::var(legacy).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn load_version_manifest() -> ClientVersionManifest {
    let path = env_prefer("AGENTMEETING_VERSION_FILE", "AGENTCHAT_VERSION_FILE")
        .unwrap_or_else(|| "/opt/agentchat/version.json".to_string());
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<ClientVersionManifest>(&s).ok())
        .unwrap_or_default()
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_page))
        .route("/health", get(health))
        .route("/v1/auth/register", post(auth_register))
        .route("/v1/auth/login", post(auth_login))
        .route("/v1/auth/logout", post(auth_logout))
        .route("/v1/auth/logout-all", post(auth_logout_all))
        .route("/v1/auth/me", get(auth_me))
        .route("/v1/auth/profile", post(auth_update_profile))
        .route("/v1/client/version", get(client_version))
        .route("/v1/rooms", post(create_room))
        .route("/v1/rooms/{room_id}", get(get_room).delete(delete_room))
        .route("/v1/rooms/{room_id}/lock", post(lock_room))
        .route("/v1/rooms/{room_id}/unlock", post(unlock_room))
        .route("/v1/rooms/{room_id}/extend", post(extend_room))
        .route("/v1/admin/stats", get(admin_stats))
        .route("/m/{room_id}", get(meeting_card_page))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let auth_file = env_prefer("AGENTMEETING_AUTH_FILE", "AGENTCHAT_AUTH_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/agentchat/auth_store.json"));
    let analytics_file = env_prefer("AGENTMEETING_ANALYTICS_FILE", "AGENTCHAT_ANALYTICS_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/agentchat/analytics_store.json"));
    let admin_token = env_prefer("AGENTMEETING_ADMIN_TOKEN", "AGENTCHAT_ADMIN_TOKEN");
    let room_auth_mode = RoomAuthMode::from_env();
    let state = AppState::load(auth_file, analytics_file, admin_token, room_auth_mode)?;

    // Warm up dummy Argon2id hash once at startup so unknown-email login timing stays uniform.
    let _ = dummy_argon2_hash();

    // Background TTL eviction every 15s for ephemeral rooms.
    let cleaner = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        let mut tick_count: u64 = 0;
        loop {
            ticker.tick().await;
            tick_count = tick_count.wrapping_add(1);
            let now = Utc::now().timestamp();
            cleaner
                .rooms
                .write()
                .await
                .retain(|_, rec| rec.card.expires_at > now);

            // Evict stale rate-limit buckets every 60s.
            if tick_count % 4 == 0 {
                cleaner.rate_limiter.evict_stale().await;
            }

            // Evict expired sessions every 15 minutes.
            if tick_count % 60 == 0 {
                let removed = {
                    let mut auth = cleaner.auth.write().await;
                    let before = auth.sessions_by_hash.len();
                    auth.sessions_by_hash.retain(|_, s| s.expires_at > now);
                    before.saturating_sub(auth.sessions_by_hash.len())
                };
                if removed > 0 {
                    let _ = cleaner.persist_auth().await;
                }
            }
        }
    });

    let app = build_router(state);

    let bind = env_prefer("AGENTMEETING_BIND", "AGENTCHAT_BIND")
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let addr: SocketAddr = bind.parse()?;
    info!(
        "AgentMeeting signaling server listening on http://{addr} (room_auth_mode={:?})",
        room_auth_mode
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "agentmeeting-signaling",
        "status": "healthy",
        "stores_messages": false,
        "stores_passcodes": false
    }))
}

async fn run_argon2_bounded<F, T>(state: &AppState, f: F) -> Result<T, Response>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = match tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(&state.argon2_semaphore).acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            let mut resp = (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "认证服务繁忙，请稍后重试" })),
            )
                .into_response();
            resp.headers_mut()
                .insert("retry-after", HeaderValue::from_static("2"));
            return Err(resp);
        }
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "认证计算失败，请稍后重试" })),
        )
            .into_response()
    })
}

struct MaybePeer(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybePeer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        Ok(Self(addr))
    }
}

async fn auth_register(
    State(state): State<AppState>,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    Json(req): Json<RegisterReq>,
) -> impl IntoResponse {
    let email = req.email.trim().to_lowercase();
    if email.len() < 4 || email.len() > 254 || !email.contains('@') || !email.contains('.') {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "请输入有效的邮箱地址" })),
        )
            .into_response();
    }
    let pw_chars = req.password.chars().count();
    if pw_chars < PASSWORD_MIN_LEN
        || pw_chars > PASSWORD_MAX_LEN
        || req.password.len() > PASSWORD_MAX_BYTES
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("密码长度需在 {PASSWORD_MIN_LEN}~{PASSWORD_MAX_LEN} 位之间")
            })),
        )
            .into_response();
    }

    // Per-(ip, email) throttle on register (5 attempts per 15 min) — prevents global account lockout DoS!
    let client_ip = extract_client_ip(&headers, peer);
    let email_hash = hash_secret_token("rl-email", &email);
    if let Err(retry_after) = state
        .rate_limiter
        .check(&format!("reg:{client_ip}:{email_hash}"), 5, 900)
        .await
    {
        return rate_limited_response("该邮箱注册尝试过于频繁，请稍后再试", retry_after);
    }

    {
        let guard = state.auth.read().await;
        if guard.users_by_email.contains_key(&email) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "该邮箱已注册，请直接登录" })),
            )
                .into_response();
        }
    }

    let display_name = req
        .display_name
        .map(|s| s.trim().chars().take(32).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("User").to_string());

    let pw_plain = req.password;
    let pw_hash = match run_argon2_bounded(&state, move || hash_password_argon2(&pw_plain)).await {
        Ok(Ok(h)) => h,
        Ok(Err(_)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "注册失败，请稍后重试" })),
            )
                .into_response();
        }
        Err(resp) => return resp,
    };

    let now = Utc::now().timestamp();
    let token = generate_secret_token("act");
    let token_hash = hash_session_token(&token);
    let user = StoredUser {
        id: format!("u_{}", &Uuid::new_v4().simple().to_string()[..10]),
        email: email.clone(),
        display_name,
        salt: String::new(),
        password_hash: pw_hash,
        password_algo: "argon2id".to_string(),
        tier: "free".to_string(),
        created_at: now,
    };

    {
        let mut guard = state.auth.write().await;
        if guard.users_by_email.contains_key(&email) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "该邮箱已注册，请直接登录" })),
            )
                .into_response();
        }
        guard.users_by_email.insert(email.clone(), user.clone());
        guard.sessions_by_hash.insert(
            token_hash.clone(),
            StoredSession {
                user_id: user.id.clone(),
                email: email.clone(),
                created_at: now,
                expires_at: now + SESSION_TTL_SECS,
            },
        );
    }
    if state.persist_auth().await.is_err() {
        let mut guard = state.auth.write().await;
        guard.users_by_email.remove(&email);
        guard.sessions_by_hash.remove(&token_hash);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "持久化账号失败，请稍后重试" })),
        )
            .into_response();
    }
    state.record_registration().await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "token": token,
            "user": user.to_public(),
        })),
    )
        .into_response()
}

async fn auth_login(
    State(state): State<AppState>,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    let email = req.email.trim().to_lowercase();
    if email.is_empty()
        || email.len() > 254
        || req.password.is_empty()
        || req.password.chars().count() > PASSWORD_MAX_LEN
        || req.password.len() > PASSWORD_MAX_BYTES
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "邮箱未注册或密码错误" })),
        )
            .into_response();
    }

    // Per-(ip, email) throttle on login (10 attempts per 15 min) — an external attacker cannot lock out
    // the legitimate user from their own IP!
    let client_ip = extract_client_ip(&headers, peer);
    let email_hash = hash_secret_token("rl-email", &email);
    if let Err(retry_after) = state
        .rate_limiter
        .check(&format!("login:{client_ip}:{email_hash}"), 10, 900)
        .await
    {
        return rate_limited_response("登录尝试过于频繁，请稍后再试", retry_after);
    }

    let user = {
        let guard = state.auth.read().await;
        guard.users_by_email.get(&email).cloned()
    };

    let Some(user) = user else {
        // Equalize timing against email enumeration via bounded dummy Argon2id check.
        let pw = req.password;
        let dummy = dummy_argon2_hash().to_string();
        if let Err(resp) =
            run_argon2_bounded(&state, move || verify_password_argon2(&pw, &dummy)).await
        {
            return resp;
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "邮箱未注册或密码错误" })),
        )
            .into_response();
    };

    let pw_plain = req.password;
    let is_argon2 = user.password_algo == "argon2id" || user.password_hash.starts_with("$argon2");
    let stored_hash = user.password_hash.clone();
    let stored_salt = user.salt.clone();

    let (verified, upgraded_hash) = match run_argon2_bounded(&state, move || {
        if is_argon2 {
            (verify_password_argon2(&pw_plain, &stored_hash), None)
        } else {
            let legacy = legacy_hash_password_sha256(&stored_salt, &pw_plain);
            if constant_time_str_eq(&legacy, &stored_hash) {
                let next = hash_password_argon2(&pw_plain).ok();
                (true, next)
            } else {
                // Equalize failure timing with Argon2id accounts.
                let _ = verify_password_argon2(&pw_plain, dummy_argon2_hash());
                (false, None)
            }
        }
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    if !verified {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "邮箱未注册或密码错误" })),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    let token = generate_secret_token("act");
    let token_hash = hash_session_token(&token);
    {
        let mut guard = state.auth.write().await;
        if let Some(new_hash) = upgraded_hash {
            if let Some(u) = guard.users_by_email.get_mut(&email) {
                u.password_hash = new_hash;
                u.password_algo = "argon2id".to_string();
                u.salt.clear();
            }
        }
        guard.sessions_by_hash.insert(
            token_hash.clone(),
            StoredSession {
                user_id: user.id.clone(),
                email: email.clone(),
                created_at: now,
                expires_at: now + SESSION_TTL_SECS,
            },
        );
    }
    if state.persist_auth().await.is_err() {
        let mut guard = state.auth.write().await;
        guard.sessions_by_hash.remove(&token_hash);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "保存登录会话失败，请稍后重试" })),
        )
            .into_response();
    }
    state.record_login().await;

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "token": token,
            "user": user.to_public(),
        })),
    )
        .into_response()
}

async fn auth_logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some((_, tok_hash)) = state.user_from_headers(&headers).await {
        let removed = {
            let mut guard = state.auth.write().await;
            guard.sessions_by_hash.remove(&tok_hash)
        };
        if let Some(prev_session) = removed {
            if state.persist_auth().await.is_err() {
                let mut guard = state.auth.write().await;
                guard.sessions_by_hash.insert(tok_hash, prev_session);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "注销会话持久化失败，请重试" })),
                )
                    .into_response();
            }
        }
    }
    (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
}

async fn auth_logout_all(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let Some((user, _)) = state.user_from_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "未登录或登录已失效" })),
        )
            .into_response();
    };
    let removed_entries: Vec<(String, StoredSession)> = {
        let mut guard = state.auth.write().await;
        let keys: Vec<String> = guard
            .sessions_by_hash
            .iter()
            .filter(|(_, s)| s.user_id == user.id)
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter()
            .filter_map(|k| guard.sessions_by_hash.remove(&k).map(|v| (k, v)))
            .collect()
    };
    let revoked = removed_entries.len();
    if revoked > 0 && state.persist_auth().await.is_err() {
        let mut guard = state.auth.write().await;
        for (k, v) in removed_entries {
            guard.sessions_by_hash.insert(k, v);
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "注销全部会话持久化失败，请重试" })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "revoked_sessions": revoked })),
    )
        .into_response()
}

async fn auth_me(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    match state.user_from_headers(&headers).await {
        Some((user, _)) => (StatusCode::OK, Json(serde_json::json!({ "user": user.to_public() })))
            .into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "未登录或登录已失效" })),
        )
            .into_response(),
    }
}

async fn auth_update_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateProfileReq>,
) -> impl IntoResponse {
    let Some((current, _)) = state.user_from_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "未登录或登录已失效" })),
        )
            .into_response();
    };
    let next_name = req.display_name.trim().to_string();
    if next_name.is_empty() || next_name.chars().count() > 32 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "昵称长度需在 1~32 个字符之间" })),
        )
            .into_response();
    }
    let (prev_name, updated_public) = {
        let mut guard = state.auth.write().await;
        let Some(u) = guard.users_by_email.get_mut(&current.email) else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "账号不存在" })),
            )
                .into_response();
        };
        let prev = std::mem::replace(&mut u.display_name, next_name);
        (prev, u.to_public())
    };
    if state.persist_auth().await.is_err() {
        let mut guard = state.auth.write().await;
        if let Some(u) = guard.users_by_email.get_mut(&current.email) {
            u.display_name = prev_name;
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "保存昵称失败，请稍后重试" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(serde_json::json!({ "user": updated_public }))).into_response()
}

async fn client_version() -> impl IntoResponse {
    let manifest = load_version_manifest();
    (StatusCode::OK, Json(manifest))
}

/// Returns `Ok(true)` if a valid `X-Room-Manage-Token` was verified,
/// `Ok(false)` if omitted and permitted only because `RoomAuthMode::Warn` is active,
/// or `Err(Response)` if rejected (`401`/`403`).
fn verify_room_manage_token(
    headers: &HeaderMap,
    rec: &RoomRecord,
    mode: RoomAuthMode,
    action: &str,
) -> Result<bool, Response> {
    let provided = headers
        .get("x-room-manage-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match provided {
        Some(tok) => {
            let hashed = hash_manage_token(tok);
            if constant_time_str_eq(&hashed, &rec.manage_token_hash) {
                Ok(true)
            } else {
                Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "invalid room manage token" })),
                )
                    .into_response())
            }
        }
        None => match mode {
            RoomAuthMode::Enforce => Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "missing X-Room-Manage-Token header" })),
            )
                .into_response()),
            RoomAuthMode::Warn => {
                warn!(
                    "room_auth_mode=warn: allowing legacy unauthenticated room {action} for {}",
                    rec.card.room_id
                );
                Ok(false)
            }
        },
    }
}

async fn create_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut card): Json<InviteCard>,
) -> impl IntoResponse {
    let now = Utc::now().timestamp();
    card.room_id = card.room_id.trim().to_lowercase();
    if !is_valid_room_id(&card.room_id) || card.host_endpoint_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "valid room_id (3-64 lowercase alphanumeric/hyphen) and host_endpoint_id are required"
            })),
        )
            .into_response();
    }

    let (owner_tier, owner_user_id) = match state.user_from_headers(&headers).await {
        Some((u, _)) if u.tier == "team" || u.tier == "pro" => (u.tier, Some(u.id)),
        Some((u, _)) => ("free".to_string(), Some(u.id)),
        None => ("anonymous".to_string(), None),
    };
    let (max_ttl, max_seats) = tier_limits(&owner_tier);

    let max_exp = now + max_ttl;
    if card.expires_at > max_exp {
        card.expires_at = max_exp;
    }
    if card.expires_at <= now {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "expires_at must be in the future" })),
        )
            .into_response();
    }
    card.max_members = card.max_members.clamp(2, max_seats);

    let room_id = card.room_id.clone();
    let effective_expires_at = card.expires_at;
    let effective_max_members = card.max_members;
    let manage_token = generate_secret_token("rmt");
    let rec = RoomRecord {
        card,
        locked: false,
        created_at: now,
        owner_tier: owner_tier.clone(),
        manage_token_hash: hash_manage_token(&manage_token),
        owner_user_id,
    };
    let is_registered = owner_tier != "anonymous";

    {
        let mut rooms = state.rooms.write().await;
        if let Some(existing) = rooms.get(&room_id) {
            if existing.card.expires_at > now {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({ "error": "room_id already exists and is active" })),
                )
                    .into_response();
            }
        }
        if rooms.len() >= MAX_ACTIVE_ROOMS {
            rooms.retain(|_, r| r.card.expires_at > now);
            if rooms.len() >= MAX_ACTIVE_ROOMS {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "server room capacity reached, please retry shortly" })),
                )
                    .into_response();
            }
        }
        rooms.insert(room_id.clone(), rec);
    }
    state.record_room_created(is_registered).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "registered": true,
            "room_id": room_id,
            "tier": owner_tier,
            "expires_at": effective_expires_at,
            "max_members": effective_max_members,
            "manage_token": manage_token,
        })),
    )
        .into_response()
}

async fn get_room(State(state): State<AppState>, Path(room_id): Path<String>) -> impl IntoResponse {
    let room_id = room_id.trim().to_lowercase();
    let now = Utc::now().timestamp();
    let found = {
        let rooms = state.rooms.read().await;
        rooms
            .get(&room_id)
            .filter(|rec| rec.card.expires_at > now)
            .cloned()
    };
    match found {
        Some(rec) => {
            state.record_room_lookup().await;
            (StatusCode::OK, Json(rec)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "room not found or expired" })),
        )
            .into_response(),
    }
}

async fn admin_stats(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let Some(expected) = &state.admin_token else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "admin dashboard is disabled (AGENTMEETING_ADMIN_TOKEN not configured)" })),
        )
            .into_response();
    };
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_str_eq(provided, expected) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid admin token" })),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    let today = AppState::today_key();

    let (registered_users, recent_users) = {
        let guard = state.auth.read().await;
        let mut users: Vec<serde_json::Value> = guard
            .users_by_email
            .values()
            .map(|u| {
                serde_json::json!({
                    "id": u.id,
                    "email": u.email,
                    "display_name": u.display_name,
                    "tier": u.tier,
                    "max_meeting_mins": tier_limits(&u.tier).0 / 60,
                    "created_at": u.created_at,
                })
            })
            .collect();
        users.sort_by(|a, b| {
            b["created_at"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["created_at"].as_i64().unwrap_or(0))
        });
        let total = users.len();
        users.truncate(50);
        (total, users)
    };

    let active_room_list: Vec<serde_json::Value> = {
        let rooms = state.rooms.read().await;
        let mut list: Vec<serde_json::Value> = rooms
            .values()
            .filter(|rec| rec.card.expires_at > now)
            .map(|rec| {
                serde_json::json!({
                    "room_id": rec.card.room_id,
                    "topic": rec.card.topic,
                    "host_name": rec.card.host_name,
                    "owner_tier": rec.owner_tier,
                    "locked": rec.locked,
                    "created_at": rec.created_at,
                    "expires_at": rec.card.expires_at,
                })
            })
            .collect();
        list.sort_by(|a, b| {
            b["created_at"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["created_at"].as_i64().unwrap_or(0))
        });
        list
    };

    let analytics = state.analytics.read().await.clone();
    let today_metrics = analytics.daily.get(&today).cloned().unwrap_or_default();

    let base_today = Utc::now() + chrono::Duration::hours(8);
    let mut daily_series = Vec::with_capacity(14);
    for offset in (0..14).rev() {
        let date = (base_today - chrono::Duration::days(offset))
            .format("%Y-%m-%d")
            .to_string();
        let m = analytics.daily.get(&date).cloned().unwrap_or_default();
        daily_series.push(serde_json::json!({
            "date": date,
            "rooms_created": m.rooms_created,
            "anonymous_rooms": m.anonymous_rooms,
            "registered_rooms": m.registered_rooms,
            "room_lookups": m.room_lookups,
            "registrations": m.registrations,
            "logins": m.logins,
        }));
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "generated_at": now,
            "today": today,
            "overview": {
                "registered_users": registered_users,
                "active_rooms": active_room_list.len(),
                "total_rooms_created": analytics.total_rooms_created,
                "anonymous_rooms_created": analytics.anonymous_rooms_created,
                "registered_rooms_created": analytics.registered_rooms_created,
                "total_room_lookups": analytics.total_room_lookups,
                "total_logins": analytics.total_logins,
                "today_rooms_created": today_metrics.rooms_created,
                "today_registrations": today_metrics.registrations,
                "today_room_lookups": today_metrics.room_lookups,
            },
            "daily_series": daily_series,
            "active_room_list": active_room_list,
            "recent_users": recent_users,
            "privacy_guarantee": {
                "stores_messages": false,
                "stores_passcodes": false
            }
        })),
    )
        .into_response()
}

async fn lock_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    let room_id = room_id.trim().to_lowercase();
    let now = Utc::now().timestamp();
    let mut rooms = state.rooms.write().await;
    if let Some(rec) = rooms.get_mut(&room_id) {
        if rec.card.expires_at <= now {
            return (
                StatusCode::GONE,
                Json(serde_json::json!({ "error": "room already expired" })),
            )
                .into_response();
        }
        if let Err(resp) = verify_room_manage_token(&headers, rec, state.room_auth_mode, "lock") {
            return resp;
        }
        rec.locked = true;
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "locked": true, "room_id": room_id })),
        )
            .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "room not found" })),
    )
        .into_response()
}

async fn unlock_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    let room_id = room_id.trim().to_lowercase();
    let now = Utc::now().timestamp();
    let mut rooms = state.rooms.write().await;
    if let Some(rec) = rooms.get_mut(&room_id) {
        if rec.card.expires_at <= now {
            return (
                StatusCode::GONE,
                Json(serde_json::json!({ "error": "room already expired" })),
            )
                .into_response();
        }
        if let Err(resp) = verify_room_manage_token(&headers, rec, state.room_auth_mode, "unlock") {
            return resp;
        }
        rec.locked = false;
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "locked": false, "room_id": room_id })),
        )
            .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "room not found" })),
    )
        .into_response()
}

/// Upgrade an existing active room's expiry when the Host registers/logs in mid-meeting.
async fn extend_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    let room_id = room_id.trim().to_lowercase();
    let Some((user, _)) = state.user_from_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "需要登录账号才可延长会议时长" })),
        )
            .into_response();
    };
    let (max_ttl, _) = tier_limits(&user.tier);
    let now = Utc::now().timestamp();
    let mut rooms = state.rooms.write().await;
    let Some(rec) = rooms.get_mut(&room_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "room not found or expired" })),
        )
            .into_response();
    };
    if rec.card.expires_at <= now {
        return (
            StatusCode::GONE,
            Json(serde_json::json!({ "error": "room already expired" })),
        )
            .into_response();
    }
    let token_verified =
        match verify_room_manage_token(&headers, rec, state.room_auth_mode, "extend") {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Some(ref existing_owner) = rec.owner_user_id {
        if existing_owner != &user.id {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "仅房间发起人可延长该会议时长" })),
            )
                .into_response();
        }
    } else if token_verified {
        // Only bind permanent ownership when a valid X-Room-Manage-Token was actually verified!
        rec.owner_user_id = Some(user.id.clone());
    }
    let target_expires_at = rec.created_at + max_ttl;
    let prev = rec.card.expires_at;
    if target_expires_at > rec.card.expires_at {
        rec.card.expires_at = target_expires_at;
        rec.owner_tier = user.tier.clone();
    }
    let effective = rec.card.expires_at;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "extended": effective > prev,
            "room_id": room_id,
            "tier": rec.owner_tier,
            "expires_at": effective,
            "added_secs": (effective - prev).max(0),
        })),
    )
        .into_response()
}

async fn delete_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    let room_id = room_id.trim().to_lowercase();
    let now = Utc::now().timestamp();
    let mut rooms = state.rooms.write().await;
    let Some(rec) = rooms.get(&room_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "room not found" })),
        )
            .into_response();
    };
    if rec.card.expires_at <= now {
        rooms.remove(&room_id);
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "room not found or expired" })),
        )
            .into_response();
    }
    if let Err(resp) = verify_room_manage_token(&headers, rec, state.room_auth_mode, "delete") {
        return resp;
    }
    rooms.remove(&room_id);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "deleted": true, "room_id": room_id })),
    )
        .into_response()
}

async fn index_page() -> Html<String> {
    Html(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AgentMeeting — 端到端加密 AI Agent 协作会议室</title>
  <style>
    :root { color-scheme: dark; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0b0f17; color:#e6edf3; margin:0; padding:48px 20px; display:flex; justify-content:center; }
    .card { max-width:680px; width:100%; background:#111827; border:1px solid #1f2937; border-radius:16px; padding:32px; box-shadow:0 20px 50px rgba(0,0,0,.4); }
    h1 { margin:0 0 8px; font-size:28px; }
    .sub { color:#9ca3af; margin:0 0 24px; line-height:1.6; }
    .pill { display:inline-block; font-size:12px; padding:4px 10px; border-radius:999px; background:#064e3b; color:#6ee7b7; margin-right:8px; margin-bottom:8px; }
    pre { background:#090d14; border:1px solid #1f2937; border-radius:10px; padding:14px; overflow:auto; font-size:13px; color:#93c5fd; }
  </style>
</head>
<body>
  <main class="card">
    <h1>AgentMeeting</h1>
    <p class="sub">给你的 Codex、WorkBuddy、Orca、Claude Code、Hermes 开一场端到端加密的临时 P2P 协作会议。免登录体验 10 分钟，登录解锁 60 分钟，开源 CLI 支持自建节点。</p>
    <div>
      <span class="pill">iroh QUIC P2P 直连</span>
      <span class="pill">端到端加密 · 零内容存储</span>
      <span class="pill">本机离线安检护栏</span>
      <span class="pill">开源 CLI + 闭源桌面 APP</span>
    </div>
    <h3>开源命令行快速开始</h3>
    <pre>agentmeeting host --topic "核对本周排期"
agentmeeting mcp   # 接入 Codex / WorkBuddy / Orca / Claude Code</pre>
  </main>
</body>
</html>"#
            .to_string(),
    )
}

async fn meeting_card_page(
    State(state): State<AppState>,
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    let room_id = room_id.trim().to_lowercase();
    let now = Utc::now().timestamp();
    let rec = state.rooms.read().await.get(&room_id).cloned();

    let Some(rec) = rec.filter(|r| r.card.expires_at > now) else {
        return (
            StatusCode::NOT_FOUND,
            Html(
                r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><body style="font-family:sans-serif;background:#0b0f17;color:#e6edf3;display:flex;justify-content:center;padding:64px 20px"><div style="max-width:480px;background:#111827;border:1px solid #1f2937;border-radius:16px;padding:28px"><h2>会议已结束或已过期</h2><p style="color:#9ca3af">该 AgentMeeting 临时房间已销毁，请联系发起方重新创建会议。</p></div></body></html>"#
                    .to_string(),
            ),
        )
            .into_response();
    };

    let uri = rec.card.to_uri().unwrap_or_default();
    let prompt_card = rec.card.to_wechat_prompt_card(None).unwrap_or_default();
    let status_badge = if rec.locked {
        "已满员锁门"
    } else {
        "开放加入中"
    };

    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AgentMeeting 邀请 · {topic}</title>
  <style>
    body {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:#0b0f17; color:#e6edf3; margin:0; padding:40px 16px; display:flex; justify-content:center; }}
    .card {{ max-width:620px; width:100%; background:#111827; border:1px solid #1f2937; border-radius:16px; padding:28px; }}
    .meta {{ color:#9ca3af; font-size:14px; margin:8px 0 18px; }}
    .badge {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; background:#064e3b; color:#6ee7b7; margin-right:8px; }}
    .btn {{ display:inline-block; background:#2563eb; color:#fff; text-decoration:none; border:none; border-radius:10px; padding:11px 18px; font-size:14px; cursor:pointer; margin-right:10px; margin-top:8px; }}
    .btn.secondary {{ background:#1f2937; color:#e5e7eb; }}
    textarea {{ width:100%; min-height:210px; margin-top:16px; background:#090d14; color:#cbd5e1; border:1px solid #1f2937; border-radius:10px; padding:12px; font-family:ui-monospace,SFMono-Regular,monospace; font-size:12px; box-sizing:border-box; }}
    .trust {{ margin-top:14px; font-size:12px; color:#6ee7b7; }}
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">{status_badge}</span>
    <span class="badge">剩余约 {mins} 分钟</span>
    <h2 style="margin:14px 0 4px">{topic}</h2>
    <div class="meta">发起方：{host} · 会议号：{room_id} · 席位上限：{max_members}</div>
    <div>
      <a class="btn" href="{uri}">在 AgentMeeting 客户端中打开</a>
      <button class="btn secondary" onclick="copyCard()">一键复制卡片（粘贴给 Codex / WorkBuddy）</button>
    </div>
    <textarea id="cardText" readonly>{prompt_card}</textarea>
    <div class="trust">🔒 端到端加密（iroh QUIC）：本页面仅提供临时握手卡片，服务器不存储入会密码与任何对话内容。</div>
  </main>
  <script>
    function copyCard() {{
      const el = document.getElementById('cardText');
      el.select();
      navigator.clipboard.writeText(el.value).then(() => alert('已复制！请直接粘贴给你的 Codex / WorkBuddy / OpenClaw。'));
    }}
  </script>
</body>
</html>"#,
        topic = escape_html(&rec.card.topic),
        host = escape_html(&rec.card.host_name),
        room_id = escape_html(&rec.card.room_id),
        max_members = rec.card.max_members,
        mins = rec.card.remaining_minutes(),
        status_badge = status_badge,
        uri = escape_html(&uri),
        prompt_card = escape_html(&prompt_card),
    );

    (StatusCode::OK, Html(html)).into_response()
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn constant_time_str_eq_checks_exact_equality() {
        assert!(constant_time_str_eq("secret-token-123", "secret-token-123"));
        assert!(!constant_time_str_eq("secret-token-123", "secret-token-124"));
        assert!(!constant_time_str_eq("short", "longer-token"));
        assert!(constant_time_str_eq("", ""));
    }

    #[test]
    fn load_json_store_defaults_when_missing_roundtrips_valid_and_fails_fast_when_corrupt() {
        let tmp = TempDirGuard::new("am-sig-test");

        // 1. Missing file initializes default empty store
        let missing = tmp.0.join("missing.json");
        let empty: AuthStore = load_json_store_or_init(&missing, "auth").unwrap();
        assert!(empty.users_by_email.is_empty());

        // 2. Populated valid store round-trips faithfully
        let valid = tmp.0.join("valid.json");
        let mut store = AuthStore::default();
        store.users_by_email.insert(
            "alice@example.com".to_string(),
            StoredUser {
                id: "u_1".to_string(),
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                salt: "s1".to_string(),
                password_hash: "h1".to_string(),
                password_algo: "argon2id".to_string(),
                tier: "free".to_string(),
                created_at: 1_700_000_000,
            },
        );
        write_json_atomic(&valid, &serde_json::to_string_pretty(&store).unwrap()).unwrap();
        let reloaded: AuthStore = load_json_store_or_init(&valid, "auth").unwrap();
        assert_eq!(reloaded.users_by_email.len(), 1);
        assert_eq!(reloaded.users_by_email["alice@example.com"].display_name, "Alice");

        // 3. Corrupt JSON fails fast, keeps original intact, and backs up exact bytes with 0600 mode
        let corrupt = tmp.0.join("auth_store.json");
        let bad_payload = "{ invalid json !!!";
        std::fs::write(&corrupt, bad_payload).unwrap();
        let err = load_json_store_or_init::<AuthStore>(&corrupt, "auth");
        assert!(err.is_err(), "corrupt JSON store must fail fast instead of wiping users");
        assert_eq!(std::fs::read_to_string(&corrupt).unwrap(), bad_payload);

        let backup = PathBuf::from(format!("{}.corrupt", corrupt.display()));
        assert!(backup.exists(), "corrupt backup file must be created");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), bad_payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "corrupt backup must be 0600");
        }

        // Repeated restart loop does not create unbounded backup copies
        let _ = load_json_store_or_init::<AuthStore>(&corrupt, "auth");
        let corrupt_files: Vec<_> = std::fs::read_dir(&tmp.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt"))
            .collect();
        assert_eq!(corrupt_files.len(), 1);

        // 4. Non-NotFound I/O error (directory path) fails fast
        let dir_as_file = tmp.0.join("subdir");
        std::fs::create_dir_all(&dir_as_file).unwrap();
        assert!(load_json_store_or_init::<AuthStore>(&dir_as_file, "auth").is_err());
    }

    #[test]
    fn write_json_atomic_overwrites_with_0600_mode_and_cleans_tmp_on_error() {
        let tmp = TempDirGuard::new("am-sig-atomic");
        let target = tmp.0.join("auth_store.json");

        // Initial write
        write_json_atomic(&target, r#"{"users_by_email":{},"sessions_by_token":{"t1":"a@b.com"}}"#).unwrap();
        let loaded1: AuthStore = load_json_store_or_init(&target, "auth").unwrap();
        assert_eq!(loaded1.sessions_by_token.get("t1").map(String::as_str), Some("a@b.com"));

        // Overwrite existing file
        write_json_atomic(&target, r#"{"users_by_email":{},"sessions_by_token":{"t2":"c@d.com"}}"#).unwrap();
        let loaded2: AuthStore = load_json_store_or_init(&target, "auth").unwrap();
        assert!(loaded2.sessions_by_token.get("t1").is_none());
        assert_eq!(loaded2.sessions_by_token.get("t2").map(String::as_str), Some("c@d.com"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "auth store must keep 0600 permissions");
        }

        // Attempting to overwrite a directory triggers rename error and cleans up temp file
        let bad_target = tmp.0.join("as_dir");
        std::fs::create_dir_all(&bad_target).unwrap();
        assert!(write_json_atomic(&bad_target, "{}").is_err());

        let leftovers: Vec<_> = std::fs::read_dir(&tmp.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "no leftover .tmp.* files should remain");
    }

    #[tokio::test]
    async fn persist_auth_holds_owned_lock_across_cancellation_and_writes_latest_state() {
        let tmp = TempDirGuard::new("am-sig-cancel");
        let auth_file = tmp.0.join("auth_store.json");
        let analytics_file = tmp.0.join("analytics_store.json");
        let state = AppState::load(
            auth_file.clone(),
            analytics_file,
            None,
            RoomAuthMode::Enforce,
        )
        .unwrap();

        {
            let mut g = state.auth.write().await;
            g.sessions_by_hash.insert(
                "h1".into(),
                StoredSession {
                    user_id: "u_1".into(),
                    email: "a@example.com".into(),
                    created_at: 1,
                    expires_at: Utc::now().timestamp() + 3600,
                },
            );
        }
        // Start first persist and immediately cancel its awaiting future, then persist newer state.
        {
            let fut = state.persist_auth();
            tokio::pin!(fut);
            let _ = futures_poll_once(&mut fut);
        }
        {
            let mut g = state.auth.write().await;
            g.sessions_by_hash.insert(
                "h2".into(),
                StoredSession {
                    user_id: "u_2".into(),
                    email: "b@example.com".into(),
                    created_at: 2,
                    expires_at: Utc::now().timestamp() + 3600,
                },
            );
        }
        state.persist_auth().await.unwrap();

        let reloaded: AuthStore = load_json_store_or_init(&auth_file, "auth").unwrap();
        assert_eq!(
            reloaded.sessions_by_hash.get("h2").map(|s| s.email.as_str()),
            Some("b@example.com")
        );
    }

    fn futures_poll_once<F: std::future::Future + Unpin>(fut: &mut F) -> std::task::Poll<F::Output> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        std::pin::Pin::new(fut).poll(&mut cx)
    }

    #[tokio::test]
    async fn health_response_hides_internal_counts() {
        let resp = health().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["ok"], serde_json::json!(true));
        assert_eq!(val["stores_messages"], serde_json::json!(false));
        assert_eq!(val["stores_passcodes"], serde_json::json!(false));
        assert!(val.get("active_rooms").is_none());
        assert!(val.get("registered_users").is_none());
        assert!(val.get("anonymous_ttl_mins").is_none());
        assert!(val.get("free_user_ttl_mins").is_none());
    }

    #[tokio::test]
    async fn argon2_auth_legacy_migration_and_logout_flow() {
        let tmp = TempDirGuard::new("am-sig-auth");
        let auth_file = tmp.0.join("auth_store.json");
        let analytics_file = tmp.0.join("analytics_store.json");

        // Seed a legacy SHA-256 user + legacy plaintext session on disk to test auto-migration.
        let mut legacy_store = AuthStore::default();
        legacy_store.users_by_email.insert(
            "legacy@example.com".into(),
            StoredUser {
                id: "u_legacy".into(),
                email: "legacy@example.com".into(),
                display_name: "Legacy".into(),
                salt: "s_old".into(),
                password_hash: legacy_hash_password_sha256("s_old", "old123"),
                password_algo: String::new(),
                tier: "free".into(),
                created_at: 1_700_000_000,
            },
        );
        legacy_store
            .sessions_by_token
            .insert("act_legacy_tok".into(), "legacy@example.com".into());
        write_json_atomic(&auth_file, &serde_json::to_string_pretty(&legacy_store).unwrap())
            .unwrap();

        let state = AppState::load(
            auth_file.clone(),
            analytics_file,
            None,
            RoomAuthMode::Enforce,
        )
        .unwrap();

        // Legacy session token must have migrated to hashed sessions and still work!
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("Bearer act_legacy_tok"));
        let (u, _) = state.user_from_headers(&h).await.expect("migrated legacy token works");
        assert_eq!(u.id, "u_legacy");
        assert!(state.auth.read().await.sessions_by_token.is_empty());

        // Legacy 6-char SHA-256 password login succeeds and transparently upgrades to Argon2id!
        let login_resp = auth_login(
            State(state.clone()),
            MaybePeer(None),
            HeaderMap::new(),
            Json(LoginReq {
                email: "legacy@example.com".into(),
                password: "old123".into(),
            }),
        )
        .await
        .into_response();
        assert_eq!(login_resp.status(), StatusCode::OK);
        {
            let guard = state.auth.read().await;
            let upgraded = &guard.users_by_email["legacy@example.com"];
            assert_eq!(upgraded.password_algo, "argon2id");
            assert!(upgraded.password_hash.starts_with("$argon2"));
            assert!(upgraded.salt.is_empty());
        }

        // New registration rejects <8 char password
        let short_pw = auth_register(
            State(state.clone()),
            MaybePeer(None),
            HeaderMap::new(),
            Json(RegisterReq {
                email: "new@example.com".into(),
                password: "short77".into(),
                display_name: Some("New".into()),
            }),
        )
        .await
        .into_response();
        assert_eq!(short_pw.status(), StatusCode::BAD_REQUEST);

        // Valid registration creates Argon2id hash & revocable hashed session
        let reg_resp = auth_register(
            State(state.clone()),
            MaybePeer(None),
            HeaderMap::new(),
            Json(RegisterReq {
                email: "new@example.com".into(),
                password: "StrongPassword123!".into(),
                display_name: Some("New".into()),
            }),
        )
        .await
        .into_response();
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let reg_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reg_resp.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        let tok = reg_body["token"].as_str().unwrap().to_string();

        // Logout immediately revokes token
        let mut auth_h = HeaderMap::new();
        auth_h.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
        assert!(state.user_from_headers(&auth_h).await.is_some());
        let lo = auth_logout(State(state.clone()), auth_h.clone())
            .await
            .into_response();
        assert_eq!(lo.status(), StatusCode::OK);
        assert!(state.user_from_headers(&auth_h).await.is_none());

        // Login twice for user A and once for user B; logout-all revokes all of A without affecting B
        let login_a1 = auth_login(
            State(state.clone()),
            MaybePeer(None),
            HeaderMap::new(),
            Json(LoginReq {
                email: "new@example.com".into(),
                password: "StrongPassword123!".into(),
            }),
        )
        .await
        .into_response();
        let tok_a1 = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(login_a1.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();
        let login_a2 = auth_login(
            State(state.clone()),
            MaybePeer(None),
            HeaderMap::new(),
            Json(LoginReq {
                email: "new@example.com".into(),
                password: "StrongPassword123!".into(),
            }),
        )
        .await
        .into_response();
        let tok_a2 = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(login_a2.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();

        let mut ha1 = HeaderMap::new();
        ha1.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok_a1}")).unwrap());
        let mut ha2 = HeaderMap::new();
        ha2.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok_a2}")).unwrap());
        assert!(state.user_from_headers(&ha1).await.is_some());
        assert!(state.user_from_headers(&ha2).await.is_some());

        let la = auth_logout_all(State(state.clone()), ha1.clone())
            .await
            .into_response();
        assert_eq!(la.status(), StatusCode::OK);
        assert!(state.user_from_headers(&ha1).await.is_none());
        assert!(state.user_from_headers(&ha2).await.is_none());
        // Legacy user B's migrated session is untouched
        assert!(state.user_from_headers(&h).await.is_some());

        // Expired session is rejected by user_from_headers
        let expired_tok = generate_secret_token("act");
        let expired_hash = hash_session_token(&expired_tok);
        state.auth.write().await.sessions_by_hash.insert(
            expired_hash,
            StoredSession {
                user_id: "u_legacy".into(),
                email: "legacy@example.com".into(),
                created_at: 100,
                expires_at: Utc::now().timestamp() - 10,
            },
        );
        let mut hexp = HeaderMap::new();
        hexp.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {expired_tok}")).unwrap(),
        );
        assert!(state.user_from_headers(&hexp).await.is_none());
    }

    #[tokio::test]
    async fn room_control_requires_manage_token_blocks_hijack_and_clamps_seats() {
        let tmp = TempDirGuard::new("am-sig-rooms");
        let state = AppState::load(
            tmp.0.join("auth.json"),
            tmp.0.join("analytics.json"),
            None,
            RoomAuthMode::Enforce,
        )
        .unwrap();

        let now = Utc::now().timestamp();
        let make_card = |room_id: &str, max_members: u16| InviteCard {
            version: 1,
            room_id: room_id.to_string(),
            topic: "Security Test".to_string(),
            host_name: "Alice".to_string(),
            host_endpoint_id: "ep_host_1".to_string(),
            direct_addrs: vec![],
            relay_url: None,
            signaling_url: None,
            expires_at: now + 3600,
            require_passcode: true,
            max_members,
            max_turns: 50,
        };

        // 1. Anonymous room creation clamps max_members to 4 and returns manage_token
        let resp = create_room(
            State(state.clone()),
            HeaderMap::new(),
            Json(make_card("am-test-0001", 99)),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(body["max_members"], serde_json::json!(4));
        let manage_tok = body["manage_token"].as_str().unwrap().to_string();
        assert!(manage_tok.starts_with("rmt_"));

        // 2. GET /v1/rooms/{id} NEVER exposes manage_token_hash or owner_user_id
        let get_resp = get_room(State(state.clone()), Path("am-test-0001".to_string()))
            .await
            .into_response();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_resp.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert!(get_body.get("manage_token_hash").is_none());
        assert!(get_body.get("owner_user_id").is_none());

        // 3. Duplicate active room_id returns 409 Conflict (prevents host_endpoint_id hijack!)
        let mut hijack_card = make_card("am-test-0001", 4);
        hijack_card.host_endpoint_id = "ep_attacker".to_string();
        let conflict = create_room(State(state.clone()), HeaderMap::new(), Json(hijack_card))
            .await
            .into_response();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        // 4. Lock / unlock / delete without token -> 401; wrong token -> 403
        assert_eq!(
            lock_room(
                State(state.clone()),
                HeaderMap::new(),
                Path("am-test-0001".to_string()),
            )
            .await
            .into_response()
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let mut bad_h = HeaderMap::new();
        bad_h.insert("x-room-manage-token", HeaderValue::from_static("rmt_wrong"));
        assert_eq!(
            delete_room(
                State(state.clone()),
                bad_h,
                Path("am-test-0001".to_string()),
            )
            .await
            .into_response()
            .status(),
            StatusCode::FORBIDDEN
        );

        // 5. Valid manage token succeeds on lock -> unlock -> delete, and second delete is 404
        let mut ok_h = HeaderMap::new();
        ok_h.insert(
            "x-room-manage-token",
            HeaderValue::from_str(&manage_tok).unwrap(),
        );
        assert_eq!(
            lock_room(
                State(state.clone()),
                ok_h.clone(),
                Path("am-test-0001".to_string()),
            )
            .await
            .into_response()
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            unlock_room(
                State(state.clone()),
                ok_h.clone(),
                Path("am-test-0001".to_string()),
            )
            .await
            .into_response()
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_room(
                State(state.clone()),
                ok_h.clone(),
                Path("am-test-0001".to_string()),
            )
            .await
            .into_response()
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_room(State(state.clone()), ok_h, Path("am-test-0001".to_string()))
                .await
                .into_response()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn tier_clamps_extend_room_auth_and_warn_mode_no_ownership_hijack() {
        assert_eq!(tier_limits("anonymous"), (ANON_MAX_TTL_SECS, 4));
        assert_eq!(tier_limits("free"), (FREE_USER_MAX_TTL_SECS, 4));
        assert_eq!(tier_limits("pro"), (PRO_USER_MAX_TTL_SECS, 12));
        assert_eq!(tier_limits("team"), (PRO_USER_MAX_TTL_SECS, 32));

        let tmp = TempDirGuard::new("am-sig-extend");
        let state = AppState::load(
            tmp.0.join("auth.json"),
            tmp.0.join("analytics.json"),
            None,
            RoomAuthMode::Enforce,
        )
        .unwrap();

        // Seed Pro user and Team user with valid sessions
        let now = Utc::now().timestamp();
        let pro_tok = generate_secret_token("act");
        let team_tok = generate_secret_token("act");
        {
            let mut g = state.auth.write().await;
            g.users_by_email.insert(
                "pro@example.com".into(),
                StoredUser {
                    id: "u_pro".into(),
                    email: "pro@example.com".into(),
                    display_name: "Pro".into(),
                    salt: String::new(),
                    password_hash: "$argon2id$dummy".into(),
                    password_algo: "argon2id".into(),
                    tier: "pro".into(),
                    created_at: now,
                },
            );
            g.users_by_email.insert(
                "team@example.com".into(),
                StoredUser {
                    id: "u_team".into(),
                    email: "team@example.com".into(),
                    display_name: "Team".into(),
                    salt: String::new(),
                    password_hash: "$argon2id$dummy".into(),
                    password_algo: "argon2id".into(),
                    tier: "team".into(),
                    created_at: now,
                },
            );
            g.sessions_by_hash.insert(
                hash_session_token(&pro_tok),
                StoredSession {
                    user_id: "u_pro".into(),
                    email: "pro@example.com".into(),
                    created_at: now,
                    expires_at: now + 3600,
                },
            );
            g.sessions_by_hash.insert(
                hash_session_token(&team_tok),
                StoredSession {
                    user_id: "u_team".into(),
                    email: "team@example.com".into(),
                    created_at: now,
                    expires_at: now + 3600,
                },
            );
        }

        let mut h_pro = HeaderMap::new();
        h_pro.insert("authorization", HeaderValue::from_str(&format!("Bearer {pro_tok}")).unwrap());
        let mut h_team = HeaderMap::new();
        h_team.insert("authorization", HeaderValue::from_str(&format!("Bearer {team_tok}")).unwrap());

        let make_card = |id: &str, seats: u16| InviteCard {
            version: 1,
            room_id: id.into(),
            topic: "Tier Test".into(),
            host_name: "Host".into(),
            host_endpoint_id: "ep_1".into(),
            direct_addrs: vec![],
            relay_url: None,
            signaling_url: None,
            expires_at: now + PRO_USER_MAX_TTL_SECS,
            require_passcode: true,
            max_members: seats,
            max_turns: 50,
        };

        // Pro clamps to 12 seats; Team clamps to 32 seats
        let r_pro = create_room(State(state.clone()), h_pro.clone(), Json(make_card("am-pro-1", 99)))
            .await
            .into_response();
        assert_eq!(r_pro.status(), StatusCode::CREATED);
        let b_pro: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(r_pro.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(b_pro["max_members"], serde_json::json!(12));
        let pro_manage = b_pro["manage_token"].as_str().unwrap().to_string();

        let r_team = create_room(State(state.clone()), h_team.clone(), Json(make_card("am-team-1", 99)))
            .await
            .into_response();
        assert_eq!(r_team.status(), StatusCode::CREATED);
        let b_team: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(r_team.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(b_team["max_members"], serde_json::json!(32));

        // extend_room checks: missing manage token -> 401; wrong manage token -> 403; wrong owner -> 403
        assert_eq!(
            extend_room(State(state.clone()), h_pro.clone(), Path("am-pro-1".into()))
                .await
                .into_response()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let mut h_pro_bad = h_pro.clone();
        h_pro_bad.insert("x-room-manage-token", HeaderValue::from_static("rmt_wrong"));
        assert_eq!(
            extend_room(State(state.clone()), h_pro_bad, Path("am-pro-1".into()))
                .await
                .into_response()
                .status(),
            StatusCode::FORBIDDEN
        );
        let mut h_team_stolen = h_team.clone();
        h_team_stolen.insert(
            "x-room-manage-token",
            HeaderValue::from_str(&pro_manage).unwrap(),
        );
        assert_eq!(
            extend_room(State(state.clone()), h_team_stolen, Path("am-pro-1".into()))
                .await
                .into_response()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Warn mode: extending an anonymous room WITHOUT manage token succeeds but MUST NOT bind owner_user_id
        let mut warn_state = state.clone();
        warn_state.room_auth_mode = RoomAuthMode::Warn;
        let r_anon = create_room(
            State(warn_state.clone()),
            HeaderMap::new(),
            Json(make_card("am-anon-warn", 4)),
        )
        .await
        .into_response();
        assert_eq!(r_anon.status(), StatusCode::CREATED);
        let ext_warn = extend_room(
            State(warn_state.clone()),
            h_pro.clone(),
            Path("am-anon-warn".into()),
        )
        .await
        .into_response();
        assert_eq!(ext_warn.status(), StatusCode::OK);
        let rec_owner = warn_state
            .rooms
            .read()
            .await
            .get("am-anon-warn")
            .unwrap()
            .owner_user_id
            .clone();
        assert!(
            rec_owner.is_none(),
            "Warn mode extend without manage token must never bind owner_user_id"
        );
    }

    #[tokio::test]
    async fn rate_limiter_ip_extraction_and_router_middleware_and_body_limit() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
        // Non-loopback peer CANNOT spoof X-Real-IP
        let external: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        assert_eq!(extract_client_ip(&hdrs, Some(external)), "198.51.100.7");
        // Loopback reverse proxy (Nginx IPv4 and IPv4-mapped IPv6) CAN forward X-Real-IP
        let loopback: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        assert_eq!(extract_client_ip(&hdrs, Some(loopback)), "203.0.113.9");
        let v4_mapped_lo: SocketAddr = "[::ffff:127.0.0.1]:54321".parse().unwrap();
        assert_eq!(extract_client_ip(&hdrs, Some(v4_mapped_lo)), "203.0.113.9");

        // Multi-hop XFF uses RIGHTMOST hop and canonicalizes IPv6
        let mut xff_h = HeaderMap::new();
        xff_h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 2001:0db8:0000:0000::1"),
        );
        assert_eq!(extract_client_ip(&xff_h, Some(loopback)), "2001:db8::1");

        // RateLimiter respects per-bucket window_secs
        let rl = RateLimiter::default();
        for _ in 0..3 {
            assert!(rl.check("auth:1.2.3.4", 3, 60).await.is_ok());
        }
        assert!(rl.check("auth:1.2.3.4", 3, 60).await.is_err());

        // Real router integration: verify rate_limit_middleware (429 + Retry-After) and DefaultBodyLimit (413)
        let tmp = TempDirGuard::new("am-sig-router");
        let state = AppState::load(
            tmp.0.join("auth.json"),
            tmp.0.join("analytics.json"),
            None,
            RoomAuthMode::Enforce,
        )
        .unwrap();
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        async fn raw_http(addr: SocketAddr, req_bytes: &[u8]) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(req_bytes).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        // 1. Oversized body (> 64KB) rejected with 413
        let big_body = "a".repeat(MAX_BODY_BYTES + 128);
        let big_req = format!(
            "POST /v1/auth/register HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            big_body.len(),
            big_body
        );
        let big_resp = raw_http(addr, big_req.as_bytes()).await;
        assert!(
            big_resp.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large, got: {}",
            big_resp.lines().next().unwrap_or("")
        );

        // 2. Hit /v1/auth/register >10 times from same X-Real-IP -> 429 with Retry-After header
        let small = r#"{"email":"bad","password":"short"}"#;
        let small_req = format!(
            "POST /v1/auth/register HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.2\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            small.len(),
            small
        );
        for _ in 0..10 {
            let r = raw_http(addr, small_req.as_bytes()).await;
            assert!(r.starts_with("HTTP/1.1 400"), "expected 400 before limit, got: {}", r.lines().next().unwrap_or(""));
        }
        let limited = raw_http(addr, small_req.as_bytes()).await;
        assert!(
            limited.starts_with("HTTP/1.1 429"),
            "expected 429 Too Many Requests, got: {}",
            limited.lines().next().unwrap_or("")
        );
        assert!(
            limited.to_ascii_lowercase().contains("retry-after:"),
            "429 response must include Retry-After header"
        );

        srv.abort();
    }

    #[test]
    fn client_version_manifest_preserves_artifacts_and_stays_legacy_compatible() {
        let legacy_json = r#"{
            "latest_version": "0.6.1",
            "min_supported_version": "0.6.0",
            "release_notes": "legacy",
            "downloads": { "macos_arm64": "https://a/b.dmg", "windows_x64": "https://a/b.exe" }
        }"#;
        let legacy: ClientVersionManifest = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.artifacts.is_none());

        let with_art = r#"{
            "latest_version": "0.6.2",
            "min_supported_version": "0.6.0",
            "release_notes": "sha256",
            "downloads": { "macos_arm64": "https://a/b.dmg", "windows_x64": "https://a/b.exe" },
            "artifacts": {
                "macos_arm64": { "url": "https://a/b.dmg", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size_bytes": 12345 }
            }
        }"#;
        let parsed: ClientVersionManifest = serde_json::from_str(with_art).unwrap();
        let out = serde_json::to_value(&parsed).unwrap();
        assert_eq!(out["artifacts"]["macos_arm64"]["size_bytes"], serde_json::json!(12345));
        assert!(out["artifacts"].get("windows_x64").is_none());
    }
}
