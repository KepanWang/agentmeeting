use agentmeeting_protocol::InviteCard;
use anyhow::{Context, Result, bail};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const ANON_MAX_TTL_SECS: i64 = 10 * 60; // 10 minutes for anonymous trial
const FREE_USER_MAX_TTL_SECS: i64 = 60 * 60; // 60 minutes for logged-in free users
const PRO_USER_MAX_TTL_SECS: i64 = 30 * 86_400; // Long-lived rooms for Pro tier

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RoomRecord {
    card: InviteCard,
    locked: bool,
    created_at: i64,
    owner_tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredUser {
    id: String,
    email: String,
    display_name: String,
    salt: String,
    password_hash: String,
    tier: String, // "free" | "pro"
    created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicUser {
    id: String,
    email: String,
    display_name: String,
    tier: String,
    max_meeting_mins: i64,
}

impl StoredUser {
    fn to_public(&self) -> PublicUser {
        let max_meeting_mins = if self.tier == "pro" { 43_200 } else { 60 };
        PublicUser {
            id: self.id.clone(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            tier: self.tier.clone(),
            max_meeting_mins,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AuthStore {
    users_by_email: HashMap<String, StoredUser>,
    sessions_by_token: HashMap<String, String>, // token -> email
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
    ) -> Result<Self> {
        let store: AuthStore = load_json_store_or_init(&auth_file, "auth")?;
        let analytics: AnalyticsStore = load_json_store_or_init(&analytics_file, "analytics")?;
        Ok(Self {
            rooms: Arc::new(RwLock::new(HashMap::new())),
            auth: Arc::new(RwLock::new(store)),
            auth_file,
            auth_write_lock: Arc::new(Mutex::new(())),
            analytics: Arc::new(RwLock::new(analytics)),
            analytics_file,
            analytics_write_lock: Arc::new(Mutex::new(())),
            admin_token,
        })
    }

    async fn persist_auth(&self) {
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
            Ok(Ok(())) => {}
            Ok(Err(e)) => error!("failed to persist auth store atomically: {e}"),
            Err(e) => error!("persist_auth blocking task panicked: {e}"),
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

    async fn user_from_headers(&self, headers: &HeaderMap) -> Option<StoredUser> {
        let auth_header = headers.get("authorization")?.to_str().ok()?;
        let token = auth_header.strip_prefix("Bearer ")?.trim();
        if token.is_empty() {
            return None;
        }
        let guard = self.auth.read().await;
        let email = guard.sessions_by_token.get(token)?;
        guard.users_by_email.get(email).cloned()
    }
}

fn hash_password(salt: &str, password: &str) -> String {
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientDownloadLinks {
    macos_arm64: String,
    windows_x64: String,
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
    let state = AppState::load(auth_file, analytics_file, admin_token)?;

    // Background TTL eviction every 15s (ephemeral rooms vanish automatically).
    let cleaner = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        loop {
            ticker.tick().await;
            let now = Utc::now().timestamp();
            let mut rooms = cleaner.rooms.write().await;
            rooms.retain(|_, rec| rec.card.expires_at > now);
        }
    });

    let app = Router::new()
        .route("/", get(index_page))
        .route("/health", get(health))
        .route("/v1/auth/register", post(auth_register))
        .route("/v1/auth/login", post(auth_login))
        .route("/v1/auth/me", get(auth_me))
        .route("/v1/auth/profile", post(auth_update_profile))
        .route("/v1/client/version", get(client_version))
        .route("/v1/rooms", post(create_room))
        .route("/v1/rooms/{room_id}", get(get_room).delete(delete_room))
        .route("/v1/rooms/{room_id}/lock", post(lock_room))
        .route("/v1/rooms/{room_id}/extend", post(extend_room))
        .route("/v1/admin/stats", get(admin_stats))
        .route("/m/{room_id}", get(meeting_card_page))
        .with_state(state);

    let bind = env_prefer("AGENTMEETING_BIND", "AGENTCHAT_BIND")
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let addr: SocketAddr = bind.parse()?;
    info!("AgentMeeting signaling server listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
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

async fn auth_register(
    State(state): State<AppState>,
    Json(req): Json<RegisterReq>,
) -> impl IntoResponse {
    let email = req.email.trim().to_lowercase();
    if email.len() < 4 || !email.contains('@') {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "请输入有效的邮箱地址" })),
        )
            .into_response();
    }
    if req.password.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "密码长度至少需要 6 位" })),
        )
            .into_response();
    }

    let display_name = req
        .display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("User").to_string());

    let token = format!("act_{}", Uuid::new_v4().simple());
    let salt = Uuid::new_v4().simple().to_string();
    let user = StoredUser {
        id: format!("u_{}", &Uuid::new_v4().simple().to_string()[..10]),
        email: email.clone(),
        display_name,
        password_hash: hash_password(&salt, &req.password),
        salt,
        tier: "free".to_string(),
        created_at: Utc::now().timestamp(),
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
        guard.sessions_by_token.insert(token.clone(), email);
    }
    state.persist_auth().await;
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
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    let email = req.email.trim().to_lowercase();
    let user = {
        let guard = state.auth.read().await;
        guard.users_by_email.get(&email).cloned()
    };

    let Some(user) = user else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "邮箱未注册或密码错误" })),
        )
            .into_response();
    };

    if !constant_time_str_eq(&hash_password(&user.salt, &req.password), &user.password_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "邮箱未注册或密码错误" })),
        )
            .into_response();
    }

    let token = format!("act_{}", Uuid::new_v4().simple());
    {
        let mut guard = state.auth.write().await;
        guard.sessions_by_token.insert(token.clone(), email);
    }
    state.persist_auth().await;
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

async fn auth_me(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    match state.user_from_headers(&headers).await {
        Some(user) => (StatusCode::OK, Json(serde_json::json!({ "user": user.to_public() })))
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
    let Some(current) = state.user_from_headers(&headers).await else {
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
    let updated_public = {
        let mut guard = state.auth.write().await;
        let Some(u) = guard.users_by_email.get_mut(&current.email) else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "账号不存在" })),
            )
                .into_response();
        };
        u.display_name = next_name;
        u.to_public()
    };
    state.persist_auth().await;
    (StatusCode::OK, Json(serde_json::json!({ "user": updated_public }))).into_response()
}

async fn client_version() -> impl IntoResponse {
    let manifest = load_version_manifest();
    (StatusCode::OK, Json(manifest))
}

async fn create_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut card): Json<InviteCard>,
) -> impl IntoResponse {
    let now = Utc::now().timestamp();
    if card.room_id.trim().is_empty() || card.host_endpoint_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "room_id and host_endpoint_id are required" })),
        )
            .into_response();
    }

    let (owner_tier, max_ttl) = match state.user_from_headers(&headers).await {
        Some(u) if u.tier == "pro" => ("pro".to_string(), PRO_USER_MAX_TTL_SECS),
        Some(_) => ("free".to_string(), FREE_USER_MAX_TTL_SECS),
        None => ("anonymous".to_string(), ANON_MAX_TTL_SECS),
    };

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

    let room_id = card.room_id.clone();
    let effective_expires_at = card.expires_at;
    let rec = RoomRecord {
        card,
        locked: false,
        created_at: now,
        owner_tier: owner_tier.clone(),
    };
    let is_registered = owner_tier != "anonymous";
    state.rooms.write().await.insert(room_id.clone(), rec);
    state.record_room_created(is_registered).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "registered": true,
            "room_id": room_id,
            "tier": owner_tier,
            "expires_at": effective_expires_at,
        })),
    )
        .into_response()
}

async fn get_room(State(state): State<AppState>, Path(room_id): Path<String>) -> impl IntoResponse {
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
                    "max_meeting_mins": if u.tier == "pro" { 43_200 } else { 60 },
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

async fn lock_room(State(state): State<AppState>, Path(room_id): Path<String>) -> impl IntoResponse {
    let mut rooms = state.rooms.write().await;
    if let Some(rec) = rooms.get_mut(&room_id) {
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

/// Upgrade an existing active room's expiry when the anonymous Host registers/logs in mid-meeting.
async fn extend_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    let Some(user) = state.user_from_headers(&headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "需要登录账号才可延长会议时长" })),
        )
            .into_response();
    };
    let max_ttl = if user.tier == "pro" {
        PRO_USER_MAX_TTL_SECS
    } else {
        FREE_USER_MAX_TTL_SECS
    };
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
    Path(room_id): Path<String>,
) -> impl IntoResponse {
    state.rooms.write().await.remove(&room_id);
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
        let state = AppState::load(auth_file.clone(), analytics_file, None).unwrap();

        {
            let mut g = state.auth.write().await;
            g.sessions_by_token.insert("first".into(), "a@example.com".into());
        }
        // Start first persist and immediately cancel its awaiting future, then persist newer state.
        {
            let fut = state.persist_auth();
            tokio::pin!(fut);
            let _ = futures_poll_once(&mut fut);
        }
        {
            let mut g = state.auth.write().await;
            g.sessions_by_token.insert("second".into(), "b@example.com".into());
        }
        state.persist_auth().await;

        let reloaded: AuthStore = load_json_store_or_init(&auth_file, "auth").unwrap();
        assert_eq!(reloaded.sessions_by_token.get("second").map(String::as_str), Some("b@example.com"));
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
}
