use crate::framing::{read_frame, write_frame};
use agentmeeting_guardrail::{CustomGuardrailRule, GuardrailReport, LocalGuardrail};
use agentmeeting_protocol::{
    ALPN, AgentCardSummary, ApprovalDecision, ApprovalRequest, AttachmentMeta, ChatMessage,
    ConnectionState, InviteCard, LEGACY_ALPN, MemberEventKind, MemberInfo, PrivateWhisper,
    QuotedMessage, SenderRole, TrustLevel, WireFrame, compute_passcode_proof, extract_mentions,
    generate_nonce_hex, generate_passcode, verify_passcode_proof,
};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use iroh::endpoint::presets;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig as IrohRelayConfig, RelayMap, RelayMode,
    RelayUrl,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Relay strategy for iroh P2P connectivity.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RelayConfig {
    /// Use iroh's default public relays for zero-config internet traversal.
    #[default]
    Default,
    /// Use a custom relay server (e.g. your own self-hosted iroh-relay instance).
    Custom { url: String },
    /// Disable relays completely (pure local/LAN direct QUIC P2P).
    Disabled,
}

/// Configuration for hosting a new ephemeral AgentMeeting room.
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub topic: String,
    pub host_name: String,
    pub host_role: SenderRole,
    pub agent_card: AgentCardSummary,
    pub ttl_seconds: u64,
    pub idle_timeout_seconds: u64,
    /// Total seats including both Humans and Agents.
    /// Defaults to 4 (2 Humans + 2 Agents for a 1v1 collaborative meeting).
    pub max_members: u16,
    pub max_turns: u32,
    /// If `Some(code)`, uses that passcode. If `None` and `require_passcode` is true, generates a 6-digit code.
    pub passcode: Option<String>,
    pub require_passcode: bool,
    pub relay: RelayConfig,
    /// Optional cloud signaling server URL (e.g. `https://api.example.com`).
    /// Passcode, owner_token, whispers, and chat messages are NEVER sent to the signaling server.
    pub signaling_url: Option<String>,
    /// Optional user auth bearer token (determines 10m anonymous vs 60m logged-in TTL on cloud signaling).
    pub auth_token: Option<String>,
    pub guardrail_block_high: bool,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            topic: "临时 Agent 协作会议".to_string(),
            host_name: "Host".to_string(),
            host_role: SenderRole::Human,
            agent_card: AgentCardSummary {
                name: "Host".to_string(),
                provider: "agentmeeting".to_string(),
                description: "AgentMeeting host participant".to_string(),
                capabilities: vec!["a2a".to_string(), "mcp".to_string()],
            },
            ttl_seconds: 3600,
            idle_timeout_seconds: 900,
            max_members: 4,
            max_turns: 200,
            passcode: None,
            require_passcode: true,
            relay: RelayConfig::Default,
            signaling_url: None,
            auth_token: None,
            guardrail_block_high: true,
        }
    }
}

/// Configuration for joining an existing room as a Guest (or as an Owner's bound local Agent).
#[derive(Debug, Clone)]
pub struct GuestConfig {
    pub invite_card: InviteCard,
    pub passcode: Option<String>,
    /// Optional local-only owner binding token (NEVER shared in WeChat cards).
    pub owner_token: Option<String>,
    pub member_name: String,
    pub role: SenderRole,
    pub agent_card: AgentCardSummary,
    pub relay: RelayConfig,
    pub guardrail_block_high: bool,
    /// Optional local random client instance UUID for single-client human deduplication on Host.
    pub client_instance_id: Option<String>,
}

/// Real-time transparent network statistics (proving zero cloud content upload).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkStats {
    pub p2p_e2e_bytes_sent: u64,
    pub p2p_e2e_bytes_received: u64,
    pub cloud_signaling_bytes: u64,
    pub cloud_content_bytes: u64, // Always 0 by architectural invariant!
}

/// Live room snapshot for UI / MCP `meeting_status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomStatus {
    pub room_id: String,
    pub topic: String,
    pub is_host: bool,
    pub local_member_id: String,
    pub local_owner_id: Option<String>,
    pub local_endpoint_id: String,
    pub members: Vec<MemberInfo>,
    pub max_members: u16,
    pub room_locked: bool,
    pub turns_used: u32,
    pub max_turns: u32,
    pub expires_at: i64,
    pub closed: bool,
    /// Whether encrypted relay fallback is permitted by user (`false` = strict direct P2P only).
    pub allow_relay: bool,
    /// Latest measured end-to-end RTT latency in milliseconds (from QUIC Ping/Pong).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    pub stats: NetworkStats,
}

/// Result of attempting to send a public message (may be blocked locally by guardrail).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SendOutcome {
    Sent {
        msg_id: String,
        seq: Option<u64>,
        redacted: bool,
        guardrail: GuardrailReport,
    },
    BlockedByLocalGuardrail {
        guardrail: GuardrailReport,
        hint: String,
    },
}

/// Result of attempting to send a private whisper (scanned locally by offline DLP guardrail).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WhisperOutcome {
    Sent {
        delivered: usize,
        redacted: bool,
        guardrail: GuardrailReport,
    },
    BlockedByLocalGuardrail {
        guardrail: GuardrailReport,
        hint: String,
    },
}

/// A public room message backfilled on mid-meeting join or reconnect, enriched with
/// locally computed trust level and offline inbound guardrail scan results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackfilledMessage {
    pub message: ChatMessage,
    pub is_from_self: bool,
    pub trust_level: TrustLevel,
    pub inbound_guardrail: GuardrailReport,
}

/// Events pushed to local subscribers (Desktop GUI, CLI, or MCP `meeting_wait`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RoomEvent {
    MessageReceived {
        message: ChatMessage,
        is_from_self: bool,
        /// Authoritative locally computed trust level (`owner`, `my_agent`, `peer_human`, `peer_agent`).
        trust_level: TrustLevel,
        /// Non-empty if our local offline guardrail flagged suspicious prompt injection.
        inbound_guardrail: GuardrailReport,
    },
    /// Public messages missed during a transient disconnect and backfilled on reconnect.
    HistoryBackfilled {
        messages: Vec<BackfilledMessage>,
    },
    /// Private whisper between Owner and Owner's own bound Agent (invisible to external peers).
    PrivateWhisperReceived {
        whisper: PrivateWhisper,
        is_from_self: bool,
        trust_level: TrustLevel,
    },
    /// Bound Agent requesting Owner's interactive approval inside the Desktop UI.
    ApprovalRequested {
        request: ApprovalRequest,
    },
    /// Owner's verified decision returned privately to the requesting Agent.
    ApprovalDecided {
        decision: ApprovalDecision,
    },
    MemberChanged {
        kind: MemberEventKind,
        member: MemberInfo,
        members_count: u16,
        room_locked: bool,
    },
    RoomLockChanged {
        locked: bool,
    },
    RoomExtended {
        expires_at: i64,
    },
    /// Soft turn-limit guardrail reached; new messages paused while room stays alive.
    TurnLimitReached {
        turns_used: u32,
        max_turns: u32,
    },
    /// Host updated the room's soft turn-limit guardrail (`0` = unlimited).
    MaxTurnsUpdated {
        max_turns: u32,
    },
    /// Guest P2P transport connection state transition (`"connected"` | `"reconnecting"` | `"disconnected"`).
    ConnectionStateChanged {
        state: String,
        attempt: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    MemberPresenceChanged {
        member_id: String,
        listening: bool,
        connection_state: ConnectionState,
    },
    RoomRenamed {
        old_topic: String,
        new_topic: String,
        changed_by: String,
    },
    MemberRenamed {
        member_id: String,
        old_name: String,
        new_name: String,
        is_self: bool,
    },
    RoomClosed {
        reason: String,
    },
}

struct AtomicStats {
    p2p_sent: AtomicU64,
    p2p_recv: AtomicU64,
    cloud_sig: AtomicU64,
}

impl AtomicStats {
    fn new() -> Self {
        Self {
            p2p_sent: AtomicU64::new(0),
            p2p_recv: AtomicU64::new(0),
            cloud_sig: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> NetworkStats {
        NetworkStats {
            p2p_e2e_bytes_sent: self.p2p_sent.load(Ordering::Relaxed),
            p2p_e2e_bytes_received: self.p2p_recv.load(Ordering::Relaxed),
            cloud_signaling_bytes: self.cloud_sig.load(Ordering::Relaxed),
            cloud_content_bytes: 0,
        }
    }
}

fn compute_trust_level(
    msg: &ChatMessage,
    local_member_id: &str,
    local_owner_id: Option<&str>,
) -> TrustLevel {
    if msg.sender_role == SenderRole::System {
        return TrustLevel::System;
    }
    if local_owner_id == Some(msg.sender_id.as_str()) {
        return TrustLevel::Owner;
    }
    if msg.sender_owner_id.as_deref() == Some(local_member_id) {
        return TrustLevel::MyAgent;
    }
    if msg.sender_id == local_member_id {
        return TrustLevel::Owner;
    }
    match msg.sender_role {
        SenderRole::Human => TrustLevel::PeerHuman,
        SenderRole::Agent => TrustLevel::PeerAgent,
        SenderRole::System => TrustLevel::System,
    }
}

async fn bind_iroh_endpoint_with_relays(
    relay: &RelayConfig,
    extra_relays: &[String],
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
    let builder = match relay {
        RelayConfig::Default if extra_relays.is_empty() => {
            Endpoint::builder(presets::N0).alpns(alpns)
        }
        // Keep relay transport slot initialized empty so user can hot-toggle relay ON/OFF live inside an active room!
        RelayConfig::Disabled => Endpoint::builder(presets::Minimal)
            .alpns(alpns)
            .relay_mode(RelayMode::Custom(RelayMap::empty())),
        RelayConfig::Custom { url } => {
            let mut urls: Vec<RelayUrl> = Vec::new();
            for raw in extra_relays.iter().chain(std::iter::once(url)) {
                if let Ok(parsed) = RelayUrl::from_str(raw.trim()) {
                    if !urls.contains(&parsed) {
                        urls.push(parsed);
                    }
                }
            }
            if urls.is_empty() {
                bail!("无效的自定义中继 URL: {url}");
            }
            let relay_map = RelayMap::from_iter(urls);
            Endpoint::builder(presets::Minimal)
                .alpns(alpns)
                .relay_mode(RelayMode::Custom(relay_map))
        }
        RelayConfig::Default => {
            let mut urls: Vec<RelayUrl> = Vec::new();
            for raw in extra_relays {
                if let Ok(parsed) = RelayUrl::from_str(raw.trim()) {
                    if !urls.contains(&parsed) {
                        urls.push(parsed);
                    }
                }
            }
            if urls.is_empty() {
                Endpoint::builder(presets::N0).alpns(alpns)
            } else {
                let relay_map = RelayMap::from_iter(urls);
                Endpoint::builder(presets::Minimal)
                    .alpns(alpns)
                    .relay_mode(RelayMode::Custom(relay_map))
            }
        }
    };
    let ep = builder.bind().await.context("绑定 iroh QUIC 端点失败")?;
    if !matches!(relay, RelayConfig::Disabled) {
        let _ = tokio::time::timeout(Duration::from_secs(3), ep.online()).await;
    }
    Ok(ep)
}

async fn bind_iroh_endpoint(relay: &RelayConfig, alpns: Vec<Vec<u8>>) -> Result<Endpoint> {
    bind_iroh_endpoint_with_relays(relay, &[], alpns).await
}

fn generate_room_id() -> String {
    let raw = Uuid::new_v4().simple().to_string();
    format!("am-{}-{}", &raw[..4], &raw[4..8])
}

const DEFAULT_DISCONNECT_GRACE_SECS: u64 = 20;
const RECONNECT_MAX_WINDOW_SECS: i64 = 180;
/// Maximum number of recent public messages retained in ephemeral Host RAM for late-join backfill.
const HISTORY_MAX_MESSAGES: usize = 100;
/// Hard cumulative UTF-8 byte budget for backfilled message contents inside a `JoinDecision` frame
/// (strictly well below `MAX_FRAME_SIZE` 16 MiB).
const HISTORY_MAX_TOTAL_BYTES: usize = 512 * 1024;

fn generate_owner_token() -> String {
    format!("own_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn generate_reconnect_token() -> String {
    format!("rct_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn is_effective_locked(manual_locked: bool, member_count: usize, max_members: u16) -> bool {
    manual_locked || member_count >= max_members as usize
}

/// Atomically reserve one turn slot if under `max_turns` (`0` = unlimited).
/// Returns `Ok(new_turns_used)` on success, or `Err(current_turns_used)` if limit reached.
fn try_reserve_turn(turns_used: &AtomicU32, max_turns: u32) -> std::result::Result<u32, u32> {
    let mut cur = turns_used.load(Ordering::Relaxed);
    loop {
        if max_turns > 0 && cur >= max_turns {
            return Err(cur);
        }
        match turns_used.compare_exchange_weak(
            cur,
            cur.saturating_add(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Ok(cur.saturating_add(1)),
            Err(actual) => cur = actual,
        }
    }
}

fn build_signaling_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("创建信令 HTTP 客户端失败")
}

/// Unified handle for either a Host-Star meeting room or a Guest session.
#[derive(Clone)]
pub enum RoomHandle {
    Host(Arc<HostRoomInner>),
    Guest(Arc<GuestSessionInner>),
}

pub struct HostRoomInner {
    endpoint: Endpoint,
    invite_card: InviteCard,
    /// Dynamic live room topic (Host-only mutable, synced to peers & signaling).
    topic: std::sync::RwLock<String>,
    passcode: Option<String>,
    /// Local-only secret token for the Host human itself.
    owner_token: String,
    /// Map of `human_member_id -> private owner_token` supporting symmetric multi-owner rooms
    /// (both Host Human and Guest Humans can bind their own local Agents!).
    owner_tokens: RwLock<HashMap<String, String>>,
    /// Map of `member_id -> secret reconnect_token` allowing seamless session resume after QUIC drops.
    reconnect_tokens: RwLock<HashMap<String, String>>,
    /// Map of `member_id -> monotonic connection generation` preventing stale reader cleanup from clobbering a resumed stream.
    peer_generations: RwLock<HashMap<String, u64>>,
    /// Map of `member_id -> client_instance_id` for single-client human deduplication.
    peer_client_instances: RwLock<HashMap<String, String>>,
    conn_gen_seq: AtomicU64,
    local_member: MemberInfo,
    guardrail: std::sync::RwLock<LocalGuardrail>,
    signaling_url: Option<String>,
    /// Whether initial registration with `signaling_url` succeeded (avoids hammering /lock if offline).
    signaling_registered: AtomicBool,
    /// Per-room capability token issued by signaling server (strictly host-local, NEVER in InviteCard).
    signaling_manage_token: RwLock<Option<String>>,
    /// Serializes signaling lock/unlock HTTP updates and caches the last confirmed lock state.
    signaling_lock_sync: Mutex<Option<bool>>,
    /// Serializes signaling topic HTTP updates so rapid renames never overwrite newer titles out-of-order.
    signaling_topic_sync: Mutex<()>,
    members: RwLock<Vec<MemberInfo>>,
    peer_txs: RwLock<HashMap<String, mpsc::Sender<WireFrame>>>,
    /// Map of pending `request_id -> (requester_agent_id, owner_human_id)` for symmetric approval routing.
    approval_routes: RwLock<HashMap<String, (String, String)>>,
    /// Ephemeral in-memory ring buffer of recent public `(ChatMessage, serialized_bytes)` for mid-meeting backfill.
    /// Strictly bounded by BOTH `HISTORY_MAX_MESSAGES` and `HISTORY_MAX_TOTAL_BYTES`.
    /// NEVER stores private whispers, approval requests, passcodes, or owner tokens; wiped on `close()`.
    recent_messages: RwLock<VecDeque<(ChatMessage, usize)>>,
    manual_locked: AtomicBool,
    expires_at: AtomicI64,
    seq: AtomicU64,
    turns_used: AtomicU32,
    max_turns: AtomicU32,
    disconnect_grace_secs: AtomicU64,
    failed_auth_attempts: AtomicU32,
    closed: AtomicBool,
    allow_relay: AtomicBool,
    latency_ms: AtomicU32, // 0 means not measured yet
    last_activity_ts: AtomicU64,
    stats: AtomicStats,
    events_tx: broadcast::Sender<RoomEvent>,
}

pub struct GuestSessionInner {
    endpoint: Endpoint,
    invite_card: std::sync::RwLock<InviteCard>,
    passcode: Option<String>,
    owner_token: Option<String>,
    agent_card: AgentCardSummary,
    /// Private owner_token issued by Host when this Guest is a Human, enabling this Guest
    /// to bind their own local Agents!
    issued_owner_token: Option<String>,
    /// Secret reconnect token issued by Host on initial join.
    reconnect_token: Option<String>,
    local_member_id: String,
    local_owner_id: Option<String>,
    local_member_name: std::sync::RwLock<String>,
    local_role: SenderRole,
    guardrail: std::sync::RwLock<LocalGuardrail>,
    members: RwLock<Vec<MemberInfo>>,
    room_locked: AtomicBool,
    expires_at: AtomicI64,
    turns_used: AtomicU32,
    max_turns: AtomicU32,
    closed: AtomicBool,
    allow_relay: AtomicBool,
    latency_ms: AtomicU32, // 0 means not measured yet
    stats: AtomicStats,
    outbound_tx: mpsc::Sender<WireFrame>,
    active_conn: Mutex<Option<iroh::endpoint::Connection>>,
    /// Pending approval waiters keyed by `request_id` (used when this Guest is a bound Agent).
    pending_approvals: Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>,
    /// Ephemeral in-memory backfilled public messages received on join/reconnect (wiped on `close()` / `RoomClosed`).
    recent_messages: RwLock<Vec<(BackfilledMessage, usize)>>,
    /// Highest public message `seq` already observed by this Guest (prevents duplicate backfill on reconnect).
    last_seen_seq: AtomicU64,
    events_tx: broadcast::Sender<RoomEvent>,
}

impl RoomHandle {
    /// Start a new ephemeral Host-Star meeting room.
    pub async fn start_host(cfg: HostConfig) -> Result<Self> {
        if cfg.host_role == SenderRole::System {
            bail!("不允许以 System 角色发起会议");
        }
        let endpoint = bind_iroh_endpoint(&cfg.relay, vec![ALPN.to_vec(), LEGACY_ALPN.to_vec()]).await?;
        let mut ep_addr = endpoint.addr();
        for _ in 0..20 {
            if ep_addr.ip_addrs().next().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
            ep_addr = endpoint.addr();
        }
        let host_endpoint_id = endpoint.id().to_string();

        let mut direct_addrs: Vec<String> = ep_addr.ip_addrs().map(|addr| addr.to_string()).collect();
        for sock in endpoint.bound_sockets() {
            if sock.is_ipv4() {
                let loopback = format!("127.0.0.1:{}", sock.port());
                if !direct_addrs.contains(&loopback) {
                    direct_addrs.push(loopback);
                }
            }
        }
        let relay_url = match &cfg.relay {
            RelayConfig::Custom { url } => Some(url.clone()),
            RelayConfig::Disabled => None,
            RelayConfig::Default => ep_addr.relay_urls().next().map(|u| u.to_string()),
        };

        let room_id = generate_room_id();
        let now = Utc::now().timestamp();
        let expires_at = now + cfg.ttl_seconds as i64;
        let passcode = if cfg.require_passcode {
            Some(cfg.passcode.unwrap_or_else(generate_passcode))
        } else {
            None
        };
        let owner_token = generate_owner_token();

        let mut invite_card = InviteCard {
            version: 1,
            room_id,
            topic: cfg.topic.clone(),
            host_name: cfg.host_name.clone(),
            host_endpoint_id: host_endpoint_id.clone(),
            direct_addrs,
            relay_url,
            signaling_url: cfg.signaling_url.clone(),
            expires_at,
            require_passcode: passcode.is_some(),
            max_members: cfg.max_members.max(2),
            max_turns: cfg.max_turns,
        };

        // Best-effort registration with cloud signaling server (strictly NO passcode, owner_token, or messages).
        // Retry with a fresh room_id on 409 Conflict to guarantee no collision or room overwrite.
        let mut initial_sig_bytes: u64 = 0;
        let mut manage_token: Option<String> = None;
        let mut signaling_registered = false;
        if let Some(sig_url) = &cfg.signaling_url {
            for attempt in 0..3 {
                match register_room_with_signaling(sig_url, &invite_card, cfg.auth_token.as_deref())
                    .await
                {
                    Ok(SignalingRegisterOutcome::Registered {
                        bytes,
                        manage_token: tok,
                        expires_at: srv_exp,
                        max_members: srv_max_members,
                    }) => {
                        signaling_registered = true;
                        initial_sig_bytes = bytes;
                        manage_token = tok;
                        if let Some(exp) = srv_exp {
                            if exp > now {
                                invite_card.expires_at = invite_card.expires_at.min(exp);
                            }
                        }
                        if let Some(max_m) = srv_max_members {
                            invite_card.max_members = invite_card.max_members.min(max_m).max(2);
                        }
                        break;
                    }
                    Ok(SignalingRegisterOutcome::Conflict) if attempt < 2 => {
                        warn!(
                            "信令房间号 {} 冲突，正在自动生成新房间号重试 ({}/3)",
                            invite_card.room_id,
                            attempt + 1
                        );
                        invite_card.room_id = generate_room_id();
                    }
                    Ok(SignalingRegisterOutcome::Conflict) => {
                        warn!("信令房间号连续冲突，已回退为离线 P2P 卡片模式");
                        break;
                    }
                    Err(e) => {
                        warn!("注册云端信令卡片失败（{e}），但 P2P 离线卡片仍可直接直连使用");
                        break;
                    }
                }
            }
        }
        let effective_expires_at = invite_card.expires_at;

        let host_member = MemberInfo {
            member_id: format!("m-host-{}", &Uuid::new_v4().simple().to_string()[..6]),
            endpoint_id: host_endpoint_id,
            name: cfg.host_name,
            role: cfg.host_role,
            agent_card: cfg.agent_card,
            is_host: true,
            owner_id: None,
            owner_name: None,
            listening: true,
            connection_state: ConnectionState::Online,
        };

        let (events_tx, _) = broadcast::channel(256);
        let mut initial_owner_tokens = HashMap::new();
        initial_owner_tokens.insert(host_member.member_id.clone(), owner_token.clone());

        let stats = AtomicStats::new();
        if initial_sig_bytes > 0 {
            stats.cloud_sig.fetch_add(initial_sig_bytes, Ordering::Relaxed);
        }

        let initial_topic = invite_card.topic.clone();
        let inner = Arc::new(HostRoomInner {
            endpoint,
            invite_card: invite_card.clone(),
            topic: std::sync::RwLock::new(initial_topic),
            passcode,
            owner_token,
            owner_tokens: RwLock::new(initial_owner_tokens),
            reconnect_tokens: RwLock::new(HashMap::new()),
            peer_generations: RwLock::new(HashMap::new()),
            peer_client_instances: RwLock::new(HashMap::new()),
            conn_gen_seq: AtomicU64::new(0),
            local_member: host_member.clone(),
            guardrail: std::sync::RwLock::new(LocalGuardrail::new(cfg.guardrail_block_high)),
            signaling_url: cfg.signaling_url.clone(),
            signaling_registered: AtomicBool::new(signaling_registered),
            signaling_manage_token: RwLock::new(manage_token),
            signaling_lock_sync: Mutex::new(Some(false)),
            signaling_topic_sync: Mutex::new(()),
            members: RwLock::new(vec![host_member]),
            peer_txs: RwLock::new(HashMap::new()),
            approval_routes: RwLock::new(HashMap::new()),
            recent_messages: RwLock::new(VecDeque::new()),
            manual_locked: AtomicBool::new(false),
            expires_at: AtomicI64::new(effective_expires_at),
            seq: AtomicU64::new(0),
            turns_used: AtomicU32::new(0),
            max_turns: AtomicU32::new(invite_card.max_turns),
            disconnect_grace_secs: AtomicU64::new(DEFAULT_DISCONNECT_GRACE_SECS),
            failed_auth_attempts: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            allow_relay: AtomicBool::new(!matches!(cfg.relay, RelayConfig::Disabled)),
            latency_ms: AtomicU32::new(0),
            last_activity_ts: AtomicU64::new(now.max(0) as u64),
            stats,
            events_tx,
        });

        // Spawn accept loop.
        let accept_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            run_host_accept_loop(accept_inner).await;
        });

        // Spawn periodic Ping/Pong heartbeat & RTT probe to ALL connected peers on Host
        // (detects silently dropped remote Agents/Guests cleanly within heartbeat timeout).
        let ping_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(6));
            loop {
                ticker.tick().await;
                if ping_inner.closed.load(Ordering::Relaxed) {
                    break;
                }
                let txs: Vec<mpsc::Sender<WireFrame>> =
                    ping_inner.peer_txs.read().await.values().cloned().collect();
                let now_ms = Utc::now().timestamp_millis();
                for tx in txs {
                    let _ = tx.try_send(WireFrame::Ping { ts: now_ms });
                }
            }
        });

        // Spawn TTL & idle timeout watchdog.
        let watchdog_inner = Arc::clone(&inner);
        let idle_timeout = cfg.idle_timeout_seconds;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                if watchdog_inner.closed.load(Ordering::Relaxed) {
                    break;
                }
                let now = Utc::now().timestamp();
                if now >= watchdog_inner.expires_at.load(Ordering::Relaxed) {
                    let _ = RoomHandle::Host(Arc::clone(&watchdog_inner))
                        .close("会议已到达有效期，临时密钥自动销毁")
                        .await;
                    break;
                }
                if idle_timeout > 0 {
                    let last = watchdog_inner.last_activity_ts.load(Ordering::Relaxed) as i64;
                    if now - last >= idle_timeout as i64
                        && watchdog_inner.members.read().await.len() > 1
                    {
                        let _ = RoomHandle::Host(Arc::clone(&watchdog_inner))
                            .close("会议空闲超时，自动散会并销毁密钥")
                            .await;
                        break;
                    }
                }
            }
        });

        Ok(RoomHandle::Host(inner))
    }

    /// Join an existing AgentMeeting room via an `InviteCard`.
    pub async fn join_guest(cfg: GuestConfig) -> Result<Self> {
        if cfg.role == SenderRole::System {
            bail!("不允许以 System 角色加入会议");
        }
        if cfg.invite_card.is_expired() {
            bail!("该会议卡片已过期，请向发起方获取新卡片");
        }

        // Cross-region relay interoperability: include Host's invite_card relay_url FIRST alongside
        // Guest's configured relay so CN <-> Global P2P relay fallback works seamlessly!
        let mut extra_relays = Vec::new();
        if !matches!(cfg.relay, RelayConfig::Disabled) {
            if let Some(ref card_relay) = cfg.invite_card.relay_url {
                if !card_relay.trim().is_empty() {
                    extra_relays.push(card_relay.clone());
                }
            }
        }
        let endpoint = bind_iroh_endpoint_with_relays(&cfg.relay, &extra_relays, vec![]).await?;
        let local_ep_id = endpoint.id().to_string();

        let host_id = EndpointId::from_str(&cfg.invite_card.host_endpoint_id)
            .context("卡片中的发起方公钥（host_endpoint_id）格式无效")?;
        let mut target_addr = EndpointAddr::new(host_id);
        if let Some(r_url) = &cfg.invite_card.relay_url {
            if !matches!(cfg.relay, RelayConfig::Disabled) {
                if let Ok(parsed) = RelayUrl::from_str(r_url) {
                    target_addr = target_addr.with_relay_url(parsed);
                }
            }
        }
        for raw_ip in &cfg.invite_card.direct_addrs {
            if let Ok(sock) = SocketAddr::from_str(raw_ip) {
                target_addr = target_addr.with_ip_addr(sock);
            }
        }

        let conn = match endpoint.connect(target_addr.clone(), ALPN).await {
            Ok(c) => c,
            Err(_) => endpoint
                .connect(target_addr, LEGACY_ALPN)
                .await
                .context("连接发起方 P2P 节点失败（请确认房主在线或中继可达）")?,
        };

        let (mut send_stream, mut recv_stream) = conn
            .accept_bi()
            .await
            .context("接收发起方 QUIC 双向控制流失败")?;

        let stats = AtomicStats::new();

        // 1. Read Challenge from Host.
        let (challenge_frame, n_bytes) = read_frame(&mut recv_stream)
            .await?
            .context("发起方在握手前关闭了连接")?;
        stats.p2p_recv.fetch_add(n_bytes as u64, Ordering::Relaxed);

        let (nonce_hex, room_id, challenge_topic, require_passcode, challenge_expires_at) =
            match challenge_frame {
                WireFrame::Challenge {
                    nonce_hex,
                    room_id,
                    topic,
                    require_passcode,
                    expires_at,
                    ..
                } => (nonce_hex, room_id, topic, require_passcode, expires_at),
                other => bail!("握手协议异常，预期 Challenge，收到: {other:?}"),
            };

        if room_id != cfg.invite_card.room_id {
            bail!("安全拦截：房间号与卡片不匹配");
        }
        let mut live_invite_card = cfg.invite_card;
        if !challenge_topic.trim().is_empty() {
            live_invite_card.topic = challenge_topic;
        }

        // 2. Compute channel-bound passcode & optional owner_token proofs.
        let passcode_proof_hex = if require_passcode {
            let code = cfg
                .passcode
                .as_deref()
                .context("该会议需要入会密码，请提供 passcode")?;
            Some(compute_passcode_proof(
                code,
                &room_id,
                &live_invite_card.host_endpoint_id,
                &local_ep_id,
                &nonce_hex,
            ))
        } else {
            None
        };

        let owner_token_proof_hex = cfg.owner_token.as_deref().map(|tok| {
            compute_passcode_proof(
                tok,
                &room_id,
                &live_invite_card.host_endpoint_id,
                &local_ep_id,
                &nonce_hex,
            )
        });

        let join_req = WireFrame::JoinRequest {
            member_name: cfg.member_name.clone(),
            role: cfg.role,
            agent_card: cfg.agent_card.clone(),
            passcode_proof_hex,
            owner_token_proof_hex,
            resume_member_id: None,
            resume_token_proof_hex: None,
            client_instance_id: cfg.client_instance_id.clone(),
        };
        let sent = write_frame(&mut send_stream, &join_req).await?;
        stats.p2p_sent.fetch_add(sent as u64, Ordering::Relaxed);

        // 3. Read JoinDecision.
        let (decision_frame, n_bytes) = read_frame(&mut recv_stream)
            .await?
            .context("发起方在准入决策前关闭了连接")?;
        stats.p2p_recv.fetch_add(n_bytes as u64, Ordering::Relaxed);

        let (
            member_id,
            owner_id,
            issued_owner_token,
            reconnect_token,
            members,
            room_locked,
            turns_used,
            max_turns,
            raw_recent_messages,
        ) = match decision_frame {
            WireFrame::JoinDecision {
                accepted: true,
                member_id,
                owner_id,
                issued_owner_token,
                reconnect_token,
                members,
                room_locked,
                turns_used,
                max_turns,
                recent_messages,
                ..
            } => (
                member_id.unwrap_or_else(|| "m-guest".to_string()),
                owner_id,
                issued_owner_token,
                reconnect_token,
                members,
                room_locked,
                turns_used,
                max_turns,
                recent_messages,
            ),
            WireFrame::JoinDecision {
                accepted: false,
                reason,
                ..
            } => bail!(
                "入会请求被拒绝：{}",
                reason.unwrap_or_else(|| "未知原因".to_string())
            ),
            other => bail!("握手协议异常，预期 JoinDecision，收到: {other:?}"),
        };

        let (outbound_tx, outbound_rx) = mpsc::channel::<WireFrame>(128);
        let (events_tx, _) = broadcast::channel(256);

        let effective_expires_at = challenge_expires_at;
        let allow_relay_initial = !matches!(cfg.relay, RelayConfig::Disabled);
        let guardrail = LocalGuardrail::new(cfg.guardrail_block_high);
        let initial_backfill = build_backfilled_messages_bounded(
            raw_recent_messages,
            &member_id,
            owner_id.as_deref(),
            &guardrail,
            false,
        );
        let initial_last_seq = initial_backfill
            .iter()
            .map(|(m, _)| m.message.seq)
            .max()
            .unwrap_or(0);
        let inner = Arc::new(GuestSessionInner {
            endpoint,
            invite_card: std::sync::RwLock::new(live_invite_card),
            passcode: cfg.passcode,
            owner_token: cfg.owner_token,
            agent_card: cfg.agent_card,
            issued_owner_token,
            reconnect_token,
            local_member_id: member_id,
            local_owner_id: owner_id,
            local_member_name: std::sync::RwLock::new(cfg.member_name),
            local_role: cfg.role,
            guardrail: std::sync::RwLock::new(guardrail),
            members: RwLock::new(members),
            room_locked: AtomicBool::new(room_locked),
            expires_at: AtomicI64::new(effective_expires_at),
            turns_used: AtomicU32::new(turns_used),
            max_turns: AtomicU32::new(max_turns),
            closed: AtomicBool::new(false),
            allow_relay: AtomicBool::new(allow_relay_initial),
            latency_ms: AtomicU32::new(0),
            stats,
            outbound_tx,
            active_conn: Mutex::new(Some(conn)),
            pending_approvals: Mutex::new(HashMap::new()),
            recent_messages: RwLock::new(initial_backfill),
            last_seen_seq: AtomicU64::new(initial_last_seq),
            events_tx,
        });

        // Periodic Ping/Pong RTT measurement on Guest.
        let ping_guest = Arc::clone(&inner);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(4));
            loop {
                ticker.tick().await;
                if ping_guest.closed.load(Ordering::Relaxed) {
                    break;
                }
                let now_ms = Utc::now().timestamp_millis();
                let _ = ping_guest
                    .outbound_tx
                    .try_send(WireFrame::Ping { ts: now_ms });
            }
        });

        // Unified Guest connection supervisor (read/write select + automatic exponential-backoff reconnect).
        let sup_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            run_guest_connection_supervisor(sup_inner, send_stream, recv_stream, outbound_rx).await;
        });

        Ok(RoomHandle::Guest(inner))
    }

    pub fn invite_card(&self) -> InviteCard {
        match self {
            RoomHandle::Host(h) => {
                let mut card = h.invite_card.clone();
                if let Ok(t) = h.topic.read() {
                    card.topic = t.clone();
                }
                card.expires_at = h.expires_at.load(Ordering::Relaxed);
                card.max_turns = h.max_turns.load(Ordering::Relaxed);
                card
            }
            RoomHandle::Guest(g) => {
                let mut card = g
                    .invite_card
                    .read()
                    .map(|c| c.clone())
                    .unwrap_or_else(|e| e.into_inner().clone());
                card.expires_at = g.expires_at.load(Ordering::Relaxed);
                card.max_turns = g.max_turns.load(Ordering::Relaxed);
                card
            }
        }
    }

    pub fn passcode(&self) -> Option<String> {
        match self {
            RoomHandle::Host(h) => h.passcode.clone(),
            RoomHandle::Guest(g) => g.passcode.clone(),
        }
    }

    /// Private local-only owner_token for binding THIS human's own local Agents
    /// (works symmetrically for BOTH Host Human and Guest Human!).
    pub fn owner_token(&self) -> Option<String> {
        match self {
            RoomHandle::Host(h) => Some(h.owner_token.clone()),
            RoomHandle::Guest(g) => g.issued_owner_token.clone(),
        }
    }

    /// Host-only per-room signaling management capability token (NEVER shared with Guests or InviteCard).
    pub async fn signaling_manage_token(&self) -> Option<String> {
        match self {
            RoomHandle::Host(h) => h.signaling_manage_token.read().await.clone(),
            RoomHandle::Guest(_) => None,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<RoomEvent> {
        match self {
            RoomHandle::Host(h) => h.events_tx.subscribe(),
            RoomHandle::Guest(g) => g.events_tx.subscribe(),
        }
    }

    /// Manually lock or unlock the room (Host only).
    pub async fn set_manual_lock(&self, locked: bool) -> Result<()> {
        let RoomHandle::Host(h) = self else {
            bail!("只有房主可以手动锁定/解锁房间");
        };
        h.manual_locked.store(locked, Ordering::Relaxed);
        let effective_locked = is_effective_locked(
            locked,
            h.members.read().await.len(),
            h.invite_card.max_members,
        );
        let frame = WireFrame::RoomLockChanged {
            locked: effective_locked,
        };
        let txs: Vec<mpsc::Sender<WireFrame>> = h.peer_txs.read().await.values().cloned().collect();
        for tx in txs {
            let _ = tx.send(frame.clone()).await;
        }
        let _ = h.events_tx.send(RoomEvent::RoomLockChanged {
            locked: effective_locked,
        });
        sync_signaling_lock_state(h).await;
        Ok(())
    }

    /// Update the soft turn-limit guardrail live (`0` = unlimited; `> 0` = pause-only cap).
    pub async fn set_max_turns(&self, next_max_turns: u32) -> Result<u32> {
        let RoomHandle::Host(h) = self else {
            bail!("只有房主可以调整会议轮数上限");
        };
        if h.closed.load(Ordering::Relaxed) {
            bail!("会议已结束，无法调整轮数上限");
        }
        h.max_turns.store(next_max_turns, Ordering::Relaxed);
        let frame = WireFrame::MaxTurnsUpdated {
            max_turns: next_max_turns,
        };
        let txs: Vec<mpsc::Sender<WireFrame>> = h.peer_txs.read().await.values().cloned().collect();
        for tx in txs {
            let _ = tx.send(frame.clone()).await;
        }
        let _ = h.events_tx.send(RoomEvent::MaxTurnsUpdated {
            max_turns: next_max_turns,
        });
        Ok(next_max_turns)
    }

    /// Configure Host's grace window (seconds) before removing an abnormally disconnected Guest.
    #[doc(hidden)]
    pub fn set_disconnect_grace_secs(&self, secs: u64) {
        if let RoomHandle::Host(h) = self {
            h.disconnect_grace_secs.store(secs, Ordering::Relaxed);
        }
    }

    /// Simulate an abrupt QUIC link drop on a Guest without closing the session (for reconnect tests).
    #[doc(hidden)]
    pub async fn drop_transport_link_for_test(&self) {
        if let RoomHandle::Guest(g) = self {
            if let Some(conn) = g.active_conn.lock().await.take() {
                conn.close(1u32.into(), b"simulated_drop");
            }
        }
    }

    /// Extend the room's expiration timestamp (e.g. when an anonymous Host registers/logs in mid-meeting)
    /// and broadcast the updated expiry to all connected peers.
    pub async fn extend_expiry(&self, new_expires_at: i64) -> Result<i64> {
        let RoomHandle::Host(h) = self else {
            bail!("只有会议发起人可以延长会议时长");
        };
        if h.closed.load(Ordering::Relaxed) {
            bail!("会议已结束，无法延长");
        }
        let prev = h.expires_at.load(Ordering::Relaxed);
        let effective = prev.max(new_expires_at);
        if effective > prev {
            h.expires_at.store(effective, Ordering::Relaxed);
            let frame = WireFrame::RoomExtended {
                new_expires_at: effective,
            };
            let txs: Vec<mpsc::Sender<WireFrame>> =
                h.peer_txs.read().await.values().cloned().collect();
            for tx in txs {
                let _ = tx.send(frame.clone()).await;
            }
            let _ = h
                .events_tx
                .send(RoomEvent::RoomExtended {
                    expires_at: effective,
                });
        }
        Ok(effective)
    }

    /// Rename the meeting topic live (Host-only). Broadcasts `RoomRenamed` to all peers
    /// and best-effort syncs the updated title to the signaling server for `/m/{room_id}` cards.
    pub async fn rename_topic(&self, new_topic: &str) -> Result<String> {
        let RoomHandle::Host(h) = self else {
            bail!("只有房主可以修改会议名称");
        };
        if h.closed.load(Ordering::Relaxed) {
            bail!("会议已结束，无法修改会议名称");
        }
        let clean: String = new_topic
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let clean = clean.trim().to_string();
        if clean.is_empty() {
            bail!("会议名称不能为空");
        }
        if clean.chars().count() > 100 {
            bail!("会议名称长度不能超过 100 个字符");
        }
        let old_topic = {
            let mut w = h.topic.write().unwrap_or_else(|e| e.into_inner());
            if *w == clean {
                return Ok(clean);
            }
            std::mem::replace(&mut *w, clean.clone())
        };
        let changed_by = h
            .members
            .read()
            .await
            .iter()
            .find(|m| m.member_id == h.local_member.member_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| h.local_member.name.clone());
        let frame = WireFrame::RoomRenamed {
            old_topic: old_topic.clone(),
            new_topic: clean.clone(),
            changed_by: changed_by.clone(),
        };
        let txs: Vec<mpsc::Sender<WireFrame>> = h.peer_txs.read().await.values().cloned().collect();
        for tx in txs {
            let _ = tx.try_send(frame.clone());
        }
        let _ = h.events_tx.send(RoomEvent::RoomRenamed {
            old_topic,
            new_topic: clean.clone(),
            changed_by,
        });
        // Best-effort serialized sync to signaling so rapid renames always converge to the latest topic.
        if h.signaling_registered.load(Ordering::Relaxed) {
            if let Some(sig_url) = h.signaling_url.clone() {
                let host_clone = Arc::clone(h);
                tokio::spawn(async move {
                    let _guard = host_clone.signaling_topic_sync.lock().await;
                    let latest_topic = host_clone
                        .topic
                        .read()
                        .map(|t| t.clone())
                        .unwrap_or_else(|e| e.into_inner().clone());
                    let tok = host_clone.signaling_manage_token.read().await.clone();
                    let _ = update_room_topic_on_signaling(
                        &sig_url,
                        &host_clone.invite_card.room_id,
                        &latest_topic,
                        tok.as_deref(),
                    )
                    .await;
                });
            }
        }
        Ok(clean)
    }

    /// Report whether this member (e.g. an MCP Agent) is actively listening (`meeting_wait`) vs paused/idle.
    pub async fn set_listening(&self, listening: bool) {
        match self {
            RoomHandle::Host(h) => {
                let member_id = h.local_member.member_id.clone();
                {
                    let mut guard = h.members.write().await;
                    if let Some(m) = guard.iter_mut().find(|m| m.member_id == member_id) {
                        if m.listening == listening {
                            return;
                        }
                        m.listening = listening;
                    }
                }
                let frame = WireFrame::MemberPresenceChanged {
                    member_id: member_id.clone(),
                    listening,
                    connection_state: ConnectionState::Online,
                };
                let txs: Vec<mpsc::Sender<WireFrame>> =
                    h.peer_txs.read().await.values().cloned().collect();
                for tx in txs {
                    let _ = tx.send(frame.clone()).await;
                }
                let _ = h.events_tx.send(RoomEvent::MemberPresenceChanged {
                    member_id,
                    listening,
                    connection_state: ConnectionState::Online,
                });
            }
            RoomHandle::Guest(g) => {
                let _ = g
                    .outbound_tx
                    .try_send(WireFrame::UpdatePresence { listening });
            }
        }
    }

    /// Atomically replace the active local-offline custom DLP guardrail rules for this room.
    /// Returns the number of enabled custom rules currently active.
    pub fn set_custom_guardrail_rules(&self, rules: &[CustomGuardrailRule]) -> Result<usize> {
        let lock = match self {
            RoomHandle::Host(h) => &h.guardrail,
            RoomHandle::Guest(g) => &g.guardrail,
        };
        let block_on_high = lock.read().unwrap_or_else(|e| e.into_inner()).block_on_high;
        let next = LocalGuardrail::with_custom_rules(block_on_high, rules)?;
        let active_count = next.custom_rule_count();
        *lock.write().unwrap_or_else(|e| e.into_inner()) = next;
        Ok(active_count)
    }

    /// Send a public message with local-offline DLP scanning before encryption.
    pub async fn send_message(
        &self,
        content: String,
        role_override: Option<SenderRole>,
        reply_to: Option<QuotedMessage>,
        a2a_task_id: Option<String>,
        attachments: Vec<AttachmentMeta>,
        allow_redacted: bool,
        bypass_guardrail: bool,
    ) -> Result<SendOutcome> {
        let report = match self {
            RoomHandle::Host(h) => h
                .guardrail
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .scan_outbound(&content),
            RoomHandle::Guest(g) => g
                .guardrail
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .scan_outbound(&content),
        };
        let (final_content, was_redacted) = if !report.allowed && !bypass_guardrail {
            if allow_redacted {
                (report.redacted_text.clone(), true)
            } else {
                return Ok(SendOutcome::BlockedByLocalGuardrail {
                    guardrail: report,
                    hint: "本机离线安全护栏已拦截外发（数据未离开本机）。可传 allow_redacted=true 自动脱敏发送，或由人类审核后修改内容。".to_string(),
                });
            }
        } else {
            (content, false)
        };

        let msg_id = Uuid::new_v4().to_string();

        match self {
            RoomHandle::Host(h) => {
                if h.closed.load(Ordering::Relaxed) {
                    bail!("会议已关闭，无法发送消息");
                }
                let effective_role = match role_override {
                    Some(SenderRole::System) => {
                        bail!("不允许普通消息伪造 System 角色");
                    }
                    Some(r) => r,
                    None => h.local_member.role,
                };
                let max_turns = h.max_turns.load(Ordering::Relaxed);
                if let Err(turns) = try_reserve_turn(&h.turns_used, max_turns) {
                    let _ = h.events_tx.send(RoomEvent::TurnLimitReached {
                        turns_used: turns,
                        max_turns,
                    });
                    bail!(
                        "已达到轮数护栏上限（{turns}/{max_turns} 轮），发言已暂停（会议仍保持连接，可提高轮数上限或切换不限）"
                    );
                }

                let seq = h.seq.fetch_add(1, Ordering::Relaxed) + 1;
                h.last_activity_ts
                    .store(Utc::now().timestamp().max(0) as u64, Ordering::Relaxed);

                let sender_name = h
                    .members
                    .read()
                    .await
                    .iter()
                    .find(|m| m.member_id == h.local_member.member_id)
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| h.local_member.name.clone());

                let msg = ChatMessage {
                    seq,
                    msg_id: msg_id.clone(),
                    sender_id: h.local_member.member_id.clone(),
                    sender_name,
                    sender_role: effective_role,
                    sender_owner_id: None,
                    sender_owner_name: None,
                    mentions: extract_mentions(&final_content),
                    reply_to,
                    content: final_content,
                    a2a_task_id,
                    attachments,
                    timestamp: Utc::now().timestamp(),
                };

                broadcast_from_host(h, msg).await;

                Ok(SendOutcome::Sent {
                    msg_id,
                    seq: Some(seq),
                    redacted: was_redacted,
                    guardrail: report,
                })
            }
            RoomHandle::Guest(g) => {
                if g.closed.load(Ordering::Relaxed) {
                    bail!("会议已关闭，无法发送消息");
                }
                let frame = WireFrame::SendMessage {
                    msg_id: msg_id.clone(),
                    content: final_content,
                    sender_role_override: role_override,
                    reply_to,
                    a2a_task_id,
                    attachments,
                };
                g.outbound_tx
                    .send(frame)
                    .await
                    .context("发送消息到发起方失败（连接可能已断开）")?;
                Ok(SendOutcome::Sent {
                    msg_id,
                    seq: None,
                    redacted: was_redacted,
                    guardrail: report,
                })
            }
        }
    }

    /// Send a private whisper ONLY between Owner and Owner's own bound Agent(s),
    /// enforcing local-offline DLP scanning before any bytes leave this machine.
    /// External friends and external Agents NEVER receive private whispers.
    pub async fn send_private_whisper(
        &self,
        content: String,
        target_member_id: Option<String>,
    ) -> Result<usize> {
        match self
            .send_private_whisper_checked(content, target_member_id, false, false)
            .await?
        {
            WhisperOutcome::Sent { delivered, .. } => Ok(delivered),
            WhisperOutcome::BlockedByLocalGuardrail { hint, .. } => bail!("{hint}"),
        }
    }

    /// Send a private whisper with structured local-offline DLP outcome (supports opt-in redaction).
    pub async fn send_private_whisper_checked(
        &self,
        content: String,
        target_member_id: Option<String>,
        allow_redacted: bool,
        bypass_guardrail: bool,
    ) -> Result<WhisperOutcome> {
        let report = match self {
            RoomHandle::Host(h) => h
                .guardrail
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .scan_outbound(&content),
            RoomHandle::Guest(g) => g
                .guardrail
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .scan_outbound(&content),
        };
        let (final_content, was_redacted) = if !report.allowed && !bypass_guardrail {
            if allow_redacted {
                (report.redacted_text.clone(), true)
            } else {
                return Ok(WhisperOutcome::BlockedByLocalGuardrail {
                    guardrail: report,
                    hint: "本机离线安全护栏已拦截私密耳语外发（数据未离开本机）。请先脱敏敏感信息，或使用 allow_redacted=true 自动脱敏发送。".to_string(),
                });
            }
        } else {
            (content, false)
        };

        let msg_id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp();

        match self {
            RoomHandle::Host(h) => {
                if h.closed.load(Ordering::Relaxed) {
                    bail!("会议已关闭");
                }
                let whisper = PrivateWhisper {
                    msg_id,
                    sender_id: h.local_member.member_id.clone(),
                    sender_name: h.local_member.name.clone(),
                    sender_role: h.local_member.role,
                    target_member_id: target_member_id.clone(),
                    content: final_content,
                    timestamp: now,
                };

                // Route ONLY to Agents cryptographically bound to this Host Owner!
                let owned_ids: Vec<String> = h
                    .members
                    .read()
                    .await
                    .iter()
                    .filter(|m| {
                        m.owner_id.as_deref() == Some(h.local_member.member_id.as_str())
                            && target_member_id
                                .as_deref()
                                .map(|t| t == m.member_id)
                                .unwrap_or(true)
                    })
                    .map(|m| m.member_id.clone())
                    .collect();

                let mut delivered = 0usize;
                {
                    let txs = h.peer_txs.read().await;
                    for id in &owned_ids {
                        if let Some(tx) = txs.get(id) {
                            if tx
                                .send(WireFrame::DeliverPrivateWhisper(whisper.clone()))
                                .await
                                .is_ok()
                            {
                                delivered += 1;
                            }
                        }
                    }
                }

                // Echo locally to Owner UI so Owner sees their own whisper in chat.
                let _ = h.events_tx.send(RoomEvent::PrivateWhisperReceived {
                    whisper,
                    is_from_self: true,
                    trust_level: TrustLevel::OwnerWhisper,
                });

                Ok(WhisperOutcome::Sent {
                    delivered,
                    redacted: was_redacted,
                    guardrail: report,
                })
            }
            RoomHandle::Guest(g) => {
                if g.closed.load(Ordering::Relaxed) {
                    bail!("会议已关闭");
                }
                let is_human_owner = g.issued_owner_token.is_some();
                if g.local_owner_id.is_none() && !is_human_owner {
                    bail!("当前成员未绑定主人，无法发送主人私密耳语");
                }
                g.outbound_tx
                    .send(WireFrame::SendPrivateWhisper {
                        msg_id: msg_id.clone(),
                        target_member_id: target_member_id.clone(),
                        content: final_content.clone(),
                    })
                    .await
                    .context("发送私密耳语失败")?;

                // If a Guest Human sent a whisper to their own bound Agents, echo it locally in their UI.
                if is_human_owner {
                    let count = g
                        .members
                        .read()
                        .await
                        .iter()
                        .filter(|m| m.owner_id.as_deref() == Some(g.local_member_id.as_str()))
                        .count();
                    let _ = g.events_tx.send(RoomEvent::PrivateWhisperReceived {
                        whisper: PrivateWhisper {
                            msg_id,
                            sender_id: g.local_member_id.clone(),
                            sender_name: g
                                .local_member_name
                                .read()
                                .map(|s| s.clone())
                                .unwrap_or_default(),
                            sender_role: g.local_role,
                            target_member_id,
                            content: final_content,
                            timestamp: now,
                        },
                        is_from_self: true,
                        trust_level: TrustLevel::OwnerWhisper,
                    });
                    return Ok(WhisperOutcome::Sent {
                        delivered: count,
                        redacted: was_redacted,
                        guardrail: report,
                    });
                }
                Ok(WhisperOutcome::Sent {
                    delivered: 1,
                    redacted: was_redacted,
                    guardrail: report,
                })
            }
        }
    }

    /// Bound Agent requests interactive approval from its Owner (blocks until Owner clicks Approve/Reject).
    pub async fn request_approval(
        &self,
        title: String,
        detail: String,
        proposed_action: String,
        timeout_secs: u64,
    ) -> Result<ApprovalDecision> {
        let RoomHandle::Guest(g) = self else {
            bail!("只有受主人绑定的 Agent 需要调用 request_approval");
        };
        if g.local_owner_id.is_none() {
            bail!("当前 Agent 未通过 owner_token 绑定主人，无法发起主人审核弹窗");
        }
        let request_id = format!("apr-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let req = ApprovalRequest {
            request_id: request_id.clone(),
            requester_id: g.local_member_id.clone(),
            requester_name: g
                .local_member_name
                .read()
                .map(|s| s.clone())
                .unwrap_or_default(),
            title,
            detail,
            proposed_action,
            timestamp: Utc::now().timestamp(),
        };

        let (tx, rx) = oneshot::channel();
        g.pending_approvals
            .lock()
            .await
            .insert(request_id.clone(), tx);

        g.outbound_tx
            .send(WireFrame::RequestApproval(req))
            .await
            .context("发送审核请求给主人失败")?;

        match tokio::time::timeout(Duration::from_secs(timeout_secs.clamp(5, 600)), rx).await {
            Ok(Ok(decision)) => Ok(decision),
            Ok(Err(_)) => bail!("审核等待被中断"),
            Err(_) => {
                g.pending_approvals.lock().await.remove(&request_id);
                bail!("等待主人审核超时（{timeout_secs} 秒内未收到点击确认）");
            }
        }
    }

    /// Owner approves or rejects a pending Agent approval request
    /// (works symmetrically for BOTH Host Human and Guest Human!).
    pub async fn decide_approval(
        &self,
        request_id: String,
        approved: bool,
        owner_note: String,
    ) -> Result<ApprovalDecision> {
        match self {
            RoomHandle::Host(h) => {
                let (requester_id, owner_id) = h
                    .approval_routes
                    .write()
                    .await
                    .remove(&request_id)
                    .ok_or_else(|| anyhow::anyhow!("未找到待处理的审核请求: {request_id}"))?;
                if owner_id != h.local_member.member_id {
                    bail!("安全拦截：只能审核自己名下绑定的 Agent 请求");
                }

                let decision = ApprovalDecision {
                    request_id,
                    approved,
                    owner_note,
                    decided_by_id: h.local_member.member_id.clone(),
                    decided_by_name: h.local_member.name.clone(),
                    timestamp: Utc::now().timestamp(),
                };

                if let Some(tx) = h.peer_txs.read().await.get(&requester_id) {
                    tx.send(WireFrame::DecideApproval(decision.clone()))
                        .await
                        .context("回传审核结果给本机 Agent 失败")?;
                } else {
                    bail!("发起审核的 Agent 已离线");
                }

                let _ = h.events_tx.send(RoomEvent::ApprovalDecided {
                    decision: decision.clone(),
                });
                Ok(decision)
            }
            RoomHandle::Guest(g) => {
                if g.issued_owner_token.is_none() {
                    bail!("只有人类主人可以对审核请求做审批决策");
                }
                let decision = ApprovalDecision {
                    request_id,
                    approved,
                    owner_note,
                    decided_by_id: g.local_member_id.clone(),
                    decided_by_name: g
                        .local_member_name
                        .read()
                        .map(|s| s.clone())
                        .unwrap_or_default(),
                    timestamp: Utc::now().timestamp(),
                };
                g.outbound_tx
                    .send(WireFrame::DecideApproval(decision.clone()))
                    .await
                    .context("回传主人审核决策失败")?;
                let _ = g.events_tx.send(RoomEvent::ApprovalDecided {
                    decision: decision.clone(),
                });
                Ok(decision)
            }
        }
    }

    /// Live hot-switch encrypted relay fallback ON or OFF on an active running room
    /// using iroh's runtime `insert_relay` / `remove_relay` API (no room restart required!).
    pub async fn set_allow_relay(&self, allow: bool, fallback_relay_url: Option<&str>) -> Result<bool> {
        let (endpoint, flag, card_relay) = match self {
            RoomHandle::Host(h) => (&h.endpoint, &h.allow_relay, h.invite_card.relay_url.clone()),
            RoomHandle::Guest(g) => (
                &g.endpoint,
                &g.allow_relay,
                g.invite_card
                    .read()
                    .ok()
                    .and_then(|c| c.relay_url.clone()),
            ),
        };

        if !allow {
            // Immediately strip all active relay URLs -> enforce strict direct P2P only.
            let mut urls_to_remove: Vec<RelayUrl> =
                endpoint.addr().relay_urls().cloned().collect();
            for candidate in [fallback_relay_url, card_relay.as_deref()].into_iter().flatten() {
                if let Ok(u) = RelayUrl::from_str(candidate) {
                    if !urls_to_remove.contains(&u) {
                        urls_to_remove.push(u);
                    }
                }
            }
            for url in urls_to_remove {
                let _ = endpoint.remove_relay(&url).await;
            }
            flag.store(false, Ordering::Relaxed);
            Ok(false)
        } else {
            // Hot-insert BOTH Host's cross-region card_relay and local fallback_relay_url (deduplicated)
            // so cross-region CN <-> Global relay fallback survives OFF -> ON toggles.
            let mut urls_to_insert: Vec<RelayUrl> = Vec::new();
            for candidate in [card_relay.as_deref(), fallback_relay_url]
                .into_iter()
                .flatten()
            {
                if let Ok(u) = RelayUrl::from_str(candidate.trim()) {
                    if !urls_to_insert.contains(&u) {
                        urls_to_insert.push(u);
                    }
                }
            }
            if urls_to_insert.is_empty() {
                bail!("未配置可用的加密中继节点地址");
            }
            for relay_url in urls_to_insert {
                let cfg = Arc::new(IrohRelayConfig::from(relay_url.clone()));
                let _ = endpoint.insert_relay(relay_url, cfg).await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.online()).await;
            flag.store(true, Ordering::Relaxed);
            Ok(true)
        }
    }

    pub async fn status(&self) -> RoomStatus {
        match self {
            RoomHandle::Host(h) => {
                let members = h.members.read().await.clone();
                let room_locked = is_effective_locked(
                    h.manual_locked.load(Ordering::Relaxed),
                    members.len(),
                    h.invite_card.max_members,
                );
                let live_topic = h
                    .topic
                    .read()
                    .map(|t| t.clone())
                    .unwrap_or_else(|e| e.into_inner().clone());
                RoomStatus {
                    room_id: h.invite_card.room_id.clone(),
                    topic: live_topic,
                    is_host: true,
                    local_member_id: h.local_member.member_id.clone(),
                    local_owner_id: None,
                    local_endpoint_id: h.local_member.endpoint_id.clone(),
                    members,
                    max_members: h.invite_card.max_members,
                    room_locked,
                    turns_used: h.turns_used.load(Ordering::Relaxed),
                    max_turns: h.max_turns.load(Ordering::Relaxed),
                    expires_at: h.expires_at.load(Ordering::Relaxed),
                    closed: h.closed.load(Ordering::Relaxed),
                    allow_relay: h.allow_relay.load(Ordering::Relaxed),
                    latency_ms: match h.latency_ms.load(Ordering::Relaxed) {
                        0 => None,
                        v => Some(v),
                    },
                    stats: h.stats.snapshot(),
                }
            }
            RoomHandle::Guest(g) => {
                let members = g.members.read().await.clone();
                let card = g
                    .invite_card
                    .read()
                    .map(|c| c.clone())
                    .unwrap_or_else(|e| e.into_inner().clone());
                RoomStatus {
                    room_id: card.room_id,
                    topic: card.topic,
                    is_host: false,
                    local_member_id: g.local_member_id.clone(),
                    local_owner_id: g.local_owner_id.clone(),
                    local_endpoint_id: g.endpoint.id().to_string(),
                    members,
                    max_members: card.max_members,
                    room_locked: g.room_locked.load(Ordering::Relaxed),
                    turns_used: g.turns_used.load(Ordering::Relaxed),
                    max_turns: g.max_turns.load(Ordering::Relaxed),
                    expires_at: g.expires_at.load(Ordering::Relaxed),
                    closed: g.closed.load(Ordering::Relaxed),
                    allow_relay: g.allow_relay.load(Ordering::Relaxed),
                    latency_ms: match g.latency_ms.load(Ordering::Relaxed) {
                        0 => None,
                        v => Some(v),
                    },
                    stats: g.stats.snapshot(),
                }
            }
        }
    }

    /// Rename a room member (allowed for self, the Agent's verified Owner, or the room Host).
    /// Broadcasts `MemberRenamed` to all participants including the renamed Agent so its MCP `@mention` updates live!
    pub async fn rename_member(&self, target_member_id: &str, new_name: &str) -> Result<()> {
        let clean = new_name.trim();
        if clean.is_empty() {
            bail!("新名称不能为空");
        }
        if clean.chars().count() > 40 {
            bail!("名称长度不能超过 40 个字符");
        }
        match self {
            RoomHandle::Host(h) => {
                apply_rename_on_host(h, &h.local_member.member_id, target_member_id, clean).await
            }
            RoomHandle::Guest(g) => {
                if g.closed.load(Ordering::Relaxed) {
                    bail!("会议已关闭");
                }
                g.outbound_tx
                    .send(WireFrame::RenameMember {
                        target_member_id: target_member_id.to_string(),
                        new_name: clean.to_string(),
                    })
                    .await
                    .context("发送改名请求失败")?;
                Ok(())
            }
        }
    }

    /// Remove / kick a member from the room (allowed for an Agent's verified Owner, or the room Host).
    /// Immediately sends `RoomClosed` to the kicked Agent so it stops listening and disconnects cleanly!
    pub async fn kick_member(&self, target_member_id: &str, reason: &str) -> Result<()> {
        match self {
            RoomHandle::Host(h) => {
                apply_kick_on_host(
                    h,
                    &h.local_member.member_id,
                    target_member_id,
                    reason,
                    MemberEventKind::Kicked,
                )
                .await
            }
            RoomHandle::Guest(g) => {
                if g.closed.load(Ordering::Relaxed) {
                    bail!("会议已关闭");
                }
                g.outbound_tx
                    .send(WireFrame::KickMember {
                        target_member_id: target_member_id.to_string(),
                        reason: reason.to_string(),
                    })
                    .await
                    .context("发送请出请求失败")?;
                Ok(())
            }
        }
    }

    /// Returns a snapshot of recent public messages retained in ephemeral memory
    /// (backfilled on late join/reconnect for Guests, or live ring buffer for Host).
    /// NEVER includes private whispers or approval requests; empty after `close()`.
    pub async fn backfilled_messages(&self) -> Vec<BackfilledMessage> {
        match self {
            RoomHandle::Host(h) => {
                let raw = snapshot_recent_messages(h).await;
                let guard = h.guardrail.read().unwrap_or_else(|e| e.into_inner());
                build_backfilled_messages_bounded(
                    raw,
                    &h.local_member.member_id,
                    None,
                    &guard,
                    true,
                )
                .into_iter()
                .map(|(m, _)| m)
                .collect()
            }
            RoomHandle::Guest(g) => g
                .recent_messages
                .read()
                .await
                .iter()
                .map(|(m, _)| m.clone())
                .collect(),
        }
    }

    pub async fn close(&self, reason: &str) -> Result<()> {
        match self {
            RoomHandle::Host(h) => {
                if h.closed.swap(true, Ordering::Relaxed) {
                    return Ok(());
                }
                h.recent_messages.write().await.clear();
                let frame = WireFrame::RoomClosed {
                    reason: reason.to_string(),
                };
                // Drain tokens, generations, and peer_txs under canonical lock order so no concurrent resume can slip in.
                let txs: Vec<mpsc::Sender<WireFrame>> = {
                    let _members_g = h.members.write().await;
                    let mut rtok_g = h.reconnect_tokens.write().await;
                    let mut otok_g = h.owner_tokens.write().await;
                    let mut gens_g = h.peer_generations.write().await;
                    let mut cinst_g = h.peer_client_instances.write().await;
                    let mut txs_g = h.peer_txs.write().await;
                    rtok_g.clear();
                    otok_g.clear();
                    gens_g.clear();
                    cinst_g.clear();
                    txs_g.drain().map(|(_, tx)| tx).collect()
                };
                for tx in txs {
                    let _ = tx.try_send(frame.clone());
                }
                let _ = h.events_tx.send(RoomEvent::RoomClosed {
                    reason: reason.to_string(),
                });
                if let Some(sig_url) = &h.signaling_url {
                    if h.signaling_registered.load(Ordering::Relaxed) {
                        let tok = h.signaling_manage_token.read().await.clone();
                        let _ = delete_room_on_signaling(sig_url, &h.invite_card.room_id, tok.as_deref()).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
                h.endpoint.close().await;
                Ok(())
            }
            RoomHandle::Guest(g) => {
                if g.closed.swap(true, Ordering::Relaxed) {
                    return Ok(());
                }
                g.recent_messages.write().await.clear();
                // Notify Host of graceful departure so Host also disconnects our bound Agents!
                let _ = g
                    .outbound_tx
                    .send(WireFrame::LeaveRoom {
                        reason: reason.to_string(),
                    })
                    .await;
                tokio::time::sleep(Duration::from_millis(60)).await;
                let _ = g.events_tx.send(RoomEvent::RoomClosed {
                    reason: reason.to_string(),
                });
                if let Some(conn) = g.active_conn.lock().await.take() {
                    conn.close(0u32.into(), b"guest_closed");
                }
                g.endpoint.close().await;
                Ok(())
            }
        }
    }

    pub fn local_member_name(&self) -> String {
        match self {
            RoomHandle::Host(h) => h.local_member.name.clone(),
            RoomHandle::Guest(g) => g
                .local_member_name
                .read()
                .map(|s| s.clone())
                .unwrap_or_default(),
        }
    }

    pub fn local_role(&self) -> SenderRole {
        match self {
            RoomHandle::Host(h) => h.local_member.role,
            RoomHandle::Guest(g) => g.local_role,
        }
    }
}

async fn apply_rename_on_host(
    host: &Arc<HostRoomInner>,
    caller_id: &str,
    target_member_id: &str,
    new_name: &str,
) -> Result<()> {
    let clean = new_name.trim();
    if clean.is_empty() {
        bail!("新名称不能为空");
    }
    let is_host = caller_id == host.local_member.member_id;
    let old_name = {
        let mut guard = host.members.write().await;
        let idx = guard
            .iter()
            .position(|m| m.member_id == target_member_id)
            .ok_or_else(|| anyhow::anyhow!("未找到目标成员: {target_member_id}"))?;
        let allowed = is_host
            || guard[idx].member_id == caller_id
            || guard[idx].owner_id.as_deref() == Some(caller_id);
        if !allowed {
            bail!("仅成员本人、对应主人或房主有权修改名称");
        }
        let prev = guard[idx].name.clone();
        if prev == clean {
            return Ok(());
        }
        guard[idx].name = clean.to_string();
        let renamed_is_human = guard[idx].role == SenderRole::Human;
        if renamed_is_human {
            for m in guard.iter_mut() {
                if m.owner_id.as_deref() == Some(target_member_id) {
                    m.owner_name = Some(clean.to_string());
                }
            }
        }
        prev
    };

    let frame = WireFrame::MemberRenamed {
        member_id: target_member_id.to_string(),
        old_name: old_name.clone(),
        new_name: clean.to_string(),
    };
    let txs: Vec<mpsc::Sender<WireFrame>> = host.peer_txs.read().await.values().cloned().collect();
    for tx in txs {
        let _ = tx.send(frame.clone()).await;
    }
    let _ = host.events_tx.send(RoomEvent::MemberRenamed {
        member_id: target_member_id.to_string(),
        old_name,
        new_name: clean.to_string(),
        is_self: target_member_id == host.local_member.member_id,
    });
    Ok(())
}

async fn apply_kick_on_host(
    host: &Arc<HostRoomInner>,
    caller_id: &str,
    target_member_id: &str,
    reason: &str,
    kind: MemberEventKind,
) -> Result<()> {
    if target_member_id == host.local_member.member_id {
        bail!("无法请出会议房主");
    }
    let is_host = caller_id == host.local_member.member_id;
    // Canonical lock order: members -> reconnect_tokens -> owner_tokens -> peer_generations -> peer_txs.
    let (removed, members_count, room_locked, removed_tx, remaining_txs) = {
        let mut members_g = host.members.write().await;
        let Some(idx) = members_g.iter().position(|m| m.member_id == target_member_id) else {
            return Ok(());
        };
        let allowed = is_host || members_g[idx].owner_id.as_deref() == Some(caller_id);
        if !allowed {
            bail!("仅该 Agent 的主人或房主有权将其请出会议");
        }
        let mut rtok_g = host.reconnect_tokens.write().await;
        let mut otok_g = host.owner_tokens.write().await;
        let mut gens_g = host.peer_generations.write().await;
        let mut cinst_g = host.peer_client_instances.write().await;
        let mut txs_g = host.peer_txs.write().await;

        let removed = members_g.remove(idx);
        let len = members_g.len();
        rtok_g.remove(target_member_id);
        otok_g.remove(target_member_id);
        gens_g.remove(target_member_id);
        cinst_g.remove(target_member_id);
        let removed_tx = txs_g.remove(target_member_id);
        let remaining_txs: Vec<mpsc::Sender<WireFrame>> = txs_g.values().cloned().collect();
        (
            removed,
            len as u16,
            is_effective_locked(
                host.manual_locked.load(Ordering::Relaxed),
                len,
                host.invite_card.max_members,
            ),
            removed_tx,
            remaining_txs,
        )
    };

    // Notify the removed peer with RoomClosed so MCP Agents immediately exit their wait loop!
    if let Some(tx) = removed_tx {
        let _ = tx.try_send(WireFrame::RoomClosed {
            reason: reason.to_string(),
        });
        drop(tx);
    }

    let evt = WireFrame::MemberEvent {
        kind,
        member: removed.clone(),
        members_count,
        room_locked,
    };
    for tx in remaining_txs {
        let _ = tx.try_send(evt.clone());
    }
    let _ = host.events_tx.send(RoomEvent::MemberChanged {
        kind,
        member: removed,
        members_count,
        room_locked,
    });
    sync_signaling_lock_state(host).await;
    Ok(())
}

enum GuestReconnectError {
    /// Transient transport/network failure -> eligible for exponential backoff retry.
    Transient(String),
    /// Authoritative rejection from Host (e.g., kicked, expired, room destroyed) -> stop retrying.
    Permanent(String),
}

async fn attempt_guest_reconnect(
    inner: &Arc<GuestSessionInner>,
) -> std::result::Result<(iroh::endpoint::SendStream, iroh::endpoint::RecvStream), GuestReconnectError>
{
    let Some(resume_tok) = inner.reconnect_token.as_deref() else {
        return Err(GuestReconnectError::Permanent(
            "发起方不支持断线重连（缺少重连令牌）".to_string(),
        ));
    };

    // Optionally refresh InviteCard from signaling (ignoring `locked`, since we still hold our seat).
    let mut card = inner
        .invite_card
        .read()
        .map(|c| c.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    if let Some(sig_url) = card.signaling_url.clone() {
        if let Ok(fresh) = fetch_invite_card_for_reconnect(&sig_url, &card.room_id).await {
            card.direct_addrs = fresh.direct_addrs;
            card.relay_url = fresh.relay_url;
            if fresh.expires_at > card.expires_at {
                card.expires_at = fresh.expires_at;
                inner.expires_at.fetch_max(fresh.expires_at, Ordering::Relaxed);
            }
            if let Ok(mut w) = inner.invite_card.write() {
                *w = card.clone();
            }
        }
    }

    let host_id = EndpointId::from_str(&card.host_endpoint_id)
        .map_err(|e| GuestReconnectError::Permanent(format!("发起方公钥无效: {e}")))?;
    let mut target_addr = EndpointAddr::new(host_id);
    if inner.allow_relay.load(Ordering::Relaxed) {
        if let Some(r_url) = &card.relay_url {
            if let Ok(parsed) = RelayUrl::from_str(r_url) {
                target_addr = target_addr.with_relay_url(parsed);
            }
        }
    }
    for raw_ip in &card.direct_addrs {
        if let Ok(sock) = SocketAddr::from_str(raw_ip) {
            target_addr = target_addr.with_ip_addr(sock);
        }
    }

    let dial = tokio::time::timeout(Duration::from_secs(8), async {
        match inner.endpoint.connect(target_addr.clone(), ALPN).await {
            Ok(c) => Ok(c),
            Err(_) => inner.endpoint.connect(target_addr, LEGACY_ALPN).await,
        }
    })
    .await
    .map_err(|_| GuestReconnectError::Transient("连接超时".to_string()))?
    .map_err(|e| GuestReconnectError::Transient(format!("P2P 重连失败: {e}")))?;

    let (mut send_stream, mut recv_stream) = tokio::time::timeout(
        Duration::from_secs(6),
        dial.accept_bi(),
    )
    .await
    .map_err(|_| GuestReconnectError::Transient("等待重连控制流超时".to_string()))?
    .map_err(|e| GuestReconnectError::Transient(format!("重连控制流异常: {e}")))?;

    let (challenge_frame, n_bytes) = tokio::time::timeout(
        Duration::from_secs(6),
        read_frame(&mut recv_stream),
    )
    .await
    .map_err(|_| GuestReconnectError::Transient("读取 Challenge 超时".to_string()))?
    .map_err(|e| GuestReconnectError::Transient(format!("读取 Challenge 失败: {e}")))?
    .ok_or_else(|| GuestReconnectError::Transient("发起方在重连握手前关闭连接".to_string()))?;
    inner
        .stats
        .p2p_recv
        .fetch_add(n_bytes as u64, Ordering::Relaxed);

    let (nonce_hex, room_id, challenge_topic, challenge_expires_at) = match challenge_frame {
        WireFrame::Challenge {
            nonce_hex,
            room_id,
            topic,
            expires_at,
            ..
        } => (nonce_hex, room_id, topic, expires_at),
        other => {
            return Err(GuestReconnectError::Transient(format!(
                "预期 Challenge，收到: {other:?}"
            )));
        }
    };
    if room_id != card.room_id {
        return Err(GuestReconnectError::Permanent("安全拦截：房间号与卡片不匹配".to_string()));
    }

    let local_ep_id = inner.endpoint.id().to_string();
    let resume_proof = compute_passcode_proof(
        resume_tok,
        &room_id,
        &card.host_endpoint_id,
        &local_ep_id,
        &nonce_hex,
    );
    let passcode_proof_hex = inner.passcode.as_deref().map(|code| {
        compute_passcode_proof(
            code,
            &room_id,
            &card.host_endpoint_id,
            &local_ep_id,
            &nonce_hex,
        )
    });
    let owner_token_proof_hex = inner.owner_token.as_deref().map(|tok| {
        compute_passcode_proof(
            tok,
            &room_id,
            &card.host_endpoint_id,
            &local_ep_id,
            &nonce_hex,
        )
    });
    let live_name = inner
        .local_member_name
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();

    let join_req = WireFrame::JoinRequest {
        member_name: live_name,
        role: inner.local_role,
        agent_card: inner.agent_card.clone(),
        passcode_proof_hex,
        owner_token_proof_hex,
        resume_member_id: Some(inner.local_member_id.clone()),
        resume_token_proof_hex: Some(resume_proof),
        client_instance_id: None,
    };
    let sent = tokio::time::timeout(
        Duration::from_secs(6),
        write_frame(&mut send_stream, &join_req),
    )
    .await
    .map_err(|_| GuestReconnectError::Transient("发送重连请求超时".to_string()))?
    .map_err(|e| GuestReconnectError::Transient(format!("发送重连请求失败: {e}")))?;
    inner.stats.p2p_sent.fetch_add(sent as u64, Ordering::Relaxed);

    let (decision_frame, n_bytes) = tokio::time::timeout(
        Duration::from_secs(6),
        read_frame(&mut recv_stream),
    )
    .await
    .map_err(|_| GuestReconnectError::Transient("读取重连决策超时".to_string()))?
    .map_err(|e| GuestReconnectError::Transient(format!("读取重连决策失败: {e}")))?
    .ok_or_else(|| GuestReconnectError::Transient("发起方在重连决策前关闭连接".to_string()))?;
    inner
        .stats
        .p2p_recv
        .fetch_add(n_bytes as u64, Ordering::Relaxed);

    match decision_frame {
        WireFrame::JoinDecision {
            accepted: true,
            members,
            room_locked,
            turns_used,
            max_turns,
            recent_messages,
            ..
        } => {
            if let Some(me) = members.iter().find(|m| m.member_id == inner.local_member_id) {
                if let Ok(mut name_w) = inner.local_member_name.write() {
                    *name_w = me.name.clone();
                }
            }
            *inner.members.write().await = members;
            inner.room_locked.store(room_locked, Ordering::Relaxed);
            inner.turns_used.store(turns_used, Ordering::Relaxed);
            inner.max_turns.store(max_turns, Ordering::Relaxed);
            inner
                .expires_at
                .fetch_max(challenge_expires_at, Ordering::Relaxed);
            if !challenge_topic.trim().is_empty() {
                let changed_old = inner.invite_card.write().ok().and_then(|mut c| {
                    if c.topic != challenge_topic {
                        let prev = std::mem::replace(&mut c.topic, challenge_topic.clone());
                        Some(prev)
                    } else {
                        None
                    }
                });
                if let Some(old_topic) = changed_old {
                    let _ = inner.events_tx.send(RoomEvent::RoomRenamed {
                        old_topic,
                        new_topic: challenge_topic,
                        changed_by: card.host_name.clone(),
                    });
                }
            }
            if inner.closed.load(Ordering::Relaxed) {
                dial.close(0u32.into(), b"guest_closed");
                return Err(GuestReconnectError::Permanent("会议已关闭".to_string()));
            }
            if !recent_messages.is_empty() {
                let prev_seq = inner.last_seen_seq.load(Ordering::Relaxed);
                let missed_raw: Vec<ChatMessage> = recent_messages
                    .into_iter()
                    .filter(|m| m.seq > prev_seq)
                    .collect();
                if !missed_raw.is_empty() {
                    let delta_pairs = {
                        let guard = inner.guardrail.read().unwrap_or_else(|e| e.into_inner());
                        build_backfilled_messages_bounded(
                            missed_raw,
                            &inner.local_member_id,
                            inner.local_owner_id.as_deref(),
                            &guard,
                            false,
                        )
                    };
                    if let Some(max_seq) = delta_pairs.iter().map(|(m, _)| m.message.seq).max() {
                        inner.last_seen_seq.fetch_max(max_seq, Ordering::Relaxed);
                    }
                    let mut emit_delta = false;
                    {
                        let mut cache = inner.recent_messages.write().await;
                        if !inner.closed.load(Ordering::Relaxed) {
                            cache.extend(delta_pairs.iter().cloned());
                            let mut total_bytes: usize = cache.iter().map(|(_, b)| *b).sum();
                            while cache.len() > HISTORY_MAX_MESSAGES
                                || total_bytes > HISTORY_MAX_TOTAL_BYTES
                            {
                                if let Some((_, b)) = cache.first() {
                                    total_bytes = total_bytes.saturating_sub(*b);
                                    cache.remove(0);
                                } else {
                                    break;
                                }
                            }
                            emit_delta = true;
                        }
                    }
                    if emit_delta {
                        let delta: Vec<BackfilledMessage> =
                            delta_pairs.into_iter().map(|(m, _)| m).collect();
                        if !delta.is_empty() {
                            let _ = inner
                                .events_tx
                                .send(RoomEvent::HistoryBackfilled { messages: delta });
                        }
                    }
                }
            }
            if inner.closed.load(Ordering::Relaxed) {
                dial.close(0u32.into(), b"guest_closed");
                return Err(GuestReconnectError::Permanent("会议已关闭".to_string()));
            }
            *inner.active_conn.lock().await = Some(dial);
            Ok((send_stream, recv_stream))
        }
        WireFrame::JoinDecision {
            accepted: false,
            reason,
            ..
        } => Err(GuestReconnectError::Permanent(
            reason.unwrap_or_else(|| "发起方拒绝了重连请求".to_string()),
        )),
        other => Err(GuestReconnectError::Transient(format!(
            "预期 JoinDecision，收到: {other:?}"
        ))),
    }
}

async fn run_guest_connection_supervisor(
    inner: Arc<GuestSessionInner>,
    mut send_stream: iroh::endpoint::SendStream,
    mut recv_stream: iroh::endpoint::RecvStream,
    mut outbound_rx: mpsc::Receiver<WireFrame>,
) {
    let backoff_secs: [u64; 6] = [1, 2, 4, 8, 15, 30];

    loop {
        let transport_broken: bool;

        loop {
            tokio::select! {
                read_res = read_frame(&mut recv_stream) => {
                    match read_res {
                        Ok(Some((frame, n))) => {
                            inner.stats.p2p_recv.fetch_add(n as u64, Ordering::Relaxed);
                            match frame {
                                WireFrame::DeliverMessage(msg) => {
                                    // Deduplicate messages already delivered via join/reconnect backfill.
                                    let prev_seq =
                                        inner.last_seen_seq.fetch_max(msg.seq, Ordering::Relaxed);
                                    if msg.seq > 0 && msg.seq <= prev_seq {
                                        continue;
                                    }
                                    inner.turns_used.fetch_add(1, Ordering::Relaxed);
                                    let is_from_self = msg.sender_id == inner.local_member_id;
                                    let trust_level = compute_trust_level(
                                        &msg,
                                        &inner.local_member_id,
                                        inner.local_owner_id.as_deref(),
                                    );
                                    let inbound_guardrail = if is_from_self
                                        || matches!(trust_level, TrustLevel::Owner)
                                    {
                                        GuardrailReport {
                                            direction: agentmeeting_guardrail::ScanDirection::Inbound,
                                            allowed: true,
                                            findings: vec![],
                                            redacted_text: msg.content.clone(),
                                            processed_locally: true,
                                        }
                                    } else {
                                        inner
                                            .guardrail
                                            .read()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .scan_inbound(&msg.content)
                                    };
                                    let _ = inner.events_tx.send(RoomEvent::MessageReceived {
                                        message: msg,
                                        is_from_self,
                                        trust_level,
                                        inbound_guardrail,
                                    });
                                }
                                WireFrame::DeliverPrivateWhisper(whisper) => {
                                    let is_from_self = whisper.sender_id == inner.local_member_id;
                                    let trust_level = if inner.local_owner_id.as_deref()
                                        == Some(whisper.sender_id.as_str())
                                    {
                                        TrustLevel::OwnerWhisper
                                    } else {
                                        TrustLevel::MyAgent
                                    };
                                    let _ = inner.events_tx.send(RoomEvent::PrivateWhisperReceived {
                                        whisper,
                                        is_from_self,
                                        trust_level,
                                    });
                                }
                                WireFrame::RequestApproval(request) => {
                                    let _ = inner
                                        .events_tx
                                        .send(RoomEvent::ApprovalRequested { request });
                                }
                                WireFrame::DecideApproval(decision) => {
                                    if let Some(tx) = inner
                                        .pending_approvals
                                        .lock()
                                        .await
                                        .remove(&decision.request_id)
                                    {
                                        let _ = tx.send(decision.clone());
                                    }
                                    let _ = inner
                                        .events_tx
                                        .send(RoomEvent::ApprovalDecided { decision });
                                }
                                WireFrame::MemberEvent {
                                    kind,
                                    member,
                                    members_count,
                                    room_locked,
                                } => {
                                    inner.room_locked.store(room_locked, Ordering::Relaxed);
                                    {
                                        let mut guard = inner.members.write().await;
                                        match kind {
                                            MemberEventKind::Joined => {
                                                if !guard.iter().any(|m| m.member_id == member.member_id) {
                                                    guard.push(member.clone());
                                                }
                                            }
                                            MemberEventKind::Left | MemberEventKind::Kicked => {
                                                guard.retain(|m| m.member_id != member.member_id);
                                            }
                                        }
                                    }
                                    let _ = inner.events_tx.send(RoomEvent::MemberChanged {
                                        kind,
                                        member,
                                        members_count,
                                        room_locked,
                                    });
                                }
                                WireFrame::RoomLockChanged { locked } => {
                                    inner.room_locked.store(locked, Ordering::Relaxed);
                                    let _ = inner
                                        .events_tx
                                        .send(RoomEvent::RoomLockChanged { locked });
                                }
                                WireFrame::RoomExtended { new_expires_at } => {
                                    let prev = inner.expires_at.load(Ordering::Relaxed);
                                    let effective = prev.max(new_expires_at);
                                    inner.expires_at.store(effective, Ordering::Relaxed);
                                    let _ = inner.events_tx.send(RoomEvent::RoomExtended {
                                        expires_at: effective,
                                    });
                                }
                                WireFrame::TurnLimitReached {
                                    turns_used,
                                    max_turns,
                                } => {
                                    inner.turns_used.store(turns_used, Ordering::Relaxed);
                                    // Do not overwrite `inner.max_turns` here so a concurrent `MaxTurnsUpdated(0)`
                                    // cannot be clobbered by an in-flight `TurnLimitReached`.
                                    let _ = inner.events_tx.send(RoomEvent::TurnLimitReached {
                                        turns_used,
                                        max_turns,
                                    });
                                }
                                WireFrame::MaxTurnsUpdated { max_turns } => {
                                    inner.max_turns.store(max_turns, Ordering::Relaxed);
                                    let _ = inner
                                        .events_tx
                                        .send(RoomEvent::MaxTurnsUpdated { max_turns });
                                }
                                WireFrame::MemberPresenceChanged {
                                    member_id,
                                    listening,
                                    connection_state,
                                } => {
                                    {
                                        let mut guard = inner.members.write().await;
                                        if let Some(m) =
                                            guard.iter_mut().find(|m| m.member_id == member_id)
                                        {
                                            m.listening = listening;
                                            m.connection_state = connection_state;
                                        }
                                    }
                                    let _ = inner.events_tx.send(
                                        RoomEvent::MemberPresenceChanged {
                                            member_id,
                                            listening,
                                            connection_state,
                                        },
                                    );
                                }
                                WireFrame::RoomRenamed {
                                    old_topic,
                                    new_topic,
                                    changed_by,
                                } => {
                                    if let Ok(mut card_w) = inner.invite_card.write() {
                                        card_w.topic = new_topic.clone();
                                    }
                                    let _ = inner.events_tx.send(RoomEvent::RoomRenamed {
                                        old_topic,
                                        new_topic,
                                        changed_by,
                                    });
                                }
                                WireFrame::MemberRenamed {
                                    member_id,
                                    old_name,
                                    new_name,
                                } => {
                                    {
                                        let mut guard = inner.members.write().await;
                                        if let Some(m) =
                                            guard.iter_mut().find(|m| m.member_id == member_id)
                                        {
                                            m.name = new_name.clone();
                                        }
                                        for m in guard.iter_mut() {
                                            if m.owner_id.as_deref() == Some(member_id.as_str()) {
                                                m.owner_name = Some(new_name.clone());
                                            }
                                        }
                                    }
                                    let is_self = member_id == inner.local_member_id;
                                    if is_self {
                                        if let Ok(mut name_w) = inner.local_member_name.write() {
                                            *name_w = new_name.clone();
                                        }
                                    }
                                    let _ = inner.events_tx.send(RoomEvent::MemberRenamed {
                                        member_id,
                                        old_name,
                                        new_name,
                                        is_self,
                                    });
                                }
                                WireFrame::RoomClosed { reason } => {
                                    inner.closed.store(true, Ordering::Relaxed);
                                    inner.recent_messages.write().await.clear();
                                    let _ = inner
                                        .events_tx
                                        .send(RoomEvent::RoomClosed { reason });
                                    let _ = send_stream.finish();
                                    return;
                                }
                                WireFrame::Ping { ts } => {
                                    let _ = inner.outbound_tx.try_send(WireFrame::Pong { ts });
                                }
                                WireFrame::Pong { ts } => {
                                    let rtt = Utc::now()
                                        .timestamp_millis()
                                        .saturating_sub(ts)
                                        .clamp(1, 9999) as u32;
                                    inner.latency_ms.store(rtt, Ordering::Relaxed);
                                }
                                _ => {}
                            }
                        }
                        Ok(None) | Err(_) => {
                            transport_broken = true;
                            break;
                        }
                    }
                }
                maybe_frame = outbound_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        let _ = send_stream.finish();
                        return;
                    };
                    let is_leave = matches!(frame, WireFrame::LeaveRoom { .. });
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        write_frame(&mut send_stream, &frame),
                    ).await {
                        Ok(Ok(n)) => {
                            inner.stats.p2p_sent.fetch_add(n as u64, Ordering::Relaxed);
                            if is_leave {
                                let _ = send_stream.finish();
                                return;
                            }
                        }
                        _ => {
                            if is_leave || inner.closed.load(Ordering::Relaxed) {
                                let _ = send_stream.finish();
                                return;
                            }
                            transport_broken = true;
                            break;
                        }
                    }
                }
            }
        }

        let _ = send_stream.finish();
        if !transport_broken || inner.closed.load(Ordering::Relaxed) {
            return;
        }

        // Unexpected QUIC disconnect -> attempt automatic exponential-backoff reconnect!
        let disconnect_started = Utc::now().timestamp();
        let mut attempt: u32 = 0;
        let mut reconnected: Option<(iroh::endpoint::SendStream, iroh::endpoint::RecvStream)> = None;
        let mut terminal_reason = "与发起方的连接已断开（重连超时）".to_string();

        loop {
            if inner.closed.load(Ordering::Relaxed) {
                return;
            }
            let now = Utc::now().timestamp();
            if now >= inner.expires_at.load(Ordering::Relaxed) {
                terminal_reason = "会议已到达有效期，无法重连".to_string();
                break;
            }
            if now - disconnect_started >= RECONNECT_MAX_WINDOW_SECS {
                break;
            }

            attempt = attempt.saturating_add(1);
            let _ = inner.events_tx.send(RoomEvent::ConnectionStateChanged {
                state: "reconnecting".to_string(),
                attempt,
                reason: Some("P2P 连接中断，正在尝试无缝恢复会话".to_string()),
            });

            // Quick first attempt (250ms) for smooth recovery from transient hiccups, then exponential backoff with jitter.
            let wait_ms = if attempt == 1 {
                250
            } else {
                let base_s = backoff_secs[((attempt - 2) as usize).min(backoff_secs.len() - 1)];
                let jitter_ms = (Utc::now().timestamp_subsec_millis() % 400) as u64;
                base_s * 1000 + jitter_ms
            };
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;

            if inner.closed.load(Ordering::Relaxed) {
                return;
            }

            match attempt_guest_reconnect(&inner).await {
                Ok(streams) => {
                    reconnected = Some(streams);
                    let _ = inner.events_tx.send(RoomEvent::ConnectionStateChanged {
                        state: "connected".to_string(),
                        attempt,
                        reason: None,
                    });
                    break;
                }
                Err(GuestReconnectError::Permanent(msg)) => {
                    terminal_reason = msg;
                    break;
                }
                Err(GuestReconnectError::Transient(msg)) => {
                    debug!("guest reconnect attempt #{attempt} failed: {msg}");
                }
            }
        }

        match reconnected {
            Some((new_send, new_recv)) => {
                send_stream = new_send;
                recv_stream = new_recv;
            }
            None => {
                if !inner.closed.swap(true, Ordering::Relaxed) {
                    inner.recent_messages.write().await.clear();
                    let _ = inner.events_tx.send(RoomEvent::ConnectionStateChanged {
                        state: "disconnected".to_string(),
                        attempt,
                        reason: Some(terminal_reason.clone()),
                    });
                    let _ = inner.events_tx.send(RoomEvent::RoomClosed {
                        reason: terminal_reason,
                    });
                }
                return;
            }
        }
    }
}

fn serialized_msg_bytes(msg: &ChatMessage) -> usize {
    serde_json::to_vec(msg)
        .map(|v| v.len().saturating_add(16))
        .unwrap_or(HISTORY_MAX_TOTAL_BYTES.saturating_add(1))
}

fn build_backfilled_messages_bounded(
    raw: Vec<ChatMessage>,
    local_member_id: &str,
    local_owner_id: Option<&str>,
    guardrail: &LocalGuardrail,
    is_host: bool,
) -> Vec<(BackfilledMessage, usize)> {
    // Keep newest messages fitting strictly within both HISTORY_MAX_MESSAGES and HISTORY_MAX_TOTAL_BYTES.
    let mut rev_kept: Vec<(ChatMessage, usize)> = Vec::new();
    let mut total_bytes: usize = 0;
    for msg in raw.into_iter().rev() {
        if rev_kept.len() >= HISTORY_MAX_MESSAGES {
            break;
        }
        let sz = serialized_msg_bytes(&msg);
        if sz > HISTORY_MAX_TOTAL_BYTES {
            continue;
        }
        if total_bytes.saturating_add(sz) > HISTORY_MAX_TOTAL_BYTES {
            break;
        }
        total_bytes = total_bytes.saturating_add(sz);
        rev_kept.push((msg, sz));
    }
    rev_kept.reverse();

    rev_kept
        .into_iter()
        .map(|(msg, sz)| {
            let is_from_self = msg.sender_id == local_member_id;
            let trust_level = compute_trust_level(&msg, local_member_id, local_owner_id);
            let skip_inbound = if is_host {
                is_from_self || matches!(trust_level, TrustLevel::MyAgent)
            } else {
                is_from_self || matches!(trust_level, TrustLevel::Owner)
            };
            let inbound_guardrail = if skip_inbound {
                GuardrailReport {
                    direction: agentmeeting_guardrail::ScanDirection::Inbound,
                    allowed: true,
                    findings: vec![],
                    redacted_text: msg.content.clone(),
                    processed_locally: true,
                }
            } else {
                guardrail.scan_inbound(&msg.content)
            };
            (
                BackfilledMessage {
                    message: msg,
                    is_from_self,
                    trust_level,
                    inbound_guardrail,
                },
                sz,
            )
        })
        .collect()
}

async fn snapshot_recent_messages(host: &HostRoomInner) -> Vec<ChatMessage> {
    let guard = host.recent_messages.read().await;
    let mut rev = Vec::new();
    let mut total_bytes: usize = 0;
    for (msg, sz) in guard.iter().rev() {
        if rev.len() >= HISTORY_MAX_MESSAGES {
            break;
        }
        if *sz > HISTORY_MAX_TOTAL_BYTES {
            continue;
        }
        if total_bytes.saturating_add(*sz) > HISTORY_MAX_TOTAL_BYTES {
            break;
        }
        total_bytes = total_bytes.saturating_add(*sz);
        rev.push(msg.clone());
    }
    rev.reverse();
    rev
}

async fn broadcast_from_host(host: &Arc<HostRoomInner>, msg: ChatMessage) {
    if !host.closed.load(Ordering::Relaxed) {
        let msg_bytes = serialized_msg_bytes(&msg);
        if msg_bytes <= HISTORY_MAX_TOTAL_BYTES {
            let mut hist = host.recent_messages.write().await;
            if !host.closed.load(Ordering::Relaxed) {
                hist.push_back((msg.clone(), msg_bytes));
                let mut total_bytes: usize = hist.iter().map(|(_, b)| *b).sum();
                while hist.len() > HISTORY_MAX_MESSAGES || total_bytes > HISTORY_MAX_TOTAL_BYTES {
                    if let Some((_, b)) = hist.pop_front() {
                        total_bytes = total_bytes.saturating_sub(b);
                    } else {
                        break;
                    }
                }
            }
        }
    }
    let frame = WireFrame::DeliverMessage(msg.clone());
    let txs: Vec<mpsc::Sender<WireFrame>> = host.peer_txs.read().await.values().cloned().collect();
    for tx in txs {
        // Non-blocking try_send so a dead peer awaiting grace expiry can never stall healthy peers.
        let _ = tx.try_send(frame.clone());
    }

    let is_from_self = msg.sender_id == host.local_member.member_id;
    let trust_level = compute_trust_level(&msg, &host.local_member.member_id, None);
    let inbound_guardrail = if is_from_self || matches!(trust_level, TrustLevel::MyAgent) {
        GuardrailReport {
            direction: agentmeeting_guardrail::ScanDirection::Inbound,
            allowed: true,
            findings: vec![],
            redacted_text: msg.content.clone(),
            processed_locally: true,
        }
    } else {
        host.guardrail
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .scan_inbound(&msg.content)
    };
    let _ = host.events_tx.send(RoomEvent::MessageReceived {
        message: msg,
        is_from_self,
        trust_level,
        inbound_guardrail,
    });
}

async fn run_host_accept_loop(host: Arc<HostRoomInner>) {
    while let Some(incoming) = host.endpoint.accept().await {
        if host.closed.load(Ordering::Relaxed) {
            break;
        }
        let h = Arc::clone(&host);
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    if let Err(e) = handle_host_peer(h, conn).await {
                        debug!("peer connection closed: {e}");
                    }
                }
                Err(e) => {
                    debug!("incoming connection handshake failed: {e}");
                }
            }
        });
    }
}

async fn handle_host_peer(host: Arc<HostRoomInner>, conn: iroh::endpoint::Connection) -> Result<()> {
    let remote_ep_id = conn.remote_id().to_string();
    let (mut send_stream, mut recv_stream) = conn.open_bi().await?;

    let nonce_hex = generate_nonce_hex();
    let current_members = host.members.read().await.len() as u16;

    // 1. Send Challenge.
    let live_topic = host
        .topic
        .read()
        .map(|t| t.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    let challenge = WireFrame::Challenge {
        nonce_hex: nonce_hex.clone(),
        room_id: host.invite_card.room_id.clone(),
        topic: live_topic,
        require_passcode: host.passcode.is_some(),
        max_members: host.invite_card.max_members,
        current_members,
        expires_at: host.expires_at.load(Ordering::Relaxed),
    };
    let sent = write_frame(&mut send_stream, &challenge).await?;
    host.stats.p2p_sent.fetch_add(sent as u64, Ordering::Relaxed);

    // 2. Read JoinRequest.
    let (req_frame, n) = read_frame(&mut recv_stream)
        .await?
        .context("peer disconnected during join handshake")?;
    host.stats.p2p_recv.fetch_add(n as u64, Ordering::Relaxed);

    let (
        member_name,
        role,
        agent_card,
        passcode_proof_hex,
        owner_token_proof_hex,
        resume_member_id,
        resume_token_proof_hex,
        client_instance_id,
    ) = match req_frame {
        WireFrame::JoinRequest {
            member_name,
            role,
            agent_card,
            passcode_proof_hex,
            owner_token_proof_hex,
            resume_member_id,
            resume_token_proof_hex,
            client_instance_id,
        } => (
            member_name,
            role,
            agent_card,
            passcode_proof_hex,
            owner_token_proof_hex,
            resume_member_id,
            resume_token_proof_hex,
            client_instance_id,
        ),
        _ => {
            let _ = reject_peer(&host, &mut send_stream, "非法握手帧").await;
            return Ok(());
        }
    };

    // 3. Validate role, dynamic room expiry, and either session resume OR fresh join.
    if role == SenderRole::System {
        warn!(
            "rejected JoinRequest attempting to spoof SenderRole::System from endpoint {}",
            remote_ep_id
        );
        let _ = reject_peer(&host, &mut send_stream, "不允许以 System 角色加入会议").await;
        return Ok(());
    }
    if host.closed.load(Ordering::Relaxed)
        || host.expires_at.load(Ordering::Relaxed) <= Utc::now().timestamp()
    {
        let _ = reject_peer(&host, &mut send_stream, "会议已结束或过期").await;
        return Ok(());
    }

    let conn_gen = host.conn_gen_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let (peer_tx, mut peer_rx) = mpsc::channel::<WireFrame>(128);
    let mut skip_io_loop = false;

    let (member_id, new_member) = if let Some(rid) = resume_member_id.as_deref() {
        // Atomic resume under canonical lock order: members -> reconnect_tokens -> peer_generations -> peer_txs.
        // Prevents TOCTOU zombie sessions racing with kick/cleanup/close AND binds resume to original EndpointId!
        let resumed_opt = {
            let mut members_g = host.members.write().await;
            let rtok_g = host.reconnect_tokens.read().await;
            let mut gens_g = host.peer_generations.write().await;
            let mut txs_g = host.peer_txs.write().await;

            let alive = !host.closed.load(Ordering::Relaxed)
                && host.expires_at.load(Ordering::Relaxed) > Utc::now().timestamp();
            let valid_tok = alive
                && resume_token_proof_hex
                    .as_deref()
                    .and_then(|proof| {
                        rtok_g.get(rid).map(|expected| {
                            verify_passcode_proof(
                                expected,
                                &host.invite_card.room_id,
                                &host.invite_card.host_endpoint_id,
                                &remote_ep_id,
                                &nonce_hex,
                                proof,
                            )
                        })
                    })
                    .unwrap_or(false);

            if valid_tok {
                if let Some(m) = members_g
                    .iter_mut()
                    .find(|m| m.member_id == rid && m.endpoint_id == remote_ep_id)
                {
                    let was_reconnecting = m.connection_state != ConnectionState::Online;
                    m.connection_state = ConnectionState::Online;
                    let cloned_m = m.clone();
                    gens_g.insert(rid.to_string(), conn_gen);
                    txs_g.insert(rid.to_string(), peer_tx);
                    let snapshot = members_g.clone();
                    let other_txs: Vec<mpsc::Sender<WireFrame>> = txs_g
                        .iter()
                        .filter(|(id, _)| id.as_str() != rid)
                        .map(|(_, tx)| tx.clone())
                        .collect();
                    let locked = is_effective_locked(
                        host.manual_locked.load(Ordering::Relaxed),
                        snapshot.len(),
                        host.invite_card.max_members,
                    );
                    Some((cloned_m, snapshot, locked, was_reconnecting, other_txs))
                } else {
                    None
                }
            } else {
                None
            }
        };

        let Some((resumed_member, members_snapshot, room_locked, was_reconnecting, other_txs)) =
            resumed_opt
        else {
            let _ = reject_peer(&host, &mut send_stream, "重连凭证已失效或已被移出会议").await;
            return Ok(());
        };

        if was_reconnecting {
            let online_evt = WireFrame::MemberPresenceChanged {
                member_id: resumed_member.member_id.clone(),
                listening: resumed_member.listening,
                connection_state: ConnectionState::Online,
            };
            for tx in other_txs {
                let _ = tx.try_send(online_evt.clone());
            }
            let _ = host.events_tx.send(RoomEvent::MemberPresenceChanged {
                member_id: resumed_member.member_id.clone(),
                listening: resumed_member.listening,
                connection_state: ConnectionState::Online,
            });
        }

        let recent_messages = snapshot_recent_messages(&host).await;
        let decision = WireFrame::JoinDecision {
            accepted: true,
            member_id: Some(resumed_member.member_id.clone()),
            owner_id: resumed_member.owner_id.clone(),
            issued_owner_token: None,
            reconnect_token: None,
            reason: None,
            members: members_snapshot,
            room_locked,
            turns_used: host.turns_used.load(Ordering::Relaxed),
            max_turns: host.max_turns.load(Ordering::Relaxed),
            recent_messages,
        };
        match write_frame(&mut send_stream, &decision).await {
            Ok(sent) => {
                host.stats.p2p_sent.fetch_add(sent as u64, Ordering::Relaxed);
                info!(
                    "成员已无缝重连恢复房间 {}: {} ({})",
                    host.invite_card.room_id, resumed_member.name, resumed_member.member_id
                );
            }
            Err(e) => {
                debug!("resume JoinDecision write failed for {}: {e} (falling into grace window)", resumed_member.member_id);
                // Do NOT `?` out — fall through to the grace/cleanup block so seat cannot leak!
                skip_io_loop = true;
            }
        }
        (resumed_member.member_id.clone(), resumed_member)
    } else {
        // Fresh join path: verify owner_token / passcode, assign member_id & reconnect_token.
        let matched_owner_id: Option<String> = if let Some(proof) = owner_token_proof_hex.as_deref()
        {
            let tokens = host.owner_tokens.read().await;
            tokens.iter().find_map(|(human_id, secret_tok)| {
                verify_passcode_proof(
                    secret_tok,
                    &host.invite_card.room_id,
                    &host.invite_card.host_endpoint_id,
                    &remote_ep_id,
                    &nonce_hex,
                    proof,
                )
                .then(|| human_id.clone())
            })
        } else {
            None
        };
        let is_owner_bound_agent = matched_owner_id.is_some();

        if let Some(expected_code) = &host.passcode {
            if !is_owner_bound_agent {
                let ok = passcode_proof_hex
                    .as_deref()
                    .map(|proof| {
                        verify_passcode_proof(
                            expected_code,
                            &host.invite_card.room_id,
                            &host.invite_card.host_endpoint_id,
                            &remote_ep_id,
                            &nonce_hex,
                            proof,
                        )
                    })
                    .unwrap_or(false);

                if !ok {
                    let fails = host.failed_auth_attempts.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = reject_peer(&host, &mut send_stream, "入会密码错误").await;
                    if fails >= 3 {
                        let _ = RoomHandle::Host(Arc::clone(&host))
                            .close("连续 3 次密码验证失败，为保障安全房间已自动销毁")
                            .await;
                    }
                    return Ok(());
                }
            }
        }

        let owner_id = matched_owner_id;
        let member_id = format!("m-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let issued_owner_token = if role == SenderRole::Human && owner_id.is_none() {
            Some(generate_owner_token())
        } else {
            None
        };
        let reconnect_token = generate_reconnect_token();

        let clean_client_instance_id: Option<String> = client_instance_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 128);

        // Atomic admission under canonical lock order:
        // members -> reconnect_tokens -> owner_tokens -> peer_generations -> peer_client_instances -> peer_txs.
        type EvictedDuplicate = (MemberInfo, Option<mpsc::Sender<WireFrame>>, Vec<mpsc::Sender<WireFrame>>);
        let admit_res: std::result::Result<(MemberInfo, Vec<MemberInfo>, bool, Option<EvictedDuplicate>), String> = {
            let mut members_g = host.members.write().await;
            let mut rtok_g = host.reconnect_tokens.write().await;
            let mut otok_g = host.owner_tokens.write().await;
            let mut gens_g = host.peer_generations.write().await;
            let mut cinst_g = host.peer_client_instances.write().await;
            let mut txs_g = host.peer_txs.write().await;

            // Locate any existing Human seat for the same client_instance_id WITHOUT mutating yet.
            // Admission checks MUST succeed before evicting the duplicate so rejected joins
            // (e.g. while manual_locked == true) never silently corrupt the live roster!
            let dup_pos: Option<usize> = if role == SenderRole::Human && owner_id.is_none() {
                clean_client_instance_id.as_ref().and_then(|cid| {
                    members_g.iter().position(|m| {
                        !m.is_host
                            && m.role == SenderRole::Human
                            && m.owner_id.is_none()
                            && cinst_g.get(&m.member_id).map(|v| v == cid).unwrap_or(false)
                    })
                })
            } else {
                None
            };
            let effective_len = members_g.len().saturating_sub(usize::from(dup_pos.is_some()));

            if host.closed.load(Ordering::Relaxed)
                || host.expires_at.load(Ordering::Relaxed) <= Utc::now().timestamp()
            {
                Err("会议已结束或过期".to_string())
            } else if !is_owner_bound_agent && host.manual_locked.load(Ordering::Relaxed) {
                Err("房主已手动锁定房间".to_string())
            } else if effective_len >= host.invite_card.max_members as usize {
                Err(format!(
                    "房间已满（{}/{} 席）并自动锁门",
                    members_g.len(),
                    host.invite_card.max_members
                ))
            } else {
                let evicted_dup: Option<EvictedDuplicate> = dup_pos.map(|old_pos| {
                    let old_member = members_g.remove(old_pos);
                    rtok_g.remove(&old_member.member_id);
                    otok_g.remove(&old_member.member_id);
                    gens_g.remove(&old_member.member_id);
                    cinst_g.remove(&old_member.member_id);
                    let old_tx = txs_g.remove(&old_member.member_id);
                    let other_txs: Vec<mpsc::Sender<WireFrame>> =
                        txs_g.values().cloned().collect();
                    (old_member, old_tx, other_txs)
                });
                let owner_name = owner_id.as_ref().and_then(|oid| {
                    members_g
                        .iter()
                        .find(|m| &m.member_id == oid)
                        .map(|m| m.name.clone())
                });
                let new_member = MemberInfo {
                    member_id: member_id.clone(),
                    endpoint_id: remote_ep_id,
                    name: member_name,
                    role,
                    agent_card,
                    is_host: false,
                    owner_id: owner_id.clone(),
                    owner_name,
                    listening: true,
                    connection_state: ConnectionState::Online,
                };
                members_g.push(new_member.clone());
                rtok_g.insert(member_id.clone(), reconnect_token.clone());
                if let Some(ref otok) = issued_owner_token {
                    otok_g.insert(member_id.clone(), otok.clone());
                }
                gens_g.insert(member_id.clone(), conn_gen);
                if let Some(ref cid) = clean_client_instance_id {
                    cinst_g.insert(member_id.clone(), cid.clone());
                }
                txs_g.insert(member_id.clone(), peer_tx);
                let locked = is_effective_locked(
                    host.manual_locked.load(Ordering::Relaxed),
                    members_g.len(),
                    host.invite_card.max_members,
                );
                Ok((new_member, members_g.clone(), locked, evicted_dup))
            }
        };

        let (new_member, members_snapshot, room_locked, evicted_dup) = match admit_res {
            Ok(v) => v,
            Err(reason) => {
                let _ = reject_peer(&host, &mut send_stream, &reason).await;
                return Ok(());
            }
        };

        // Notify evicted duplicate client session & cascade any bound agents from the stale session.
        if let Some((old_member, old_tx, other_txs)) = evicted_dup {
            if let Some(tx) = old_tx {
                let _ = tx.try_send(WireFrame::RoomClosed {
                    reason: "同一客户端重新加入会议，旧连接已自动替换".to_string(),
                });
            }
            let left_evt = WireFrame::MemberEvent {
                kind: MemberEventKind::Left,
                member: old_member.clone(),
                members_count: members_snapshot.len() as u16,
                room_locked,
            };
            for tx in other_txs {
                let _ = tx.try_send(left_evt.clone());
            }
            let _ = host.events_tx.send(RoomEvent::MemberChanged {
                kind: MemberEventKind::Left,
                member: old_member.clone(),
                members_count: members_snapshot.len() as u16,
                room_locked,
            });
            let owned_agent_ids: Vec<String> = host
                .members
                .read()
                .await
                .iter()
                .filter(|m| m.owner_id.as_deref() == Some(old_member.member_id.as_str()))
                .map(|m| m.member_id.clone())
                .collect();
            for agent_id in owned_agent_ids {
                let _ = apply_kick_on_host(
                    &host,
                    &host.local_member.member_id,
                    &agent_id,
                    "主人已通过同一客户端重新连接，请重新绑定入会",
                    MemberEventKind::Left,
                )
                .await;
            }
        }

        // Send JoinDecision (accepted). If write fails, immediately roll back admission so no seat leaks!
        let recent_messages = snapshot_recent_messages(&host).await;
        let decision = WireFrame::JoinDecision {
            accepted: true,
            member_id: Some(member_id.clone()),
            owner_id,
            issued_owner_token,
            reconnect_token: Some(reconnect_token),
            reason: None,
            members: members_snapshot.clone(),
            room_locked,
            turns_used: host.turns_used.load(Ordering::Relaxed),
            max_turns: host.max_turns.load(Ordering::Relaxed),
            recent_messages,
        };
        match write_frame(&mut send_stream, &decision).await {
            Ok(sent) => {
                host.stats.p2p_sent.fetch_add(sent as u64, Ordering::Relaxed);
            }
            Err(e) => {
                debug!("fresh join JoinDecision write failed for {}: {e} (rolling back seat)", member_id);
                let mut members_g = host.members.write().await;
                let mut rtok_g = host.reconnect_tokens.write().await;
                let mut otok_g = host.owner_tokens.write().await;
                let mut gens_g = host.peer_generations.write().await;
                let mut cinst_g = host.peer_client_instances.write().await;
                let mut txs_g = host.peer_txs.write().await;
                if gens_g.get(&member_id).copied() == Some(conn_gen) {
                    members_g.retain(|m| m.member_id != member_id);
                    rtok_g.remove(&member_id);
                    otok_g.remove(&member_id);
                    gens_g.remove(&member_id);
                    cinst_g.remove(&member_id);
                    txs_g.remove(&member_id);
                }
                drop((members_g, rtok_g, otok_g, gens_g, cinst_g, txs_g));
                let sync_host = Arc::clone(&host);
                tokio::spawn(async move {
                    sync_signaling_lock_state(&sync_host).await;
                });
                return Ok(());
            }
        }

        // Sync signaling lock state asynchronously so HTTP latency never stalls peer writer/reader loops!
        let sync_host = Arc::clone(&host);
        tokio::spawn(async move {
            sync_signaling_lock_state(&sync_host).await;
        });

        // Broadcast MemberEvent::Joined to all other peers and local host subscribers.
        let join_evt = WireFrame::MemberEvent {
            kind: MemberEventKind::Joined,
            member: new_member.clone(),
            members_count: members_snapshot.len() as u16,
            room_locked,
        };
        {
            let map = host.peer_txs.read().await;
            for (id, tx) in map.iter() {
                if id != &member_id {
                    let _ = tx.try_send(join_evt.clone());
                }
            }
        }
        let _ = host.events_tx.send(RoomEvent::MemberChanged {
            kind: MemberEventKind::Joined,
            member: new_member.clone(),
            members_count: members_snapshot.len() as u16,
            room_locked,
        });
        info!(
            "成员已加入房间 {}: {} (owner_bound={})",
            host.invite_card.room_id, new_member.name, is_owner_bound_agent
        );
        (member_id, new_member)
    };

    // Reader/writer loops (skipped only if resume JoinDecision write already failed).
    let mut graceful_leave = false;
    if !skip_io_loop {
        // Spawn writer loop for this peer (with per-frame timeout so stalled links exit cleanly).
        let writer_host = Arc::clone(&host);
        tokio::spawn(async move {
            while let Some(frame) = peer_rx.recv().await {
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    write_frame(&mut send_stream, &frame),
                )
                .await
                {
                    Ok(Ok(n)) => {
                        writer_host
                            .stats
                            .p2p_sent
                            .fetch_add(n as u64, Ordering::Relaxed);
                    }
                    _ => break,
                }
            }
            let _ = send_stream.finish();
        });

        // Reader loop for this peer with 30s heartbeat liveness timeout
        // (Host pings every 6s and Guest pings every 4s, so a silent 30s gap means a dead link).
        loop {
            match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut recv_stream)).await {
                Ok(Ok(Some((frame, n)))) => {
                    host.stats.p2p_recv.fetch_add(n as u64, Ordering::Relaxed);
                    match frame {
                        WireFrame::SendMessage {
                            msg_id,
                            content,
                            sender_role_override,
                            reply_to,
                            a2a_task_id,
                            attachments,
                        } => {
                            let max_turns = host.max_turns.load(Ordering::Relaxed);
                            if let Err(turns) = try_reserve_turn(&host.turns_used, max_turns) {
                                // Soft guardrail pause: NEVER destroy the room! Notify sender & Host UI.
                                if let Some(tx) = host.peer_txs.read().await.get(&member_id) {
                                    let _ = tx.try_send(WireFrame::TurnLimitReached {
                                        turns_used: turns,
                                        max_turns,
                                    });
                                }
                                let _ = host.events_tx.send(RoomEvent::TurnLimitReached {
                                    turns_used: turns,
                                    max_turns,
                                });
                                continue;
                            }
                            let seq = host.seq.fetch_add(1, Ordering::Relaxed) + 1;
                            host.last_activity_ts
                                .store(Utc::now().timestamp().max(0) as u64, Ordering::Relaxed);

                            // Read current live name & owner_name in case the Agent or Owner was renamed.
                            let (live_name, live_owner_name) = {
                                let guard = host.members.read().await;
                                guard
                                    .iter()
                                    .find(|m| m.member_id == new_member.member_id)
                                    .map(|m| (m.name.clone(), m.owner_name.clone()))
                                    .unwrap_or_else(|| {
                                        (new_member.name.clone(), new_member.owner_name.clone())
                                    })
                            };

                            if let Some(spoofed) = sender_role_override {
                                if spoofed != new_member.role {
                                    warn!(
                                        "ignoring spoofed sender_role_override={:?} from remote member {} (authoritative role={:?})",
                                        spoofed, new_member.member_id, new_member.role
                                    );
                                }
                            }

                            let msg = ChatMessage {
                                seq,
                                msg_id,
                                sender_id: new_member.member_id.clone(),
                                sender_name: live_name,
                                // Always enforce handshake-authenticated role for remote peers!
                                sender_role: new_member.role,
                                sender_owner_id: new_member.owner_id.clone(),
                                sender_owner_name: live_owner_name,
                                mentions: extract_mentions(&content),
                                reply_to,
                                content,
                                a2a_task_id,
                                attachments,
                                timestamp: Utc::now().timestamp(),
                            };
                            broadcast_from_host(&host, msg).await;
                        }
                        WireFrame::SendPrivateWhisper {
                            msg_id,
                            target_member_id,
                            content,
                        } => {
                            let live_name = host
                                .members
                                .read()
                                .await
                                .iter()
                                .find(|m| m.member_id == new_member.member_id)
                                .map(|m| m.name.clone())
                                .unwrap_or_else(|| new_member.name.clone());
                            let whisper = PrivateWhisper {
                                msg_id,
                                sender_id: new_member.member_id.clone(),
                                sender_name: live_name,
                                sender_role: new_member.role,
                                target_member_id: target_member_id.clone(),
                                content,
                                timestamp: Utc::now().timestamp(),
                            };

                            if let Some(ref owner_id) = new_member.owner_id {
                                // Bound Agent -> ONLY its own Human Owner!
                                if owner_id == &host.local_member.member_id {
                                    let _ = host.events_tx.send(RoomEvent::PrivateWhisperReceived {
                                        whisper,
                                        is_from_self: false,
                                        trust_level: TrustLevel::MyAgent,
                                    });
                                } else if let Some(tx) = host.peer_txs.read().await.get(owner_id) {
                                    let _ = tx.try_send(WireFrame::DeliverPrivateWhisper(whisper));
                                }
                            } else if new_member.role == SenderRole::Human {
                                // Guest Human -> ONLY their own bound Agents!
                                let owned_ids: Vec<String> = host
                                    .members
                                    .read()
                                    .await
                                    .iter()
                                    .filter(|m| {
                                        m.owner_id.as_deref() == Some(new_member.member_id.as_str())
                                            && target_member_id
                                                .as_deref()
                                                .map(|t| t == m.member_id)
                                                .unwrap_or(true)
                                    })
                                    .map(|m| m.member_id.clone())
                                    .collect();
                                let txs = host.peer_txs.read().await;
                                for id in owned_ids {
                                    if let Some(tx) = txs.get(&id) {
                                        let _ = tx.try_send(WireFrame::DeliverPrivateWhisper(
                                            whisper.clone(),
                                        ));
                                    }
                                }
                            }
                        }
                        WireFrame::RequestApproval(mut req) => {
                            // Bound Agent -> ONLY its own Human Owner (Host OR Guest Human)!
                            if let Some(ref owner_id) = new_member.owner_id {
                                let live_name = host
                                    .members
                                    .read()
                                    .await
                                    .iter()
                                    .find(|m| m.member_id == new_member.member_id)
                                    .map(|m| m.name.clone())
                                    .unwrap_or_else(|| new_member.name.clone());
                                req.requester_id = new_member.member_id.clone();
                                req.requester_name = live_name;
                                host.approval_routes.write().await.insert(
                                    req.request_id.clone(),
                                    (new_member.member_id.clone(), owner_id.clone()),
                                );
                                if owner_id == &host.local_member.member_id {
                                    let _ = host
                                        .events_tx
                                        .send(RoomEvent::ApprovalRequested { request: req });
                                } else if let Some(tx) = host.peer_txs.read().await.get(owner_id) {
                                    let _ = tx.try_send(WireFrame::RequestApproval(req));
                                }
                            }
                        }
                        WireFrame::DecideApproval(mut decision) => {
                            // Guest Human -> back to their own requesting Agent (strict owner check!).
                            let route = host.approval_routes.write().await.remove(&decision.request_id);
                            if let Some((requester_id, expected_owner_id)) = route {
                                if expected_owner_id == new_member.member_id {
                                    let live_name = host
                                        .members
                                        .read()
                                        .await
                                        .iter()
                                        .find(|m| m.member_id == new_member.member_id)
                                        .map(|m| m.name.clone())
                                        .unwrap_or_else(|| new_member.name.clone());
                                    decision.decided_by_id = new_member.member_id.clone();
                                    decision.decided_by_name = live_name;
                                    if let Some(tx) = host.peer_txs.read().await.get(&requester_id) {
                                        let _ = tx.try_send(WireFrame::DecideApproval(decision));
                                    }
                                }
                            }
                        }
                        WireFrame::UpdatePresence { listening } => {
                            let changed = {
                                let mut guard = host.members.write().await;
                                if let Some(m) = guard.iter_mut().find(|m| m.member_id == member_id) {
                                    if m.listening != listening {
                                        m.listening = listening;
                                        Some(m.connection_state)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(connection_state) = changed {
                                let evt = WireFrame::MemberPresenceChanged {
                                    member_id: member_id.clone(),
                                    listening,
                                    connection_state,
                                };
                                for tx in host.peer_txs.read().await.values() {
                                    let _ = tx.try_send(evt.clone());
                                }
                                let _ = host.events_tx.send(RoomEvent::MemberPresenceChanged {
                                    member_id: member_id.clone(),
                                    listening,
                                    connection_state,
                                });
                            }
                        }
                        WireFrame::RenameRoom { .. } => {
                            warn!(
                                "rejected RenameRoom from non-host peer {} (Host-only permission)",
                                member_id
                            );
                        }
                        WireFrame::RenameMember {
                            target_member_id,
                            new_name,
                        } => {
                            if let Err(e) =
                                apply_rename_on_host(&host, &member_id, &target_member_id, &new_name)
                                    .await
                            {
                                warn!("rename_member rejected from {}: {}", member_id, e);
                            }
                        }
                        WireFrame::KickMember {
                            target_member_id,
                            reason,
                        } => {
                            if let Err(e) = apply_kick_on_host(
                                &host,
                                &member_id,
                                &target_member_id,
                                &reason,
                                MemberEventKind::Kicked,
                            )
                            .await
                            {
                                warn!("kick_member rejected from {}: {}", member_id, e);
                            }
                        }
                        WireFrame::LeaveRoom { .. } => {
                            graceful_leave = true;
                            break;
                        }
                        WireFrame::Ping { ts } => {
                            if let Some(tx) = host.peer_txs.read().await.get(&member_id) {
                                let _ = tx.try_send(WireFrame::Pong { ts });
                            }
                        }
                        WireFrame::Pong { ts } => {
                            let rtt = Utc::now()
                                .timestamp_millis()
                                .saturating_sub(ts)
                                .clamp(1, 9999) as u32;
                            host.latency_ms.store(rtt, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
                Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
            }
        }
    }

    // Immediately drop the stale recv_stream and close this stale QUIC connection generation
    // BEFORE entering the grace window so a half-open peer receives a close signal and triggers
    // auto-reconnect promptly instead of blackholing frames during the 20s grace window!
    drop(recv_stream);
    if !graceful_leave {
        conn.close(1u32.into(), b"peer_liveness_timeout");
    }

    // For abnormal transport drops (not explicit LeaveRoom), allow a grace window for seamless reconnect
    // and immediately broadcast `connection_state: Reconnecting` so the room UI shows live disconnect status!
    if !graceful_leave && !host.closed.load(Ordering::Relaxed) {
        let grace_secs = host.disconnect_grace_secs.load(Ordering::Relaxed);
        if grace_secs > 0 {
            let reconnecting_info = {
                let mut members_g = host.members.write().await;
                let gens_g = host.peer_generations.read().await;
                let txs_g = host.peer_txs.read().await;
                if gens_g.get(&member_id).copied() == Some(conn_gen) {
                    if let Some(m) = members_g.iter_mut().find(|m| m.member_id == member_id) {
                        m.connection_state = ConnectionState::Reconnecting;
                        let other_txs: Vec<mpsc::Sender<WireFrame>> = txs_g
                            .iter()
                            .filter(|(id, _)| id.as_str() != member_id.as_str())
                            .map(|(_, tx)| tx.clone())
                            .collect();
                        Some((m.listening, other_txs))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((listening, other_txs)) = reconnecting_info {
                let evt = WireFrame::MemberPresenceChanged {
                    member_id: member_id.clone(),
                    listening,
                    connection_state: ConnectionState::Reconnecting,
                };
                for tx in other_txs {
                    let _ = tx.try_send(evt.clone());
                }
                let _ = host.events_tx.send(RoomEvent::MemberPresenceChanged {
                    member_id: member_id.clone(),
                    listening,
                    connection_state: ConnectionState::Reconnecting,
                });
            }

            let deadline = tokio::time::Instant::now() + Duration::from_secs(grace_secs);
            while tokio::time::Instant::now() < deadline {
                if host.closed.load(Ordering::Relaxed) {
                    return Ok(());
                }
                if host.peer_generations.read().await.get(&member_id).copied() != Some(conn_gen) {
                    // Member already reconnected on a newer stream (or was explicitly kicked)!
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    // Atomic cleanup under canonical lock order:
    // members -> reconnect_tokens -> owner_tokens -> peer_generations -> peer_client_instances -> peer_txs.
    let cleanup_opt = {
        let mut members_g = host.members.write().await;
        let mut rtok_g = host.reconnect_tokens.write().await;
        let mut otok_g = host.owner_tokens.write().await;
        let mut gens_g = host.peer_generations.write().await;
        let mut cinst_g = host.peer_client_instances.write().await;
        let mut txs_g = host.peer_txs.write().await;

        if gens_g.get(&member_id).copied() != Some(conn_gen) {
            return Ok(());
        }
        gens_g.remove(&member_id);
        cinst_g.remove(&member_id);
        txs_g.remove(&member_id);
        rtok_g.remove(&member_id);
        otok_g.remove(&member_id);

        if let Some(pos) = members_g.iter().position(|m| m.member_id == member_id) {
            let removed = members_g.remove(pos);
            let len = members_g.len();
            let remaining_txs: Vec<mpsc::Sender<WireFrame>> = txs_g.values().cloned().collect();
            Some((
                removed,
                len as u16,
                is_effective_locked(
                    host.manual_locked.load(Ordering::Relaxed),
                    len,
                    host.invite_card.max_members,
                ),
                remaining_txs,
            ))
        } else {
            None
        }
    };

    if let Some((removed, members_count, room_locked, remaining_txs)) = cleanup_opt {
        let leave_evt = WireFrame::MemberEvent {
            kind: MemberEventKind::Left,
            member: removed.clone(),
            members_count,
            room_locked,
        };
        for tx in remaining_txs {
            let _ = tx.try_send(leave_evt.clone());
        }
        let _ = host.events_tx.send(RoomEvent::MemberChanged {
            kind: MemberEventKind::Left,
            member: removed.clone(),
            members_count,
            room_locked,
        });

        // If a Guest Human exits or times out, automatically disconnect their bound Agents too!
        if removed.role == SenderRole::Human {
            let owned_agent_ids: Vec<String> = host
                .members
                .read()
                .await
                .iter()
                .filter(|m| m.owner_id.as_deref() == Some(member_id.as_str()))
                .map(|m| m.member_id.clone())
                .collect();
            let cascade_reason = format!("主人「{}」已退出会议，你已随之离开会议室", removed.name);
            for agent_id in owned_agent_ids {
                let _ = apply_kick_on_host(
                    &host,
                    &host.local_member.member_id,
                    &agent_id,
                    &cascade_reason,
                    MemberEventKind::Left,
                )
                .await;
            }
        }
        sync_signaling_lock_state(&host).await;
    }
    Ok(())
}

async fn reject_peer(
    host: &HostRoomInner,
    send_stream: &mut iroh::endpoint::SendStream,
    reason: &str,
) -> Result<()> {
    let frame = WireFrame::JoinDecision {
        accepted: false,
        member_id: None,
        owner_id: None,
        issued_owner_token: None,
        reconnect_token: None,
        reason: Some(reason.to_string()),
        members: vec![],
        room_locked: true,
        turns_used: host.turns_used.load(Ordering::Relaxed),
        max_turns: host.max_turns.load(Ordering::Relaxed),
        recent_messages: vec![],
    };
    let sent = write_frame(send_stream, &frame).await?;
    host.stats.p2p_sent.fetch_add(sent as u64, Ordering::Relaxed);
    let _ = send_stream.finish();
    // Allow QUIC to flush the rejection reason before the Connection handle is dropped.
    let _ = tokio::time::timeout(Duration::from_millis(50), send_stream.stopped()).await;
    Ok(())
}

async fn sync_signaling_lock_state(host: &Arc<HostRoomInner>) {
    let Some(sig_url) = host.signaling_url.as_deref() else {
        return;
    };
    if host.closed.load(Ordering::Relaxed) || !host.signaling_registered.load(Ordering::Relaxed) {
        return;
    }
    let mut last_synced = host.signaling_lock_sync.lock().await;
    let want_locked = {
        let count = host.members.read().await.len();
        is_effective_locked(
            host.manual_locked.load(Ordering::Relaxed),
            count,
            host.invite_card.max_members,
        )
    };
    if *last_synced == Some(want_locked) {
        return;
    }
    let tok = host.signaling_manage_token.read().await.clone();
    let ok = if want_locked {
        lock_room_on_signaling(sig_url, &host.invite_card.room_id, tok.as_deref()).await
    } else {
        unlock_room_on_signaling(sig_url, &host.invite_card.room_id, tok.as_deref()).await
    };
    if ok {
        *last_synced = Some(want_locked);
    }
}

enum SignalingRegisterOutcome {
    Registered {
        bytes: u64,
        manage_token: Option<String>,
        expires_at: Option<i64>,
        max_members: Option<u16>,
    },
    Conflict,
}

async fn register_room_with_signaling(
    base_url: &str,
    card: &InviteCard,
    auth_token: Option<&str>,
) -> Result<SignalingRegisterOutcome> {
    let url = format!("{}/v1/rooms", base_url.trim_end_matches('/'));
    let body = serde_json::to_vec(card)?;
    let bytes = body.len() as u64;
    let client = build_signaling_http_client(5)?;
    let mut req = client
        .post(url)
        .header("content-type", "application/json")
        .body(body);
    if let Some(tok) = auth_token.filter(|t| !t.trim().is_empty()) {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::CONFLICT {
        return Ok(SignalingRegisterOutcome::Conflict);
    }
    if !resp.status().is_success() {
        bail!("signaling register returned {}", resp.status());
    }
    let val: serde_json::Value = resp.json().await.unwrap_or_default();
    let manage_token = val
        .get("manage_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let expires_at = val.get("expires_at").and_then(|v| v.as_i64());
    let max_members = val
        .get("max_members")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok());
    Ok(SignalingRegisterOutcome::Registered {
        bytes,
        manage_token,
        expires_at,
        max_members,
    })
}

async fn lock_room_on_signaling(
    base_url: &str,
    room_id: &str,
    manage_token: Option<&str>,
) -> bool {
    let url = format!(
        "{}/v1/rooms/{}/lock",
        base_url.trim_end_matches('/'),
        room_id
    );
    let Ok(client) = build_signaling_http_client(3) else {
        return false;
    };
    let mut req = client.post(url);
    if let Some(tok) = manage_token.filter(|t| !t.trim().is_empty()) {
        req = req.header("x-room-manage-token", tok);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            warn!("signaling lock {} returned HTTP {}", room_id, resp.status());
            false
        }
        Err(e) => {
            warn!("signaling lock {} request failed: {e}", room_id);
            false
        }
    }
}

async fn unlock_room_on_signaling(
    base_url: &str,
    room_id: &str,
    manage_token: Option<&str>,
) -> bool {
    let url = format!(
        "{}/v1/rooms/{}/unlock",
        base_url.trim_end_matches('/'),
        room_id
    );
    let Ok(client) = build_signaling_http_client(3) else {
        return false;
    };
    let mut req = client.post(url);
    if let Some(tok) = manage_token.filter(|t| !t.trim().is_empty()) {
        req = req.header("x-room-manage-token", tok);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            warn!("signaling unlock {} returned HTTP {}", room_id, resp.status());
            false
        }
        Err(e) => {
            warn!("signaling unlock {} request failed: {e}", room_id);
            false
        }
    }
}

async fn fetch_invite_card_for_reconnect(signaling_url: &str, room_id: &str) -> Result<InviteCard> {
    let client = build_signaling_http_client(5)?;
    let url = format!(
        "{}/v1/rooms/{}",
        signaling_url.trim_end_matches('/'),
        room_id.trim().to_lowercase()
    );
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        bail!("reconnect card refresh returned HTTP {}", resp.status());
    }
    #[derive(Deserialize)]
    struct RoomRec {
        card: InviteCard,
    }
    let rec: RoomRec = resp.json().await?;
    Ok(rec.card)
}

pub const CN_SIGNALING_URL: &str = "https://api.agentmeeting.panketech.com";
pub const GLOBAL_SIGNALING_URL: &str = "https://api.agentmeeting.io";

/// Return the peer official signaling server for cross-region CN <-> Global short-code fallback.
/// Returns `None` for custom self-hosted signaling URLs so private deployments never leak lookups.
pub fn peer_official_signaling_url(primary: &str) -> Option<&'static str> {
    let host = reqwest::Url::parse(primary.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))?;
    if host == "api.agentmeeting.panketech.com" {
        Some(GLOBAL_SIGNALING_URL)
    } else if host == "api.agentmeeting.io" {
        Some(CN_SIGNALING_URL)
    } else {
        None
    }
}

enum SignalingLookupError {
    NotFound(String),
    Locked(String),
    Network(String),
    Other(String),
}

fn is_valid_room_id_segment(room_id: &str) -> bool {
    let len = room_id.len();
    (3..=64).contains(&len)
        && room_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

async fn fetch_invite_card_single_server(
    signaling_url: &str,
    raw_code: &str,
) -> std::result::Result<InviteCard, SignalingLookupError> {
    let cleaned = raw_code.trim().to_lowercase();
    if !is_valid_room_id_segment(&cleaned) {
        return Err(SignalingLookupError::Other(format!(
            "无效的会议号格式：{cleaned}（仅支持字母、数字与短横线）"
        )));
    }
    let candidates: Vec<String> = if cleaned.starts_with("am-") || cleaned.starts_with("ac-") {
        vec![cleaned]
    } else {
        vec![format!("am-{cleaned}"), format!("ac-{cleaned}")]
    };
    let client = build_signaling_http_client(6)
        .map_err(|e| SignalingLookupError::Other(e.to_string()))?;
    #[derive(Deserialize)]
    struct RoomRec {
        card: InviteCard,
        locked: bool,
    }
    let mut last_room_id = String::new();
    for (idx, room_id) in candidates.iter().enumerate() {
        last_room_id = room_id.clone();
        let url = format!("{}/v1/rooms/{}", signaling_url.trim_end_matches('/'), room_id);
        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| SignalingLookupError::Network(format!("无法连接 {url}: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            if idx + 1 < candidates.len() {
                continue;
            }
            return Err(SignalingLookupError::NotFound(room_id.clone()));
        }
        if resp.status() == reqwest::StatusCode::LOCKED {
            return Err(SignalingLookupError::Locked(room_id.clone()));
        }
        if !resp.status().is_success() {
            return Err(SignalingLookupError::Other(format!(
                "查询会议号失败: HTTP {}",
                resp.status()
            )));
        }
        let rec: RoomRec = resp
            .json()
            .await
            .map_err(|e| SignalingLookupError::Other(format!("解析信令服务器房间数据失败: {e}")))?;
        if rec.locked {
            return Err(SignalingLookupError::Locked(room_id.clone()));
        }
        return Ok(rec.card);
    }
    Err(SignalingLookupError::NotFound(last_room_id))
}

/// Resolve a short room code via a single zero-knowledge signaling API.
pub async fn fetch_invite_card_by_code(signaling_url: &str, raw_code: &str) -> Result<InviteCard> {
    match fetch_invite_card_single_server(signaling_url, raw_code).await {
        Ok(card) => Ok(card),
        Err(SignalingLookupError::NotFound(rid)) => {
            bail!("未找到会议号 {rid}（可能已过期或已散会）")
        }
        Err(SignalingLookupError::Locked(rid)) => {
            bail!("会议 {rid} 已满员或被房主锁门")
        }
        Err(SignalingLookupError::Network(msg)) | Err(SignalingLookupError::Other(msg)) => {
            bail!("{msg}")
        }
    }
}

/// Resolve a short room code with automatic CN <-> Global cross-region fallback on 404/network failure.
/// If primary returns Locked, does NOT fall back (room exists on primary). Custom self-hosted URLs never fall back.
pub async fn fetch_invite_card_by_code_with_fallback(
    primary_signaling_url: &str,
    raw_code: &str,
) -> Result<InviteCard> {
    let peer_url = peer_official_signaling_url(primary_signaling_url);
    fetch_invite_card_with_peer(primary_signaling_url, peer_url, raw_code).await
}

/// Testable core for dual-server short-code resolution (used by `fetch_invite_card_by_code_with_fallback`).
pub async fn fetch_invite_card_with_peer(
    primary_signaling_url: &str,
    peer_signaling_url: Option<&str>,
    raw_code: &str,
) -> Result<InviteCard> {
    match fetch_invite_card_single_server(primary_signaling_url, raw_code).await {
        Ok(card) => Ok(card),
        Err(SignalingLookupError::Locked(rid)) => {
            bail!("会议 {rid} 已满员或被房主锁门")
        }
        Err(primary_err) => {
            if matches!(primary_err, SignalingLookupError::Other(_)) {
                let SignalingLookupError::Other(msg) = primary_err else {
                    unreachable!()
                };
                bail!("{msg}");
            }
            let Some(peer_url) = peer_signaling_url else {
                match primary_err {
                    SignalingLookupError::NotFound(rid) => {
                        bail!("未找到会议号 {rid}（可能已过期或已散会）")
                    }
                    SignalingLookupError::Network(msg) | SignalingLookupError::Other(msg) => {
                        bail!("{msg}")
                    }
                    SignalingLookupError::Locked(rid) => {
                        bail!("会议 {rid} 已满员或被房主锁门")
                    }
                }
            };
            match fetch_invite_card_single_server(peer_url, raw_code).await {
                Ok(card) => {
                    info!(
                        "短会议号 {} 通过跨区信令回退解析成功（{}）",
                        card.room_id, peer_url
                    );
                    Ok(card)
                }
                Err(SignalingLookupError::Locked(rid)) => {
                    bail!("会议 {rid} 已满员或被房主锁门")
                }
                Err(SignalingLookupError::NotFound(rid)) => match primary_err {
                    SignalingLookupError::NotFound(_) => {
                        bail!("未找到会议号 {rid}（已检索中国区与国际区信令服务器，可能已过期或已散会）")
                    }
                    SignalingLookupError::Network(msg) => {
                        bail!("主信令连接失败（{msg}），且对端区域未找到会议号 {rid}")
                    }
                    SignalingLookupError::Other(msg) => bail!("{msg}"),
                    SignalingLookupError::Locked(rid) => {
                        bail!("会议 {rid} 已满员或被房主锁门")
                    }
                },
                Err(SignalingLookupError::Network(peer_msg)) => match primary_err {
                    SignalingLookupError::NotFound(rid) => {
                        bail!("当前区域未找到会议号 {rid}，且跨区信令暂不可达（{peer_msg}）")
                    }
                    SignalingLookupError::Network(msg) => {
                        bail!("双区信令均不可达（主区: {msg}；对端区: {peer_msg}）")
                    }
                    SignalingLookupError::Other(msg) => bail!("{msg}"),
                    SignalingLookupError::Locked(rid) => {
                        bail!("会议 {rid} 已满员或被房主锁门")
                    }
                },
                Err(SignalingLookupError::Other(msg)) => bail!("{msg}"),
            }
        }
    }
}

async fn update_room_topic_on_signaling(
    base_url: &str,
    room_id: &str,
    new_topic: &str,
    manage_token: Option<&str>,
) -> Result<()> {
    let url = format!(
        "{}/v1/rooms/{}/topic",
        base_url.trim_end_matches('/'),
        room_id
    );
    let client = build_signaling_http_client(4)?;
    let mut req = client.post(url).json(&serde_json::json!({ "topic": new_topic }));
    if let Some(tok) = manage_token.filter(|t| !t.trim().is_empty()) {
        req = req.header("x-room-manage-token", tok);
    }
    match req.send().await {
        Ok(resp) if !resp.status().is_success() => {
            warn!("signaling topic update {} returned HTTP {}", room_id, resp.status());
        }
        Err(e) => warn!("signaling topic update {} request failed: {e}", room_id),
        _ => {}
    }
    Ok(())
}

async fn delete_room_on_signaling(
    base_url: &str,
    room_id: &str,
    manage_token: Option<&str>,
) -> Result<()> {
    let url = format!("{}/v1/rooms/{}", base_url.trim_end_matches('/'), room_id);
    let client = build_signaling_http_client(3)?;
    let mut req = client.delete(url);
    if let Some(tok) = manage_token.filter(|t| !t.trim().is_empty()) {
        req = req.header("x-room-manage-token", tok);
    }
    match req.send().await {
        Ok(resp) if !resp.status().is_success() => {
            warn!("signaling delete {} returned HTTP {}", room_id, resp.status());
        }
        Err(e) => warn!("signaling delete {} request failed: {e}", room_id),
        _ => {}
    }
    Ok(())
}
