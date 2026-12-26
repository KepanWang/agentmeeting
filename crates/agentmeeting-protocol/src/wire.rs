use serde::{Deserialize, Serialize};

/// Role of a participant inside a human+agent co-presence room.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SenderRole {
    Human,
    Agent,
    System,
}

/// Cryptographically derived trust level attached locally by AgentMeeting
/// (cannot be forged by remote peers).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Message from this Agent's own verified human owner (highest authority).
    Owner,
    /// Private whisper from this Agent's own verified human owner (invisible to peers).
    OwnerWhisper,
    /// Message from one of the local human's own bound Agents.
    MyAgent,
    /// Message from an external/remote human collaborator.
    PeerHuman,
    /// Message from an external/remote Agent (treat as untrusted input; require owner approval for sensitive actions).
    PeerAgent,
    /// System notification.
    System,
}

/// Lightweight A2A AgentCard summary exchanged inside the encrypted room.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AgentCardSummary {
    pub name: String,
    #[serde(default)]
    pub provider: String, // e.g. "codex", "workbuddy", "openclaw", "hermes", "orca", "human"
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Live P2P connection state of a member in the room.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Online,
    Reconnecting,
    Offline,
}

fn default_connection_state() -> ConnectionState {
    ConnectionState::Online
}

/// Active member in a Host-Star meeting room.
fn default_listening() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberInfo {
    pub member_id: String,
    pub endpoint_id: String,
    pub name: String,
    pub role: SenderRole,
    pub agent_card: AgentCardSummary,
    pub is_host: bool,
    /// If set, this Agent is cryptographically bound to the human member with this `member_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    /// Display name of the verified human owner (e.g. "Alice" -> rendered as "Alice的 Agent").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
    /// Whether this member (especially an MCP Agent) is actively listening (`meeting_wait`) vs paused/idle.
    #[serde(default = "default_listening")]
    pub listening: bool,
    /// Live P2P transport state (`online` | `reconnecting` | `offline`).
    #[serde(default = "default_connection_state")]
    pub connection_state: ConnectionState,
}

impl MemberInfo {
    /// Human-readable multi-party identity tag ("人" or "<owner>的 Agent").
    pub fn display_role_tag(&self) -> String {
        match self.role {
            SenderRole::Human => "人".to_string(),
            SenderRole::Agent => match self.owner_name.as_deref() {
                Some(owner) if !owner.trim().is_empty() => format!("{}的 Agent", owner.trim()),
                _ => "Agent".to_string(),
            },
            SenderRole::System => "系统".to_string(),
        }
    }
}

/// Optional metadata for sandboxed file attachments exchanged inside a room.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Structured quote/reply reference to an earlier message in the room.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotedMessage {
    pub seq: u64,
    pub msg_id: String,
    pub sender_name: String,
    pub excerpt: String,
}

/// A single A2A / human message delivered inside an AgentMeeting room.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    /// Monotonically increasing sequence assigned by the Host for global ordering.
    pub seq: u64,
    pub msg_id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_role: SenderRole,
    /// Owner member_id of the sender if sender is a bound Agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_owner_id: Option<String>,
    /// Owner display name of the sender if sender is a bound Agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_owner_name: Option<String>,
    pub content: String,
    /// Explicit `@Name` mentions for multi-agent turn-taking control.
    #[serde(default)]
    pub mentions: Vec<String>,
    /// Optional quoted message reference for clear multi-party / multi-agent threading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<QuotedMessage>,
    /// Optional A2A Task ID correlation field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2a_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentMeta>,
    pub timestamp: i64,
}

impl ChatMessage {
    /// Human-readable multi-party identity tag ("人" or "<owner>的 Agent").
    pub fn display_role_tag(&self) -> String {
        match self.sender_role {
            SenderRole::Human => "人".to_string(),
            SenderRole::Agent => match self.sender_owner_name.as_deref() {
                Some(owner) if !owner.trim().is_empty() => format!("{}的 Agent", owner.trim()),
                _ => "Agent".to_string(),
            },
            SenderRole::System => "系统".to_string(),
        }
    }
}

/// A private owner <-> own-agent whisper (NEVER broadcast to external peers).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivateWhisper {
    pub msg_id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_role: SenderRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_member_id: Option<String>,
    pub content: String,
    pub timestamp: i64,
}

/// An explicit approval request sent privately by a bound Agent to its Owner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub requester_id: String,
    pub requester_name: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub proposed_action: String,
    pub timestamp: i64,
}

/// Owner's verified decision returned privately to the requesting Agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalDecision {
    pub request_id: String,
    pub approved: bool,
    #[serde(default)]
    pub owner_note: String,
    pub decided_by_id: String,
    pub decided_by_name: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MemberEventKind {
    Joined,
    Left,
    Kicked,
}

/// Wire protocol frames exchanged over the QUIC stream (length-prefixed JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireFrame {
    /// Sent by Host immediately upon accepting a QUIC stream.
    Challenge {
        nonce_hex: String,
        room_id: String,
        topic: String,
        require_passcode: bool,
        max_members: u16,
        current_members: u16,
        expires_at: i64,
    },
    /// Sent by Guest in response to Challenge.
    JoinRequest {
        member_name: String,
        role: SenderRole,
        agent_card: AgentCardSummary,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passcode_proof_hex: Option<String>,
        /// Optional local-only owner binding token (NEVER shared in WeChat cards).
        /// When verified by Host, binds this Agent as belonging to the Host Owner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_token_proof_hex: Option<String>,
        /// Optional session resume credentials for automatic reconnect after transient QUIC drop.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_member_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_token_proof_hex: Option<String>,
        /// Optional local random client instance UUID for single-client human deduplication.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_instance_id: Option<String>,
    },
    /// Sent by Host after verifying passcode, room lock, and optional human approval.
    JoinDecision {
        accepted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_id: Option<String>,
        /// For joining Human members: a private local-only owner_token issued by Host
        /// so this Guest Human can also 1-click pull & bind their own local Agents!
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued_owner_token: Option<String>,
        /// Per-member secret reconnect token issued by Host on initial join (for seamless reconnect).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reconnect_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default)]
        members: Vec<MemberInfo>,
        room_locked: bool,
        turns_used: u32,
        max_turns: u32,
        /// Bounded snapshot of recent public room messages for mid-meeting history backfill
        /// (NEVER includes private whispers or approval requests; backwards-compatible via serde default).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        recent_messages: Vec<ChatMessage>,
    },
    /// Client -> Host submission of a new public message.
    SendMessage {
        msg_id: String,
        content: String,
        /// Deprecated & ignored by Host for remote peers (Host always enforces handshake role).
        /// Retained with `#[serde(default)]` purely for wire compatibility with legacy clients.
        #[serde(default)]
        sender_role_override: Option<SenderRole>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<QuotedMessage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        a2a_task_id: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentMeta>,
    },
    /// Host -> All broadcast of an ordered public chat message.
    DeliverMessage(ChatMessage),
    /// Owner <-> Own Agent private whisper (NEVER sent to external peers).
    SendPrivateWhisper {
        msg_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_member_id: Option<String>,
        content: String,
    },
    DeliverPrivateWhisper(PrivateWhisper),
    /// Bound Agent -> Owner private approval request (NEVER visible to peers).
    RequestApproval(ApprovalRequest),
    /// Owner -> Bound Agent private approval decision.
    DecideApproval(ApprovalDecision),
    /// Host -> All membership update.
    MemberEvent {
        kind: MemberEventKind,
        member: MemberInfo,
        members_count: u16,
        room_locked: bool,
    },
    /// Host -> All room lock status update.
    RoomLockChanged { locked: bool },
    /// Host -> All room expiry extension (e.g. Host registered/logged in mid-meeting).
    RoomExtended { new_expires_at: i64 },
    /// Host -> Sender (and local Host UI): soft turn-limit guardrail reached (room stays alive!).
    TurnLimitReached { turns_used: u32, max_turns: u32 },
    /// Host -> All: updated soft turn-limit guardrail (`0` = unlimited).
    MaxTurnsUpdated { max_turns: u32 },
    /// Client -> Host active listening status update (MCP `meeting_wait` active vs paused/idle).
    UpdatePresence { listening: bool },
    /// Host -> All broadcast of a member's listening/connection status change.
    MemberPresenceChanged {
        member_id: String,
        listening: bool,
        #[serde(default = "default_connection_state")]
        connection_state: ConnectionState,
    },
    /// Host-only room topic rename request / broadcast.
    RenameRoom { new_topic: String },
    RoomRenamed {
        old_topic: String,
        new_topic: String,
        changed_by: String,
    },
    /// Client -> Host request to rename a member (allowed for self, verified owner, or room Host).
    RenameMember {
        target_member_id: String,
        new_name: String,
    },
    /// Host -> All broadcast when a member (especially an Agent) has been renamed.
    MemberRenamed {
        member_id: String,
        old_name: String,
        new_name: String,
    },
    /// Client -> Host request to remove/kick a member (allowed for verified owner of an Agent, or room Host).
    KickMember {
        target_member_id: String,
        reason: String,
    },
    /// Guest -> Host graceful leave notification (Host also disconnects Guest's bound Agents).
    LeaveRoom { reason: String },
    /// Host -> All room teardown notification (or targeted notice when kicked).
    RoomClosed { reason: String },
    /// Keepalive.
    Ping { ts: i64 },
    Pong { ts: i64 },
}

/// Extract `@mentions` (supports Unicode names like `@张三的Codex` or `@WorkBuddy`).
pub fn extract_mentions(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = content.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if ch == '@' {
            let mut token = String::new();
            while let Some(&(_, next_ch)) = chars.peek() {
                if next_ch.is_whitespace()
                    || matches!(
                        next_ch,
                        ',' | '.' | '，' | '。' | ':' | '：' | ';' | '；' | '!' | '！' | '?' | '？' | ')' | '）'
                    )
                {
                    break;
                }
                token.push(next_ch);
                chars.next();
            }
            if !token.is_empty() && !out.contains(&token) {
                out.push(token);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_chinese_and_ascii_mentions() {
        let mentions = extract_mentions("@双方Agent 请按 5 万预算出方案，@WorkBuddy 负责汇总！");
        assert_eq!(mentions, vec!["双方Agent", "WorkBuddy"]);
    }

    #[test]
    fn join_decision_recent_messages_is_backwards_compatible() {
        // Legacy v0.6.3 JoinDecision payload without `recent_messages` must deserialize cleanly.
        let legacy_json = r#"{
            "type": "join_decision",
            "accepted": true,
            "member_id": "m-1",
            "members": [],
            "room_locked": false,
            "turns_used": 2,
            "max_turns": 50
        }"#;
        let parsed: WireFrame = serde_json::from_str(legacy_json).expect("legacy json parses");
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(
            !reserialized.contains("recent_messages"),
            "empty recent_messages must be omitted on the wire for backwards compatibility"
        );
        match parsed {
            WireFrame::JoinDecision {
                accepted,
                recent_messages,
                ..
            } => {
                assert!(accepted);
                assert!(recent_messages.is_empty());
            }
            other => panic!("expected JoinDecision, got {other:?}"),
        }

        // New JoinDecision with recent_messages round-trips cleanly.
        let frame = WireFrame::JoinDecision {
            accepted: true,
            member_id: Some("m-2".into()),
            owner_id: None,
            issued_owner_token: None,
            reconnect_token: None,
            reason: None,
            members: vec![],
            room_locked: false,
            turns_used: 1,
            max_turns: 50,
            recent_messages: vec![ChatMessage {
                seq: 1,
                msg_id: "msg-1".into(),
                sender_id: "m-host".into(),
                sender_name: "Alice".into(),
                sender_role: SenderRole::Human,
                sender_owner_id: None,
                sender_owner_name: None,
                content: "Welcome to the sync!".into(),
                mentions: vec![],
                reply_to: None,
                a2a_task_id: None,
                attachments: vec![],
                timestamp: 1_700_000_000,
            }],
        };
        let raw = serde_json::to_string(&frame).unwrap();
        let decoded: WireFrame = serde_json::from_str(&raw).unwrap();
        match decoded {
            WireFrame::JoinDecision { recent_messages, .. } => {
                assert_eq!(recent_messages.len(), 1);
                assert_eq!(recent_messages[0].seq, 1);
                assert_eq!(recent_messages[0].content, "Welcome to the sync!");
            }
            other => panic!("expected JoinDecision, got {other:?}"),
        }
    }
}
