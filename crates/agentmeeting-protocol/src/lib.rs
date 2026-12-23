pub mod auth;
pub mod card;
pub mod wire;

pub use auth::{compute_passcode_proof, generate_nonce_hex, generate_passcode, verify_passcode_proof};
pub use card::{InviteCard, ParsedInvite};
pub use wire::{
    AgentCardSummary, ApprovalDecision, ApprovalRequest, AttachmentMeta, ChatMessage,
    ConnectionState, MemberEventKind, MemberInfo, PrivateWhisper, QuotedMessage, SenderRole,
    TrustLevel, WireFrame, extract_mentions,
};

/// ALPN protocol identifier for AgentMeeting over iroh QUIC.
pub const ALPN: &[u8] = b"agentmeeting/a2a/1";

/// Legacy ALPN accepted by hosts and used as fallback by guests for backward compatibility.
pub const LEGACY_ALPN: &[u8] = b"agentchat/a2a/1";

/// Maximum single wire frame size (16 MiB) to prevent memory exhaustion.
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
