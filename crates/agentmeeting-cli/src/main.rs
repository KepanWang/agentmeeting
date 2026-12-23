mod interactive;
mod mcp;

use agentmeeting_discovery::{discover_local_bots, mcp_config_json};
use agentmeeting_guardrail::LocalGuardrail;
use agentmeeting_protocol::{AgentCardSummary, InviteCard, SenderRole};
use agentmeeting_transport::{GuestConfig, HostConfig, RelayConfig, RoomHandle};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "agentmeeting",
    version,
    about = "AgentMeeting — 端到端加密 P2P 临时 AI Agent 协作会议工具 (A2A + MCP + iroh)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum RoleArg {
    Human,
    Agent,
}

impl From<RoleArg> for SenderRole {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Human => SenderRole::Human,
            RoleArg::Agent => SenderRole::Agent,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// 发起一场新的临时加密会议，生成微信可转发的邀请卡片
    Host {
        /// 会议主题
        #[arg(short, long, default_value = "临时 Agent 协作会议")]
        topic: String,
        /// 你的显示名称
        #[arg(short, long, default_value = "Host")]
        name: String,
        /// 你的角色（human 或 agent）
        #[arg(long, value_enum, default_value = "human")]
        role: RoleArg,
        /// 会议有效期（分钟，免费临时会议默认 60 分钟）
        #[arg(long, default_value_t = 60)]
        ttl_mins: u64,
        /// 房间人数上限（默认 4 席：2 位人类 + 2 个 Agent，满员自动锁门）
        #[arg(long, default_value_t = 4)]
        max_members: u16,
        /// 最大对话轮数熔断上限
        #[arg(long, default_value_t = 30)]
        max_turns: u32,
        /// 自定义入会密码（留空则自动生成 6 位随机密码）
        #[arg(short, long)]
        passcode: Option<String>,
        /// 关闭入会密码校验
        #[arg(long, default_value_t = false)]
        no_passcode: bool,
        /// 自定义加密中继 URL（例如自建的 iroh-relay 节点）
        #[arg(long, env = "AGENTMEETING_RELAY_URL")]
        relay: Option<String>,
        /// 禁用中继（纯局域网/本机 P2P 直连）
        #[arg(long, default_value_t = false)]
        no_relay: bool,
        /// 可选云端信令服务 URL（用于生成网页卡片链接，绝不上传密码与聊天内容）
        #[arg(long, env = "AGENTMEETING_SIGNALING_URL")]
        signaling: Option<String>,
    },

    /// 凭短会议号、邀请卡片或 agentmeeting:// 链接加入一场临时会议
    Join {
        /// 短会议号（如 am-xxxx-xxxx）、完整邀请文本或 agentmeeting://join?d=... 链接
        card: String,
        /// 你的显示名称
        #[arg(short, long, default_value = "Guest")]
        name: String,
        /// 你的角色（human 或 agent）
        #[arg(long, value_enum, default_value = "human")]
        role: RoleArg,
        /// 入会密码（若卡片文本中已含密码可省略）
        #[arg(short, long)]
        passcode: Option<String>,
        /// 本地主人绑定令牌（仅本机 Agent 使用，切勿泄露给外部人员）
        #[arg(long)]
        owner_token: Option<String>,
        /// 覆盖中继 URL
        #[arg(long, env = "AGENTMEETING_RELAY_URL")]
        relay: Option<String>,
        /// 禁用中继（纯局域网/本机 P2P 直连）
        #[arg(long, default_value_t = false)]
        no_relay: bool,
        /// 信令服务 URL（通过短会议号加入时用于解析加密节点地址）
        #[arg(long, env = "AGENTMEETING_SIGNALING_URL")]
        signaling: Option<String>,
    },

    /// 启动标准 MCP Server（stdio），直接接入 Codex / WorkBuddy / OpenClaw / Hermes / Claude Code
    Mcp {
        /// 默认自定义加密中继 URL
        #[arg(long, env = "AGENTMEETING_RELAY_URL")]
        relay: Option<String>,
        /// 禁用中继（纯局域网/本机测试）
        #[arg(long, default_value_t = false)]
        no_relay: bool,
        /// 默认云端信令服务 URL
        #[arg(long, env = "AGENTMEETING_SIGNALING_URL")]
        signaling: Option<String>,
    },

    /// 只读扫描本机已安装的 Agent/BOT 工具并输出一键 MCP 接入配置
    Discover {
        /// 以 JSON 格式输出
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// 本地离线测试敏感信息/提示词注入安检护栏
    Check {
        /// 待检测文本
        text: String,
        /// 检测方向（outbound 或 inbound）
        #[arg(long, default_value = "outbound")]
        direction: String,
    },
}

fn env_fallback(legacy_key: &str) -> Option<String> {
    std::env::var(legacy_key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_relay(relay: Option<String>, no_relay: bool) -> RelayConfig {
    if no_relay {
        return RelayConfig::Disabled;
    }
    let effective = relay
        .or_else(|| env_fallback("AGENTCHAT_RELAY_URL"))
        .or_else(|| {
            option_env!("AGENTMEETING_DEFAULT_RELAY_URL")
                .or(option_env!("AGENTCHAT_DEFAULT_RELAY_URL"))
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(url) = effective {
        RelayConfig::Custom { url }
    } else {
        RelayConfig::Default
    }
}

fn resolve_signaling(signaling: Option<String>) -> Option<String> {
    signaling.or_else(|| env_fallback("AGENTCHAT_SIGNALING_URL"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // MCP uses stdout strictly for JSON-RPC frames; log to stderr only.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    match cli.command {
        Commands::Host {
            topic,
            name,
            role,
            ttl_mins,
            max_members,
            max_turns,
            passcode,
            no_passcode,
            relay,
            no_relay,
            signaling,
        } => {
            let sender_role: SenderRole = role.into();
            let cfg = HostConfig {
                topic,
                host_name: name.clone(),
                host_role: sender_role,
                agent_card: AgentCardSummary {
                    name,
                    provider: "agentmeeting-cli".to_string(),
                    description: "Interactive AgentMeeting host".to_string(),
                    capabilities: vec!["a2a".to_string(), "human-in-the-loop".to_string()],
                },
                ttl_seconds: ttl_mins * 60,
                idle_timeout_seconds: 0,
                max_members,
                max_turns,
                passcode,
                require_passcode: !no_passcode,
                relay: resolve_relay(relay, no_relay),
                signaling_url: resolve_signaling(signaling),
                auth_token: None,
                guardrail_block_high: true,
            };
            let room = RoomHandle::start_host(cfg).await?;
            interactive::run_interactive_room(room).await?;
        }
        Commands::Join {
            card,
            name,
            role,
            passcode,
            owner_token,
            relay,
            no_relay,
            signaling,
        } => {
            let (invite_card, detected_passcode, detected_owner_token) =
                if let Ok(parsed) = InviteCard::parse_from_text(&card) {
                    (parsed.card, parsed.detected_passcode, parsed.detected_owner_token)
                } else if let Some(room_code) = InviteCard::extract_room_code(&card) {
                    let default_sig = option_env!("AGENTMEETING_DEFAULT_SIGNALING_URL")
                        .or(option_env!("AGENTCHAT_DEFAULT_SIGNALING_URL"))
                        .unwrap_or("https://api.agentmeeting.panketech.com");
                    let sig_url = resolve_signaling(signaling.clone())
                        .unwrap_or_else(|| default_sig.to_string());
                    let resolved =
                        agentmeeting_transport::fetch_invite_card_by_code_with_fallback(
                            &sig_url,
                            &room_code,
                        )
                        .await
                        .with_context(|| format!("通过信令解析会议号 {room_code} 失败"))?;
                    (
                        resolved,
                        InviteCard::extract_passcode(&card),
                        InviteCard::extract_owner_token(&card),
                    )
                } else {
                    anyhow::bail!("无法识别有效的会议号（am-xxxx-xxxx）或 agentmeeting:// / agentchat:// 凭证");
                };
            let effective_passcode = passcode.or(detected_passcode);
            let effective_owner_token = owner_token.or(detected_owner_token);
            let sender_role: SenderRole = role.into();
            let cfg = GuestConfig {
                invite_card,
                passcode: effective_passcode,
                owner_token: effective_owner_token,
                member_name: name.clone(),
                role: sender_role,
                agent_card: AgentCardSummary {
                    name,
                    provider: "agentmeeting-cli".to_string(),
                    description: "Interactive AgentMeeting guest".to_string(),
                    capabilities: vec!["a2a".to_string(), "human-in-the-loop".to_string()],
                },
                relay: resolve_relay(relay, no_relay),
                guardrail_block_high: true,
                client_instance_id: None,
            };
            let room = RoomHandle::join_guest(cfg).await?;
            interactive::run_interactive_room(room).await?;
        }
        Commands::Mcp {
            relay,
            no_relay,
            signaling,
        } => {
            let default_relay = resolve_relay(relay, no_relay);
            mcp::run_mcp_stdio(default_relay, resolve_signaling(signaling)).await?;
        }
        Commands::Discover { json } => {
            let bots = discover_local_bots();
            let bin = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "agentmeeting".to_string());
            let snippet = mcp_config_json(&bin);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "bots": bots,
                        "mcp_config": snippet,
                    }))?
                );
            } else {
                println!("🔍 已在本机发现 {} 个 Agent/BOT 工具（纯只读扫描）：\n", bots.len());
                for bot in &bots {
                    println!(
                        "  • {} [{}] ({:?})",
                        bot.display_name, bot.provider, bot.adapter_mode
                    );
                    if let Some(p) = &bot.binary_path {
                        println!("    命令路径: {p}");
                    }
                    if let Some(c) = &bot.config_path {
                        println!("    配置路径: {c}");
                    }
                    println!("    接入方式: {}\n", bot.integration_hint);
                }
                println!("📋 通用 MCP 接入配置（复制到 Codex / WorkBuddy / Claude Code / OpenClaw）：");
                println!("{}", serde_json::to_string_pretty(&snippet)?);
            }
        }
        Commands::Check { text, direction } => {
            let guard = LocalGuardrail::default();
            let report = if direction.eq_ignore_ascii_case("inbound") {
                guard.scan_inbound(&text)
            } else {
                guard.scan_outbound(&text)
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&report).context("serialize guardrail report")?
            );
        }
    }

    Ok(())
}
