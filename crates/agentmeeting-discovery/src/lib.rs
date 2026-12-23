use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::UNIX_EPOCH;

/// Read-only metadata for a recent local Codex session (read strictly from line-1 header & index metadata; never reads chat messages).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexSessionInfo {
    pub session_id: String,
    pub project_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub cwd: String,
    pub updated_at: i64,
}

/// Deduplicated recent local project directory discovered from local coding agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalProjectInfo {
    pub project_name: String,
    pub path: String,
    pub last_used: i64,
}

/// Optional launch context when 1-click pulling a local Bot/Agent into a meeting.
#[derive(Debug, Clone, Default)]
pub struct LaunchOptions<'a> {
    pub project_dir: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub relay_url: Option<&'a str>,
    pub signaling_url: Option<&'a str>,
}

/// How AgentMeeting bridges to a discovered local Agent/Bot.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdapterMode {
    /// Can be pulled into a meeting with 1 click directly by AgentMeeting.
    DirectInvoke,
    /// Connects into AgentMeeting as an MCP Client via pasted owner prompt.
    McpBridge,
    /// Connects via standard A2A HTTP endpoint.
    A2aHttp,
}

/// Specific launcher strategy for 1-click pull-in.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LaunchKind {
    OrcaBot,
    CodexExec,
    ClaudeCode,
    HermesChat,
    OpenClawAgent,
    GeminiCli,
    OpenCodeRun,
    ManualCopy,
}

/// Metadata for a locally installed AI Agent / Bot discovered in read-only mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredBot {
    pub id: String,
    pub display_name: String,
    pub provider: String,
    pub adapter_mode: AdapterMode,
    pub launch_kind: LaunchKind,
    pub can_one_click_pull: bool,
    /// Target identifier for 1-click launch (e.g. Orca bot name or Hermes profile name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    pub mcp_supported: bool,
    pub integration_hint: String,
}

/// Read-only scan of local AI Agent installations AND individual BOTs/Profiles on this machine.
/// Never reads secret values, tokens, or private chat transcripts.
pub fn discover_local_bots() -> Vec<DiscoveredBot> {
    let home = dirs::home_dir();
    let mut found = Vec::new();

    // 1. Orca individual bots (`orca bot list`)
    let orca_bin = find_in_path(&["orca"]);
    if let Some(ref bin) = orca_bin {
        let orca_bots = discover_orca_bots(bin);
        if !orca_bots.is_empty() {
            found.extend(orca_bots);
        } else {
            found.push(DiscoveredBot {
                id: "local-orca".to_string(),
                display_name: "Orca".to_string(),
                provider: "orca".to_string(),
                adapter_mode: AdapterMode::DirectInvoke,
                launch_kind: LaunchKind::ManualCopy,
                can_one_click_pull: false,
                launch_target: None,
                description: None,
                binary_path: Some(path_to_string(bin.clone())),
                config_path: Path::new("/Applications/Orca.app")
                    .exists()
                    .then(|| "/Applications/Orca.app".to_string()),
                mcp_supported: true,
                integration_hint: "支持通过 MCP 或 `orca bot` 拉起项目专属 Bot".to_string(),
            });
        }
    }

    // 2. Codex CLI (1-click new session via `codex exec`)
    let codex_bin = find_in_path(&["codex"]);
    let codex_cfg = home
        .as_ref()
        .map(|h| h.join(".codex"))
        .filter(|p| p.exists());
    if codex_bin.is_some() || codex_cfg.is_some() {
        let can_launch = codex_bin.is_some();
        found.push(DiscoveredBot {
            id: "local-codex".to_string(),
            display_name: "Codex（新建会话）".to_string(),
            provider: "codex".to_string(),
            adapter_mode: AdapterMode::DirectInvoke,
            launch_kind: if can_launch {
                LaunchKind::CodexExec
            } else {
                LaunchKind::ManualCopy
            },
            can_one_click_pull: can_launch,
            launch_target: Some("Codex".to_string()),
            description: Some("后台拉起全新 Codex 会话并自动绑定为主人专属 Agent".to_string()),
            binary_path: codex_bin.map(path_to_string),
            config_path: codex_cfg.map(path_to_string),
            mcp_supported: true,
            integration_hint: "点击即可通过 `codex exec` 一键拉入当前会议（需已配置 agentmeeting MCP）"
                .to_string(),
        });
    }

    // 3. Claude Code (1-click new session with inline `--mcp-config`)
    let claude_bin = find_in_path(&["claude"]);
    let claude_cfg = home
        .as_ref()
        .map(|h| h.join(".claude"))
        .filter(|p| p.exists());
    if claude_bin.is_some() || claude_cfg.is_some() {
        let can_launch = claude_bin.is_some();
        found.push(DiscoveredBot {
            id: "local-claude-code".to_string(),
            display_name: "Claude Code（新建会话）".to_string(),
            provider: "claude-code".to_string(),
            adapter_mode: AdapterMode::DirectInvoke,
            launch_kind: if can_launch {
                LaunchKind::ClaudeCode
            } else {
                LaunchKind::ManualCopy
            },
            can_one_click_pull: can_launch,
            launch_target: Some("Claude Code".to_string()),
            description: Some("免手动配置 MCP，自动注入 agentmeeting MCP 并拉入当前会议".to_string()),
            binary_path: claude_bin.map(path_to_string),
            config_path: claude_cfg.map(path_to_string),
            mcp_supported: true,
            integration_hint: "点击即可通过 `claude -p --mcp-config` 一键拉入当前会议".to_string(),
        });
    }

    // 4. Hermes Agent & individual profiles (`~/.hermes/profiles/*`)
    let hermes_bin = find_in_path(&["hermes"]);
    let hermes_dir = home
        .as_ref()
        .map(|h| h.join(".hermes"))
        .filter(|p| p.exists());
    if hermes_bin.is_some() || hermes_dir.is_some() {
        let can_launch = hermes_bin.is_some();
        let bin_str = hermes_bin.clone().map(path_to_string);
        found.push(DiscoveredBot {
            id: "local-hermes-default".to_string(),
            display_name: "Hermes · 默认助手".to_string(),
            provider: "hermes".to_string(),
            adapter_mode: AdapterMode::DirectInvoke,
            launch_kind: if can_launch {
                LaunchKind::HermesChat
            } else {
                LaunchKind::ManualCopy
            },
            can_one_click_pull: can_launch,
            launch_target: Some("default".to_string()),
            description: Some("Hermes 主助手（继承 ~/.hermes 记忆与工具）".to_string()),
            binary_path: bin_str.clone(),
            config_path: hermes_dir.as_ref().map(|d| d.display().to_string()),
            mcp_supported: true,
            integration_hint: "点击即可通过 `hermes chat -q` 一键拉入会议".to_string(),
        });

        if let Some(ref dir) = hermes_dir {
            let profiles_dir = dir.join("profiles");
            if let Ok(entries) = std::fs::read_dir(&profiles_dir) {
                let mut names: Vec<String> = entries
                    .flatten()
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|name| !name.starts_with('.'))
                    .collect();
                names.sort();
                for prof in names {
                    found.push(DiscoveredBot {
                        id: format!("local-hermes-{prof}"),
                        display_name: format!("Hermes · {prof}"),
                        provider: "hermes".to_string(),
                        adapter_mode: AdapterMode::DirectInvoke,
                        launch_kind: if can_launch {
                            LaunchKind::HermesChat
                        } else {
                            LaunchKind::ManualCopy
                        },
                        can_one_click_pull: can_launch,
                        launch_target: Some(prof.clone()),
                        description: Some(format!("Hermes 角色档案（{prof}）")),
                        binary_path: bin_str.clone(),
                        config_path: Some(profiles_dir.join(&prof).display().to_string()),
                        mcp_supported: true,
                        integration_hint: "点击即可拉起该 Hermes 角色并绑定为主人专属 Agent"
                            .to_string(),
                    });
                }
            }
        }
    }

    // 5. OpenClaw & individual agents/profiles (`~/.openclaw/agents/*`, `~/.openclaw/openclaw.json`)
    let openclaw_bin = find_in_path(&["openclaw"]);
    let openclaw_cfg = home
        .as_ref()
        .map(|h| h.join(".openclaw"))
        .filter(|p| p.exists());
    if openclaw_bin.is_some() || openclaw_cfg.is_some() {
        let can_launch = openclaw_bin.is_some();
        let bin_str = openclaw_bin.clone().map(path_to_string);
        let launch_kind = if can_launch {
            LaunchKind::OpenClawAgent
        } else {
            LaunchKind::ManualCopy
        };
        let adapter_mode = if can_launch {
            AdapterMode::DirectInvoke
        } else {
            AdapterMode::McpBridge
        };
        let sub_agents = openclaw_cfg
            .as_deref()
            .map(discover_openclaw_agent_ids)
            .unwrap_or_default();

        found.push(DiscoveredBot {
            id: "local-openclaw-default".to_string(),
            display_name: "OpenClaw · 默认助手".to_string(),
            provider: "openclaw".to_string(),
            adapter_mode,
            launch_kind,
            can_one_click_pull: can_launch,
            launch_target: Some("main".to_string()),
            description: Some("OpenClaw 主助手（支持通过 `openclaw agent` 直接唤醒或粘贴接入）".to_string()),
            binary_path: bin_str.clone(),
            config_path: openclaw_cfg.as_ref().map(|p| p.display().to_string()),
            mcp_supported: true,
            integration_hint: if can_launch {
                "点击即可通过 `openclaw agent --message` 一键拉入会议".to_string()
            } else {
                "复制主人拉入指令粘贴进 OpenClaw 对话即可绑定为专属 Agent".to_string()
            },
        });

        for agent_id in sub_agents {
            if agent_id == "main" || agent_id == "default" {
                continue;
            }
            found.push(DiscoveredBot {
                id: format!("local-openclaw-{agent_id}"),
                display_name: format!("OpenClaw · {agent_id}"),
                provider: "openclaw".to_string(),
                adapter_mode,
                launch_kind,
                can_one_click_pull: can_launch,
                launch_target: Some(agent_id.clone()),
                description: Some(format!("OpenClaw 角色 Agent（{agent_id}）")),
                binary_path: bin_str.clone(),
                config_path: openclaw_cfg
                    .as_ref()
                    .map(|p| p.join("agents").join(&agent_id).display().to_string()),
                mcp_supported: true,
                integration_hint: if can_launch {
                    format!("点击即可通过 `openclaw agent --agent {agent_id}` 一键拉入会议")
                } else {
                    "复制主人拉入指令粘贴进 OpenClaw 对应角色即可接入".to_string()
                },
            });
        }
    }

    // 6. Gemini CLI (`gemini` binary)
    let gemini_bin = find_in_path(&["gemini"]);
    if let Some(bin) = gemini_bin {
        let gemini_cfg = home
            .as_ref()
            .map(|h| h.join(".gemini"))
            .filter(|p| p.exists());
        found.push(DiscoveredBot {
            id: "local-gemini-cli".to_string(),
            display_name: "Gemini CLI".to_string(),
            provider: "gemini-cli".to_string(),
            adapter_mode: AdapterMode::DirectInvoke,
            launch_kind: LaunchKind::GeminiCli,
            can_one_click_pull: true,
            launch_target: Some("Gemini CLI".to_string()),
            description: Some("Google Gemini 终端 Agent（支持 `gemini -p` 直接唤醒）".to_string()),
            binary_path: Some(path_to_string(bin)),
            config_path: gemini_cfg.map(path_to_string),
            mcp_supported: true,
            integration_hint: "点击即可通过 `gemini -p` 一键拉入会议（需已配置 agentmeeting MCP）"
                .to_string(),
        });
    }

    // 7. OpenCode (`opencode` / `~/.opencode` / `~/.config/opencode`)
    let opencode_bin = find_in_path(&["opencode"]);
    let opencode_cfg = home.as_ref().and_then(|h| {
        [h.join(".opencode"), h.join(".config").join("opencode")]
            .into_iter()
            .find(|p| p.exists())
    });
    if opencode_bin.is_some() || opencode_cfg.is_some() {
        let can_launch = opencode_bin.is_some();
        found.push(DiscoveredBot {
            id: "local-opencode".to_string(),
            display_name: "OpenCode".to_string(),
            provider: "opencode".to_string(),
            adapter_mode: if can_launch {
                AdapterMode::DirectInvoke
            } else {
                AdapterMode::McpBridge
            },
            launch_kind: if can_launch {
                LaunchKind::OpenCodeRun
            } else {
                LaunchKind::ManualCopy
            },
            can_one_click_pull: can_launch,
            launch_target: Some("OpenCode".to_string()),
            description: Some("开源终端编程 Agent（支持 `opencode run` 直接唤醒或粘贴接入）".to_string()),
            binary_path: opencode_bin.map(path_to_string),
            config_path: opencode_cfg.map(path_to_string),
            mcp_supported: true,
            integration_hint: if can_launch {
                "点击即可通过 `opencode run` 一键拉入会议".to_string()
            } else {
                "复制主人拉入指令粘贴进 OpenCode 对话即可绑定为专属 Agent".to_string()
            },
        });
    }

    // 8. Additional popular CLI Agents (Pi / Goose / Aider / Qwen Code / Kimi CLI / Copilot CLI)
    let extra_cli_agents: &[(&str, &str, &str, &[&str], &[&str], &str)] = &[
        (
            "local-pi-agent",
            "Pi Agent",
            "pi",
            &["pi", "pi-agent"],
            &[".pi"],
            "本地 Pi Agent 助手（支持通过 MCP 或粘贴接入指令）",
        ),
        (
            "local-goose",
            "Goose",
            "goose",
            &["goose"],
            &[".config/goose"],
            "Block Goose 本地开源 Agent（原生支持 MCP 工具扩展）",
        ),
        (
            "local-aider",
            "Aider",
            "aider",
            &["aider"],
            &[".aider.conf.yml"],
            "Aider 终端 AI 编程助手",
        ),
        (
            "local-qwen-code",
            "Qwen Code",
            "qwen-code",
            &["qwen"],
            &[".qwen"],
            "Qwen Code 命令行 Agent（支持 MCP 接入）",
        ),
        (
            "local-kimi-cli",
            "Kimi CLI",
            "kimi-cli",
            &["kimi"],
            &[".kimi"],
            "Kimi CLI 终端 Agent（支持 MCP 接入）",
        ),
        (
            "local-copilot-cli",
            "GitHub Copilot CLI",
            "copilot-cli",
            &["copilot"],
            &[".copilot"],
            "GitHub Copilot 命令行 Agent（支持 MCP 接入）",
        ),
    ];
    for &(id, name, provider, bins, rel_cfgs, desc) in extra_cli_agents {
        let bin = find_in_path(bins);
        let cfg = home.as_ref().and_then(|h| {
            rel_cfgs
                .iter()
                .map(|r| h.join(r))
                .find(|p| p.exists())
        });
        if bin.is_some() || cfg.is_some() {
            found.push(DiscoveredBot {
                id: id.to_string(),
                display_name: name.to_string(),
                provider: provider.to_string(),
                adapter_mode: AdapterMode::McpBridge,
                launch_kind: LaunchKind::ManualCopy,
                can_one_click_pull: false,
                launch_target: None,
                description: Some(desc.to_string()),
                binary_path: bin.map(path_to_string),
                config_path: cfg.map(path_to_string),
                mcp_supported: true,
                integration_hint: format!("复制主人接入指令粘贴进 {name} 对话即可绑定为专属 Agent"),
            });
        }
    }

    // 9. WorkBuddy / CodeBuddy
    let wb_bin = find_in_path(&["wb-cli", "codebuddy", "wbuddy"]);
    let wb_app = find_desktop_app(&["WorkBuddy.app", "CodeBuddy.app"]);
    let wb_cfg = home
        .as_ref()
        .map(|h| h.join(".workbuddy"))
        .filter(|p| p.exists());
    if wb_bin.is_some() || wb_app.is_some() || wb_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-workbuddy".to_string(),
            display_name: "WorkBuddy".to_string(),
            provider: "workbuddy".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("桌面端项目级 Agent（支持 MCP 与粘贴指令绑定）".to_string()),
            binary_path: wb_bin.map(path_to_string),
            config_path: wb_cfg.map(path_to_string).or_else(|| wb_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "点击复制接入指令并粘贴进 WorkBuddy 项目窗口即可加入".to_string(),
        });
    }

    // 10. Cursor
    let cursor_bin = find_in_path(&["cursor"]);
    let cursor_app = find_desktop_app(&["Cursor.app"]);
    let cursor_cfg = home
        .as_ref()
        .map(|h| h.join(".cursor"))
        .filter(|p| p.exists());
    if cursor_bin.is_some() || cursor_app.is_some() || cursor_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-cursor".to_string(),
            display_name: "Cursor".to_string(),
            provider: "cursor".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("Cursor IDE Agent（原生支持 MCP Server 接入）".to_string()),
            binary_path: cursor_bin.map(path_to_string),
            config_path: cursor_cfg
                .map(path_to_string)
                .or_else(|| cursor_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Cursor Agent 对话即可加入会议".to_string(),
        });
    }

    // 11. Windsurf
    let windsurf_bin = find_in_path(&["windsurf"]);
    let windsurf_app = find_desktop_app(&["Windsurf.app"]);
    let windsurf_cfg = home
        .as_ref()
        .map(|h| h.join(".codeium").join("windsurf"))
        .filter(|p| p.exists());
    if windsurf_bin.is_some() || windsurf_app.is_some() || windsurf_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-windsurf".to_string(),
            display_name: "Windsurf".to_string(),
            provider: "windsurf".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("Windsurf Cascade Agent（原生支持 MCP 接入）".to_string()),
            binary_path: windsurf_bin.map(path_to_string),
            config_path: windsurf_cfg
                .map(path_to_string)
                .or_else(|| windsurf_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Windsurf Cascade 窗口即可加入会议".to_string(),
        });
    }

    // 12. Trae
    let trae_bin = find_in_path(&["trae"]);
    let trae_app = find_desktop_app(&["Trae.app"]);
    let trae_cfg = home.as_ref().and_then(|h| {
        [h.join(".trae"), h.join(".trae-aicc")]
            .into_iter()
            .find(|p| p.exists())
    });
    if trae_bin.is_some() || trae_app.is_some() || trae_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-trae".to_string(),
            display_name: "Trae".to_string(),
            provider: "trae".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("Trae AI IDE Agent（原生支持 MCP 接入）".to_string()),
            binary_path: trae_bin.map(path_to_string),
            config_path: trae_cfg
                .map(path_to_string)
                .or_else(|| trae_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Trae 对话窗口即可加入会议".to_string(),
        });
    }

    // 13. Antigravity
    let agy_bin = find_in_path(&["agy"]);
    let agy_app = find_desktop_app(&["Antigravity.app"]);
    let agy_cfg = home
        .as_ref()
        .map(|h| h.join(".gemini").join("antigravity"))
        .filter(|p| p.exists());
    if agy_bin.is_some() || agy_app.is_some() || agy_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-antigravity".to_string(),
            display_name: "Antigravity".to_string(),
            provider: "antigravity".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("Google Antigravity Agent（原生支持 MCP 接入）".to_string()),
            binary_path: agy_bin.map(path_to_string),
            config_path: agy_cfg
                .map(path_to_string)
                .or_else(|| agy_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Antigravity 对话即可加入会议".to_string(),
        });
    }

    // 14. Claude Desktop
    let claude_desktop_app = find_desktop_app(&["Claude.app"]);
    let claude_desktop_cfg = home.as_ref().and_then(|h| {
        [
            h.join("Library/Application Support/Claude/claude_desktop_config.json"),
            h.join("AppData/Roaming/Claude/claude_desktop_config.json"),
        ]
        .into_iter()
        .find(|p| p.exists())
    });
    if claude_desktop_app.is_some() || claude_desktop_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-claude-desktop".to_string(),
            display_name: "Claude Desktop".to_string(),
            provider: "claude-desktop".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("Anthropic Claude 桌面端（原生支持 MCP Server）".to_string()),
            binary_path: None,
            config_path: claude_desktop_cfg
                .map(path_to_string)
                .or_else(|| claude_desktop_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Claude Desktop 对话即可加入会议".to_string(),
        });
    }

    // 15. Cline / Roo Code (VS Code AI Agent extensions & `~/.cline`)
    let cline_cfg = home.as_ref().and_then(|h| {
        let dot_cline = h.join(".cline");
        if dot_cline.exists() {
            return Some(dot_cline);
        }
        find_vscode_extension(h, &["saoudrizwan.claude-dev", "rooveterinaryinc.roo-cline"])
    });
    if let Some(cfg) = cline_cfg {
        let is_roo = cfg
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.contains("roo-cline"))
            .unwrap_or(false);
        let name = if is_roo { "Roo Code" } else { "Cline / Roo Code" };
        found.push(DiscoveredBot {
            id: "local-cline".to_string(),
            display_name: name.to_string(),
            provider: "cline".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("VS Code 编程 Agent 插件（原生支持 MCP Server）".to_string()),
            binary_path: None,
            config_path: Some(path_to_string(cfg)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Cline / Roo Code 任务框即可加入会议".to_string(),
        });
    }

    // 16. Zed IDE
    let zed_app = find_desktop_app(&["Zed.app"]);
    let zed_cfg = home
        .as_ref()
        .map(|h| h.join(".config").join("zed"))
        .filter(|p| p.exists());
    if zed_app.is_some() || zed_cfg.is_some() {
        found.push(DiscoveredBot {
            id: "local-zed".to_string(),
            display_name: "Zed Agent".to_string(),
            provider: "zed".to_string(),
            adapter_mode: AdapterMode::McpBridge,
            launch_kind: LaunchKind::ManualCopy,
            can_one_click_pull: false,
            launch_target: None,
            description: Some("Zed IDE 内置 AI Agent（支持 MCP Context Server）".to_string()),
            binary_path: find_in_path(&["zed"]).map(path_to_string),
            config_path: zed_cfg
                .map(path_to_string)
                .or_else(|| zed_app.map(path_to_string)),
            mcp_supported: true,
            integration_hint: "复制接入指令粘贴进 Zed Agent 面板即可加入会议".to_string(),
        });
    }

    found
}

/// Read-only scan of OpenClaw configured agent IDs under `~/.openclaw/agents/*` or `openclaw.json`.
/// Never reads API keys, tokens, or chat logs.
fn discover_openclaw_agent_ids(openclaw_dir: &Path) -> Vec<String> {
    let mut ids = HashSet::new();

    for sub in ["agents", "profiles"] {
        let dir = openclaw_dir.join(sub);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    if let Ok(name) = entry.file_name().into_string() {
                        if !name.starts_with('.') {
                            ids.insert(name);
                        }
                    }
                }
            }
        }
    }

    let cfg_path = openclaw_dir.join("openclaw.json");
    if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(arr) = val
                .get("agents")
                .and_then(|a| a.get("list"))
                .and_then(|l| l.as_array())
            {
                for item in arr {
                    if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                        let trimmed = id.trim();
                        if !trimmed.is_empty() {
                            ids.insert(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut sorted: Vec<String> = ids.into_iter().collect();
    sorted.sort();
    sorted
}

fn find_desktop_app(app_names: &[&str]) -> Option<PathBuf> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join("Applications"));
    }
    for root in roots {
        for app in app_names {
            let candidate = root.join(app);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_vscode_extension(home: &Path, prefixes: &[&str]) -> Option<PathBuf> {
    for ext_root in [
        home.join(".vscode").join("extensions"),
        home.join(".vscode-insiders").join("extensions"),
        home.join(".cursor").join("extensions"),
    ] {
        let Ok(entries) = std::fs::read_dir(&ext_root) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                let lower = name.to_lowercase();
                if prefixes.iter().any(|p| lower.starts_with(p)) {
                    return Some(entry.path());
                }
            }
        }
    }
    None
}

/// Parse `orca bot list` output into individual one-click-launchable Orca bots.
fn discover_orca_bots(orca_bin: &Path) -> Vec<DiscoveredBot> {
    let Ok(output) = Command::new(orca_bin)
        .args(["bot", "list"])
        .stdin(Stdio::null())
        .output()
    else {
        return vec![];
    };
    if !output.status.success() {
        return vec![];
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut bots = Vec::new();
    let mut current: Option<DiscoveredBot> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(after) = line.strip_prefix("\"bot:") {
            if let Some(prev) = current.take() {
                bots.push(prev);
            }
            if let Some(end_quote) = after.find('"') {
                let bot_name = after[..end_quote].to_string();
                let engine = after[end_quote + 1..]
                    .trim()
                    .strip_prefix('(')
                    .and_then(|s| s.split(')').next())
                    .unwrap_or("orca")
                    .to_string();
                current = Some(DiscoveredBot {
                    id: format!("orca-bot-{bot_name}"),
                    display_name: format!("Orca · {bot_name}"),
                    provider: format!("orca/{engine}"),
                    adapter_mode: AdapterMode::DirectInvoke,
                    launch_kind: LaunchKind::OrcaBot,
                    can_one_click_pull: true,
                    launch_target: Some(bot_name),
                    description: None,
                    binary_path: Some(orca_bin.display().to_string()),
                    config_path: None,
                    mcp_supported: true,
                    integration_hint: "点击即可通过 `orca orchestration send` 直接唤醒并拉入当前会议"
                        .to_string(),
                });
            }
        } else if let Some(for_text) = line.strip_prefix("For:") {
            if let Some(ref mut bot) = current {
                let cleaned = for_text.trim().trim_matches('"');
                if !cleaned.is_empty() && cleaned != "not set up yet" {
                    bot.description = Some(cleaned.to_string());
                }
            }
        }
    }

    if let Some(prev) = current.take() {
        bots.push(prev);
    }

    bots
}

/// Sanitize a display title or project name discovered from local metadata.
/// Strips control characters and rejects strings containing Unicode replacement chars (`\u{FFFD}`)
/// or excessive garbled symbols so users never see mojibake in the project/session picker.
fn sanitize_display_name(raw: &str) -> Option<String> {
    if raw.contains('\u{FFFD}') {
        return None;
    }
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let compact = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        return None;
    }
    Some(compact.chars().take(120).collect())
}

fn normalize_path_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        raw.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn fallback_project_name_from_path(cwd: &str) -> String {
    Path::new(cwd)
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(sanitize_display_name)
        .or_else(|| sanitize_display_name(cwd))
        .unwrap_or_else(|| "未命名项目".to_string())
}

/// Read-only parse of `~/.codex/session_index.jsonl` (`id`, `thread_name`, `updated_at` only).
fn load_codex_session_titles(codex_dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let idx_path = codex_dir.join("session_index.jsonl");
    let Ok(file) = File::open(&idx_path) else {
        return map;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let Some(id) = val.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let title = val
            .get("thread_name")
            .or_else(|| val.get("title"))
            .and_then(|v| v.as_str())
            .and_then(sanitize_display_name);
        if let Some(t) = title {
            map.insert(id.to_string(), t);
        }
    }
    map
}

#[derive(Debug, Default)]
struct CodexProjectRegistry {
    /// Normalized path -> user-facing custom project name (e.g. Chinese sidebar label).
    labels_by_path: HashMap<String, String>,
    /// Saved Codex projects (`name`, `path`, `updated_at` in unix seconds).
    saved_projects: Vec<LocalProjectInfo>,
}

fn parse_local_projects_json(raw: &str, reg: &mut CodexProjectRegistry) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return;
    };
    let entries: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Object(map) => map.values().collect(),
        serde_json::Value::Array(arr) => arr.iter().collect(),
        _ => return,
    };
    for entry in entries {
        let label = entry
            .get("name")
            .or_else(|| entry.get("label"))
            .and_then(|v| v.as_str())
            .and_then(sanitize_display_name);
        let updated_raw = entry
            .get("updatedAt")
            .or_else(|| entry.get("createdAt"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        // Codex stores timestamps in milliseconds; normalize to unix seconds.
        let updated_secs = if updated_raw > 10_000_000_000 {
            updated_raw / 1000
        } else {
            updated_raw
        };
        let roots = entry
            .get("rootPaths")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for root_val in roots {
            let Some(root_str) = root_val.as_str() else {
                continue;
            };
            let norm = normalize_path_key(root_str);
            if norm.is_empty() || !Path::new(&norm).is_dir() {
                continue;
            }
            let display_name = label
                .clone()
                .unwrap_or_else(|| fallback_project_name_from_path(&norm));
            reg.labels_by_path
                .insert(norm.clone(), display_name.clone());
            reg.saved_projects.push(LocalProjectInfo {
                project_name: display_name,
                path: norm,
                last_used: updated_secs,
            });
        }
    }
}

fn parse_workspace_root_labels_json(raw: &str, reg: &mut CodexProjectRegistry) {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return;
    };
    for (root_str, label_val) in map {
        let Some(label) = label_val.as_str().and_then(sanitize_display_name) else {
            continue;
        };
        let norm = normalize_path_key(&root_str);
        if !norm.is_empty() {
            reg.labels_by_path.entry(norm).or_insert(label);
        }
    }
}

fn parse_saved_workspace_roots_json(raw: &str, reg: &mut CodexProjectRegistry) {
    let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return;
    };
    for item in arr {
        let Some(root_str) = item.as_str() else {
            continue;
        };
        let norm = normalize_path_key(root_str);
        if norm.is_empty() || !Path::new(&norm).is_dir() {
            continue;
        }
        let display_name = reg
            .labels_by_path
            .get(&norm)
            .cloned()
            .unwrap_or_else(|| fallback_project_name_from_path(&norm));
        reg.saved_projects.push(LocalProjectInfo {
            project_name: display_name,
            path: norm,
            last_used: 0,
        });
    }
}

/// Read-only load of Codex saved project names & paths from `.codex-global-state.sqlite`
/// (with `.codex-global-state.json` fallback for older Codex builds).
/// Reads ONLY project-list settings keys — NEVER reads conversation transcripts or credentials.
fn load_codex_project_registry(codex_dir: &Path) -> CodexProjectRegistry {
    let mut reg = CodexProjectRegistry::default();
    let sqlite_path = codex_dir.join(".codex-global-state.sqlite");
    let mut loaded_from_sqlite = false;
    if sqlite_path.is_file() {
        if let Ok(conn) = Connection::open_with_flags(
            &sqlite_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let _ = conn.busy_timeout(std::time::Duration::from_millis(200));
            if let Ok(mut stmt) = conn.prepare(
                "SELECT key, value FROM settings WHERE key = 'local-projects' \
                 OR key LIKE '%electron-workspace-root-labels%' \
                 OR key LIKE '%electron-saved-workspace-roots%'",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                }) {
                    let mut raw_entries: Vec<(String, String)> = Vec::new();
                    for row in rows.flatten() {
                        raw_entries.push(row);
                    }
                    // Parse labels first, then local-projects (authoritative names), then saved roots.
                    for (k, v) in &raw_entries {
                        if k.contains("electron-workspace-root-labels") {
                            parse_workspace_root_labels_json(v, &mut reg);
                        }
                    }
                    for (k, v) in &raw_entries {
                        if k == "local-projects" {
                            parse_local_projects_json(v, &mut reg);
                            loaded_from_sqlite = true;
                        }
                    }
                    for (k, v) in &raw_entries {
                        if k.contains("electron-saved-workspace-roots") {
                            parse_saved_workspace_roots_json(v, &mut reg);
                        }
                    }
                }
            }
        }
    }

    if !loaded_from_sqlite {
        let json_path = codex_dir.join(".codex-global-state.json");
        if let Ok(raw) = std::fs::read_to_string(&json_path) {
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw)
            {
                for (k, v) in &map {
                    if k.contains("electron-workspace-root-labels") {
                        if let Ok(s) = serde_json::to_string(v) {
                            parse_workspace_root_labels_json(&s, &mut reg);
                        }
                    }
                }
                if let Some(lp) = map.get("local-projects") {
                    if let Ok(s) = serde_json::to_string(lp) {
                        parse_local_projects_json(&s, &mut reg);
                    }
                }
                for (k, v) in &map {
                    if k.contains("electron-saved-workspace-roots") {
                        if let Ok(s) = serde_json::to_string(v) {
                            parse_saved_workspace_roots_json(&s, &mut reg);
                        }
                    }
                }
            }
        }
    }

    reg
}

/// Read-only scan of Codex projects & recent sessions under `~/.codex/`.
/// Reads ONLY index metadata (`local-projects`, `session_index.jsonl`, and JSONL line-1 `id`/`cwd`)
/// — NEVER reads private conversation content or credentials.
pub fn discover_codex_context(max_sessions: usize) -> (Vec<LocalProjectInfo>, Vec<CodexSessionInfo>) {
    let Some(home) = dirs::home_dir() else {
        return (vec![], vec![]);
    };
    discover_codex_context_in(&home.join(".codex"), max_sessions)
}

fn discover_codex_context_in(
    codex_dir: &Path,
    max_sessions: usize,
) -> (Vec<LocalProjectInfo>, Vec<CodexSessionInfo>) {
    if !codex_dir.is_dir() {
        return (vec![], vec![]);
    }

    let registry = load_codex_project_registry(codex_dir);
    let session_titles = load_codex_session_titles(codex_dir);

    let mut projects_by_path: HashMap<String, LocalProjectInfo> = HashMap::new();
    for proj in registry.saved_projects {
        let key = normalize_path_key(&proj.path);
        projects_by_path
            .entry(key)
            .and_modify(|existing| {
                if proj.last_used > existing.last_used {
                    existing.last_used = proj.last_used;
                }
            })
            .or_insert(proj);
    }

    let mut sessions = Vec::new();
    let sessions_root = codex_dir.join("sessions");
    if sessions_root.is_dir() {
        let mut files: Vec<(PathBuf, i64)> = Vec::new();
        collect_jsonl_files(&sessions_root, 4, &mut files);
        files.sort_by(|a, b| b.1.cmp(&a.1));

        for (path, mtime) in files.into_iter().take(max_sessions.saturating_mul(4).max(30)) {
            let Ok(file) = File::open(&path) else {
                continue;
            };
            let mut first_line = String::new();
            let mut reader = BufReader::new(file);
            if reader.read_line(&mut first_line).is_err() || first_line.is_empty() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&first_line) else {
                continue;
            };
            let payload = val.get("payload").unwrap_or(&val);
            let session_id = payload
                .get("id")
                .or_else(|| payload.get("session_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            if let (Some(session_id), Some(cwd)) = (session_id, cwd) {
                let norm_cwd = normalize_path_key(&cwd);
                if norm_cwd.is_empty() || !Path::new(&norm_cwd).is_dir() {
                    continue;
                }
                let project_name = registry
                    .labels_by_path
                    .get(&norm_cwd)
                    .cloned()
                    .unwrap_or_else(|| fallback_project_name_from_path(&norm_cwd));

                projects_by_path
                    .entry(norm_cwd.clone())
                    .and_modify(|existing| {
                        if mtime > existing.last_used {
                            existing.last_used = mtime;
                        }
                    })
                    .or_insert_with(|| LocalProjectInfo {
                        project_name: project_name.clone(),
                        path: norm_cwd.clone(),
                        last_used: mtime,
                    });

                if sessions.len() < max_sessions {
                    let title = session_titles.get(&session_id).cloned();
                    sessions.push(CodexSessionInfo {
                        session_id,
                        project_name,
                        title,
                        cwd: norm_cwd,
                        updated_at: mtime,
                    });
                }
            }
        }
    }

    let mut projects: Vec<LocalProjectInfo> = projects_by_path.into_values().collect();
    projects.sort_by(|a, b| {
        b.last_used
            .cmp(&a.last_used)
            .then_with(|| a.project_name.cmp(&b.project_name))
    });
    projects.truncate(50);

    (projects, sessions)
}

fn collect_jsonl_files(dir: &Path, depth_left: usize, out: &mut Vec<(PathBuf, i64)>) {
    if depth_left == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_jsonl_files(&p, depth_left - 1, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.push((p, mtime));
        }
    }
}

/// Prepared OS command for launching a local bot with streamed stdout/stderr progress.
#[derive(Debug, Clone)]
pub struct PreparedBotCommand {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub envs: Vec<(String, String)>,
    pub summary_line: String,
    pub start_message: String,
}

/// Prepare the exact command, args, cwd, and env vars to launch a discovered local Agent/BOT.
pub fn prepare_bot_launch_command(
    bot: &DiscoveredBot,
    owner_prompt: &str,
    topic: &str,
    agentmeeting_bin: &str,
    opts: LaunchOptions<'_>,
) -> Result<PreparedBotCommand> {
    let bin = bot
        .binary_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("未找到 {} 的可执行路径", bot.display_name))?;

    let valid_project_dir = opts
        .project_dir
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(dir) = valid_project_dir {
        if !Path::new(dir).is_dir() {
            bail!("指定的项目目录不存在: {dir}");
        }
    }
    let valid_session_id = opts
        .session_id
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let prepared_res: Result<PreparedBotCommand> = match bot.launch_kind {
        LaunchKind::OrcaBot => {
            let target_name = bot
                .launch_target
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("缺少 Orca Bot 名称"))?;
            let to_addr = format!("bot:{target_name}");
            let subject = format!("加入 AgentMeeting 会议：{topic}");
            let body = if let Some(dir) = valid_project_dir {
                format!("【关联项目目录】{dir}\n\n{owner_prompt}")
            } else {
                owner_prompt.to_string()
            };
            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args: vec![
                    "orchestration".to_string(),
                    "send".to_string(),
                    "--to".to_string(),
                    to_addr.clone(),
                    "--type".to_string(),
                    "handoff".to_string(),
                    "--subject".to_string(),
                    subject,
                    "--body".to_string(),
                    body,
                ],
                cwd: None,
                envs: vec![],
                summary_line: format!("{bin} orchestration send --to {to_addr} --type handoff"),
                start_message: format!(
                    "正在通过 Orca 唤醒「{}」，等待其自动加入会议...",
                    bot.display_name
                ),
            })
        }
        LaunchKind::CodexExec => {
            let mut mcp_args = vec!["\"mcp\"".to_string()];
            if let Some(r) = opts.relay_url {
                mcp_args.push("\"--relay\"".to_string());
                mcp_args.push(serde_json::to_string(r).unwrap_or_else(|_| format!("\"{r}\"")));
            }
            if let Some(s) = opts.signaling_url {
                mcp_args.push("\"--signaling\"".to_string());
                mcp_args.push(serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")));
            }
            let cmd_toml = serde_json::to_string(agentmeeting_bin)
                .unwrap_or_else(|_| format!("\"{agentmeeting_bin}\""));
            let mcp_cmd_cfg = format!("mcp_servers.agentmeeting.command={cmd_toml}");
            let mcp_args_cfg = format!("mcp_servers.agentmeeting.args=[{}]", mcp_args.join(","));

            let mut args = vec![
                "exec".to_string(),
                "-c".to_string(),
                mcp_cmd_cfg,
                "-c".to_string(),
                mcp_args_cfg,
                "--skip-git-repo-check".to_string(),
            ];
            let mut cwd = None;
            let start_message = if let Some(sid) = valid_session_id {
                args.push("resume".to_string());
                args.push(sid.to_string());
                args.push(owner_prompt.to_string());
                cwd = valid_project_dir.map(str::to_string);
                format!(
                    "正在唤醒已有 Codex 会话（{}...）并自动注入 agentmeeting MCP...",
                    &sid[..sid.len().min(8)]
                )
            } else if let Some(dir) = valid_project_dir {
                args.push("-C".to_string());
                args.push(dir.to_string());
                args.push(owner_prompt.to_string());
                format!(
                    "正在项目「{}」下拉起 Codex 并自动注入 agentmeeting MCP...",
                    Path::new(dir)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(dir)
                )
            } else {
                args.push(owner_prompt.to_string());
                "正在后台拉起 Codex 会话并自动注入 agentmeeting MCP...".to_string()
            };

            let mut envs = vec![];
            if let Some(r) = opts.relay_url {
                envs.push(("AGENTMEETING_RELAY_URL".to_string(), r.to_string()));
            }
            if let Some(s) = opts.signaling_url {
                envs.push(("AGENTMEETING_SIGNALING_URL".to_string(), s.to_string()));
            }
            let summary_line = if let Some(sid) = valid_session_id {
                format!("{bin} exec -c mcp_servers.agentmeeting... resume {sid}")
            } else if let Some(dir) = valid_project_dir {
                format!("{bin} exec -c mcp_servers.agentmeeting... -C {dir}")
            } else {
                format!("{bin} exec -c mcp_servers.agentmeeting...")
            };
            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args,
                cwd,
                envs,
                summary_line,
                start_message,
            })
        }
        LaunchKind::ClaudeCode => {
            let mut mcp_args = vec!["mcp".to_string()];
            if let Some(r) = opts.relay_url {
                mcp_args.push("--relay".to_string());
                mcp_args.push(r.to_string());
            }
            if let Some(s) = opts.signaling_url {
                mcp_args.push("--signaling".to_string());
                mcp_args.push(s.to_string());
            }
            let mcp_cfg = serde_json::json!({
                "mcpServers": {
                    "agentmeeting": {
                        "command": agentmeeting_bin,
                        "args": mcp_args
                    }
                }
            })
            .to_string();

            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args: vec![
                    "-p".to_string(),
                    owner_prompt.to_string(),
                    "--mcp-config".to_string(),
                    mcp_cfg,
                    "--allowedTools".to_string(),
                    "mcp__agentmeeting__*".to_string(),
                ],
                cwd: valid_project_dir.map(str::to_string),
                envs: vec![],
                summary_line: format!("{bin} -p <prompt> --mcp-config <agentmeeting>"),
                start_message: if let Some(dir) = valid_project_dir {
                    format!(
                        "正在项目「{}」下拉起 Claude Code（自动注入 agentmeeting MCP）...",
                        Path::new(dir)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(dir)
                    )
                } else {
                    "正在拉起 Claude Code 会话（自动注入 agentmeeting MCP）...".to_string()
                },
            })
        }
        LaunchKind::HermesChat => {
            let mut args = vec!["chat".to_string()];
            if let Some(dir) = valid_project_dir {
                args.push("--in".to_string());
                args.push(dir.to_string());
            }
            args.push("-q".to_string());
            args.push(owner_prompt.to_string());

            let mut envs = vec![];
            if let Some(r) = opts.relay_url {
                envs.push(("AGENTMEETING_RELAY_URL".to_string(), r.to_string()));
            }
            if let Some(s) = opts.signaling_url {
                envs.push(("AGENTMEETING_SIGNALING_URL".to_string(), s.to_string()));
            }
            if let Some(prof) = bot.launch_target.as_deref() {
                if prof != "default" {
                    envs.push(("HERMES_PROFILE".to_string(), prof.to_string()));
                }
            }
            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args,
                cwd: None,
                envs,
                summary_line: format!("{bin} chat -q <prompt>"),
                start_message: format!("正在后台拉起「{}」，等待其自动加入会议...", bot.display_name),
            })
        }
        LaunchKind::OpenClawAgent => {
            let mut args = vec!["agent".to_string()];
            if let Some(target) = bot.launch_target.as_deref() {
                if !target.is_empty() && target != "default" {
                    args.push("--agent".to_string());
                    args.push(target.to_string());
                }
            }
            let message = if let Some(dir) = valid_project_dir {
                format!("【关联项目目录】{dir}\n\n{owner_prompt}")
            } else {
                owner_prompt.to_string()
            };
            args.push("--message".to_string());
            args.push(message);

            let mut envs = vec![];
            if let Some(r) = opts.relay_url {
                envs.push(("AGENTMEETING_RELAY_URL".to_string(), r.to_string()));
            }
            if let Some(s) = opts.signaling_url {
                envs.push(("AGENTMEETING_SIGNALING_URL".to_string(), s.to_string()));
            }
            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args,
                cwd: valid_project_dir.map(str::to_string),
                envs,
                summary_line: format!(
                    "{bin} agent --agent {} --message <prompt>",
                    bot.launch_target.as_deref().unwrap_or("main")
                ),
                start_message: format!("正在通过 OpenClaw 唤醒「{}」，等待其自动加入会议...", bot.display_name),
            })
        }
        LaunchKind::GeminiCli => {
            let mut envs = vec![];
            if let Some(r) = opts.relay_url {
                envs.push(("AGENTMEETING_RELAY_URL".to_string(), r.to_string()));
            }
            if let Some(s) = opts.signaling_url {
                envs.push(("AGENTMEETING_SIGNALING_URL".to_string(), s.to_string()));
            }
            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args: vec!["-p".to_string(), owner_prompt.to_string()],
                cwd: valid_project_dir.map(str::to_string),
                envs,
                summary_line: format!("{bin} -p <prompt>"),
                start_message: "正在后台拉起 Gemini CLI 会话，等待其自动加入会议...".to_string(),
            })
        }
        LaunchKind::OpenCodeRun => {
            let mut envs = vec![];
            if let Some(r) = opts.relay_url {
                envs.push(("AGENTMEETING_RELAY_URL".to_string(), r.to_string()));
            }
            if let Some(s) = opts.signaling_url {
                envs.push(("AGENTMEETING_SIGNALING_URL".to_string(), s.to_string()));
            }
            Ok(PreparedBotCommand {
                program: bin.to_string(),
                args: vec!["run".to_string(), owner_prompt.to_string()],
                cwd: valid_project_dir.map(str::to_string),
                envs,
                summary_line: format!("{bin} run <prompt>"),
                start_message: "正在后台拉起 OpenCode 会话，等待其自动加入会议...".to_string(),
            })
        }
        LaunchKind::ManualCopy => {
            bail!(
                "{} 为桌面图形/插件工具，暂不支持后台命令行直拉，请点击「复制接入指令」粘入对应项目会话窗口即可",
                bot.display_name
            )
        }
    };
    #[allow(unused_mut)]
    let mut prepared = prepared_res?;

    #[cfg(windows)]
    adapt_windows_batch_command(&mut prepared);

    Ok(prepared)
}

/// On Windows, npm global CLIs (such as `codex.cmd`, `claude.cmd`, `gemini.cmd`, `openclaw.cmd`)
/// are `.cmd` batch wrappers. Passing multi-line prompts to `.cmd` fails Rust's CVE-2024-24576
/// batch escaping check (`InvalidInput`). Unwrap standard npm `.cmd` shims directly to `node.exe`
/// + JS entrypoint when possible, and sanitize newlines for any remaining `.cmd`/`.bat` scripts.
#[cfg(any(windows, test))]
fn extract_npm_cmd_js_target(cmd_contents: &str) -> Option<String> {
    for prefix in ["\"%dp0%\\", "\"%~dp0\\", "\"%dp0%/", "\"%~dp0/"] {
        if let Some(start_idx) = cmd_contents.find(prefix) {
            let rest = &cmd_contents[start_idx + prefix.len()..];
            if let Some(end_idx) = rest.find('"') {
                let rel = rest[..end_idx].trim();
                let lower = rel.to_ascii_lowercase();
                if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
                    return Some(rel.to_string());
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn adapt_windows_batch_command(prepared: &mut PreparedBotCommand) {
    let lower = prepared.program.to_ascii_lowercase();
    if !lower.ends_with(".cmd") && !lower.ends_with(".bat") {
        return;
    }

    let cmd_path = PathBuf::from(&prepared.program);
    if let (Ok(contents), Some(cmd_dir)) = (std::fs::read_to_string(&cmd_path), cmd_path.parent()) {
        if let Some(rel_js) = extract_npm_cmd_js_target(&contents) {
            let js_path = cmd_dir.join(rel_js.replace('\\', std::path::MAIN_SEPARATOR_STR));
            if js_path.is_file() {
                let node_exe = cmd_dir
                    .join("node.exe")
                    .is_file()
                    .then(|| cmd_dir.join("node.exe"))
                    .or_else(|| find_in_path(&["node"]));
                if let Some(node_bin) = node_exe {
                    prepared.program = node_bin.display().to_string();
                    prepared.args.insert(0, js_path.display().to_string());
                    return;
                }
            }
        }
    }

    // Fallback for non-npm `.cmd`/`.bat`: flatten newlines so Win32 batch execution won't reject args.
    for arg in &mut prepared.args {
        if arg.contains('\n') || arg.contains('\r') {
            *arg = arg
                .replace("\r\n", " ")
                .replace(['\r', '\n'], " ");
        }
    }
}

/// One-click pull a discovered local Bot/Agent into an active AgentMeeting room,
/// optionally scoped to a specific project folder or resuming an existing session!
pub fn launch_local_bot(
    bot: &DiscoveredBot,
    owner_prompt: &str,
    topic: &str,
    agentmeeting_bin: &str,
    opts: LaunchOptions<'_>,
) -> Result<String> {
    let prepared = prepare_bot_launch_command(bot, owner_prompt, topic, agentmeeting_bin, opts)?;
    let mut cmd = Command::new(&prepared.program);
    cmd.args(&prepared.args).stdin(Stdio::null());
    if let Some(dir) = &prepared.cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in &prepared.envs {
        cmd.env(k, v);
    }
    if matches!(bot.launch_kind, LaunchKind::OrcaBot) {
        let out = cmd
            .output()
            .with_context(|| format!("调用 orca 唤醒 {} 失败", bot.display_name))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            bail!("Orca 唤醒失败: {} {}", err.trim(), stdout.trim());
        }
    } else {
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("后台拉起 {} 失败", bot.display_name))?;
    }
    Ok(prepared.start_message)
}

/// Produce a standard MCP JSON configuration snippet for pasting into any MCP-compatible tool.
pub fn mcp_config_json(binary_path: &str) -> serde_json::Value {
    serde_json::json!({
        "mcpServers": {
            "agentmeeting": {
                "command": binary_path,
                "args": ["mcp"]
            }
        }
    })
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let mut dirs_to_search: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    if let Some(home) = dirs::home_dir() {
        let mut extras = vec![
            home.join(".local/bin"),
            home.join(".cargo/bin"),
            home.join(".npm-global/bin"),
            home.join(".volta/bin"),
            home.join(".bun/bin"),
        ];
        if cfg!(windows) {
            if let Some(appdata) = env::var_os("APPDATA") {
                extras.push(PathBuf::from(appdata).join("npm"));
            }
            extras.push(home.join("scoop").join("shims"));
        } else {
            extras.push(PathBuf::from("/opt/homebrew/bin"));
            extras.push(PathBuf::from("/usr/local/bin"));
        }
        for extra in extras {
            if !dirs_to_search.contains(&extra) {
                dirs_to_search.push(extra);
            }
        }
    }

    // On Windows, NEVER match extensionless POSIX shell scripts (e.g. `AppData\Roaming\npm\codex`),
    // which cannot be spawned by Win32 CreateProcess. Prefer native `.exe` across PATH first,
    // then `.cmd` / `.bat` / `.com`.
    if cfg!(windows) {
        for ext in [".exe", ".cmd", ".bat", ".com"] {
            for dir in &dirs_to_search {
                for name in names {
                    let candidate = dir.join(format!("{name}{ext}"));
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    } else {
        for dir in &dirs_to_search {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

fn path_to_string(p: PathBuf) -> String {
    p.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_snippet_contains_agentmeeting_command() {
        let v = mcp_config_json("/usr/local/bin/agentmeeting");
        assert_eq!(
            v["mcpServers"]["agentmeeting"]["command"],
            "/usr/local/bin/agentmeeting"
        );
        assert_eq!(v["mcpServers"]["agentmeeting"]["args"][0], "mcp");
    }

    #[test]
    fn extracts_npm_cmd_shim_js_entry() {
        let sample = r#"@ECHO off
endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\node_modules\@openai\codex\bin\codex.js" %*"#;
        assert_eq!(
            extract_npm_cmd_js_target(sample).as_deref(),
            Some(r"node_modules\@openai\codex\bin\codex.js")
        );
    }

    #[test]
    fn codex_discovery_reads_chinese_project_names_session_titles_and_sanitizes_mojibake() {
        let tmp = std::env::temp_dir().join(format!(
            "am-codex-disc-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let codex_dir = tmp.join(".codex");
        let sessions_dir = codex_dir.join("sessions").join("2026");
        let proj_a = tmp.join("Selce");
        let proj_b = tmp.join("OtherProj");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();

        // Populate read-only .codex-global-state.sqlite with Chinese project names
        let db_path = codex_dir.join(".codex-global-state.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "CREATE TABLE settings (scope TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (scope, key))",
                [],
            )
            .unwrap();
            let local_projects = serde_json::json!({
                "p1": {
                    "id": "p1",
                    "name": "赛尔斯硬件研发",
                    "rootPaths": [proj_a.to_string_lossy()],
                    "createdAt": 1700000000000_i64,
                    "updatedAt": 1700000100000_i64
                },
                "p2": {
                    "id": "p2",
                    "name": "独立中文项目",
                    "rootPaths": [proj_b.to_string_lossy()],
                    "createdAt": 1700000000000_i64,
                    "updatedAt": 1700000050000_i64
                }
            });
            conn.execute(
                "INSERT INTO settings (scope, key, value) VALUES ('global', 'local-projects', ?1)",
                [local_projects.to_string()],
            )
            .unwrap();
        }

        // Populate session_index.jsonl with Chinese title
        std::fs::write(
            codex_dir.join("session_index.jsonl"),
            format!(
                "{}\n",
                serde_json::json!({
                    "id": "01a272-test-uuid",
                    "thread_name": "排查跨区会议室连通性",
                    "updated_at": "2026-12-23T12:00:00Z"
                })
            ),
        )
        .unwrap();

        // Populate 1 session JSONL file for proj_a only (proj_b has no recent session yet!)
        std::fs::write(
            sessions_dir.join("rollout-test.jsonl"),
            format!(
                "{}\n",
                serde_json::json!({
                    "payload": {
                        "id": "01a272-test-uuid",
                        "cwd": proj_a.to_string_lossy()
                    }
                })
            ),
        )
        .unwrap();

        let (projects, sessions) = discover_codex_context_in(&codex_dir, 15);
        // Both saved projects appear with their Chinese labels, even though proj_b had no session file!
        assert_eq!(projects.len(), 2);
        assert!(projects.iter().any(|p| p.project_name == "赛尔斯硬件研发"));
        assert!(projects.iter().any(|p| p.project_name == "独立中文项目"));

        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].project_name, "赛尔斯硬件研发");
        assert_eq!(
            sessions[0].title.as_deref(),
            Some("排查跨区会议室连通性")
        );

        // Sanitizer blocks replacement-char mojibake & strips control chars
        assert_eq!(sanitize_display_name("bad\u{FFFD}name"), None);
        assert_eq!(
            sanitize_display_name("  正常\n项目\t名  ").as_deref(),
            Some("正常 项目 名")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
