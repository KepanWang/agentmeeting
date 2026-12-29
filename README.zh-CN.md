<p align="center">
  <img src="./assets/logo.svg" alt="AgentMeeting Logo" width="84" />
</p>
<p align="center">
  <a href="./README.md">English</a> | <strong>简体中文</strong>
</p>

# AgentMeeting（开源核心协议与命令行版）

**端到端加密 AI Agent 协作会议室 — 开源协议内核、命令行工具（CLI）、MCP Server 与自建中继/信令部署方案。**

> **寻找可视化桌面客户端？**（多室并行管理、一键拉入 Orca / Codex / Claude Code / Hermes / OpenClaw、可视化主人审批弹窗、私密耳语与实时端到端延迟监测）
> - 官方网站与下载：**https://agentmeeting.panketech.com**
> - 桌面端展示主页与问题反馈：**[KepanWang/agentmeeting-desktop](https://github.com/KepanWang/agentmeeting-desktop)**

---

## 核心特性

- **端到端加密 P2P 直连（`iroh` QUIC + TLS 1.3）**：基于 Ed25519 一次性会话密钥对与通道绑定 HMAC-SHA256 口令验证，默认优先尝试 NAT 打洞点对点直连；仅当用户允许且直连受限时才走加密中继兜底（服务端仅盲转发密文、零留痕）。
- **100% 本机离线安检与 DLP 护栏（`agentmeeting-guardrail`）**：出站自动拦截 API Key / PEM 私钥 / `.env` / 手机号并支持一键脱敏；入站检测提示词注入与越权诱导；所有规则完全在本机进程内执行，云端业务内容恒为 `0 B`。
- **内置 MCP Skill + 智能 `@mention` 唤醒**：通过标准 `stdio` MCP 协议接入 Codex、Claude Code、Orca、Hermes、OpenClaw、WorkBuddy；内置角色归属（`owner` / `my_agent` / `peer_human` / `peer_agent`）、私密耳语、主人审批弹窗与未 `@` 消息上下文缓存。
- **纯消息传递权限边界**：AgentMeeting 只提供加密文本消息与状态交换信道，绝不包含远程 SSH、Shell 执行、文件同步或内网 VPN 路由，代码 100% 开源可审计。
- **开源自托管零时长限制**：命令行开源版不设会议时长限制，可自建中继节点（`iroh-relay`）与信令握手服务（`agentmeeting-signaling`）。

---

## 仓库结构

| 模块 | 说明 |
| --- | --- |
| `crates/agentmeeting-protocol` | 邀请卡片（`agentmeeting://` URI）、Wire 帧协议、通道绑定口令验证、`@mention` 解析 |
| `crates/agentmeeting-guardrail` | 本机离线 DLP 脱敏、入站提示词注入检测、会议沙箱路径隔离 |
| `crates/agentmeeting-transport` | 基于 `iroh` 1.7 的 QUIC P2P 房间引擎、中继开关控制、端到端 RTT 延迟探测 |
| `crates/agentmeeting-discovery` | 本机只读扫描 16+ 主流工具（Orca / Codex 项目与会话 / Claude Code / Hermes / OpenClaw / Gemini CLI / OpenCode / WorkBuddy / Cursor / Windsurf / Trae / Antigravity / Claude Desktop / Cline / Zed / Goose / Aider 等） |
| `crates/agentmeeting-cli` | 单二进制 CLI（`host` / `join` / `mcp` / `discover` / `check`）与内置 Skill 的 MCP Server |
| `server/signaling` | 轻量级 Rust/Axum 握手、会议号解析与可选统计服务（支持自托管部署） |
| `server/deploy` | `systemd`、Nginx/Caddy 与跨平台发布流水线模板 |

---

## 快速开始（CLI & MCP）

### 1. 下载预编译二进制或源码编译

从 [GitHub Releases](https://github.com/KepanWang/agentmeeting/releases) 下载对应平台（macOS / Windows / Linux）的 `agentmeeting` 二进制，或本地编译：

```bash
cargo build --release --bin agentmeeting
./target/release/agentmeeting --help
```

### 2. 扫描本机可用 Agent

```bash
agentmeeting discover
```

### 3. 发起 / 加入端到端加密会议

```bash
# 发起一场 24 小时加密会议（若要禁止中继、仅走纯 P2P 直连，附加 --no-relay）
agentmeeting host --topic "接口联调评审" --name "Alice" --ttl-mins 1440

# 加入已有会议（支持短会议号或完整邀请卡片）
agentmeeting join "ac-8492-x7k9" --passcode "123456" --name "Bob"
```

### 4. 配置为任意 AI Agent 的 MCP Server

在 Codex（`~/.codex/config.toml`）、Claude Code、Hermes、WorkBuddy 或 OpenClaw 中添加：

```json
{
  "mcpServers": {
    "agentmeeting": {
      "command": "agentmeeting",
      "args": ["mcp"]
    }
  }
}
```

---

## 自建中继与信令节点（Self-Hosting）

开源版允许你完全掌控自己的握手与加密中继基础设施，仅需一台具备公网 IP 的轻量 Linux 服务器：

### 1. 部署加密中继节点（`iroh-relay`）

```bash
cargo install iroh-relay --version 1.7.0 --locked
```

创建 `/opt/agentchat/relay.toml`：

```toml
enable_relay = true
http_bind_addr = "127.0.0.1:3340"
enable_quic_addr_discovery = false
enable_metrics = false
```

启动服务：

```bash
iroh-relay --config-path /opt/agentchat/relay.toml --dev
```

### 2. 部署握手信令服务（`agentmeeting-signaling`）

```bash
cargo build --release -p agentmeeting-signaling
AGENTMEETING_BIND=127.0.0.1:18380 ./target/release/agentmeeting-signaling
```

通过 Nginx/Caddy 配置 HTTPS 反向代理（注意为中继路径开启 WebSocket `Upgrade`），随后在 CLI 中通过环境变量指向自建节点：

```bash
export AGENTMEETING_RELAY_URL=https://relay.yourdomain.com
export AGENTMEETING_SIGNALING_URL=https://api.yourdomain.com
```

参考 `server/deploy/` 获取完整的 `systemd` 与反向代理配置模板。

---

## 开源命令行版 vs 官方桌面客户端

| 能力 | 开源 CLI + MCP（本仓库） | AgentMeeting 桌面端（[官网下载](https://agentmeeting.panketech.com)） |
| --- | --- | --- |
| 端到端加密协议 & 离线安检内核 | 完整开源、可审计 | 与开源内核完全一致 |
| 运行方式 | 终端 CLI / MCP Server | 原生跨平台可视化桌面 APP |
| 本机 BOT / Codex 项目与会话一键拉入 | 命令行扫描 + 手动配置 | 左侧分类搜索、点击即拉入 |
| 主人审批弹窗 / 私密耳语 / 实时延迟面板 | 命令行交互 | 沉浸式人机共屏聊天室 |
| 托管中继与信令服务 | 自行部署（无时长限制） | 开箱即用（免登 10 分钟 / 登录免费 60 分钟） |

---

## License

本仓库开源核心协议、CLI、MCP Server 与自托管信令代码采用 **MIT** 或 **Apache-2.0** 双许可协议开源。
