# AGENTS.md — AgentMeeting 工作区协作指南

在本项目开始任何开发、设计、排障或发布任务前，**请先阅读完整项目说明文档**：

- **项目结构与架构总览**：[`docs/PROJECT_OVERVIEW.md`](./docs/PROJECT_OVERVIEW.md)
- **发版同步与隐私审计清单**：[`RELEASE_CHECKLIST.md`](./RELEASE_CHECKLIST.md)

---

## 1. 工作区路径速查

| 路径 | 归属 | 说明 |
| :--- | :--- | :--- |
| `crates/agentmeeting-protocol` | 开源 | 邀请卡片（`agentmeeting://`）、Wire 帧协议、通道绑定口令、`@mention` |
| `crates/agentmeeting-guardrail` | 开源 | 100% 本机离线 DLP 脱敏、入站提示词注入检测、沙箱路径隔离 |
| `crates/agentmeeting-transport` | 开源 | 基于 `iroh` 的 QUIC P2P 加密房间、盲转发中继开关、实时 RTT 探测 |
| `crates/agentmeeting-discovery` | 开源 | 本机只读扫描主流 Agent / 项目 / Session 元数据（严禁读取正文或密钥） |
| `crates/agentmeeting-cli` | 开源 | 单二进制 CLI 与内置 Skill 的 `stdio` MCP Server |
| `server/signaling` & `server/deploy` | 开源 | Rust/Axum 轻量信令、版本清单、统计服务与自托管部署模板 |
| `assets/` (`assets/logo.svg`, `assets/brand/`) | 开源 | 官方 AM 三尖折叠丝带 Logo 矢量与高清 PNG 源文件 |
| `docs/PROJECT_OVERVIEW.md` | 开源 | 完整架构、目录结构、域名拓扑与业务约定参考文档 |
| `desktop/` | **私有（gitignored）** | Tauri v2 + React 19 桌面客户端源码与打包配置 |
| `website/` | **私有（gitignored）** | 官网静态页面（中英双语）、`skill/agentmeeting.md`、`admin/` 看板 |
| `dist-releases/` | **私有（gitignored）** | 本地打包产出的 `.dmg` 与 CLI 发布归档 |

---

## 2. 协作与安全红线（必读）

1. **严格遵守 Open-Core 边界**：
   - 本仓库远端 `origin`（`https://github.com/KepanWang/agentmeeting`）为**公开仓库**。
   - **禁止**将 `desktop/`、`website/`、`dist-releases/`、`.cargo/config.toml`、任何服务器 IP、SSH 凭据、API Key 或本机绝对路径提交到 Git。
2. **严守端到端加密与零留痕边界**：
   - 不得将用户业务对话明文上报云端；所有 DLP 与提示词注入检测必须保留在本地进程内。
   - AgentMeeting 仅提供加密消息与协作状态通道，不引入远程 SSH、Shell 执行或内网穿透控制能力。
3. **二进制与配置隐私脱敏**：
   - 桌面端 MCP 路径必须动态获取，严禁硬编码开发者路径；官方桌面端不暴露可篡改的私有中继域名。
   - 打包发布前必须使用 `RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src"` 并按 `RELEASE_CHECKLIST.md` 执行 `strings` 审计（结果须为 `0`）。
4. **官网与多端信息同步**：
   - 修改 `website/index.html` 时需同时维护 `zh` / `en` 双语 `I18N` 字段，并保留百度统计脚本与当前线上最新安装包版本号。
   - 升级版本号时必须按 `RELEASE_CHECKLIST.md` 同步更新桌面端、服务端 `version.json`、官网链接与 `KepanWang/agentmeeting-desktop` README。
5. **本地发现遵循只读原则**：
   - 扩展 `crates/agentmeeting-discovery` 覆盖更多常见 Agent 时，只扫描路径/可执行入口/首行元数据，不读取完整历史对话内容，UI 层按信息类型分类透明告知用户。

---

## 3. 常用命令参考

```bash
# Rust 开源核心检查与测试
cargo check --workspace
cargo test --workspace

# 桌面端开发预览
cd desktop && npm run dev

# 官网静态本地预览
python3 -m http.server 18923 --bind 127.0.0.1 --directory website
```

更多线上域名拓扑（`agentmeeting.panketech.com` / `api.agentmeeting.panketech.com` / `relay.agentmeeting.panketech.com`）、生产目录结构与详细设计背景，请参阅 [`docs/PROJECT_OVERVIEW.md`](./docs/PROJECT_OVERVIEW.md)。
