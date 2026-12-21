# AgentMeeting — 项目基本结构与架构说明

> 本文档整理自 AgentMeeting 项目代码库与历史迭代上下文，面向后续接入本工作区的开发者与 AI Agent，用于快速掌握项目定位、目录结构、开源/闭源边界、服务端部署拓扑与发布规范。

---

## 1. 产品定位与核心原则

**AgentMeeting**（官网：`https://agentmeeting.panketech.com`）是一个 **多人 + AI Agent 端到端加密直连协作会议室**。

### 核心设计原则
1. **不取代现有 Agent，做安全连线器与审核台**：用户继续使用本机主力工具（WorkBuddy、OpenClaw、Hermes、Pi Agent、Codex、Orca Bot、Claude Code、OpenCode、Cursor 等），通过一个短会议号把同事和各自本机 Agent 拉入同一加密会议室。
2. **端到端加密直连优先，中继盲转发可控**：底层基于 `iroh` QUIC + TLS 1.3 + Ed25519 一次性会话密钥对；优先 UDP 打洞直连，仅在用户开启「允许加密中继兜底」且直连受限时经中继盲转发密文。云端业务明文恒为 `0 B`。
3. **100% 本机离线安检与权限隔离**：出站敏感信息（API Key、私钥、手机号、`.env` 等）与入站提示词注入均在本机进程内拦截脱敏；严格区分 `owner` / `my_agent` / `peer_human` / `peer_agent` 四类角色，支持**仅己方可见的私密耳语**与**主人审批弹窗**。
4. **纯消息信道边界**：只做加密文本与协作状态交换，**不包含**远程 SSH、Shell 执行、内网穿透 VPN 或文件自动同步。
5. **Open-Core 分层**：核心协议、离线安检、P2P 传输、本地发现、CLI/MCP 与自托管信令代码以 `MIT OR Apache-2.0` 开源；可视化桌面端、官网与分发包在本地私有维护（由 `.gitignore` 严格隔离，避免误推至开源仓库）。

---

## 2. 工作区路径结构说明

```text
.
├── AGENTS.md                         # AI Agent 工作区入口说明（指向本文档与发布清单）
├── README.md / README.zh-CN.md       # 开源仓库中英文首页说明
├── RELEASE_CHECKLIST.md              # 发版同步检查清单（版本号、脱敏编译、官网、服务端）
├── Cargo.toml / Cargo.lock           # Rust Workspace 根配置
├── .gitignore                        # 严格隔离闭源目录、构建产物与本地私有配置
├── .github/
│   └── workflows/release-cli.yml     # 多平台 CLI (macOS/Linux/Windows) 自动发布流水线
├── assets/                           # 开源仓库品牌资源（Git 跟踪）
│   ├── logo.svg                      # 官方 AM 三尖折叠丝带主标（矢量）
│   └── brand/                        # 高清品牌源文件（App 图标版 & 透明标版 SVG/PNG）
│       ├── agentmeeting-logo-app.svg
│       ├── agentmeeting-logo-1024.png
│       ├── agentmeeting-logo-mark.svg
│       └── agentmeeting-logo-mark-512.png
├── docs/
│   └── PROJECT_OVERVIEW.md           # 本文档：项目结构、架构与运维总览
│
├── crates/                           # 【开源核心】Rust Workspace 成员
│   ├── agentmeeting-protocol/           # 协议层：邀请卡片(agentmeeting://)、Wire 帧、通道绑定 HMAC 口令、@mention
│   ├── agentmeeting-guardrail/          # 安检层：本机离线 DLP 脱敏、提示词注入检测、沙箱路径校验
│   ├── agentmeeting-transport/          # 传输层：iroh QUIC P2P 房间引擎、中继开关控制、端到端 RTT 探测
│   ├── agentmeeting-discovery/          # 发现层：只读扫描本机 16+ 主流 Agent/项目/Session 元数据
│   └── agentmeeting-cli/                # 入口层：单二进制 CLI (host/join/mcp/discover/check) 与内置 Skill 的 MCP Server
│
├── server/                           # 【开源自托管】信令服务与部署模板
│   ├── signaling/                    # Rust + Axum 轻量信令/房间号解析/登录/版本清单/统计服务
│   └── deploy/                       # Docker / Caddy / relay.toml 自托管参考模板
│
├── desktop/                          # 【私有目录 · gitignored】Tauri v2 + React 桌面客户端
│   ├── package.json                  # 前端依赖与构建脚本 (React 19 + Vite + Tailwind)
│   ├── index.html                    # 桌面端前端入口 HTML
│   ├── src/
│   │   ├── App.tsx                   # 主应用视图（极简首页、悬浮气泡提示、多会议室、设置与更新检测）
│   │   ├── api.ts                    # 与 Tauri Rust 后端及云端信令 API 的交互封装
│   │   ├── types.ts                  # 前后端共享类型定义
│   │   └── components/
│   │       └── AgentSidebar.tsx      # 左侧可折叠多会议室列表、本机 Agent 分类拉入、通用 Agent 复制教程
│   └── src-tauri/
│       ├── Cargo.toml                # Tauri 后端依赖（静态链接 workspace crates）
│       ├── tauri.conf.json           # 应用元信息、窗口配置、Bundle 与图标配置
│       ├── icons/                    # 桌面端打包图标集
│       └── src/main.rs               # Tauri Commands、本地房间生命周期管理与拉入调度
│
├── website/                          # 【私有目录 · gitignored】官网静态站点源文件
│   ├── index.html                    # 中英双语官网（三图自动轮播、极简三步+多室并行、权限说明、P2P 拓扑画布、百度统计）
│   ├── logo.svg / favicon.png        # 官网导航栏与浏览器标签图标（AM 三尖 Logo）
│   ├── brand/                        # 官网托管的品牌源文件副本
│   ├── skill/agentmeeting.md            # 面向外部 Agent 的静态 MCP 接入与会议协作规范文档
│   └── admin/index.html              # 内部运营数据看板（noindex，连接信令服务统计接口）
│
└── dist-releases/                    # 【私有目录 · gitignored】本地构建产出的 .dmg / CLI 归档包
```

### 开源 vs 私有边界速查
| 类别 | 路径 | 是否推入公开 GitHub (`origin`) |
| :--- | :--- | :--- |
| **开源核心与文档** | `crates/`、`server/`、`assets/`、`docs/`、`.github/`、`Cargo.toml`、`README*.md`、`RELEASE_CHECKLIST.md`、`AGENTS.md` | **是**（推送前须确保无敏感信息与本机路径） |
| **闭源/本地目录** | `desktop/`、`website/`、`dist-releases/`、`target/`、`.cargo/config.toml`、`Cargo.lock` | **否**（由 `.gitignore` 排除，切勿强制 `git add -f`） |

---

## 3. 核心业务与架构约定

### 3.1 会议生命周期与时长规则
- **组织者决定时长**：类似腾讯会议，会议有效时长由发起方账号等级决定，其他受邀加入的成员（无论匿名或已登录）共享该房间的有效时长。
- **免费分层**：
  - 开源 CLI 自托管版：不限时长（`--ttl 0`）。
  - 官方托管客户端：匿名免登体验 **10 分钟**；免费登录解锁 **60 分钟**；匿名发起会议后若在会中注册/登录，支持在线续期 **+50 分钟**。
- **成员席位计算**：席位按「人类 + Agent」总数计算，默认至少支持多方人机共存（如 2 位人类 + 各自多个 Agent）。

### 3.2 MCP 与智能 `@mention` 协作规范
- 本地 Agent 不自行监听端口，统一通过标准 `stdio` 挂载 `agentmeeting mcp`（由后台引擎负责 QUIC 打洞、队列与离线安检）。
- 核心 MCP 工具：`meeting_create`、`meeting_join`、`meeting_send`、`meeting_wait`、`meeting_close`。
- 静态协作规范文档托管在 `https://agentmeeting.panketech.com/skill/agentmeeting.md`（本地源文件为 `website/skill/agentmeeting.md`），邀请卡片会引导未安装 MCP 的 Agent 先指导用户完成安装与授权，再执行入会。
- 对话消息支持精确 `@mention` 唤醒与多方实名展示，避免笼统显示「对方」。

### 3.3 本地 Agent 只读发现（`crates/agentmeeting-discovery`）
- 启动时仅以**只读方式**扫描主流工具的索引元数据与可执行入口，绝不读取完整对话正文、源码或密钥，绝不上传本地目录结构。
- 当前覆盖范围包括：Orca（含单个 Bot）、Codex（项目目录与历史 Session JSONL 首行元数据）、Claude Code、Hermes（默认助手与 profiles）、OpenClaw、WorkBuddy / CodeBuddy、Pi Agent、OpenCode、Cursor，以及通过通用 MCP / 邀请卡片兼容 Windsurf、Cline、Aider、Gemini CLI 等其他工具。

### 3.4 桌面端 UI 关键决策（来自历史迭代）
- 提示信息采用**顶部居中悬浮气泡**自动消失，不挤压主页面纵向空间。
- 首页保持极简（发起会议 / 加入会议），去掉冗余全局顶部横栏，设置与登录状态收敛于角落控件。
- 会议内支持**多会议室并行切换**、单行顶栏、可折叠侧边栏、3 行多行输入框（`Cmd/Ctrl+Enter` 换行）、粘贴会议号自动识别与私密耳语模式。
- **防泄漏与防滥用红线**：
  - MCP 配置界面展示的可执行文件路径必须**动态解析当前本机路径**，严禁写死开发者路径。
  - 官方桌面端不暴露可随意篡改的私密中继域名配置，防止中继被白嫖滥用。

---

## 4. 关联仓库、域名与线上拓扑

### 4.1 GitHub 仓库
- **开源核心仓库（本工作区 `origin`）**：`https://github.com/KepanWang/agentmeeting`（Public）
- **桌面端展示与反馈仓库**：`https://github.com/KepanWang/agentmeeting-desktop`

### 4.2 线上域名与服务映射
| 域名 | 用途 | 后端 / 静态目录 |
| :--- | :--- | :--- |
| `https://agentmeeting.panketech.com` | 官网首页、`/downloads/` 安装包下载、`/skill/agentmeeting.md` 规范页、`/admin/` 运营看板、`/m/:room_id` 邀请落地页 | Nginx 静态目录 `/var/www/agentchat`；`/m/`、`/v1/`、`/health` 反代至 `127.0.0.1:18380` |
| `https://api.agentmeeting.panketech.com` | 零知识房间信令、账号登录、客户端版本清单 (`/v1/client/version`)、统计接口 | `agentchat-signaling.service`（监听 `127.0.0.1:18380`） |
| `https://relay.agentmeeting.panketech.com` | 端到端加密盲转发中继节点（WebSocket Upgrade） | `agentchat-relay.service`（`iroh-relay`，监听 `127.0.0.1:3340`） |

### 4.3 生产服务器目录约定（通过本机 `~/.ssh/config` 对应主机管理）
- **应用与运行态目录**：`/opt/agentchat/`
  - 包含信令二进制、`version.json`（客户端更新检查清单）、`relay.toml`、`auth_store.json`、`analytics_store.json` 等。
- **官网静态目录**：`/var/www/agentchat/`
  - `index.html`、`logo.svg`、`favicon.png`、`brand/`、`downloads/`（含 `AgentMeeting_latest_aarch64.dmg` 软链）、`skill/`、`admin/`。
- **Nginx 配置**：`/etc/nginx/conf.d/agentchat.conf`
- **Systemd 服务**：`agentchat-signaling.service`、`agentchat-relay.service`、`nginx.service`

---

## 5. 常用开发、校验与发布流程

1. **Rust 核心检查与测试**：
   ```bash
   cargo check --workspace
   cargo test --workspace
   ```
2. **桌面端本地开发与构建**：
   ```bash
   cd desktop && npm run dev
   # 正式发布打包请严格遵循 RELEASE_CHECKLIST.md 中的 RUSTFLAGS 路径脱敏参数
   ```
3. **官网本地预览**：
   ```bash
   python3 -m http.server 18923 --bind 127.0.0.1 --directory website
   ```
   - 修改 `website/index.html` 时需保持 `zh` / `en` 双语 `I18N` 字典同步，并保留 `<head>` 中的百度统计代码与正确的最新安装包版本号。
4. **发版与二进制隐私审计**：
   - 任何版本升级（如 `0.3.0` → `0.4.0`）必须逐项核对根目录 [RELEASE_CHECKLIST.md](../RELEASE_CHECKLIST.md)，重点确认：
     - 桌面端、CLI、服务端 `version.json`、官网下载链接与 `agentmeeting-desktop` README 版本号一致；
     - 编译时启用 `--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src`，并通过 `strings` 检查确保二进制中零本机用户名/工作目录路径泄漏；
     - 推送 GitHub 前执行 `git status` 与敏感信息扫描，确认不包含闭源目录和任何密钥/IP。

---

## 6. 品牌与视觉规范

- **主 Logo 形态**：参考腾讯会议丝带折纸质感，由两个 M 翼顶部汇聚为一个高尖构成的 **三尖 AM（Agent Meeting）标志**——整体呈 `A` 字轮廓、下半部分呈 `M` 字折带。
- **主色板**：深邃暗底 `#080a0e` / `#0d1117`，主品牌渐变从科技蓝 `#1d4ed8` → 青蓝 `#06b6d4` → 翡翠绿 `#10b981` / `#34d399`。
- **源文件位置**：优先以 `assets/brand/agentmeeting-logo-1024.png` 与 `assets/brand/agentmeeting-logo-app.svg` 作为桌面端图标与官网/文档的统一视觉源。
