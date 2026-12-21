# AgentMeeting 发版同步检查清单 (Release Checklist)

每次升级版本号（例如 `0.4.0` → `0.5.0`），推荐直接按 **三段式自动化发版工作流** 执行，确保客户端、官网下载链接、服务端版本接口、公开展示仓库与 GitHub Release 100% 同步不遗漏：

```bash
# Step 1: 统一同步全部代码、官网与展示仓库版本号
./desktop/scripts/release-bump.sh 0.5.0 "更新说明"

# Step 2: 测试 + 脱敏编译 macOS .dmg + 推送开源 Tag + 触发私有 Windows .exe 编译
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --workspace --offline
# (编译 macOS .dmg 并验证 strings 隐私审计为 0)
# ./desktop/scripts/trigger-windows-build.sh v0.5.0
# gh release download v0.5.0 --repo KepanWang/agentmeeting-desktop-private --dir dist-releases --clobber

# Step 3: 原子上线（先传安装包 -> 更新官网与 version.json -> 推送展示仓库 -> 自动冒烟验收）
./desktop/scripts/release-publish.sh 0.5.0 "更新说明"
```

---

## 1. 客户端与协议版本号
- [ ] `desktop/package.json` → `"version"`
- [ ] `desktop/src-tauri/Cargo.toml` → `version`
- [ ] `desktop/src-tauri/tauri.conf.json` → `"version"`
- [ ] `desktop/src/App.tsx` → `APP_VERSION` 常量（如有）及界面展示（目前通过 `getAppInfo()` 动态读取 `CARGO_PKG_VERSION`）
- [ ] `crates/agentmeeting-cli/Cargo.toml` / 根 `Cargo.toml`（如需同步 CLI 版本）

## 2. 服务端版本清单（强制更新与检查更新接口）
- [ ] `server/signaling/src/main.rs` → `ClientVersionManifest::default()`（`latest_version`、`min_supported_version`、`release_notes`、`downloads`）
- [ ] 线上服务器 `/opt/agentchat/version.json` → 同步更新 `latest_version`、`min_supported_version`、`release_notes`、`downloads.macos_arm64`、`downloads.windows_x64`
- [ ] 验证接口返回：`curl -s https://api.agentmeeting.panketech.com/v1/client/version`

## 3. 官网页面与静态 Skill 文档（极易遗漏！）
- [ ] `website/index.html`：
  - Hero 区域主下载按钮 `/downloads/AgentMeeting_<VER>_aarch64.dmg`
  - macOS 下载卡片规格版本号 `v<VER> (aarch64-apple-darwin)` 与文件名 `AgentMeeting_<VER>_aarch64.dmg`
  - Windows 下载卡片版本号 `v<VER> (x86_64-pc-windows-msvc)` 与安装包链接 `/downloads/AgentMeeting_<VER>_x64-setup.exe`（开源 CLI 按钮指向 `https://github.com/KepanWang/agentmeeting/releases/latest`）
  - 底部安装步骤中英双语的 `.dmg` 文件名（`perm_r_1` 中文/英文以及静态 HTML）
- [ ] `website/skill/agentmeeting.md`：若 MCP 参数或接入流程变更，同步更新
- [ ] 上传至线上网站目录 `/var/www/agentchat/index.html` 与 `/var/www/agentchat/skill/agentmeeting.md`

## 4. 编译、隐私脱敏审计与打包
- [ ] 运行单元测试：`cargo test --workspace --offline`
- [ ] 使用路径脱敏参数编译 CLI 与桌面端：
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"
  export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src"
  cargo build --release --bin agentmeeting --offline
  cd desktop && npm run tauri build -- --bundles app && cd ..
  cp target/release/agentmeeting desktop/src-tauri/target/release/bundle/macos/AgentMeeting.app/Contents/MacOS/agentmeeting
  chmod +x desktop/src-tauri/target/release/bundle/macos/AgentMeeting.app/Contents/MacOS/agentmeeting
  ```
- [ ] **二进制隐私审计**（必须均为 `0`）：
  ```bash
  strings target/release/agentmeeting | grep -icE "($(whoami)|$(basename "$PWD"))"
  strings desktop/src-tauri/target/release/bundle/macos/AgentMeeting.app/Contents/MacOS/agentmeeting-desktop | grep -icE "($(whoami)|$(basename "$PWD"))"
  ```
- [ ] 封装 `.dmg` 并上传线上：
  - 使用 `hdiutil create` 生成 `dist-releases/AgentMeeting_<VER>_aarch64.dmg`
  - 上传至线上下载目录 `/var/www/agentchat/downloads/AgentMeeting_<VER>_aarch64.dmg`
  - 更新软链接 `ln -sfn AgentMeeting_<VER>_aarch64.dmg /var/www/agentchat/downloads/AgentChat_latest_aarch64.dmg`

## 5. 开源仓库与多平台 CLI Release
- [ ] 确认 `git status` 不包含闭源目录（`desktop/`、`website/`、`dist-releases/`）与敏感信息
- [ ] 触发 Windows 桌面端私有云端编译并上传安装包：
  - 运行 `./desktop/scripts/trigger-windows-build.sh v<VER>` 触发私有仓库 Windows NSIS 编译（自动内置 `agentmeeting.exe`）
  - 下载产物至 `dist-releases/AgentMeeting_<VER>_x64-setup.exe`，确认 `strings` 隐私审计为 `0`
  - 上传至线上下载目录 `/var/www/agentchat/downloads/AgentMeeting_<VER>_x64-setup.exe` 并更新软链接 `AgentMeeting_latest_x64-setup.exe`
- [ ] 同步更新桌面端展示与反馈仓库 `KepanWang/agentmeeting-desktop` 中 `README.md` / `README.zh-CN.md` 的 macOS 与 Windows 下载版本号
- [ ] 推送开源变更并打 Tag 触发 GitHub Actions 编译 Windows / Linux / macOS CLI：
  ```bash
  git push origin main
  git tag -f v<VER>
  git push origin v<VER> --force
  ```

## 6. 上线后冒烟验收
- [ ] `curl -sI https://agentmeeting.panketech.com/downloads/AgentMeeting_<VER>_aarch64.dmg` → `200 OK`
- [ ] `curl -s https://api.agentmeeting.panketech.com/v1/client/version` → 返回最新 `<VER>`
- [ ] `curl -s https://agentmeeting.panketech.com/ | grep -E "AgentMeeting_<VER>|releases/latest"` → 均已同步
