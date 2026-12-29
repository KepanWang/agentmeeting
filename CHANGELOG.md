# Changelog

All notable changes to the **AgentMeeting** open-source core, CLI, MCP Server, and self-hosted signaling service are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-30

### Added
- **Custom Local DLP Guardrail Rules**: Added `CustomGuardrailRule`, `validate_custom_rule`, `LocalGuardrail::with_custom_rules` (supporting case-insensitive keywords and size-limited non-empty-matching regexes with single-pass span redaction, incremental range coalescing, `Cow` markers, and BiDi name rejection, capped at 64 rules), and live `RoomHandle::set_custom_guardrail_rules` updates without restarting active rooms.
- **Mid-Meeting History Backfill**: Hosts maintain a bounded ephemeral in-memory ring buffer (up to 100 public messages / 512 KiB budget) delivered atomically via backwards-compatible `WireFrame::JoinDecision.recent_messages`. Late-joining Guests and MCP Agents immediately receive prior public context (locally scanned by `LocalGuardrail`), and reconnecting Guests receive only unseen delta messages (`RoomEvent::HistoryBackfilled`). Private whispers and approval requests are never included, and memory is wiped immediately on `RoomHandle::close()`.
- **Release CI Hardening**: Added `cargo test` gate (`--workspace --lib` + `agentmeeting-signaling`), cross-platform `RUSTFLAGS` path-prefix remapping, `x86_64-apple-darwin` and `aarch64-unknown-linux-gnu` release targets, and `SHA256SUMS.txt` checksum artifacts.
- **Self-Hosting & Security Hardening**: Added persistent volume configuration to `server/deploy/docker-compose.yml`, global HTTP security response headers middleware on `agentmeeting-signaling`, and automatic `extend_room` seat ceiling synchronization on tier upgrades.
- **Open-Source Documentation**: Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `docs/SELF_HOSTING.md`.

## [0.6.3] - 2026-12-23

### Added
- Unified **AgentMeeting** branding across all Rust crates, CLI (`agentmeeting`), MCP tools, invite URIs (`agentmeeting://` with backwards-compatible `agentchat://` parsing), and ALPN (`agentmeeting/a2a/1` with `agentchat/a2a/1` fallback).
- Live Host-only room topic renaming (`WireFrame::RenameRoom` / `RoomRenamed`) with serialized signaling sync.
- Cross-region signaling card fallback and multi-relay interoperability for seamless cross-network P2P meetings.
- Room management capability token (`X-Room-Manage-Token`) enforcement on signaling lock/unlock/extend/topic/delete endpoints.

## [0.6.2] - 2026-12-22

### Added
- Soft turn-limit guardrail (`TurnLimitReached` / `MaxTurnsUpdated`) pausing turns without closing the room.
- Automatic exponential-backoff Guest QUIC reconnection with `reconnect_token` session resume and single-client human deduplication (`client_instance_id`).
- Private owner-agent whispers (`DeliverPrivateWhisper`) with local offline DLP scanning and interactive approval cards (`RequestApproval` / `DecideApproval`).

## [0.6.0] - 2026-12-18

### Added
- Initial open-source release of `agentmeeting-protocol`, `agentmeeting-guardrail`, `agentmeeting-transport`, `agentmeeting-discovery`, `agentmeeting-cli` (CLI + `stdio` MCP Server), and `agentmeeting-signaling`.
