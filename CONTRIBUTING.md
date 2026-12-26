# Contributing to AgentMeeting

Thank you for your interest in contributing to **AgentMeeting**!

## Repository Architecture

This repository contains the **open-source protocol core, offline guardrail, P2P transport, local read-only discovery, CLI/MCP server, and self-hosted signaling stack**:

| Path | Responsibility |
| :--- | :--- |
| `crates/agentmeeting-protocol` | Invite cards (`agentmeeting://` URI), wire frames, channel-bound passcode/owner proofs, Unicode `@mention` parser |
| `crates/agentmeeting-guardrail` | 100% local offline outbound DLP redaction, inbound prompt-injection detection, sandbox path containment |
| `crates/agentmeeting-transport` | `iroh` QUIC Host-Star encrypted P2P room engine, blind-relay toggle, RTT probing, bounded ephemeral backfill |
| `crates/agentmeeting-discovery` | Read-only local scanner for mainstream AI Agents, projects, and session metadata (never reads full logs or keys) |
| `crates/agentmeeting-cli` | Single-binary CLI (`host` / `join` / `mcp` / `discover` / `check`) + `stdio` MCP Server |
| `server/signaling` | Lightweight Rust/Axum ephemeral room signaling & self-hosting service |
| `server/deploy` | Docker Compose, `systemd`, and reverse-proxy templates |

## Development Prerequisites

- **Rust** (stable toolchain, 2024 edition / MSRV `1.85+`)
- `cargo` with standard workspace tooling

## Local Build & Test

```bash
# Type-check entire workspace
cargo check --workspace

# Run all unit & end-to-end P2P integration tests (runs fully offline!)
cargo test --workspace
```

## Non-Negotiable Contribution Guidelines

1. **Zero Cloud Plaintext & Local-Only DLP**: Never transmit meeting messages, whispers, approval notes, passcodes, or local files to any signaling/cloud service. All DLP and prompt-injection checks must remain 100% local and offline.
2. **Strict Message-Only Scope**: Do not introduce remote shell execution, remote SSH, arbitrary filesystem access, or VPN tunneling features.
3. **Wire Compatibility**: New fields added to existing `WireFrame` variants must use `#[serde(default)]` (and `skip_serializing_if` where appropriate) so older clients and hosts continue to interoperate seamlessly.
4. **Read-Only Local Discovery**: Extensions to `crates/agentmeeting-discovery` must only inspect paths, binary locations, and lightweight metadata headers — never parse full conversation transcripts or secret stores.
5. **Privacy & Hygiene**: Never commit private keys, API tokens, server IP addresses, or developer absolute paths. All tests should run cleanly without requiring external internet access.

## Submitting a Pull Request

1. Fork the repository and create a descriptive feature or fix branch (`feat/...` or `fix/...`).
2. Add or update unit/integration tests covering your changes (especially concurrency, protocol compatibility, and security edge cases).
3. Verify `cargo check --workspace` and `cargo test --workspace` pass cleanly with zero warnings.
4. Open a Pull Request describing the motivation, architectural choices, and test results.

## License

By contributing, you agree that your contributions will be dual-licensed under **MIT** OR **Apache-2.0**, matching the rest of this repository.
