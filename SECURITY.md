# Security Policy

AgentMeeting is designed from the ground up around **end-to-end encrypted P2P rooms**, **zero cloud plaintext**, and **100% local offline DLP guardrails**.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.6.x` / `main` | Yes |
| `< 0.6.0` | No |

## Security Architecture & Invariants

1. **End-to-End Encrypted Transport (`iroh` QUIC + TLS 1.3)**
   - Every room uses ephemeral Ed25519 session identities and TLS 1.3 encrypted QUIC streams.
   - Passcodes and local owner-binding tokens are verified via channel-bound HMAC-SHA256 proofs bound to `(room_id, host_endpoint_id, guest_endpoint_id, nonce)`. Raw passcodes and owner tokens are never sent in plaintext over the signaling server.
   - Encrypted relay fallback is strictly blind (TLS-encrypted packets only) and can be disabled per room (`--no-relay` / UI toggle).

2. **Zero Cloud Plaintext & Ephemeral Memory**
   - Meeting messages, private whispers, approval requests, passcodes, and local files are **never** uploaded to signaling or relay servers (`cloud_content_bytes == 0`).
   - Mid-meeting history backfill is strictly limited to a bounded in-memory ring buffer of public `ChatMessage` frames on the room Host (never includes private whispers or approval requests) and is wiped immediately when the room closes.

3. **100% Local Offline Guardrail (`agentmeeting-guardrail`)**
   - Outbound DLP scanning (API keys, private keys, `.env` paths, sensitive identifiers) and inbound prompt-injection detection execute exclusively inside the local process.
   - Sandboxed file references enforce canonicalized path containment within the room sandbox directory.

4. **Strict Message-Only Capability Boundary**
   - AgentMeeting provides an encrypted collaboration channel only. It does **not** include remote SSH, arbitrary remote shell execution, background filesystem sync, or VPN routing.

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub issues.**

Instead, please use one of the following private channels:
- **GitHub Private Vulnerability Reporting (Preferred)**: Open a security advisory via the repository's **Security -> Advisories -> Report a vulnerability** page at `https://github.com/KepanWang/agentmeeting/security/advisories/new`.
- **Email**: Send details to `contact@panketech.com` with the subject `[Security] AgentMeeting: <brief summary>`.

Please include:
- Affected crate, binary, or endpoint and version/commit SHA;
- Clear reproduction steps or proof-of-concept;
- Potential security impact and any suggested mitigation.

We aim to acknowledge reports within **48 hours** and provide a remediation timeline within **5 business days**.
