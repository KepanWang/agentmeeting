use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Generate a random 6-digit numeric room passcode (e.g. "482910").
pub fn generate_passcode() -> String {
    let mut rng = rand::rng();
    let code: u32 = rng.random_range(100_000..1_000_000);
    code.to_string()
}

/// Generate a fresh 32-byte hex-encoded challenge nonce.
pub fn generate_nonce_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

/// Compute a channel-bound HMAC-SHA256 passcode proof.
///
/// Binding the proof to both TLS-verified iroh EndpointIds, the room_id, and
/// a fresh nonce ensures:
/// 1. Plaintext passcodes never leave the device or touch the signaling server.
/// 2. Replay attacks and MITM attacks are cryptographically impossible.
pub fn compute_passcode_proof(
    passcode: &str,
    room_id: &str,
    host_endpoint_id: &str,
    guest_endpoint_id: &str,
    nonce_hex: &str,
) -> String {
    let mut mac = HmacSha256::new_from_slice(passcode.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(b"agentchat-passcode-v1|");
    mac.update(room_id.as_bytes());
    mac.update(b"|");
    mac.update(host_endpoint_id.as_bytes());
    mac.update(b"|");
    mac.update(guest_endpoint_id.as_bytes());
    mac.update(b"|");
    mac.update(nonce_hex.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time verification of a peer's passcode proof.
pub fn verify_passcode_proof(
    expected_passcode: &str,
    room_id: &str,
    host_endpoint_id: &str,
    guest_endpoint_id: &str,
    nonce_hex: &str,
    provided_proof_hex: &str,
) -> bool {
    let expected = compute_passcode_proof(
        expected_passcode,
        room_id,
        host_endpoint_id,
        guest_endpoint_id,
        nonce_hex,
    );
    let a = expected.as_bytes();
    let b = provided_proof_hex.trim().as_bytes();
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passcode_proof_roundtrip() {
        let nonce = generate_nonce_hex();
        let proof = compute_passcode_proof("482910", "ac-1234", "host_pk", "guest_pk", &nonce);
        assert!(verify_passcode_proof(
            "482910", "ac-1234", "host_pk", "guest_pk", &nonce, &proof
        ));
        assert!(!verify_passcode_proof(
            "000000", "ac-1234", "host_pk", "guest_pk", &nonce, &proof
        ));
        assert!(!verify_passcode_proof(
            "482910", "ac-1234", "host_pk", "other_pk", &nonce, &proof
        ));
    }
}
