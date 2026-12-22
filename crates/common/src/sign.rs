//! Request signing: HMAC-SHA256 over "<timestamp>.<body>" keyed by the token.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub const HDR_TIMESTAMP: &str = "X-Tripvex-Timestamp";
pub const HDR_SIGNATURE: &str = "X-Tripvex-Signature";
/// Agent id of a request signed with that agent's own key (instead of a
/// bearer token).
pub const HDR_AGENT: &str = "X-Tripvex-Agent";
/// Maximum clock skew (seconds) the server accepts on signed requests.
pub const MAX_SKEW_SECS: u64 = 600;

fn mac(token: &str, ts: u64, body: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("hmac key");
    m.update(ts.to_string().as_bytes());
    m.update(b".");
    m.update(body);
    m
}

pub fn sign(token: &str, ts: u64, body: &[u8]) -> String {
    crate::hex(&mac(token, ts, body).finalize().into_bytes())
}

/// Constant-time verification of a hex signature.
pub fn verify(token: &str, ts: u64, body: &[u8], sig_hex: &str) -> bool {
    let sig = match unhex(sig_hex) {
        Some(s) => s,
        None => return false,
    };
    mac(token, ts, body).verify_slice(&sig).is_ok()
}

/// HMAC-SHA256 of `data` under `key`, hex encoded.
pub fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
    m.update(data);
    crate::hex(&m.finalize().into_bytes())
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() & 1 == 1 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = sign("secret", 1700000000, b"{\"a\":1}");
        assert!(verify("secret", 1700000000, b"{\"a\":1}", &s));
        assert!(!verify("other", 1700000000, b"{\"a\":1}", &s));
        assert!(!verify("secret", 1700000001, b"{\"a\":1}", &s));
        assert!(!verify("secret", 1700000000, b"{\"a\":2}", &s));
        assert!(!verify("secret", 1700000000, b"{\"a\":1}", "zz"));
        assert_eq!(hmac_hex(b"k", b"d").len(), 64);
        assert_ne!(hmac_hex(b"k", b"d"), hmac_hex(b"k2", b"d"));
    }

    /// Agents and servers of different versions talk to each other, so the
    /// signature must not change with the crates that compute it.
    #[test]
    fn known_answers() {
        let sig = "49f24e537407743fa4a0242bb63b94b9a47ee99cbbe071ccd8a22550ae411686";
        assert_eq!(sign("secret", 1700000000, b"{\"a\":1}"), sig);
        assert!(verify("secret", 1700000000, b"{\"a\":1}", sig));
        // RFC 4231, test cases 2 and 6 (a key longer than the block).
        assert_eq!(
            hmac_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hmac_hex(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}
