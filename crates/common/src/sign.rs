//! Request signing: HMAC-SHA256 over "<timestamp>.<body>" keyed by the token.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const HDR_TIMESTAMP: &str = "X-Tripvex-Timestamp";
pub const HDR_SIGNATURE: &str = "X-Tripvex-Signature";
/// Agent id of a request signed with that agent's own key (instead of a
/// bearer token).
pub const HDR_AGENT: &str = "X-Tripvex-Agent";
/// Maximum clock skew (seconds) the server accepts on signed requests.
pub const MAX_SKEW_SECS: u64 = 600;

fn mac(token: &str, ts: u64, body: &[u8]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(token.as_bytes()).expect("hmac key");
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
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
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
}
