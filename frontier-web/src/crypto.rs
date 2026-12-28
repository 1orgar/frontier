use std::fs::File;
use std::io::Read;

use serde::{Deserialize, Serialize};

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// PBKDF2-HMAC-SHA256 single-block (32-byte) key derivation for salted password storage.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// Constant-time byte comparison to prevent timing side-channel leaks.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 §4 standard Base64 with `=` padding (used for RFC 6749 `client_secret_basic` HTTP Basic auth).
pub fn base64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64STD_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64STD_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64STD_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64STD_ALPHABET[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64STD_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64STD_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64STD_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64STD_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64STD_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

/// RFC 4648 URL-safe Base64 without padding (as mandated by RFC 7515 / JWT).
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub fn base64url_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let clean = input.trim_end_matches('=').as_bytes();
    if clean.len() % 4 == 1 {
        return Err("invalid base64url length");
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= clean.len() {
        let a = b64url_val(clean[i]).ok_or("invalid base64url char")?;
        let b = b64url_val(clean[i + 1]).ok_or("invalid base64url char")?;
        let c = b64url_val(clean[i + 2]).ok_or("invalid base64url char")?;
        let d = b64url_val(clean[i + 3]).ok_or("invalid base64url char")?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = clean.len() - i;
    if rem == 2 {
        let a = b64url_val(clean[i]).ok_or("invalid base64url char")?;
        let b = b64url_val(clean[i + 1]).ok_or("invalid base64url char")?;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let a = b64url_val(clean[i]).ok_or("invalid base64url char")?;
        let b = b64url_val(clean[i + 1]).ok_or("invalid base64url char")?;
        let c = b64url_val(clean[i + 2]).ok_or("invalid base64url char")?;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

/// Reads cryptographically secure random bytes from `/dev/urandom`.
pub fn os_random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        // Fallback entropy mix if /dev/urandom were unavailable
        let seed = sha256(
            format!(
                "{:?}-{:?}",
                std::time::SystemTime::now(),
                std::process::id()
            )
            .as_bytes(),
        );
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed[i % 32];
        }
    }
    buf
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: String,
}

fn default_auth_kind() -> String {
    "local".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: String,
    pub role: String,
    #[serde(default = "default_auth_kind")]
    pub auth: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

/// Signs an RFC 7519 `HS256` JSON Web Token.
pub fn sign_jwt_hs256(claims: &JwtClaims, secret: &[u8]) -> String {
    let hdr_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::to_vec(claims).expect("valid JwtClaims JSON");
    let payload_b64 = base64url_encode(&payload_json);

    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = base64url_encode(&sig);

    format!("{signing_input}.{sig_b64}")
}

/// Verifies an RFC 7519 `HS256` JSON Web Token (`alg`, constant-time HMAC signature, `iss`, and `exp`).
pub fn verify_jwt_hs256(token: &str, secret: &[u8], now_secs: u64) -> Result<JwtClaims, String> {
    let mut parts = token.split('.');
    let hdr_b64 = parts.next().ok_or("malformed JWT")?;
    let payload_b64 = parts.next().ok_or("malformed JWT")?;
    let sig_b64 = parts.next().ok_or("malformed JWT")?;
    if parts.next().is_some() {
        return Err("malformed JWT: expected 3 segments".into());
    }

    let hdr_bytes = base64url_decode(hdr_b64)?;
    let hdr: JwtHeader =
        serde_json::from_slice(&hdr_bytes).map_err(|_| "invalid JWT header JSON")?;
    if hdr.alg != "HS256" {
        return Err("unsupported JWT alg (expected HS256)".into());
    }

    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
    let provided_sig = base64url_decode(sig_b64)?;
    if !ct_eq(&expected_sig, &provided_sig) {
        return Err("invalid JWT signature".into());
    }

    let payload_bytes = base64url_decode(payload_b64)?;
    let claims: JwtClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| "invalid JWT claims JSON")?;
    if claims.iss != "frontier-web" {
        return Err("invalid JWT issuer".into());
    }
    if now_secs >= claims.exp {
        return Err("JWT expired".into());
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_hmac_pbkdf2_base64url_and_jwt_hs256() {
        // NIST SHA-256 vector: sha256("abc")
        let digest = sha256(b"abc");
        let expected_abc = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected_abc);

        // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let expected_mac = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac, expected_mac);

        // Base64URL roundtrip across all remainder lengths
        for len in 0..=17 {
            let raw: Vec<u8> = (0..len).map(|i| (i * 37 + 9) as u8).collect();
            let enc = base64url_encode(&raw);
            assert_eq!(base64url_decode(&enc).unwrap(), raw);
        }

        // PBKDF2 deterministic check
        let dk1 = pbkdf2_hmac_sha256(b"s3cr3t!", b"salt1234", 1_000);
        let dk2 = pbkdf2_hmac_sha256(b"s3cr3t!", b"salt1234", 1_000);
        assert!(ct_eq(&dk1, &dk2));

        // Standard Base64 padding check
        assert_eq!(base64_std_encode(b"f"), "Zg==");
        assert_eq!(base64_std_encode(b"fo"), "Zm8=");
        assert_eq!(base64_std_encode(b"foo"), "Zm9v");

        // JWT sign + verify + tamper + expiry rejection
        let secret = os_random_bytes::<32>();
        let claims = JwtClaims {
            iss: "frontier-web".into(),
            sub: "admin".into(),
            role: "admin".into(),
            auth: "local".into(),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
            jti: "jti-1".into(),
        };
        let jwt = sign_jwt_hs256(&claims, &secret);
        let verified = verify_jwt_hs256(&jwt, &secret, 1_700_001_000).unwrap();
        assert_eq!(verified, claims);

        // Expired token must fail
        assert!(verify_jwt_hs256(&jwt, &secret, 1_700_003_600).is_err());

        // Tampered payload must fail signature check
        let mut bad = jwt.clone();
        bad.replace_range(20..21, "X");
        assert!(verify_jwt_hs256(&bad, &secret, 1_700_001_000).is_err());
    }
}
