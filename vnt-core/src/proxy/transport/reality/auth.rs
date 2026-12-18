// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};

/// Custom error type for REALITY cryptographic operations
#[derive(Debug)]
pub enum CryptoError {
    InvalidNonceLength,
    EncryptionFailed,
    DecryptionFailed,
    EcdhFailed,
    HkdfFailed,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::InvalidNonceLength => write!(f, "Invalid nonce length"),
            CryptoError::EncryptionFailed => write!(f, "Encryption failed"),
            CryptoError::DecryptionFailed => write!(f, "Decryption failed"),
            CryptoError::EcdhFailed => write!(f, "ECDH key exchange failed"),
            CryptoError::HkdfFailed => write!(f, "HKDF derivation failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<CryptoError> for std::io::Error {
    fn from(err: CryptoError) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
    }
}

struct ExactLenKeyType(usize);
impl KeyType for ExactLenKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

// --- RFC 7748 X25519 Montgomery ladder (constant-time, 0 extra deps) ---

type Fe = [i64; 16];

#[inline]
fn fe_add(o: &mut Fe, a: &Fe, b: &Fe) {
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
}

#[inline]
fn fe_sub(o: &mut Fe, a: &Fe, b: &Fe) {
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
}

#[inline]
fn fe_car(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        let next = (i + 1) % 16;
        o[next] += (c - 1) * if i == 15 { 38 } else { 1 };
        o[i] -= c << 16;
    }
}

#[inline]
fn fe_mul(o: &mut Fe, a: &Fe, b: &Fe) {
    let mut t = [0i128; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += (a[i] as i128) * (b[j] as i128);
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    for i in 0..16 {
        o[i] = t[i] as i64;
    }
    fe_car(o);
    fe_car(o);
}

#[inline]
fn fe_sq(o: &mut Fe, a: &Fe) {
    fe_mul(o, a, a);
}

fn fe_inv(o: &mut Fe, i: &Fe) {
    let mut c = *i;
    for a in (0..=253).rev() {
        let mut tmp = [0i64; 16];
        fe_sq(&mut tmp, &c);
        c = tmp;
        if a != 2 && a != 4 {
            fe_mul(&mut tmp, &c, i);
            c = tmp;
        }
    }
    *o = c;
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = -b;
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_unpack(o: &mut Fe, n: &[u8; 32]) {
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
}

fn fe_pack(o: &mut [u8; 32], n: &Fe) {
    let mut t = *n;
    fe_car(&mut t);
    fe_car(&mut t);
    fe_car(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
}

/// Computes RFC 7748 X25519 scalar multiplication `scalar * u_coord`.
pub fn x25519_scalar_mult(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;

    let mut x1 = [0i64; 16];
    fe_unpack(&mut x1, u_coord);

    let mut x2 = [0i64; 16];
    x2[0] = 1;
    let mut z2 = [0i64; 16];
    let mut x3 = x1;
    let mut z3 = [0i64; 16];
    z3[0] = 1;

    let a24: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut swap = 0i64;

    let mut a = [0i64; 16];
    let mut aa = [0i64; 16];
    let mut b = [0i64; 16];
    let mut bb = [0i64; 16];
    let mut e = [0i64; 16];
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    let mut da = [0i64; 16];
    let mut cb = [0i64; 16];
    let mut tmp = [0i64; 16];
    let mut tmp2 = [0i64; 16];

    for t in (0..=254).rev() {
        let kt = ((k[t >> 3] >> (t & 7)) & 1) as i64;
        swap ^= kt;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = kt;

        fe_add(&mut a, &x2, &z2);
        fe_sq(&mut aa, &a);
        fe_sub(&mut b, &x2, &z2);
        fe_sq(&mut bb, &b);
        fe_sub(&mut e, &aa, &bb);
        fe_add(&mut c, &x3, &z3);
        fe_sub(&mut d, &x3, &z3);
        fe_mul(&mut da, &d, &a);
        fe_mul(&mut cb, &c, &b);

        fe_add(&mut tmp, &da, &cb);
        fe_sq(&mut x3, &tmp);

        fe_sub(&mut tmp, &da, &cb);
        fe_sq(&mut tmp2, &tmp);
        fe_mul(&mut z3, &x1, &tmp2);

        fe_mul(&mut x2, &aa, &bb);

        fe_mul(&mut tmp, &e, &a24);
        fe_add(&mut tmp2, &aa, &tmp);
        fe_mul(&mut z2, &e, &tmp2);
    }

    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);

    let mut z2_inv = [0i64; 16];
    let mut res = [0i64; 16];
    fe_inv(&mut z2_inv, &z2);
    fe_mul(&mut res, &x2, &z2_inv);
    let mut out = [0u8; 32];
    fe_pack(&mut out, &res);
    out
}

pub fn x25519_public_from_private(private_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalar_mult(private_key, &base)
}

/// Performs X25519 ECDH key exchange, rejecting all-zero low-order shared secret per RFC 7748.
pub fn perform_ecdh(
    private_key: &[u8; 32],
    public_key: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let shared = x25519_scalar_mult(private_key, public_key);
    let mut nonzero = 0u8;
    for b in shared {
        nonzero |= b;
    }
    if nonzero == 0 {
        return Err(CryptoError::EcdhFailed);
    }
    Ok(shared)
}

/// Derives authentication key using HKDF-SHA256 (`Salt` + `PRK.expand(info)`).
pub fn derive_auth_key(
    shared_secret: &[u8; 32],
    salt: &[u8],
    info: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let salt = Salt::new(HKDF_SHA256, salt);
    let prk = salt.extract(shared_secret);
    let info_pieces = [info];
    let okm = prk
        .expand(&info_pieces, ExactLenKeyType(32))
        .map_err(|_| CryptoError::HkdfFailed)?;
    let mut auth_key = [0u8; 32];
    okm.fill(&mut auth_key)
        .map_err(|_| CryptoError::HkdfFailed)?;
    Ok(auth_key)
}

/// Encrypts 16-byte SessionId plaintext using AES-256-GCM (returns 32 bytes ciphertext + tag).
pub fn encrypt_session_id(
    plaintext: &[u8; 16],
    auth_key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let unbound_key =
        UnboundKey::new(&AES_256_GCM, auth_key).map_err(|_| CryptoError::EncryptionFailed)?;
    let sealing_key = LessSafeKey::new(unbound_key);
    let nonce_obj =
        Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidNonceLength)?;
    let aad_obj = Aad::from(aad);

    let mut in_out = plaintext.to_vec();
    sealing_key
        .seal_in_place_append_tag(nonce_obj, aad_obj, &mut in_out)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    if in_out.len() != 32 {
        return Err(CryptoError::EncryptionFailed);
    }

    let mut result = [0u8; 32];
    result.copy_from_slice(&in_out);
    Ok(result)
}

/// Decrypts 32-byte SessionId using AES-256-GCM.
pub fn decrypt_session_id(
    ciphertext_and_tag: &[u8; 32],
    auth_key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
) -> Result<[u8; 16], CryptoError> {
    let unbound_key =
        UnboundKey::new(&AES_256_GCM, auth_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let opening_key = LessSafeKey::new(unbound_key);
    let nonce_obj =
        Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidNonceLength)?;
    let aad_obj = Aad::from(aad);

    let mut in_out = ciphertext_and_tag.to_vec();
    let plaintext = opening_key
        .open_in_place(nonce_obj, aad_obj, &mut in_out)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    if plaintext.len() != 16 {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut result = [0u8; 16];
    result.copy_from_slice(plaintext);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_x25519_test_vector() {
        let alice_priv: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let alice_pub_expected: [u8; 32] =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_pub: [u8; 32] =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap()
                .try_into()
                .unwrap();
        let shared_expected: [u8; 32] =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .unwrap()
                .try_into()
                .unwrap();

        assert_eq!(x25519_public_from_private(&alice_priv), alice_pub_expected);
        assert_eq!(
            perform_ecdh(&alice_priv, &bob_pub).unwrap(),
            shared_expected
        );
    }

    #[test]
    fn encrypt_and_decrypt_session_id_roundtrip() {
        let priv_key = [0x42u8; 32];
        let peer_priv = [0x24u8; 32];
        let peer_pub = x25519_public_from_private(&peer_priv);
        let shared = perform_ecdh(&priv_key, &peer_pub).unwrap();
        let auth_key = derive_auth_key(&shared, &[1u8; 20], b"REALITY").unwrap();

        let plaintext = [1, 8, 1, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0, 1, 2, 3, 4, 5, 6, 7];
        let nonce = [9u8; 12];
        let aad = b"client-hello-aad";
        let ct = encrypt_session_id(&plaintext, &auth_key, &nonce, aad).unwrap();
        let pt = decrypt_session_id(&ct, &auth_key, &nonce, aad).unwrap();
        assert_eq!(pt, plaintext);
    }
}
