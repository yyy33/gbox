// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

use std::io;

use ring::hmac;
use subtle::ConstantTimeEq;

/// OID 1.3.101.112 (id-Ed25519) in DER content octets
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Reads one ASN.1 DER TLV returning `(tag, value_slice, remaining_bytes)`.
fn read_der_tlv(input: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DER element",
        ));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DER length encoding",
            ));
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num_octets] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_octets)
    };
    let end = hdr_len
        .checked_add(len)
        .filter(|&e| e <= input.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DER length exceeds buffer"))?;
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

/// Parses an X.509 Certificate DER and returns `(ed25519_pubkey_32, signature_bytes)`.
pub fn parse_x509_ed25519_cert(cert_der: &[u8]) -> io::Result<([u8; 32], &[u8])> {
    let (tag, cert_seq, trailing) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !trailing.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid top-level X.509 SEQUENCE or trailing bytes",
        ));
    }

    // 1. tbsCertificate (SEQUENCE)
    let (tbs_tag, mut tbs, rest_after_tbs) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing tbsCertificate SEQUENCE",
        ));
    }
    // 2. signatureAlgorithm (SEQUENCE)
    let (alg_tag, _sig_alg, rest_after_alg) = read_der_tlv(rest_after_tbs)?;
    if alg_tag != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing signatureAlgorithm SEQUENCE",
        ));
    }
    // 3. signatureValue (BIT STRING, tag 0x03)
    let (sig_tag, sig_bits, rest_after_sig) = read_der_tlv(rest_after_alg)?;
    if sig_tag != 0x03 || sig_bits.is_empty() || sig_bits[0] != 0 || !rest_after_sig.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid signatureValue BIT STRING",
        ));
    }
    let signature = &sig_bits[1..];

    // Inside tbsCertificate:
    // optional [0] version, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if tbs.first() == Some(&0xa0) {
        let (_, _, after_ver) = read_der_tlv(tbs)?;
        tbs = after_ver;
    }
    // skip serialNumber, signature, issuer, validity, subject (5 elements)
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    let (spki_tag, spki, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing subjectPublicKeyInfo SEQUENCE",
        ));
    }
    let (alg_id_tag, alg_id, rest_spki) = read_der_tlv(spki)?;
    if alg_id_tag != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SPKI algorithmIdentifier",
        ));
    }
    let (oid_tag, oid_val, _) = read_der_tlv(alg_id)?;
    if oid_tag != 0x06 || oid_val != OID_ED25519 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected Ed25519 OID (1.3.101.112) in REALITY certificate",
        ));
    }
    let (pk_tag, pk_bits, pk_tail) = read_der_tlv(rest_spki)?;
    if pk_tag != 0x03 || !pk_tail.is_empty() || pk_bits.len() != 33 || pk_bits[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected 32-byte Ed25519 subjectPublicKey",
        ));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pk_bits[1..33]);
    Ok((pubkey, signature))
}

/// Verifies REALITY certificate HMAC-SHA512(auth_key, ed25519_public_key) == cert.signature
/// and returns the authenticated 32-byte Ed25519 public key.
#[inline]
pub fn verify_certificate_hmac(cert_der: &[u8], auth_key: &[u8; 32]) -> io::Result<[u8; 32]> {
    let (public_key, signature) = parse_x509_ed25519_cert(cert_der)?;

    if signature.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Expected 64-byte signature for HMAC-SHA512 verification, got {} bytes",
                signature.len()
            ),
        ));
    }

    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let hmac_tag = hmac::sign(&hmac_key, &public_key);
    let expected_signature = hmac_tag.as_ref();

    if expected_signature.ct_eq(signature).unwrap_u8() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Certificate HMAC verification failed - not a REALITY-signed certificate",
        ));
    }

    Ok(public_key)
}

#[cfg(test)]
pub(crate) fn build_test_reality_cert_der(ed25519_pubkey: &[u8; 32], sig64: &[u8; 64]) -> Vec<u8> {
    fn wrap_der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xff {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    let oid_seq = wrap_der(0x30, &wrap_der(0x06, OID_ED25519));
    let mut spki_body = oid_seq.clone();
    let mut pk_bits = vec![0x00];
    pk_bits.extend_from_slice(ed25519_pubkey);
    spki_body.extend_from_slice(&wrap_der(0x03, &pk_bits));
    let spki = wrap_der(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&wrap_der(0x02, &[1])); // serialNumber
    tbs_body.extend_from_slice(&oid_seq); // signature alg
    tbs_body.extend_from_slice(&wrap_der(0x30, &[])); // issuer
    tbs_body.extend_from_slice(&wrap_der(0x30, &[])); // validity
    tbs_body.extend_from_slice(&wrap_der(0x30, &[])); // subject
    tbs_body.extend_from_slice(&spki);
    let tbs = wrap_der(0x30, &tbs_body);

    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig64);
    let sig_val = wrap_der(0x03, &sig_bits);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&oid_seq);
    cert_body.extend_from_slice(&sig_val);
    wrap_der(0x30, &cert_body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn verify_reality_cert_hmac_accepts_valid_and_rejects_forged() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ed_pub: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let auth_key = [0x42u8; 32];

        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &auth_key), &ed_pub);
        let sig64: [u8; 64] = tag.as_ref().try_into().unwrap();
        let cert_der = build_test_reality_cert_der(&ed_pub, &sig64);

        let extracted = verify_certificate_hmac(&cert_der, &auth_key).unwrap();
        assert_eq!(extracted, ed_pub);

        // Wrong auth_key -> rejected
        let err = verify_certificate_hmac(&cert_der, &[0x99u8; 32]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Forged signature -> rejected
        let mut forged_sig = sig64;
        forged_sig[0] ^= 0xff;
        let forged_cert = build_test_reality_cert_der(&ed_pub, &forged_sig);
        assert_eq!(
            verify_certificate_hmac(&forged_cert, &auth_key)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
