use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error, SignatureScheme};

#[derive(Debug)]
pub struct FingerprintVerifier {
    pub expected_fingerprint: [u8; 32],
    supported_algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl FingerprintVerifier {
    pub fn new(expected_fingerprint: [u8; 32]) -> Self {
        Self {
            expected_fingerprint,
            supported_algorithms: rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let calculated_hash: [u8; 32] = digest(&SHA256, end_entity.as_ref())
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes");

        if calculated_hash == self.expected_fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            log::error!(
                "Certificate fingerprint mismatch. Expected: {:X?}, Got: {:X?}",
                self.expected_fingerprint,
                calculated_hash
            );
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // 必须真正验证握手签名：证书本身（由密码确定性生成）是公开信息，
        // 只比对指纹而不验签无法抵抗重放真实证书的主动中间人
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::cert::generate_deterministic_cert;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
    use std::io::{Read, Write};
    use std::sync::Arc;

    fn fingerprint_of(cert: &CertificateDer<'_>) -> [u8; 32] {
        digest(&SHA256, cert.as_ref())
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    fn try_handshake(
        server_config: Arc<ServerConfig>,
        client_config: Arc<ClientConfig>,
    ) -> Result<(), rustls::Error> {
        let server_name = ServerName::try_from("deterministic-node")
            .unwrap()
            .to_owned();
        let mut client = ClientConnection::new(client_config, server_name)?;
        let mut server = ServerConnection::new(server_config)?;

        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets()?;
            }
        }
        // Verify data round-trip is also operational after handshake.
        client.writer().write_all(b"ping").unwrap();
        buf.clear();
        let _ = client.write_tls(&mut buf);
        server.read_tls(&mut buf.as_slice()).unwrap();
        server.process_new_packets()?;
        let mut plain = [0u8; 4];
        server.reader().read_exact(&mut plain).unwrap();
        assert_eq!(&plain, b"ping");
        Ok(())
    }

    #[test]
    fn test_fingerprint_handshake() {
        let password = "handshake_test_password";
        let (cert, key) = generate_deterministic_cert(password).unwrap();
        let fingerprint = fingerprint_of(&cert);

        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );

        let client_config = Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(FingerprintVerifier::new(fingerprint)))
                .with_no_client_auth(),
        );
        try_handshake(server_config.clone(), client_config)
            .expect("handshake with matching fingerprint should succeed");

        let wrong_fingerprint = [0xABu8; 32];
        let client_config = Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(FingerprintVerifier::new(
                    wrong_fingerprint,
                )))
                .with_no_client_auth(),
        );
        assert!(
            try_handshake(server_config, client_config).is_err(),
            "handshake with mismatched fingerprint should fail"
        );
    }
}
