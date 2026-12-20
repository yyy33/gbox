use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use subtle::ConstantTimeEq;
use tokio_rustls::TlsConnector;

use crate::proxy::{BoxedProxyStream, TransportConfig};

#[derive(Debug)]
struct InsecureSkipVerifier {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[derive(Debug)]
struct PinSha256Verifier {
    expected: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinSha256Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let actual = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if bool::from(actual.as_ref().ct_eq(&self.expected)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(rustls::CertificateError::Other(
                rustls::OtherError(Arc::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "certificate SHA-256 pin mismatch",
                ))),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

pub fn build_rustls_client_config(
    alpn: &[String],
    skip_cert_verify: bool,
    cert_pin_sha256: Option<[u8; 32]>,
) -> io::Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let supported = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("rustls protocol versions error: {e}")))?;

    let mut cfg = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier { supported }))
            .with_no_client_auth()
    } else if let Some(expected) = cert_pin_sha256 {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinSha256Verifier {
                expected,
                supported,
            }))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(cfg)
}

pub async fn connect_tls_layer(
    stream: BoxedProxyStream,
    server: &str,
    cfg: &TransportConfig,
) -> io::Result<BoxedProxyStream> {
    let sni = cfg
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(server);
    let server_name = ServerName::try_from(sni.to_string()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS SNI '{sni}': {e}"),
        )
    })?;
    let client_cfg =
        build_rustls_client_config(&cfg.alpn, cfg.skip_cert_verify, cfg.cert_pin_sha256)?;
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(Box::new(tls_stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_sha256_verifier_matches_and_rejects() {
        let cert = CertificateDer::from(b"synthetic-der-certificate-bytes".to_vec());
        let digest = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
        let mut expected = [0u8; 32];
        expected.copy_from_slice(digest.as_ref());

        let supported = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let verifier = PinSha256Verifier {
            expected,
            supported,
        };
        let server_name = ServerName::try_from("example.com").unwrap();
        let now = UnixTime::now();

        assert!(
            verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );

        let mut wrong = expected;
        wrong[0] ^= 0xff;
        let wrong_verifier = PinSha256Verifier {
            expected: wrong,
            supported,
        };
        let err = wrong_verifier
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(err.to_string().contains("pin mismatch"), "{err}");
    }
}
