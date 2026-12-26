//! Issuer-CA SPKI TLS pinning for the Apple catalog fetch (`valid.apple.com`).
//!
//! Apple publishes no detached signature, so the authenticity signal for its
//! log list is the TLS connection. Beyond normal WebPKI chain validation, we
//! pin the issuer CA's SubjectPublicKeyInfo so a mis-issued-but-WebPKI-valid
//! certificate from a different CA cannot impersonate the catalog endpoint. We
//! pin the issuer SPKI, not the leaf, so Apple can rotate the leaf freely;
//! rotation of the issuer CA is a deliberate pin update.
//!
//! Mechanism: a `rustls::ServerCertVerifier` that first delegates to the default
//! WebPKI verifier (no weakening of normal validation), then requires the leaf to
//! be signed by a presented CA that matches the pinned SPKI hash. If not, it bumps
//! `certstream_ct_catalog_tls_pin_failed_total` and fails the handshake; the
//! Apple fetch then no-ops for that cycle (Apple is non-authoritative anyway, so
//! there is zero spawn impact).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WebPkiServerVerifier, verify_server_cert_signed_by_trust_anchor};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tracing::{error, warn};

/// SPKI SHA-256 of `Apple Public Server RSA CA 1 - G1` (the issuer CA in the
/// `valid.apple.com` chain). Pin target. Asserted against the stored fixture by
/// `tests::fixture_issuer_spki_matches_pin`; rotation = update both together.
const APPLE_ISSUER_SPKI_SHA256: [u8; 32] = [
    0xf5, 0x5c, 0x39, 0x3b, 0x3f, 0x8c, 0xdf, 0xa6, 0xda, 0xa4, 0x09, 0x43, 0xa3, 0x3f, 0xa7, 0x8e,
    0x0c, 0x1a, 0x17, 0xe0, 0x1a, 0x40, 0xba, 0xca, 0x4a, 0x68, 0x5c, 0x65, 0x99, 0xf1, 0x01, 0xc6,
];

/// SHA-256 of a certificate's SubjectPublicKeyInfo (the raw SPKI DER bytes).
/// `None` if the DER does not parse as an X.509 certificate.
fn spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der).ok()?;
    let digest = Sha256::digest(cert.tbs_certificate.subject_pki.raw);
    Some(digest.into())
}

/// Whether `leaf` was signed by a CA in `intermediates` that holds the pinned
/// key. A server can present a CA certificate that signed nothing.
fn signed_by_pinned_issuer(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    pin: &[u8; 32],
    now: UnixTime,
) -> bool {
    let mut issuers = RootCertStore::empty();
    issuers.add_parsable_certificates(
        intermediates
            .iter()
            .filter(|c| spki_sha256(c.as_ref()).as_ref() == Some(pin))
            .map(|c| c.clone().into_owned()),
    );
    let algorithms = aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;
    ParsedCertificate::try_from(leaf)
        .and_then(|leaf| {
            verify_server_cert_signed_by_trust_anchor(&leaf, &issuers, &[], now, algorithms)
        })
        .is_ok()
}

/// A `ServerCertVerifier` that runs the inner WebPKI verifier, then additionally
/// requires the leaf to be signed by the pinned issuer key.
#[derive(Debug)]
struct PinnedIssuerVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pin: [u8; 32],
}

impl ServerCertVerifier for PinnedIssuerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // 1) Normal WebPKI validation first — never weaken it.
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        // 2) Issuer-SPKI pin: the pinned CA must have signed the leaf.
        if signed_by_pinned_issuer(end_entity, intermediates, &self.pin, now) {
            Ok(ServerCertVerified::assertion())
        } else {
            metrics::counter!("certstream_ct_catalog_tls_pin_failed_total").increment(1);
            error!(
                "Apple catalog TLS pin FAILED: chain is WebPKI-valid but the pinned issuer CA \
                 did not sign the certificate — refusing the connection"
            );
            Err(RustlsError::General(
                "Apple catalog issuer-CA SPKI pin mismatch".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Build a dedicated reqwest client that pins the Apple issuer-CA SPKI on top of
/// normal WebPKI validation. Used ONLY for the `apple` catalog fetch. `timeout`
/// The timeout bounds the fetch so a hung Apple endpoint cannot wedge startup.
pub fn build_apple_pinned_client(
    timeout: std::time::Duration,
    user_agent: &str,
) -> Result<reqwest::Client, String> {
    let provider = Arc::new(aws_lc_rs::default_provider());

    // Trust roots from the OS store (same source rustls-native-certs feeds the
    // default reqwest client).
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if !native.errors.is_empty() {
        warn!(errors = ?native.errors, "some native root certs failed to load");
    }
    if roots.is_empty() {
        return Err("no native root certificates loaded; cannot validate Apple TLS".into());
    }

    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("failed to build WebPKI verifier: {e}"))?;

    let verifier = Arc::new(PinnedIssuerVerifier {
        inner,
        pin: APPLE_ISSUER_SPKI_SHA256,
    });

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to set TLS protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    reqwest::Client::builder()
        .user_agent(user_agent)
        .use_preconfigured_tls(config)
        .timeout(timeout)
        .build()
        .map_err(|e| format!("failed to build pinned Apple client: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    /// The pinned SPKI constant must equal the SPKI of the real stored issuer CA.
    /// Locks the pin to an actual cert; guards a typo or a stale rotation.
    #[test]
    fn fixture_issuer_spki_matches_pin() {
        let der = include_bytes!("../../../tests/fixtures/catalog/apple_issuer_ca.der");
        let spki = spki_sha256(der).expect("fixture must parse as X.509");
        assert_eq!(spki, APPLE_ISSUER_SPKI_SHA256);
    }

    struct Ca {
        cert: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    /// A CA signed by `parent`, or by itself.
    fn ca(name: &str, parent: Option<&Ca>) -> Ca {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = match parent {
            Some(parent) => params.signed_by(&key, &parent.issuer),
            None => params.self_signed(&key),
        };
        Ca {
            cert: cert.unwrap().der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    /// Verify a `valid.apple.com` leaf from `issuer`, presented with `chain`.
    fn verify(root: &Ca, issuer: &Ca, chain: &[&Ca], pin: [u8; 32]) -> Result<(), RustlsError> {
        let leaf = CertificateParams::new(vec!["valid.apple.com".to_string()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &issuer.issuer)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(root.cert.clone()).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = PinnedIssuerVerifier {
            inner: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap(),
            pin,
        };
        let chain: Vec<_> = chain.iter().map(|ca| ca.cert.clone()).collect();
        let name = ServerName::try_from("valid.apple.com").unwrap();
        verifier
            .verify_server_cert(leaf.der(), &chain, &name, &[], UnixTime::now())
            .map(|_| ())
    }

    /// Anyone can present the pinned CA's certificate. Only a leaf it signed
    /// may pass.
    #[test]
    fn only_a_leaf_signed_by_the_pinned_issuer_passes() {
        let root = ca("Root", None);
        let pinned = ca("Pinned", Some(&root));
        let other = ca("Other", Some(&root));
        let pin = spki_sha256(&pinned.cert).unwrap();

        assert_eq!(verify(&root, &pinned, &[&pinned], pin), Ok(()));
        assert_eq!(verify(&root, &pinned, &[&other, &pinned], pin), Ok(()));
        assert!(verify(&root, &other, &[&other], pin).is_err());
        assert!(verify(&root, &other, &[&other, &pinned], pin).is_err());
        assert!(verify(&root, &root, &[&pinned], pin).is_err());
        let untrusted = ca("Untrusted", None);
        assert!(verify(&untrusted, &pinned, &[&pinned], pin).is_err());
    }

    /// Non-certificate DER (e.g. a bare public key) yields no SPKI hash.
    #[test]
    fn non_cert_der_yields_none() {
        assert!(spki_sha256(b"not a certificate").is_none());
    }
}
