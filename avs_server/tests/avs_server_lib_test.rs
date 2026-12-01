// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![allow(unused_imports, dead_code, unused_variables)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use avs_proto_rust::avs::{
    attestation_verification_client::AttestationVerificationClient,
    attestation_verification_server::AttestationVerificationServer, certify_attestation_request,
    certify_attestation_stream_request, certify_attestation_stream_response, CertificateProfile,
    CertificationParameters, CertifyAttestationRequest, CertifyAttestationResponse,
    CertifyAttestationStreamRequest, ChallengeRequest, GenerateAvsSigningKeyRequest, OperatorInfo,
    PolicyHint,
};
use avs_server_lib::policies;
use avs_server_lib::server::AttestationVerificationService;
use chrono::{Duration, Utc};
use coset::{iana, CborSerializable, CoseSign1Builder, HeaderBuilder};
use oak_attestation_verification_types::verifier::AttestationVerifier;
use oak_proto_rust::oak::attestation::v1::{
    endorsements, AmdSevSnpEndorsement, Endorsements, Evidence, OakContainersEndorsements,
    RootLayerEvidence, TeePlatform,
};
use oak_proto_rust::oak::Variant;
use p256::ecdsa::{signature::Signer, SigningKey};
use prost::Message;
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};
use tokio_stream::StreamExt;
use tonic::transport::Server;
use x509_cert::der::{Decode, Encode};

fn params_selector(
    policy_name: &str,
    profile: CertificateProfile,
) -> Option<certify_attestation_request::Selector> {
    Some(certify_attestation_request::Selector::CertificationParameters(CertificationParameters {
        policy_name: policy_name.to_string(),
        certificate_profile: profile.into(),
    }))
}

#[allow(deprecated)]
fn hint_selector(hint: PolicyHint) -> Option<certify_attestation_request::Selector> {
    Some(certify_attestation_request::Selector::PolicyHint(hint.into()))
}

fn get_evidence() -> Evidence {
    Evidence::decode(include_bytes!("../testdata/redacted_evidence.binarypb").as_slice()).unwrap()
}

fn get_tdx_evidence() -> Evidence {
    Evidence::decode(include_bytes!("../testdata/redacted_tdx_evidence.binarypb").as_slice())
        .unwrap()
}

fn get_milan_vcek() -> Vec<u8> {
    include_bytes!("../testdata/vcek_milan.crt").to_vec()
}

fn get_genoa_vcek() -> Vec<u8> {
    include_bytes!("../testdata/vcek_genoa.crt").to_vec()
}

fn create_signed_user_data_certificate(payload: &[u8], private_key_hex: &str) -> Vec<u8> {
    let key_bytes = hex::decode(private_key_hex).expect("invalid hex");
    let signing_key = SigningKey::from_bytes(key_bytes.as_slice().into()).expect("invalid key");

    let protected = HeaderBuilder::new().algorithm(iana::Algorithm::ES256).build();

    let unprotected = HeaderBuilder::new().key_id(b"AsymmetricECDSA256".to_vec()).build();

    let cose_sign1 = CoseSign1Builder::new()
        .protected(protected)
        .unprotected(unprotected)
        .payload(payload.to_vec())
        .create_signature(&[], |data| {
            let signature: p256::ecdsa::Signature = signing_key.sign(data);
            signature.to_bytes().to_vec()
        })
        .build();

    cose_sign1.to_vec().expect("failed to encode COSE_Sign1")
}

#[derive(Clone, Debug)]
enum ServerMode {
    SelfSigning,
    TcaMock,
}

struct TestServer {
    server: JoinHandle<()>,
    port: u16,
    shutdown_notify: Arc<Notify>,
}

async fn create_test_server(mode: ServerMode) -> anyhow::Result<TestServer> {
    create_test_server_with_config(mode, policies::PoliciesConfig::default()).await
}

async fn create_test_server_with_config(
    mode: ServerMode,
    policies_config: policies::PoliciesConfig,
) -> anyhow::Result<TestServer> {
    create_test_server_with_options(
        mode,
        policies_config,
        avs_server_lib::layer2_shadow::Layer2ShadowContext::default(),
    )
    .await
}

async fn create_test_server_with_options(
    mode: ServerMode,
    policies_config: policies::PoliciesConfig,
    layer2_shadow_context: avs_server_lib::layer2_shadow::Layer2ShadowContext,
) -> anyhow::Result<TestServer> {
    let sockaddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(sockaddr).await?;
    let port = listener.local_addr()?.port();
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify_copy = shutdown_notify.clone();

    let attestation_verification_service = match mode {
        ServerMode::SelfSigning => AttestationVerificationService::new_with_options(
            None,
            policies_config,
            layer2_shadow_context,
        ),
        ServerMode::TcaMock => {
            let mock_client = MockTcaClient::new();
            let tca_client: Arc<dyn tca_common::TcaClient> = std::sync::Arc::new(mock_client);
            AttestationVerificationService::new_with_options(
                Some(tca_client),
                policies_config,
                layer2_shadow_context,
            )
        }
    };
    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(AttestationVerificationServer::new(attestation_verification_service))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                shutdown_notify_copy.notified(),
            )
            .await;
    });

    // Initialize the certificate authority via gRPC.
    let mut client =
        AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port)).await?;
    client.generate_avs_signing_key(GenerateAvsSigningKeyRequest {}).await?;

    Ok(TestServer { server, port, shutdown_notify })
}

async fn call_certify_attestation(
    port: u16,
    request: CertifyAttestationRequest,
) -> anyhow::Result<CertifyAttestationResponse> {
    let mut client =
        AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port)).await?;
    let response = client.certify_attestation(request).await?;
    Ok(response.into_inner())
}

async fn call_certify_attestation_stream(
    port: u16,
    request: CertifyAttestationRequest,
) -> Result<CertifyAttestationResponse, tonic::Status> {
    let mut client = AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port))
        .await
        .expect("failed to connect to test server");
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tx.send(CertifyAttestationStreamRequest {
        request: Some(certify_attestation_stream_request::Request::ChallengeRequest(
            ChallengeRequest {},
        )),
    })
    .await
    .expect("failed to send challenge request");
    let mut response_stream = client
        .certify_attestation_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await?
        .into_inner();
    let challenge = response_stream.next().await.expect("missing challenge response")?;
    assert!(matches!(
        challenge.response,
        Some(certify_attestation_stream_response::Response::ChallengeResponse(_))
    ));
    tx.send(CertifyAttestationStreamRequest {
        request: Some(certify_attestation_stream_request::Request::CertifyRequest(request)),
    })
    .await
    .expect("failed to send certify request");
    let msg = response_stream.next().await.expect("missing certify response")?;
    match msg.response {
        Some(certify_attestation_stream_response::Response::CertifyResponse(r)) => Ok(r),
        other => panic!("expected certify response, got {:?}", other),
    }
}

fn generate_csr(subject: &str) -> anyhow::Result<(Vec<u8>, rcgen::KeyPair)> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let csr = generate_csr_with_key(subject, &key_pair)?;
    Ok((csr, key_pair))
}

fn generate_csr_with_key(subject: &str, key_pair: &rcgen::KeyPair) -> anyhow::Result<Vec<u8>> {
    let mut params = rcgen::CertificateParams::new(vec![])?;
    params.distinguished_name.push(rcgen::DnType::CommonName, subject);
    let csr = params.serialize_request(&key_pair)?;
    Ok(csr.der().to_vec())
}

fn extract_san_uri(der: &[u8]) -> anyhow::Result<Vec<String>> {
    let san = x509_cert::ext::pkix::SubjectAltName::from_der(der)?;
    let mut result = vec![];
    for name in san.0.iter() {
        if let x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(uri) = name {
            result.push(uri.as_str().to_string());
        }
    }
    Ok(result)
}

fn extract_san_dns(der: &[u8]) -> anyhow::Result<Vec<String>> {
    let san = x509_cert::ext::pkix::SubjectAltName::from_der(der)?;
    let mut result = vec![];
    for name in san.0.iter() {
        if let x509_cert::ext::pkix::name::GeneralName::DnsName(dns) = name {
            result.push(dns.as_str().to_string());
        }
    }
    Ok(result)
}

fn get_spiffe_id(
    extensions: &Option<Vec<x509_cert::ext::Extension>>,
) -> anyhow::Result<(bool, String)> {
    const SAN_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.17");
    if let Some(extensions) = extensions {
        for ext in extensions.iter() {
            if ext.extn_id == SAN_OID {
                let uris = extract_san_uri(ext.extn_value.as_bytes())?;
                if uris.len() != 1 {
                    anyhow::bail!("There are multiple URI fields in subject alt name extension");
                }
                return Ok((ext.critical, uris[0].clone()));
            }
        }
    }
    anyhow::bail!("SPIFFE ID not found in certificate extensions")
}

fn get_dns_name(
    extensions: &Option<Vec<x509_cert::ext::Extension>>,
) -> anyhow::Result<(bool, String)> {
    const SAN_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.17");
    if let Some(extensions) = extensions {
        for ext in extensions.iter() {
            if ext.extn_id == SAN_OID {
                let dns_names = extract_san_dns(ext.extn_value.as_bytes())?;
                if dns_names.len() != 1 {
                    anyhow::bail!("Expected exactly 1 DNS name in SAN, found {}", dns_names.len());
                }
                // Also verify no URI SANs are present.
                let uris = extract_san_uri(ext.extn_value.as_bytes())?;
                if !uris.is_empty() {
                    anyhow::bail!("Expected no URI SANs when DNS SAN is present, found {:?}", uris);
                }
                return Ok((ext.critical, dns_names[0].clone()));
            }
        }
    }
    anyhow::bail!("DNS name not found in certificate extensions")
}

enum ExpectedSan {
    SpiffeUri(String),
    DnsName(String),
}

fn test_operator_info() -> OperatorInfo {
    OperatorInfo {
        operator_domain: "prod.google.com".to_string(),
        operator_role: "pa-frontend".to_string(),
    }
}

fn test_prober_operator_info() -> OperatorInfo {
    OperatorInfo {
        operator_domain: "prod.google.com".to_string(),
        operator_role: "prober".to_string(),
    }
}

fn test_dev_operator_info() -> OperatorInfo {
    OperatorInfo {
        operator_domain: "prod.google.com".to_string(),
        operator_role: "dev".to_string(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedEku {
    None,
    ServerAuth,
    #[allow(dead_code)]
    ServerAndClientAuth,
}

/// Validates that a DNS name conforms to RFC 1123 rules.
fn assert_valid_dns_name(dns_name: &str) {
    assert!(!dns_name.is_empty(), "DNS name must not be empty");
    assert!(
        dns_name.len() <= 253,
        "DNS name exceeds 253 characters: {} (len={})",
        dns_name,
        dns_name.len()
    );

    let labels: Vec<&str> = dns_name.split('.').collect();
    assert!(
        labels.len() >= 2,
        "DNS name must have at least 2 labels (got {}): {}",
        labels.len(),
        dns_name
    );

    for (i, label) in labels.iter().enumerate() {
        assert!(!label.is_empty(), "DNS label at position {} is empty in: {}", i, dns_name);
        assert!(
            label.len() <= 63,
            "DNS label '{}' at position {} exceeds 63 characters (len={})",
            label,
            i,
            label.len()
        );
        assert!(
            label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "DNS label '{}' at position {} contains invalid characters (only alphanumeric and hyphens allowed)",
            label,
            i
        );
        assert!(
            !label.starts_with('-') && !label.ends_with('-'),
            "DNS label '{}' at position {} must not start or end with a hyphen",
            label,
            i
        );
    }
}

fn validate_cert_chain(
    certificate_chain: &[Vec<u8>],
    csr_key_pair: &rcgen::KeyPair,
    expected_san: &ExpectedSan,
    expected_eku: ExpectedEku,
    expected_issuer: &str,
) {
    assert!(!certificate_chain.is_empty(), "Certificate chain must not be empty");

    let leaf_cert = x509_cert::Certificate::from_der(&certificate_chain[0]).unwrap();
    let tbs = &leaf_cert.tbs_certificate;
    assert_eq!(tbs.issuer.to_string(), expected_issuer);
    assert!(
        tbs.subject.0.is_empty(),
        "Leaf certificate subject name must be an empty sequence per RFC 5280 Section 4.2.1.6"
    );

    // Check that the public key in the cert matches the CSR's public key
    // Note that there is a difference in how the two PEMs are formatted. One
    // leverages RFC 7468 (`\r\n`) and the other RFC 1421 (`\n`). To assert the
    // two PEMs are equal, we strip the `\r` characters from the RFC 7468
    // cert's PEM.
    let cert_pub_key_der = tbs.subject_public_key_info.to_der().unwrap();
    let cert_pub_key_pem =
        pem::encode(&pem::Pem::new("PUBLIC KEY", cert_pub_key_der)).replace('\r', "");
    let csr_pub_key_pem = csr_key_pair.public_key_pem();

    assert_eq!(
        cert_pub_key_pem, csr_pub_key_pem,
        "Certificate public key does not match CSR public key"
    );

    // Check validity period
    let now = Utc::now();
    let not_before_sys = tbs.validity.not_before.to_system_time();
    let not_before: chrono::DateTime<Utc> = not_before_sys.into();
    let not_after_sys = tbs.validity.not_after.to_system_time();
    let not_after: chrono::DateTime<Utc> = not_after_sys.into();
    let expected_not_before = now - Duration::seconds(300);
    let delta_not_before = expected_not_before - not_before;
    assert!(
        delta_not_before.num_seconds().abs() < 120,
        "not_before is not within the expected range: now={}, not_before={}, expected={}",
        now,
        not_before,
        expected_not_before
    );
    let expected_not_after = expected_not_before + Duration::days(90);
    let delta_not_after = expected_not_after - not_after;
    assert!(
        delta_not_after.num_seconds().abs() < 120,
        "not_after is not within the expected range: now={}, not_after={}, expected={}",
        now,
        not_after,
        expected_not_after
    );

    // Validate that the certificate SAN matches the expected type and value,
    // and is marked critical per RFC 5280 Section 4.2.1.6 (since leaf subject
    // is empty).
    match expected_san {
        ExpectedSan::SpiffeUri(expected_uri) => {
            let (is_critical, actual_uri) = get_spiffe_id(&tbs.extensions).unwrap();
            assert!(
                is_critical,
                "Violation of RFC 5280 Section 4.2.1.6: Subject Alternative Name extension must be critical when subject name is empty"
            );
            assert_eq!(actual_uri, *expected_uri);
        }
        ExpectedSan::DnsName(expected_dns) => {
            let (is_critical, actual_dns) = get_dns_name(&tbs.extensions).unwrap();
            assert!(
                is_critical,
                "Violation of RFC 5280 Section 4.2.1.6: Subject Alternative Name extension must be critical when subject name is empty"
            );
            assert_valid_dns_name(&actual_dns);
            assert_eq!(actual_dns, *expected_dns);
        }
    }

    // Validate Extended Key Usage based on the expected connection mode.
    const EKU_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.37");
    let eku_ext =
        tbs.extensions.as_ref().and_then(|exts| exts.iter().find(|ext| ext.extn_id == EKU_OID));

    match expected_eku {
        ExpectedEku::None => {
            assert!(eku_ext.is_none(), "certificate must not have Extended Key Usage extension");
        }
        ExpectedEku::ServerAuth => {
            const SERVER_AUTH_OID: x509_cert::spki::ObjectIdentifier =
                x509_cert::spki::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
            const CLIENT_AUTH_OID: x509_cert::spki::ObjectIdentifier =
                x509_cert::spki::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
            let eku_ext = eku_ext.expect("certificate must have Extended Key Usage extension");
            let eku =
                x509_cert::ext::pkix::ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes())
                    .expect("failed to parse Extended Key Usage extension");
            assert!(
                eku.0.contains(&SERVER_AUTH_OID),
                "EKU must contain serverAuth (1.3.6.1.5.5.7.3.1)"
            );
            assert!(
                !eku.0.contains(&CLIENT_AUTH_OID),
                "EKU must NOT contain clientAuth for TLS-only mode"
            );
        }
        ExpectedEku::ServerAndClientAuth => {
            const SERVER_AUTH_OID: x509_cert::spki::ObjectIdentifier =
                x509_cert::spki::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
            const CLIENT_AUTH_OID: x509_cert::spki::ObjectIdentifier =
                x509_cert::spki::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
            let eku_ext = eku_ext.expect("certificate must have Extended Key Usage extension");
            let eku =
                x509_cert::ext::pkix::ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes())
                    .expect("failed to parse Extended Key Usage extension");
            assert!(
                eku.0.contains(&SERVER_AUTH_OID),
                "EKU must contain serverAuth (1.3.6.1.5.5.7.3.1)"
            );
            assert!(
                eku.0.contains(&CLIENT_AUTH_OID),
                "EKU must contain clientAuth (1.3.6.1.5.5.7.3.2)"
            );
        }
    }

    // Validate BasicConstraints: must be present, critical, with CA:FALSE.
    const BASIC_CONSTRAINTS_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.19");
    let bc_ext = tbs
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|ext| ext.extn_id == BASIC_CONSTRAINTS_OID))
        .expect("leaf certificate must have BasicConstraints extension");
    assert!(bc_ext.critical, "BasicConstraints extension must be critical");
    let bc = x509_cert::ext::pkix::BasicConstraints::from_der(bc_ext.extn_value.as_bytes())
        .expect("failed to parse BasicConstraints extension");
    assert!(!bc.ca, "leaf certificate BasicConstraints must have CA:FALSE");
    assert!(
        bc.path_len_constraint.is_none(),
        "leaf certificate BasicConstraints pathLenConstraint must be None"
    );

    // Validate Key Usage: must be present, critical, with digitalSignature.
    const KEY_USAGE_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.15");
    let ku_ext = tbs
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|ext| ext.extn_id == KEY_USAGE_OID))
        .expect("leaf certificate must have Key Usage extension");
    assert!(ku_ext.critical, "Key Usage extension must be critical");
    let ku = x509_cert::ext::pkix::KeyUsage::from_der(ku_ext.extn_value.as_bytes())
        .expect("failed to parse Key Usage extension");
    assert!(ku.digital_signature(), "Key Usage must include digitalSignature");
    assert!(!ku.key_encipherment(), "Key Usage must NOT include keyEncipherment");

    // -------------------------------------------------------------------------
    // RFC 5280 Section 4.1.2.4 & 4.2.1.1 Compliance Assertions (Requirements R1
    // & R2)
    // -------------------------------------------------------------------------
    assert!(
        certificate_chain.len() >= 2,
        "Certificate chain must contain at least leaf (index 0) and issuing CA (index 1)"
    );
    let issuing_ca_cert = x509_cert::Certificate::from_der(&certificate_chain[1])
        .expect("failed to parse issuing CA certificate at index 1 from DER");

    // Assert generated leaf cert's Issuer DN equals Subject DN.
    let leaf_issuer_der = tbs.issuer.to_der().expect("failed to serialize leaf Issuer DN to DER");
    let issuing_ca_subject_der = issuing_ca_cert
        .tbs_certificate
        .subject
        .to_der()
        .expect("failed to serialize issuing CA Subject DN to DER");
    assert_eq!(
        leaf_issuer_der, issuing_ca_subject_der,
        "Violation of RFC 5280 Section 4.1.2.4: Leaf certificate's Issuer DN does not match issuing CA's Subject DN byte-for-byte in DER encoding"
    );

    // Assert generated leaf cert includes an Authority Key Identifier (AKI)
    // extension containing the exact Subject Key Identifier (SKI) of the
    // issuing CA certificate.
    const SKI_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.14");
    const AKI_OID: x509_cert::spki::ObjectIdentifier =
        x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.29.35");

    let ca_ski_ext = issuing_ca_cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|ext| ext.extn_id == SKI_OID))
        .expect("issuing CA certificate at index 1 must contain a Subject Key Identifier (SKI, 2.5.29.14) extension");
    let ca_ski =
        x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(ca_ski_ext.extn_value.as_bytes())
            .expect("failed to decode Subject Key Identifier from issuing CA certificate");

    let leaf_aki_ext = tbs
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|ext| ext.extn_id == AKI_OID))
        .expect("leaf certificate at index 0 must contain an Authority Key Identifier (AKI, 2.5.29.35) extension");
    assert!(
        !leaf_aki_ext.critical,
        "Per RFC 5280 Section 4.2.1.1, the Authority Key Identifier extension must be non-critical"
    );
    let leaf_aki =
        x509_cert::ext::pkix::AuthorityKeyIdentifier::from_der(leaf_aki_ext.extn_value.as_bytes())
            .expect("failed to decode Authority Key Identifier from leaf certificate");
    let aki_key_id = leaf_aki
        .key_identifier
        .expect("leaf Authority Key Identifier must contain the keyIdentifier field");

    assert_eq!(
        aki_key_id.as_bytes(),
        ca_ski.0.as_bytes(),
        "Violation of RFC 5280 Section 4.2.1.1: Leaf Authority Key Identifier (AKI) does not match issuing CA's Subject Key Identifier (SKI)"
    );
    // -------------------------------------------------------------------------

    // Validate that each certificate in the chain is signed by the next.
    for i in 0..certificate_chain.len() - 1 {
        let cert = x509_cert::Certificate::from_der(&certificate_chain[i]).unwrap();
        let issuer_cert = x509_cert::Certificate::from_der(&certificate_chain[i + 1]).unwrap();
        let key = x509_verify::VerifyingKey::try_from(&issuer_cert).unwrap();
        assert!(
            key.verify(&cert).is_ok(),
            "Certificate at index {} is not signed by certificate at index {}",
            i,
            i + 1
        );
    }
}

// Private signing key for redacted_evidence.binarypb and
// redacted_tdx_evidence.binarypb.
const SIGNING_PRIVATE_KEY_HEX: &str =
    "bef11204413b7987d5a04a6758bda66446a84bfb8d7b4de41d86d957ac8c6c91";

#[tokio::test]
async fn test_valid_certify_attestation() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        for (policy_name, profile, policy_hint, expected_eku, is_tls) in [
            (
                "development",
                CertificateProfile::Unrestricted,
                PolicyHint::DevelopmentCbCertificate,
                ExpectedEku::None,
                false,
            ),
            (
                "development",
                CertificateProfile::Mtls,
                PolicyHint::DevelopmentMtlsCbCertificate,
                ExpectedEku::ServerAndClientAuth,
                false,
            ),
            (
                "development",
                CertificateProfile::Tls,
                PolicyHint::DevelopmentTlsCbCertificate,
                ExpectedEku::ServerAuth,
                true,
            ),
        ] {
            for selector in [params_selector(policy_name, profile), hint_selector(policy_hint)] {
                let mut evidence = get_evidence();
                evidence.signed_user_data_certificate =
                    create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

                let request = CertifyAttestationRequest {
                    csr: csr_der.clone(),
                    evidence: Some(evidence),
                    endorsements: Some(endorsements.clone()),
                    operator_info: Some(test_dev_operator_info()),
                    selector,
                };

                let response = call_certify_attestation(test_server.port, request).await.unwrap();
                let (expected_chain_len, expected_trust_domain) = match mode {
                    ServerMode::SelfSigning => (2, "prod.google.com.avs.pcit.goog"),
                    ServerMode::TcaMock => (3, MOCK_TCA_TRUST_DOMAIN),
                };
                assert_eq!(
                    response.certificate_chain.len(),
                    expected_chain_len,
                    "Expected {} certificates in chain for {:?} mode",
                    expected_chain_len,
                    mode
                );
                let (expected_publisher, expected_role, expected_workload) =
                    ("untrusted.com", "none", "unendorsed-development");

                let expected_san = if is_tls {
                    ExpectedSan::DnsName(format!("dev.prod.google.com.{}", expected_trust_domain))
                } else {
                    ExpectedSan::SpiffeUri(format!(
                        "spiffe://{}/operator/prod.google.com/dev/publisher/{}/{}/workload/{}",
                        expected_trust_domain, expected_publisher, expected_role, expected_workload
                    ))
                };

                let expected_issuer = match mode {
                    ServerMode::SelfSigning => self_signing_issuer_name(),
                    ServerMode::TcaMock => mock_tca_issuer_name(),
                };
                validate_cert_chain(
                    &response.certificate_chain,
                    &csr_key_pair,
                    &expected_san,
                    expected_eku,
                    &expected_issuer,
                );
            }
        }
        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_invalid_vcek_error() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let invalid_platform_endorsement =
            AmdSevSnpEndorsement { tee_certificate: get_genoa_vcek() };
        let empty_variant: Variant = Variant::default();
        let invalid_endorsements = Endorsements {
            platform: Some(invalid_platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, _) = generate_csr(SUBJECT).unwrap();
        let request = CertifyAttestationRequest {
            csr: csr_der,
            evidence: Some(get_evidence()),
            endorsements: Some(invalid_endorsements),
            operator_info: Some(test_dev_operator_info()),
            selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => assert!(e.to_string().contains("chip id differs")),
        }

        let empty_platform_endorsement = AmdSevSnpEndorsement { tee_certificate: vec![] };
        let empty_variant: Variant = Variant::default();
        let empty_endorsements = Endorsements {
            platform: Some(empty_platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        let (csr_der, _) = generate_csr(SUBJECT).unwrap();
        let request = CertifyAttestationRequest {
            csr: csr_der,
            evidence: Some(get_evidence()),
            endorsements: Some(empty_endorsements),
            operator_info: Some(test_dev_operator_info()),
            selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => assert!(e.to_string().contains("couldn't parse VCEK certificate")),
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_no_evidence_error() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server(mode.clone()).await.unwrap();

        static SUBJECT: &str = "example.com";
        let (csr_der, _) = generate_csr(SUBJECT).unwrap();
        let request = CertifyAttestationRequest {
            csr: csr_der,
            evidence: None,
            endorsements: Some(Endorsements {
                r#type: Some(endorsements::Type::OakContainers(OakContainersEndorsements {
                    root_layer: None,
                    container_layer: None,
                    kernel_layer: None,
                    system_layer: None,
                })),
                events: vec![],
                initial: None,
                platform: None,
            }),
            ..Default::default()
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => assert!(e.to_string().contains("request is missing `evidence`")),
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_no_endorsements_error() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server(mode.clone()).await.unwrap();

        static SUBJECT: &str = "example.com";
        let (csr_der, _) = generate_csr(SUBJECT).unwrap();
        let request = CertifyAttestationRequest {
            csr: csr_der,
            evidence: Some(Evidence::default()),
            endorsements: None,
            ..Default::default()
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => assert!(e.to_string().contains("request is missing `endorsements`")),
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_invalid_csr_error() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server(mode.clone()).await.unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        let request = CertifyAttestationRequest {
            csr: b"invalid".to_vec(),
            evidence: Some(get_evidence()),
            endorsements: Some(endorsements.clone()),
            operator_info: Some(test_operator_info()),
            selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => {
                assert!(e.to_string().contains("failed to parse CSR"), "unexpected error: {}", e)
            }
        }

        static SUBJECT: &str = "example.com";
        let (csr_der, _) = generate_csr(SUBJECT).unwrap();
        let request = CertifyAttestationRequest {
            csr: csr_der[0..csr_der.len() - 3].to_vec(),
            evidence: Some(get_evidence()),
            endorsements: Some(endorsements.clone()),
            operator_info: Some(test_operator_info()),
            selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => {
                assert!(e.to_string().contains("failed to parse CSR"), "unexpected error: {}", e)
            }
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
// Test valid evidence and CSR where public key bound to evidence does not
// match the on in the CSR.
async fn test_mismatch_publickey() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        // Generate a CSR with a DIFFERENT key.
        let (csr_der, _) = generate_csr(SUBJECT).unwrap();

        let (_, mismatch_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(mismatch_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();
        let mut evidence = get_evidence();
        evidence.signed_user_data_certificate =
            create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

        let request = CertifyAttestationRequest {
            csr: csr_der,
            evidence: Some(evidence),
            endorsements: Some(endorsements),
            operator_info: Some(test_dev_operator_info()),
            selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
        };

        match call_certify_attestation(test_server.port, request).await {
            Ok(_) => panic!("certify_attestation() should fail."),
            Err(e) => assert!(e
                .to_string()
                .contains("quoted key does not match the key in the certificate signing request")),
        }
        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

use async_trait::async_trait;
use tca_common::types::{Certificate, CertificateChain};
use tca_common::{error::CertificateError, Csr, TcaClient};

use rcgen::{CertificateParams, Issuer, KeyPair};

const MOCK_TCA_TRUST_DOMAIN: &str = "test.tca.pcit.goog";
const MOCK_TCA_ORG_NAME: &str = "Mock Org";
const MOCK_TCA_CN_NAME: &str = "Attestation Verification Service";

fn mock_tca_issuer_name() -> String {
    format!("O={},CN={}", MOCK_TCA_ORG_NAME, MOCK_TCA_CN_NAME)
}

fn self_signing_issuer_name() -> String {
    format!("CN={}", MOCK_TCA_CN_NAME)
}

struct MockTcaPublicKey {
    key_der: Vec<u8>,
}

impl rcgen::PublicKeyData for MockTcaPublicKey {
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
    fn der_bytes(&self) -> &[u8] {
        &self.key_der
    }
}

struct MockTcaClient {
    root_ca_cert_der: Vec<u8>,
    root_ca_key: std::sync::Arc<KeyPair>,
}

impl MockTcaClient {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert_der = Self::ca_params().self_signed(&ca_key).unwrap().der().to_vec();
        Self { root_ca_cert_der: ca_cert_der, root_ca_key: std::sync::Arc::new(ca_key) }
    }

    fn ca_params() -> CertificateParams {
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Mock CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages =
            vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
        ca_params
    }
}

#[async_trait]
impl TcaClient for MockTcaClient {
    async fn issue_certificate(&self, csr: Csr) -> Result<CertificateChain, CertificateError> {
        let req = x509_cert::request::CertReq::from_der(&csr.0)
            .map_err(|e| CertificateError::Platform(format!("Failed to parse CSR: {:?}", e)))?;

        let key_der = req.info.public_key.subject_public_key.as_bytes().unwrap().to_vec();

        let avs_pub_key = MockTcaPublicKey { key_der };

        let ca_issuer = Issuer::new(Self::ca_params(), &*self.root_ca_key);

        let mut avs_params = CertificateParams::new(vec![]).unwrap();
        avs_params.distinguished_name.push(rcgen::DnType::OrganizationName, MOCK_TCA_ORG_NAME);
        avs_params.distinguished_name.push(rcgen::DnType::CommonName, MOCK_TCA_CN_NAME);
        avs_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        avs_params.subject_alt_names = vec![rcgen::SanType::URI(
            format!("spiffe://{}", MOCK_TCA_TRUST_DOMAIN).try_into().unwrap(),
        )];

        let avs_cert = avs_params
            .signed_by(&avs_pub_key, &ca_issuer)
            .map_err(|e| CertificateError::Platform(e.to_string()))?;

        // AVS issued certificate followed by the mock self-signed TCA
        // certificate.
        Ok(CertificateChain(vec![
            Certificate(avs_cert.der().to_vec()),
            Certificate(self.root_ca_cert_der.clone()),
        ]))
    }
}

struct MockFailingTcaClient;

#[async_trait]
impl TcaClient for MockFailingTcaClient {
    async fn issue_certificate(&self, _csr: Csr) -> Result<CertificateChain, CertificateError> {
        Err(CertificateError::Network("simulated network failure".to_string()))
    }
}

// Mock TCA client that issues certs with multiple SAN entries (DNS + SPIFFE).
struct MockTcaClientMultiSan {
    root_ca_cert_der: Vec<u8>,
    root_ca_key: std::sync::Arc<KeyPair>,
}

impl MockTcaClientMultiSan {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert_der = MockTcaClient::ca_params().self_signed(&ca_key).unwrap().der().to_vec();
        Self { root_ca_cert_der: ca_cert_der, root_ca_key: std::sync::Arc::new(ca_key) }
    }
}

#[async_trait]
impl TcaClient for MockTcaClientMultiSan {
    async fn issue_certificate(&self, csr: Csr) -> Result<CertificateChain, CertificateError> {
        let req = x509_cert::request::CertReq::from_der(&csr.0)
            .map_err(|e| CertificateError::Platform(format!("Failed to parse CSR: {:?}", e)))?;

        let key_der = req.info.public_key.subject_public_key.as_bytes().unwrap().to_vec();
        let avs_pub_key = MockTcaPublicKey { key_der };
        let ca_issuer = Issuer::new(MockTcaClient::ca_params(), &*self.root_ca_key);

        let mut avs_params = CertificateParams::new(vec![]).unwrap();
        avs_params.distinguished_name.push(rcgen::DnType::OrganizationName, MOCK_TCA_ORG_NAME);
        avs_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Attestation Verification Service");
        avs_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        avs_params.subject_alt_names = vec![
            rcgen::SanType::DnsName("avs.example.com".try_into().unwrap()),
            rcgen::SanType::URI(format!("spiffe://{}", MOCK_TCA_TRUST_DOMAIN).try_into().unwrap()),
            rcgen::SanType::DnsName("avs2.example.com".try_into().unwrap()),
        ];

        let avs_cert = avs_params
            .signed_by(&avs_pub_key, &ca_issuer)
            .map_err(|e| CertificateError::Platform(e.to_string()))?;

        Ok(CertificateChain(vec![
            Certificate(avs_cert.der().to_vec()),
            Certificate(self.root_ca_cert_der.clone()),
        ]))
    }
}

#[tokio::test]
async fn test_generate_avs_signing_key_with_failing_tca_client() {
    let tca_client: Arc<dyn TcaClient> = std::sync::Arc::new(MockFailingTcaClient);
    let service = AttestationVerificationService::new(Some(tca_client));

    let sockaddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(sockaddr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify_copy = shutdown_notify.clone();

    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(AttestationVerificationServer::new(service))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                shutdown_notify_copy.notified(),
            )
            .await;
    });

    let mut client =
        AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port)).await.unwrap();
    let result = client.generate_avs_signing_key(GenerateAvsSigningKeyRequest {}).await;
    match result {
        Ok(_) => panic!("Expected error from generate_avs_signing_key"),
        Err(e) => {
            assert_eq!(e.code(), tonic::Code::Unavailable);
            assert!(e.message().contains("simulated network failure"));
        }
    }

    shutdown_notify.notify_waiters();
    server.await.unwrap();
}

#[tokio::test]
async fn test_extract_trust_domain_with_multiple_san_entries() {
    let mock_client = MockTcaClientMultiSan::new();
    let tca_client: Arc<dyn TcaClient> = std::sync::Arc::new(mock_client);
    let service = AttestationVerificationService::new_with_policies_config(
        Some(tca_client),
        policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
    );

    let sockaddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(sockaddr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify_copy = shutdown_notify.clone();

    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(AttestationVerificationServer::new(service))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                shutdown_notify_copy.notified(),
            )
            .await;
    });

    // CA initialization should succeed - it should find the SPIFFE URI
    // among the DNS SAN entries.
    let mut client =
        AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port)).await.unwrap();
    client.generate_avs_signing_key(GenerateAvsSigningKeyRequest {}).await.unwrap();

    // Verify the trust domain is correct by issuing a certificate.
    let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
    let empty_variant: Variant = Variant::default();
    let endorsements = Endorsements {
        platform: Some(platform_endorsement.into()),
        initial: Some(empty_variant),
        ..Default::default()
    };

    static SUBJECT: &str = "example.com";
    let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    let mut evidence = get_evidence();
    evidence.signed_user_data_certificate =
        create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

    let request = CertifyAttestationRequest {
        csr: csr_der,
        evidence: Some(evidence),
        endorsements: Some(endorsements),
        operator_info: Some(test_dev_operator_info()),
        selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
    };

    let response = call_certify_attestation(port, request).await.unwrap();
    assert_eq!(response.certificate_chain.len(), 3);
    let (expected_publisher, expected_role, expected_workload) =
        ("untrusted.com", "none", "unendorsed-development");

    validate_cert_chain(
        &response.certificate_chain,
        &csr_key_pair,
        &ExpectedSan::SpiffeUri(format!(
            "spiffe://{}/operator/prod.google.com/dev/publisher/{}/{}/workload/{}",
            MOCK_TCA_TRUST_DOMAIN, expected_publisher, expected_role, expected_workload
        )),
        ExpectedEku::None,
        &mock_tca_issuer_name(),
    );

    shutdown_notify.notify_waiters();
    server.await.unwrap();
}

#[tokio::test]
async fn test_certify_attestation_before_generate_key() {
    let service = AttestationVerificationService::new(None);

    let sockaddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(sockaddr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify_copy = shutdown_notify.clone();

    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(AttestationVerificationServer::new(service))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                shutdown_notify_copy.notified(),
            )
            .await;
    });

    let mut client =
        AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port)).await.unwrap();

    // Attempt certify_attestation without calling generate_avs_signing_key
    // first.
    static SUBJECT: &str = "example.com";
    let (csr_der, _) = generate_csr(SUBJECT).unwrap();
    let request = CertifyAttestationRequest {
        csr: csr_der,
        evidence: Some(get_evidence()),
        endorsements: Some(Endorsements::default()),
        ..Default::default()
    };

    let result = client.certify_attestation(request).await;
    match result {
        Ok(_) => panic!("Expected error because certificate authority is not initialized"),
        Err(e) => {
            assert_eq!(e.code(), tonic::Code::FailedPrecondition);
            assert!(e.to_string().contains("certificate authority has not been initialized"));
        }
    }

    shutdown_notify.notify_waiters();
    server.await.unwrap();
}

#[tokio::test]
async fn test_certify_attestation_stream_before_generate_key() {
    let service = AttestationVerificationService::new(None);

    let sockaddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(sockaddr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify_copy = shutdown_notify.clone();

    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(AttestationVerificationServer::new(service))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                shutdown_notify_copy.notified(),
            )
            .await;
    });

    let mut client =
        AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port)).await.unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tx.send(CertifyAttestationStreamRequest {
        request: Some(certify_attestation_stream_request::Request::ChallengeRequest(
            ChallengeRequest {},
        )),
    })
    .await
    .unwrap();

    let result =
        client.certify_attestation_stream(tokio_stream::wrappers::ReceiverStream::new(rx)).await;
    match result {
        Ok(_) => panic!("Expected error because certificate authority is not initialized"),
        Err(e) => {
            assert_eq!(e.code(), tonic::Code::FailedPrecondition);
            assert!(e.to_string().contains("certificate authority has not been initialized"));
        }
    }

    shutdown_notify.notify_waiters();
    server.await.unwrap();
}

fn construct_binding_payload(nonce: &[u8], public_key_der: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&(public_key_der.len() as u32).to_be_bytes());
    payload.extend_from_slice(public_key_der);
    payload
}

#[tokio::test]
async fn test_certify_attestation_stream_nonce_mismatch() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        let mut client = AttestationVerificationClient::connect(format!(
            "http://127.0.0.1:{}",
            test_server.port
        ))
        .await
        .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(2);

        // Step 1: Send ChallengeRequest
        tx.send(CertifyAttestationStreamRequest {
            request: Some(certify_attestation_stream_request::Request::ChallengeRequest(
                ChallengeRequest {},
            )),
        })
        .await
        .unwrap();

        let mut response_stream = client
            .certify_attestation_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();

        // Step 2: Receive ChallengeResponse (nonce)
        let response = response_stream.next().await.unwrap().unwrap();
        let _nonce = match response.response {
            Some(certify_attestation_stream_response::Response::ChallengeResponse(r)) => r.nonce,
            _ => panic!("Expected challenge response"),
        };

        // Step 3: Provide a payload with a WRONG nonce.
        let wrong_nonce = vec![1u8; 32];
        let bound_payload = construct_binding_payload(&wrong_nonce, public_key_der);
        let mut evidence = get_evidence();
        evidence.signed_user_data_certificate =
            create_signed_user_data_certificate(&bound_payload, SIGNING_PRIVATE_KEY_HEX);

        // Step 4: Send Finish request
        tx.send(CertifyAttestationStreamRequest {
            request: Some(certify_attestation_stream_request::Request::CertifyRequest(
                CertifyAttestationRequest {
                    csr: csr_der,
                    evidence: Some(evidence),
                    endorsements: Some(endorsements),
                    operator_info: Some(test_dev_operator_info()),
                    selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
                },
            )),
        })
        .await
        .unwrap();

        // Step 5: Receive Final Response
        let response = response_stream.next().await;
        match response {
            Some(Ok(msg)) => match msg.response {
                Some(certify_attestation_stream_response::Response::CertifyResponse(_)) => {
                    panic!("Should have failed due to nonce mismatch")
                }
                _ => panic!("Expected final response or error"),
            },
            Some(Err(e)) => assert!(
                e.to_string().contains("nonce mismatch"),
                "Expected nonce mismatch error, got: {}",
                e
            ),
            None => panic!("Expected final response or error"),
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_certify_attestation_stream_success() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        let mut client = AttestationVerificationClient::connect(format!(
            "http://127.0.0.1:{}",
            test_server.port
        ))
        .await
        .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(2);

        // Step 1: Send ChallengeRequest
        tx.send(CertifyAttestationStreamRequest {
            request: Some(certify_attestation_stream_request::Request::ChallengeRequest(
                ChallengeRequest {},
            )),
        })
        .await
        .unwrap();

        let mut response_stream = client
            .certify_attestation_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();

        // Step 2: Receive ChallengeResponse (nonce)
        let response = response_stream.next().await.unwrap().unwrap();
        let nonce = match response.response {
            Some(certify_attestation_stream_response::Response::ChallengeResponse(r)) => r.nonce,
            _ => panic!("Expected challenge response"),
        };

        // Step 3: Bind nonce and public key
        let bound_payload = construct_binding_payload(&nonce, public_key_der);
        let mut evidence = get_evidence();
        evidence.signed_user_data_certificate =
            create_signed_user_data_certificate(&bound_payload, SIGNING_PRIVATE_KEY_HEX);

        // Step 4: Send Finish request
        tx.send(CertifyAttestationStreamRequest {
            request: Some(certify_attestation_stream_request::Request::CertifyRequest(
                CertifyAttestationRequest {
                    csr: csr_der,
                    evidence: Some(evidence),
                    endorsements: Some(endorsements),
                    operator_info: Some(test_dev_operator_info()),
                    selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
                },
            )),
        })
        .await
        .unwrap();

        // Step 5: Receive Final Response
        let response = response_stream.next().await.unwrap().unwrap();
        let result = match response.response {
            Some(certify_attestation_stream_response::Response::CertifyResponse(r)) => r,
            _ => panic!("Expected final response"),
        };

        let (expected_chain_len, expected_trust_domain) = match mode {
            ServerMode::SelfSigning => (2, "prod.google.com.avs.pcit.goog"),
            ServerMode::TcaMock => (3, MOCK_TCA_TRUST_DOMAIN),
        };
        assert_eq!(
            result.certificate_chain.len(),
            expected_chain_len,
            "Expected {} certificates in chain for {:?} mode",
            expected_chain_len,
            mode
        );
        let (expected_publisher, expected_role, expected_workload) =
            ("untrusted.com", "none", "unendorsed-development");

        let expected_issuer = match mode {
            ServerMode::SelfSigning => self_signing_issuer_name(),
            ServerMode::TcaMock => mock_tca_issuer_name(),
        };
        validate_cert_chain(
            &result.certificate_chain,
            &csr_key_pair,
            &ExpectedSan::SpiffeUri(format!(
                "spiffe://{}/operator/prod.google.com/dev/publisher/{}/{}/workload/{}",
                expected_trust_domain, expected_publisher, expected_role, expected_workload
            )),
            ExpectedEku::None,
            &expected_issuer,
        );

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_development_policy_disabled_fails() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server(mode.clone()).await.unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        let mut evidence = get_evidence();
        evidence.signed_user_data_certificate =
            create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

        for policy_hint in [
            PolicyHint::DevelopmentCbCertificate,
            PolicyHint::DevelopmentMtlsCbCertificate,
            PolicyHint::DevelopmentTlsCbCertificate,
        ] {
            let mut evidence = get_evidence();
            evidence.signed_user_data_certificate =
                create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

            let request = CertifyAttestationRequest {
                csr: csr_der.clone(),
                evidence: Some(evidence),
                endorsements: Some(endorsements.clone()),
                operator_info: Some(test_operator_info()),
                selector: hint_selector(policy_hint),
            };

            let result = call_certify_attestation(test_server.port, request).await;
            assert!(result.is_err());
            let err_msg = format!("{:?}", result.err().unwrap());
            assert!(
                err_msg.contains("policy not supported"),
                "Expected error 'policy not supported', got: {}",
                err_msg
            );
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_development_policy_enabled_succeeds() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        for (policy_hint, expected_eku, is_tls) in [
            (PolicyHint::DevelopmentCbCertificate, ExpectedEku::None, false),
            (PolicyHint::DevelopmentMtlsCbCertificate, ExpectedEku::ServerAndClientAuth, false),
            (PolicyHint::DevelopmentTlsCbCertificate, ExpectedEku::ServerAuth, true),
        ] {
            let mut evidence = get_evidence();
            evidence.signed_user_data_certificate =
                create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

            let request = CertifyAttestationRequest {
                csr: csr_der.clone(),
                evidence: Some(evidence),
                endorsements: Some(endorsements.clone()),
                operator_info: Some(test_dev_operator_info()),
                selector: hint_selector(policy_hint),
            };

            let response = call_certify_attestation(test_server.port, request).await;

            let response = response.unwrap();
            let (expected_chain_len, expected_trust_domain) = match mode {
                ServerMode::SelfSigning => (2, "prod.google.com.avs.pcit.goog"),
                ServerMode::TcaMock => (3, MOCK_TCA_TRUST_DOMAIN),
            };
            assert_eq!(
                response.certificate_chain.len(),
                expected_chain_len,
                "Expected {} certificates in chain for {:?} mode",
                expected_chain_len,
                mode
            );
            let (expected_publisher, expected_role, expected_workload) =
                ("untrusted.com", "none", "unendorsed-development");

            let expected_san = if is_tls {
                ExpectedSan::DnsName(format!("dev.prod.google.com.{}", expected_trust_domain))
            } else {
                ExpectedSan::SpiffeUri(format!(
                    "spiffe://{}/operator/prod.google.com/dev/publisher/{}/{}/workload/{}",
                    expected_trust_domain, expected_publisher, expected_role, expected_workload
                ))
            };

            let expected_issuer = match mode {
                ServerMode::SelfSigning => self_signing_issuer_name(),
                ServerMode::TcaMock => mock_tca_issuer_name(),
            };
            validate_cert_chain(
                &response.certificate_chain,
                &csr_key_pair,
                &expected_san,
                expected_eku,
                &expected_issuer,
            );
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_invalid_or_missing_operator_info_unary() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        let mut evidence = get_evidence();
        evidence.signed_user_data_certificate =
            create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

        let mut client = AttestationVerificationClient::connect(format!(
            "http://127.0.0.1:{}",
            test_server.port
        ))
        .await
        .unwrap();

        let invalid_cases = [
            // 1. Missing operator_info
            None,
            // 2. Empty domain
            Some(("", "valid-role")),
            // 3. Empty role
            Some(("google.com", "")),
            // 4. Multi-segment / invalid role
            Some(("google.com", "role/admin")),
        ];

        for op_info in invalid_cases {
            let request = CertifyAttestationRequest {
                csr: csr_der.clone(),
                evidence: Some(evidence.clone()),
                endorsements: Some(endorsements.clone()),
                operator_info: op_info.map(|(d, r)| OperatorInfo {
                    operator_domain: d.to_string(),
                    operator_role: r.to_string(),
                }),
                selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
            };
            let status = client.certify_attestation(request).await.unwrap_err();
            assert_eq!(status.code(), tonic::Code::InvalidArgument);
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_invalid_or_missing_operator_info_stream() {
    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .await
        .unwrap();

        let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
        let empty_variant: Variant = Variant::default();
        let endorsements = Endorsements {
            platform: Some(platform_endorsement.into()),
            initial: Some(empty_variant),
            ..Default::default()
        };

        static SUBJECT: &str = "example.com";
        let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
        let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
        let public_key_der = public_key_pem.contents();

        let test_stream_case = |op_info: Option<OperatorInfo>| {
            let endorsements = endorsements.clone();
            let csr_der = csr_der.clone();
            let port = test_server.port;
            async move {
                let mut client =
                    AttestationVerificationClient::connect(format!("http://127.0.0.1:{}", port))
                        .await
                        .unwrap();

                let (tx, rx) = tokio::sync::mpsc::channel(2);

                // Send ChallengeRequest
                tx.send(CertifyAttestationStreamRequest {
                    request: Some(certify_attestation_stream_request::Request::ChallengeRequest(
                        ChallengeRequest {},
                    )),
                })
                .await
                .unwrap();

                let mut response_stream = client
                    .certify_attestation_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
                    .await
                    .unwrap()
                    .into_inner();

                // Receive ChallengeResponse
                let response = response_stream.next().await.unwrap().unwrap();
                let nonce = match response.response {
                    Some(certify_attestation_stream_response::Response::ChallengeResponse(r)) => {
                        r.nonce
                    }
                    _ => panic!("Expected challenge response"),
                };

                let bound_payload = construct_binding_payload(&nonce, public_key_der);
                let mut evidence = get_evidence();
                evidence.signed_user_data_certificate =
                    create_signed_user_data_certificate(&bound_payload, SIGNING_PRIVATE_KEY_HEX);

                // Send CertifyRequest
                tx.send(CertifyAttestationStreamRequest {
                    request: Some(certify_attestation_stream_request::Request::CertifyRequest(
                        CertifyAttestationRequest {
                            csr: csr_der,
                            evidence: Some(evidence),
                            endorsements: Some(endorsements),
                            operator_info: op_info,
                            selector: hint_selector(PolicyHint::DevelopmentCbCertificate),
                        },
                    )),
                })
                .await
                .unwrap();

                let response = response_stream.next().await;
                match response {
                    Some(Err(status)) => {
                        assert_eq!(status.code(), tonic::Code::InvalidArgument);
                    }
                    other => {
                        panic!("Expected Err(tonic::Status) with InvalidArgument, got {:?}", other)
                    }
                }
            }
        };

        let invalid_cases = [
            // 1. Missing operator_info
            None,
            // 2. Empty domain
            Some(("", "valid-role")),
            // 3. Empty role
            Some(("google.com", "")),
            // 4. Multi-segment / invalid role
            Some(("google.com", "role/admin")),
        ];

        for op_info in invalid_cases {
            test_stream_case(op_info.map(|(d, r)| OperatorInfo {
                operator_domain: d.to_string(),
                operator_role: r.to_string(),
            }))
            .await;
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_disallowed_operator_info_returns_error() {
    let test_server = create_test_server(ServerMode::SelfSigning).await.unwrap();

    let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
    let empty_variant: Variant = Variant::default();
    let endorsements = Endorsements {
        platform: Some(platform_endorsement.into()),
        initial: Some(empty_variant),
        ..Default::default()
    };

    static SUBJECT: &str = "example.com";
    let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    let mut evidence = get_evidence();
    evidence.signed_user_data_certificate =
        create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

    let test_cases =
        [("unauthorized-domain", "pa-frontend"), ("prod.google.com", "unauthorized-role")];

    for (domain, role) in test_cases {
        let request = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(evidence.clone()),
            endorsements: Some(endorsements.clone()),
            operator_info: Some(OperatorInfo {
                operator_domain: domain.to_string(),
                operator_role: role.to_string(),
            }),
            selector: hint_selector(PolicyHint::EzEnforcerCbCertificate),
        };

        let response = call_certify_attestation(test_server.port, request).await;
        assert!(response.is_err());
    }

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

#[tokio::test]
async fn test_certify_attestation_policy_name_without_certificate_profile() {
    let test_server = create_test_server(ServerMode::SelfSigning).await.unwrap();

    let request = CertifyAttestationRequest {
        csr: vec![],
        evidence: Some(get_evidence()),
        endorsements: Some(Endorsements::default()),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("development", CertificateProfile::Unspecified),
    };

    match call_certify_attestation(test_server.port, request).await {
        Ok(_) => panic!("certify_attestation() should fail."),
        Err(e) => assert!(e
            .to_string()
            .contains("`certificate_profile` is required when `policy_name` is specified")),
    }

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

#[tokio::test]
async fn test_certify_attestation_empty_policy_name() {
    let test_server = create_test_server(ServerMode::SelfSigning).await.unwrap();

    let request = CertifyAttestationRequest {
        csr: vec![],
        evidence: Some(get_evidence()),
        endorsements: Some(Endorsements::default()),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("", CertificateProfile::Unrestricted),
    };

    match call_certify_attestation(test_server.port, request).await {
        Ok(_) => panic!("certify_attestation() should fail."),
        Err(e) => assert!(e.to_string().contains("`policy_name` must not be empty")),
    }

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

#[tokio::test]
async fn test_certify_attestation_no_selector() {
    let test_server = create_test_server(ServerMode::SelfSigning).await.unwrap();

    let request = CertifyAttestationRequest {
        csr: vec![],
        evidence: Some(get_evidence()),
        endorsements: Some(Endorsements::default()),
        operator_info: Some(test_dev_operator_info()),
        selector: None,
    };

    match call_certify_attestation(test_server.port, request).await {
        Ok(_) => panic!("certify_attestation() should fail."),
        Err(e) => assert!(e.to_string().contains("a policy selector is required")),
    }

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

#[tokio::test]
async fn test_valid_certify_attestation_with_shadow_enabled() {
    let shadow_context = avs_server_lib::layer2_shadow::Layer2ShadowContext::new(
        avs_server_lib::layer2_shadow::ShadowSettings { enabled: true },
        None,
    );
    let test_server = create_test_server_with_options(
        ServerMode::SelfSigning,
        policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
        shadow_context,
    )
    .await
    .unwrap();

    let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
    let empty_variant: Variant = Variant::default();
    let endorsements = Endorsements {
        platform: Some(platform_endorsement.into()),
        initial: Some(empty_variant),
        ..Default::default()
    };

    static SUBJECT: &str = "example.com";
    let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    let mut evidence = get_evidence();
    evidence.signed_user_data_certificate =
        create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

    let request = CertifyAttestationRequest {
        csr: csr_der,
        evidence: Some(evidence),
        endorsements: Some(endorsements),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("development", CertificateProfile::Unrestricted),
    };

    let response = call_certify_attestation(test_server.port, request).await.unwrap();
    assert_eq!(response.certificate_chain.len(), 2);

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

fn authorized_operator_info(policy_name: &str) -> OperatorInfo {
    let rule = policies::get_policy(policy_name)
        .unwrap()
        .operator_policy
        .unwrap()
        .rules
        .into_iter()
        .next()
        .unwrap();
    OperatorInfo { operator_domain: rule.domain, operator_role: rule.role }
}

fn assert_failed_precondition_status(status: &tonic::Status, expected_substr: &str, context: &str) {
    assert_eq!(
        status.code(),
        tonic::Code::FailedPrecondition,
        "unexpected status ({context}): {status:?}"
    );
    assert!(
        status.message().contains(expected_substr),
        "expected {:?} in status message ({context}): {:?}",
        expected_substr,
        status.message()
    );
}

#[tokio::test]
async fn test_intel_tdx_disabled_by_default_rejects_unary_and_stream() {
    let test_server = create_test_server_with_config(
        ServerMode::SelfSigning,
        policies::PoliciesConfig { include_development_policy: true, ..Default::default() },
    )
    .await
    .unwrap();

    let (csr_der, csr_key_pair) = generate_csr("example.com").unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    let tdx_evidence = Evidence {
        root_layer: Some(RootLayerEvidence {
            platform: TeePlatform::IntelTdx.into(),
            ..Default::default()
        }),
        ..Default::default()
    };

    // Unary and streaming RPCs reject Intel TDX under both TDX-enabled
    // policies and policies without TDX reference values before inspecting
    // policy fields.
    for (policy_name, operator_info) in
        [("development", test_dev_operator_info()), ("prober", authorized_operator_info("prober"))]
    {
        let req = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(tdx_evidence.clone()),
            endorsements: Some(Endorsements::default()),
            operator_info: Some(operator_info),
            selector: params_selector(policy_name, CertificateProfile::Unrestricted),
        };
        assert_unary_and_stream_failed_precondition(
            test_server.port,
            req,
            "Intel TDX CBT attestation verification is disabled",
            &format!("policy {policy_name}"),
        )
        .await;
    }

    // AMD SEV-SNP verification still succeeds when CBT Intel TDX is disabled.
    let platform_endorsement = AmdSevSnpEndorsement { tee_certificate: get_milan_vcek() };
    let endorsements = Endorsements {
        platform: Some(platform_endorsement.into()),
        initial: Some(Variant::default()),
        ..Default::default()
    };
    let mut amd_evidence = get_evidence();
    amd_evidence.signed_user_data_certificate =
        create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);
    let amd_req = CertifyAttestationRequest {
        csr: csr_der,
        evidence: Some(amd_evidence),
        endorsements: Some(endorsements),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("development", CertificateProfile::Unrestricted),
    };
    let response = call_certify_attestation(test_server.port, amd_req).await.unwrap();
    assert_eq!(response.certificate_chain.len(), 2);

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

async fn assert_unary_and_stream_failed_precondition(
    port: u16,
    req: CertifyAttestationRequest,
    expected_substr: &str,
    context: &str,
) {
    let Err(err) = call_certify_attestation(port, req.clone()).await else {
        panic!("expected unary RPC to fail ({context})");
    };
    let status = err
        .downcast_ref::<tonic::Status>()
        .unwrap_or_else(|| panic!("expected tonic::Status error ({context}): {err:?}"));
    assert_failed_precondition_status(status, expected_substr, &format!("{context}, unary"));

    let Err(stream_status) = call_certify_attestation_stream(port, req).await else {
        panic!("expected stream RPC to fail ({context})");
    };
    assert_failed_precondition_status(
        &stream_status,
        expected_substr,
        &format!("{context}, stream"),
    );
}

#[tokio::test]
async fn test_intel_tdx_enabled_passes_feature_gate_unary_and_stream() {
    let test_server = create_test_server_with_config(
        ServerMode::SelfSigning,
        policies::PoliciesConfig {
            include_development_policy: true,
            enable_cbt_intel_tdx: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let (csr_der, _) = generate_csr("example.com").unwrap();
    let tdx_evidence = Evidence {
        root_layer: Some(RootLayerEvidence {
            platform: TeePlatform::IntelTdx.into(),
            ..Default::default()
        }),
        ..Default::default()
    };

    let req = CertifyAttestationRequest {
        csr: csr_der,
        evidence: Some(tdx_evidence),
        endorsements: Some(Endorsements {
            platform: Some(Variant::default()),
            initial: Some(Variant::default()),
            ..Default::default()
        }),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("development", CertificateProfile::Unrestricted),
    };

    let err = call_certify_attestation(test_server.port, req.clone()).await.unwrap_err();
    let status = err.downcast_ref::<tonic::Status>().expect("expected tonic::Status error");
    assert_eq!(status.code(), tonic::Code::FailedPrecondition, "unexpected status: {status:?}");
    assert!(!status.message().contains("Intel TDX CBT attestation verification is disabled"));
    assert!(
        status.message().contains("empty root ECA public key"),
        "unexpected unary error message: {}",
        status.message()
    );

    let stream_status = call_certify_attestation_stream(test_server.port, req)
        .await
        .expect_err("expected stream RPC to reach downstream verifier");
    assert_eq!(
        stream_status.code(),
        tonic::Code::FailedPrecondition,
        "unexpected stream status: {stream_status:?}"
    );
    assert!(!stream_status
        .message()
        .contains("Intel TDX CBT attestation verification is disabled"));
    assert!(
        stream_status.message().contains("empty root ECA public key"),
        "unexpected stream error message: {}",
        stream_status.message()
    );

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

#[tokio::test]
async fn test_certify_attestation_cbt_intel_tdx_routing_and_failures() {
    let test_server = create_test_server_with_config(
        ServerMode::SelfSigning,
        policies::PoliciesConfig {
            include_development_policy: true,
            enable_cbt_intel_tdx: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let (csr_der, csr_key_pair) = generate_csr("example.com").unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    let mut mismatched_evidence = get_evidence();
    mismatched_evidence.signed_user_data_certificate =
        create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);
    mismatched_evidence.root_layer.as_mut().unwrap().platform = TeePlatform::IntelTdx.into();

    let tdx_oc_data = test_util::AttestationData::load_tdx_oc();
    let tdx_oc_quote =
        tdx_oc_data.evidence.root_layer.as_ref().unwrap().remote_attestation_report.clone();

    // TDX CBT verification tolerates both omitted and populated platform
    // endorsements across unary and streaming RPCs.
    for platform in [None, Some(Variant::default())] {
        let endorsements = Endorsements {
            platform: platform.clone(),
            initial: Some(Variant::default()),
            ..Default::default()
        };

        // Empty root ECA public key on TDX routes into the CBT TDX verifier.
        let request_empty_eca = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(Evidence {
                root_layer: Some(RootLayerEvidence {
                    platform: TeePlatform::IntelTdx.into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            endorsements: Some(endorsements.clone()),
            operator_info: Some(test_dev_operator_info()),
            selector: params_selector("development", CertificateProfile::Unrestricted),
        };
        assert_unary_and_stream_failed_precondition(
            test_server.port,
            request_empty_eca,
            "empty root ECA public key",
            &format!("empty root ECA key, platform={platform:?}"),
        )
        .await;

        // Non-empty root ECA key with malformed TDX quote fails quote checks.
        let request_bad_quote = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(Evidence {
                root_layer: Some(RootLayerEvidence {
                    platform: TeePlatform::IntelTdx.into(),
                    eca_public_key: vec![0x01; 32],
                    remote_attestation_report: vec![0x02; 16],
                }),
                ..Default::default()
            }),
            endorsements: Some(endorsements.clone()),
            operator_info: Some(test_dev_operator_info()),
            selector: params_selector("development", CertificateProfile::Unrestricted),
        };
        assert_unary_and_stream_failed_precondition(
            test_server.port,
            request_bad_quote,
            "verifying TDX quote validity",
            &format!("malformed TDX quote, platform={platform:?}"),
        )
        .await;

        // Cross-platform mismatch: AMD SEV-SNP evidence tagged as Intel TDX
        // fails inside TDX quote verification.
        let request_cross_platform = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(mismatched_evidence.clone()),
            endorsements: Some(endorsements.clone()),
            operator_info: Some(test_dev_operator_info()),
            selector: params_selector("development", CertificateProfile::Unrestricted),
        };
        assert_unary_and_stream_failed_precondition(
            test_server.port,
            request_cross_platform,
            "verifying TDX quote validity",
            &format!("cross-platform report, platform={platform:?}"),
        )
        .await;

        // Real TDX quote from Oak testdata passes PCK chain and quote checks
        // under CBT development policy before reaching root ECA key binding.
        let request_real_quote = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(Evidence {
                root_layer: Some(RootLayerEvidence {
                    platform: TeePlatform::IntelTdx.into(),
                    eca_public_key: vec![0x01; 32],
                    remote_attestation_report: tdx_oc_quote.clone(),
                }),
                ..Default::default()
            }),
            endorsements: Some(endorsements),
            operator_info: Some(test_dev_operator_info()),
            selector: params_selector("development", CertificateProfile::Unrestricted),
        };
        assert_unary_and_stream_failed_precondition(
            test_server.port,
            request_real_quote,
            "the root ECA public key is not bound to the Intel TDX attestation quote",
            &format!("real TDX quote, platform={platform:?}"),
        )
        .await;
    }

    // Real Oak Containers TDX evidence passes inner quote and event log
    // verification via create_verifier before checking user data binding,
    // regardless of enable_cbt_intel_tdx.
    for enable_cbt_intel_tdx in [false, true] {
        let oc_verifier = avs_server_lib::csr::create_verifier(
            &tdx_oc_data.reference_values,
            Some(TeePlatform::IntelTdx),
            avs_server_lib::csr::Layer2Options {
                shadow_layer2: None,
                enforce_strict_layer2: false,
                policy_name: "tdx_oc_test",
                operator_role: "test_role",
                shadow_context: avs_server_lib::layer2_shadow::Layer2ShadowContext::default(),
            },
            enable_cbt_intel_tdx,
        )
        .expect("Oak Containers TDX verifier construction should succeed");
        let oc_err = oc_verifier
            .verify(&tdx_oc_data.evidence, &tdx_oc_data.endorsements)
            .expect_err("Oak Containers fixture omits signed_user_data_certificate");
        assert!(
            oc_err
                .to_string()
                .contains("missing signed_user_data_certificate in Oak Containers evidence"),
            "unexpected Oak Containers TDX verification error \
             (enable_cbt_intel_tdx={enable_cbt_intel_tdx}): {oc_err}"
        );
    }

    let default_endorsements =
        Endorsements { initial: Some(Variant::default()), ..Default::default() };

    // Omitted root layer fails closed for CBT policies.
    let request_missing_root = CertifyAttestationRequest {
        csr: csr_der.clone(),
        evidence: Some(Evidence { root_layer: None, ..Default::default() }),
        endorsements: Some(default_endorsements.clone()),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("development", CertificateProfile::Unrestricted),
    };
    assert_unary_and_stream_failed_precondition(
        test_server.port,
        request_missing_root,
        "missing TEE platform for CBT",
        "missing root_layer",
    )
    .await;

    // Unsupported TEE platforms (including unknown raw enum values) fail
    // closed for CBT policies.
    for platform_code in [i32::from(TeePlatform::None), i32::from(TeePlatform::Unspecified), 99] {
        let request = CertifyAttestationRequest {
            csr: csr_der.clone(),
            evidence: Some(Evidence {
                root_layer: Some(RootLayerEvidence {
                    platform: platform_code,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            endorsements: Some(default_endorsements.clone()),
            operator_info: Some(test_dev_operator_info()),
            selector: params_selector("development", CertificateProfile::Unrestricted),
        };
        assert_unary_and_stream_failed_precondition(
            test_server.port,
            request,
            "unsupported TEE platform for CBT",
            &format!("unsupported platform={platform_code}"),
        )
        .await;
    }

    // Policy without configured TDX firmware reference values rejects Intel TDX
    // evidence.
    let request_no_tdx_policy = CertifyAttestationRequest {
        csr: csr_der,
        evidence: Some(Evidence {
            root_layer: Some(RootLayerEvidence {
                platform: TeePlatform::IntelTdx.into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        endorsements: Some(default_endorsements),
        operator_info: Some(authorized_operator_info("prober")),
        selector: params_selector("prober", CertificateProfile::Unrestricted),
    };
    assert_unary_and_stream_failed_precondition(
        test_server.port,
        request_no_tdx_policy,
        "intel_tdx reference values missing stage0",
        "prober missing TDX stage0",
    )
    .await;

    test_server.shutdown_notify.notify_waiters();
    test_server.server.await.unwrap();
}

#[allow(deprecated)]
fn assert_dev_cert_response(
    response: &CertifyAttestationResponse,
    mode: &ServerMode,
    csr_key_pair: &rcgen::KeyPair,
    expected_eku: ExpectedEku,
    is_tls: bool,
) {
    let (expected_chain_len, expected_trust_domain) = match mode {
        ServerMode::SelfSigning => (2, "prod.google.com.avs.pcit.goog"),
        ServerMode::TcaMock => (3, MOCK_TCA_TRUST_DOMAIN),
    };
    assert_eq!(
        response.certificate_chain.len(),
        expected_chain_len,
        "Expected {} certificates in chain for {:?} mode",
        expected_chain_len,
        mode
    );
    let expected_san = if is_tls {
        ExpectedSan::DnsName(format!("dev.prod.google.com.{}", expected_trust_domain))
    } else {
        ExpectedSan::SpiffeUri(format!(
            "spiffe://{}/operator/prod.google.com/dev/publisher/untrusted.com/none/workload/unendorsed-development",
            expected_trust_domain
        ))
    };
    let expected_issuer = match mode {
        ServerMode::SelfSigning => self_signing_issuer_name(),
        ServerMode::TcaMock => mock_tca_issuer_name(),
    };
    validate_cert_chain(
        &response.certificate_chain,
        csr_key_pair,
        &expected_san,
        expected_eku,
        &expected_issuer,
    );
}

#[tokio::test]
#[allow(deprecated)]
async fn test_valid_certify_attestation_intel_tdx_cbt() {
    static SUBJECT: &str = "example.com";
    let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    let mut evidence = get_tdx_evidence();
    evidence.signed_user_data_certificate =
        create_signed_user_data_certificate(public_key_der, SIGNING_PRIVATE_KEY_HEX);

    // Gate keeps valid CBT Intel TDX evidence rejected when the flag is off.
    let gated_server = create_test_server_with_config(
        ServerMode::SelfSigning,
        policies::PoliciesConfig {
            include_development_policy: true,
            enable_cbt_intel_tdx: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let gated_request = CertifyAttestationRequest {
        csr: csr_der.clone(),
        evidence: Some(evidence.clone()),
        endorsements: Some(Endorsements {
            platform: Some(Variant::default()),
            initial: Some(Variant::default()),
            ..Default::default()
        }),
        operator_info: Some(test_dev_operator_info()),
        selector: params_selector("development", CertificateProfile::Unrestricted),
    };
    assert_unary_and_stream_failed_precondition(
        gated_server.port,
        gated_request,
        "Intel TDX CBT attestation verification is disabled",
        "valid TDX evidence with flag disabled",
    )
    .await;
    gated_server.shutdown_notify.notify_waiters();
    gated_server.server.await.unwrap();

    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig {
                include_development_policy: true,
                enable_cbt_intel_tdx: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        for platform in [None, Some(Variant::default())] {
            let endorsements = Endorsements {
                platform: platform.clone(),
                initial: Some(Variant::default()),
                ..Default::default()
            };
            for (policy_name, profile, policy_hint, expected_eku, is_tls) in [
                (
                    "development",
                    CertificateProfile::Unrestricted,
                    PolicyHint::DevelopmentCbCertificate,
                    ExpectedEku::None,
                    false,
                ),
                (
                    "development",
                    CertificateProfile::Mtls,
                    PolicyHint::DevelopmentMtlsCbCertificate,
                    ExpectedEku::ServerAndClientAuth,
                    false,
                ),
                (
                    "development",
                    CertificateProfile::Tls,
                    PolicyHint::DevelopmentTlsCbCertificate,
                    ExpectedEku::ServerAuth,
                    true,
                ),
            ] {
                for selector in [params_selector(policy_name, profile), hint_selector(policy_hint)]
                {
                    let request = CertifyAttestationRequest {
                        csr: csr_der.clone(),
                        evidence: Some(evidence.clone()),
                        endorsements: Some(endorsements.clone()),
                        operator_info: Some(test_dev_operator_info()),
                        selector,
                    };
                    let response =
                        call_certify_attestation(test_server.port, request).await.unwrap();
                    assert_dev_cert_response(&response, &mode, &csr_key_pair, expected_eku, is_tls);
                }
            }
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}

#[tokio::test]
async fn test_certify_attestation_stream_intel_tdx_cbt_success() {
    static SUBJECT: &str = "example.com";
    let (csr_der, csr_key_pair) = generate_csr(SUBJECT).unwrap();
    let public_key_pem = pem::parse(csr_key_pair.public_key_pem()).unwrap();
    let public_key_der = public_key_pem.contents();

    for mode in [ServerMode::SelfSigning, ServerMode::TcaMock] {
        let test_server = create_test_server_with_config(
            mode.clone(),
            policies::PoliciesConfig {
                include_development_policy: true,
                enable_cbt_intel_tdx: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        for platform in [None, Some(Variant::default())] {
            let endorsements = Endorsements {
                platform: platform.clone(),
                initial: Some(Variant::default()),
                ..Default::default()
            };

            let mut client = AttestationVerificationClient::connect(format!(
                "http://127.0.0.1:{}",
                test_server.port
            ))
            .await
            .unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel(2);
            tx.send(CertifyAttestationStreamRequest {
                request: Some(certify_attestation_stream_request::Request::ChallengeRequest(
                    ChallengeRequest {},
                )),
            })
            .await
            .unwrap();
            let mut response_stream = client
                .certify_attestation_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            let nonce = match response_stream.next().await.unwrap().unwrap().response {
                Some(certify_attestation_stream_response::Response::ChallengeResponse(r)) => {
                    r.nonce
                }
                other => panic!("Expected challenge response, got {other:?}"),
            };

            let bound_payload = construct_binding_payload(&nonce, public_key_der);
            let mut evidence = get_tdx_evidence();
            evidence.signed_user_data_certificate =
                create_signed_user_data_certificate(&bound_payload, SIGNING_PRIVATE_KEY_HEX);

            tx.send(CertifyAttestationStreamRequest {
                request: Some(certify_attestation_stream_request::Request::CertifyRequest(
                    CertifyAttestationRequest {
                        csr: csr_der.clone(),
                        evidence: Some(evidence),
                        endorsements: Some(endorsements),
                        operator_info: Some(test_dev_operator_info()),
                        selector: params_selector("development", CertificateProfile::Unrestricted),
                    },
                )),
            })
            .await
            .unwrap();

            let result = match response_stream.next().await.unwrap().unwrap().response {
                Some(certify_attestation_stream_response::Response::CertifyResponse(r)) => r,
                other => panic!("Expected certify response, got {other:?}"),
            };
            assert_dev_cert_response(&result, &mode, &csr_key_pair, ExpectedEku::None, false);
        }

        test_server.shutdown_notify.notify_waiters();
        test_server.server.await.unwrap();
    }
}
