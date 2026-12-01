//
// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

use std::{sync::Arc, time::Duration};

use crate::{
    ca::{KeyPair, NOT_BEFORE_DELAY_SEC},
    layer2_policy::AvsLayer2Policy,
    layer2_shadow::Layer2ShadowContext,
    operator_info::OperatorInfo,
};
use anyhow::Context;
use avs_proto_rust::avs::CertificateProfile;
use oak_attestation_verification::{
    create_amd_verifier, create_insecure_verifier, create_intel_tdx_verifier, extract_evidence,
    results::{get_user_data_payload, get_validity, unique_signing_public_key},
    verifier::verify_user_data_certificate,
    AmdSevSnpPolicy, AmdSevSnpTransparentDiceAttestationVerifier, FirmwarePolicy, IntelTdxPolicy,
    IntelTdxTransparentDiceAttestationVerifier, TdxRootTransparentPolicy, TransparentLayer1Policy,
    TransparentStage0Policy,
};
use oak_attestation_verification_types::{policy::EventPolicy, verifier::AttestationVerifier};
use oak_proto_rust::oak::attestation::v1::{
    attestation_results::Status, AttestationResults, CbLayer1TransparentReferenceValues,
    CbLayer2TransparentReferenceValues, CbTransparentReferenceValues, Endorsements, Evidence,
    KernelLayerReferenceValues, ReferenceValues, TLogVerificationResults, TeePlatform,
};
use oak_time_std::clock::SystemTimeClock;
use p256::ecdsa::VerifyingKey;

// Three months (90 days) fallback validity.
const FALLBACK_VALIDITY: Duration = Duration::from_secs(90 * 24 * 60 * 60);
const CBT_INTEL_TDX_DISABLED_ERR: &str = "Intel TDX CBT attestation verification is disabled";

/// Identity fields derived from attestation verification, used to construct
/// the role. The role may be a SPIFFE ID or a DNS name. The role should always
/// be placed in the provisioned certificate's SAN extension.
pub(crate) struct ProvisionedIdentity {
    pub(crate) public_key: KeyPair,
    pub(crate) certificate_profile: CertificateProfile,
    pub(crate) operator_domain: String,
    pub(crate) operator_role: String,
    pub(crate) publisher_domain: String,
    pub(crate) publisher_role: String,
    pub(crate) workload_name: String,
    pub(crate) not_before_sec: i64,
    pub(crate) not_after_sec: i64,
}

/// Options for configuring Layer-2 verification policy and shadow evaluation.
#[derive(Clone)]
pub struct Layer2Options<'a> {
    pub shadow_layer2: Option<&'a CbLayer2TransparentReferenceValues>,
    pub enforce_strict_layer2: bool,
    pub policy_name: &'a str,
    pub operator_role: &'a str,
    pub shadow_context: Layer2ShadowContext,
}

#[cfg(test)]
impl<'a> Layer2Options<'a> {
    fn test_default() -> Self {
        Self {
            shadow_layer2: None,
            enforce_strict_layer2: false,
            policy_name: "test_policy",
            operator_role: "test_role",
            shadow_context: Layer2ShadowContext::default(),
        }
    }
}

enum SupportedCbtPlatform {
    AmdSevSnp,
    IntelTdx,
}

enum CbtRootPolicy<'a> {
    AmdSevSnp(AmdSevSnpPolicy, &'a oak_proto_rust::oak::attestation::v1::BinaryReferenceValue),
    IntelTdx(IntelTdxPolicy, &'a oak_proto_rust::oak::attestation::v1::BinaryReferenceValue),
}

/// Extracts kernel, Layer-1, and Layer-2 reference values from a CBT policy.
fn extract_cbt_layers(
    cbt_ref_values: &CbTransparentReferenceValues,
) -> anyhow::Result<(
    &KernelLayerReferenceValues,
    &CbLayer1TransparentReferenceValues,
    &CbLayer2TransparentReferenceValues,
)> {
    let kernel_layer_rvs = cbt_ref_values
        .kernel_layer
        .as_ref()
        .context("cbt reference values missing kernel_layer")?;
    let layer1_rvs =
        cbt_ref_values.layer1.as_ref().context("cbt reference values missing layer1")?;
    let layer2_reference_values =
        cbt_ref_values.layer2.as_ref().context("cbt reference values missing layer2")?;
    Ok((kernel_layer_rvs, layer1_rvs, layer2_reference_values))
}

/// Builds ordered transparent event policies covering stage zero through
/// Layer 2.
fn create_transparent_event_policies(
    layer0_policy: Box<dyn EventPolicy>,
    layer1_rvs: &CbLayer1TransparentReferenceValues,
    layer2_reference_values: &CbLayer2TransparentReferenceValues,
    layer2_options: Layer2Options<'_>,
) -> Vec<Box<dyn EventPolicy>> {
    let layer1_policy = TransparentLayer1Policy::new(layer1_rvs);
    let layer2_policy = AvsLayer2Policy::new(
        layer2_reference_values,
        layer2_options.shadow_layer2,
        layer2_options.enforce_strict_layer2,
        layer2_options.policy_name.to_string(),
        layer2_options.operator_role.to_string(),
        layer2_options.shadow_context,
    );

    // Event policies align positionally with transparent event log entries.
    vec![layer0_policy, Box::new(layer1_policy), Box::new(layer2_policy)]
}

/// Constructs a transparent DICE verifier for the requested CBT TEE platform.
fn create_cbt_verifier(
    cbt_ref_values: &CbTransparentReferenceValues,
    platform: TeePlatform,
    layer2_options: Layer2Options<'_>,
) -> anyhow::Result<Box<dyn AttestationVerifier>> {
    let supported_platform = match platform {
        TeePlatform::AmdSevSnp => SupportedCbtPlatform::AmdSevSnp,
        TeePlatform::IntelTdx => SupportedCbtPlatform::IntelTdx,
        other => anyhow::bail!("unsupported TEE platform for CBT: {:?}", other),
    };

    let root_layer_rvs =
        cbt_ref_values.root_layer.as_ref().context("cbt reference values missing root_layer")?;
    let root_policy = match supported_platform {
        SupportedCbtPlatform::AmdSevSnp => {
            let amd_sev_rvs = root_layer_rvs
                .amd_sev
                .as_ref()
                .context("root_layer reference values missing amd_sev")?;
            let firmware_rvs =
                amd_sev_rvs.stage0.as_ref().context("amd_sev reference values missing stage0")?;
            CbtRootPolicy::AmdSevSnp(AmdSevSnpPolicy::new(amd_sev_rvs), firmware_rvs)
        }
        SupportedCbtPlatform::IntelTdx => {
            let intel_tdx_rvs = root_layer_rvs
                .intel_tdx
                .as_ref()
                .context("root_layer reference values missing intel_tdx")?;
            let firmware_rvs = intel_tdx_rvs
                .stage0
                .as_ref()
                .filter(|s| s.r#type.is_some())
                .context("intel_tdx reference values missing stage0")?;
            anyhow::ensure!(
                intel_tdx_rvs.tee_tcb_svn.as_ref().and_then(|s| s.r#type.as_ref()).is_some(),
                "intel_tdx reference values missing tee_tcb_svn"
            );
            CbtRootPolicy::IntelTdx(IntelTdxPolicy::new(intel_tdx_rvs), firmware_rvs)
        }
    };

    let (kernel_layer_rvs, layer1_rvs, layer2_reference_values) =
        extract_cbt_layers(cbt_ref_values)?;
    let stage0_policy: Box<dyn EventPolicy> = match supported_platform {
        SupportedCbtPlatform::AmdSevSnp => Box::new(TransparentStage0Policy::new(kernel_layer_rvs)),
        SupportedCbtPlatform::IntelTdx => Box::new(TdxRootTransparentPolicy::new(kernel_layer_rvs)),
    };
    let event_policies = create_transparent_event_policies(
        stage0_policy,
        layer1_rvs,
        layer2_reference_values,
        layer2_options,
    );

    match root_policy {
        CbtRootPolicy::AmdSevSnp(platform_policy, firmware_rvs) => {
            Ok(Box::new(AmdSevSnpTransparentDiceAttestationVerifier::new(
                platform_policy,
                Box::new(FirmwarePolicy::new(firmware_rvs)),
                event_policies,
                Arc::new(SystemTimeClock),
            )))
        }
        CbtRootPolicy::IntelTdx(platform_policy, firmware_rvs) => {
            Ok(Box::new(IntelTdxTransparentDiceAttestationVerifier::new(
                platform_policy,
                Box::new(FirmwarePolicy::new(firmware_rvs)),
                event_policies,
                Arc::new(SystemTimeClock),
            )))
        }
    }
}

/// Decorator around an Oak Containers platform `AttestationVerifier` that also
/// verifies `Evidence.signed_user_data_certificate` against the verified
/// container instance signing public key.
struct OakContainersAttestationVerifier {
    inner: Box<dyn AttestationVerifier>,
}

impl OakContainersAttestationVerifier {
    fn new(inner: Box<dyn AttestationVerifier>) -> Self {
        Self { inner }
    }
}

impl AttestationVerifier for OakContainersAttestationVerifier {
    fn verify(
        &self,
        evidence: &Evidence,
        endorsements: &Endorsements,
    ) -> anyhow::Result<AttestationResults> {
        let mut attestation_results = self.inner.verify(evidence, endorsements)?;
        anyhow::ensure!(
            attestation_results.status == i32::from(Status::Success),
            "attestation verification failed with status {:?}: {}",
            attestation_results.status,
            attestation_results.reason
        );
        verify_oak_containers_user_data(evidence, &mut attestation_results)?;
        Ok(attestation_results)
    }
}

/// Constructs the appropriate `AttestationVerifier` for the policy's
/// `ReferenceValues` (`Cbt` or `OakContainers`) and optional TEE platform.
pub fn create_verifier(
    oak_ref_values: &ReferenceValues,
    tee_platform: Option<TeePlatform>,
    layer2_options: Layer2Options<'_>,
    enable_cbt_intel_tdx: bool,
) -> anyhow::Result<Box<dyn AttestationVerifier>> {
    use oak_proto_rust::oak::attestation::v1::reference_values;

    match oak_ref_values.r#type.as_ref() {
        Some(reference_values::Type::Cbt(cbt_ref_values)) => {
            if matches!(tee_platform, Some(TeePlatform::IntelTdx)) {
                anyhow::ensure!(enable_cbt_intel_tdx, CBT_INTEL_TDX_DISABLED_ERR);
            }
            let platform = tee_platform.context("missing TEE platform for CBT")?;
            create_cbt_verifier(cbt_ref_values, platform, layer2_options)
        }
        Some(reference_values::Type::OakContainers(_)) => {
            let platform = tee_platform.context("missing TEE platform for Oak Containers")?;
            let platform_verifier: Box<dyn AttestationVerifier> = match platform {
                TeePlatform::AmdSevSnp => {
                    Box::new(create_amd_verifier(SystemTimeClock, oak_ref_values)?)
                }
                TeePlatform::IntelTdx => {
                    Box::new(create_intel_tdx_verifier(SystemTimeClock, oak_ref_values)?)
                }
                TeePlatform::None => {
                    Box::new(create_insecure_verifier(SystemTimeClock, oak_ref_values)?)
                }
                platform => {
                    anyhow::bail!("unsupported TEE platform for Oak Containers: {:?}", platform);
                }
            };
            Ok(Box::new(OakContainersAttestationVerifier::new(platform_verifier)))
        }
        _ => anyhow::bail!("policy oak_reference_values must be either Cbt or OakContainers"),
    }
}

/// Verifies `Evidence.signed_user_data_certificate` against the verified
/// Oak Containers instance signing public key (`unique_signing_public_key` from
/// `ContainerLayerData` or `extract_evidence` from `application_keys`) and
/// appends the resulting `EventAttestationResults` to `attestation_results`.
fn verify_oak_containers_user_data(
    evidence: &Evidence,
    attestation_results: &mut AttestationResults,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !evidence.signed_user_data_certificate.is_empty(),
        "missing signed_user_data_certificate in Oak Containers evidence"
    );

    // On both AMD SEV-SNP and Intel TDX, `ContainerPolicy::verify` extracts
    // `ContainerLayerData.signing_public_key` into the event attestation
    // results (`unique_signing_public_key`). Fall back to `extract_evidence`
    // (`application_keys.signing_public_key_certificate`, verified by
    // `verify_dice_chain`) for older SEV-SNP evidence where
    // `ContainerLayerData.signing_public_key` was not populated.
    let signing_public_key_bytes = match unique_signing_public_key(attestation_results) {
        Ok(bytes) => bytes.clone(),
        Err(_) => {
            extract_evidence(evidence)
                .context("extracting signing public key from Oak Containers evidence")?
                .signing_public_key
        }
    };

    let signing_verifying_key =
        VerifyingKey::from_sec1_bytes(&signing_public_key_bytes).map_err(|err| {
            anyhow::anyhow!("failed to parse Oak Containers signing public key: {err}")
        })?;

    let user_data_result = verify_user_data_certificate(
        &evidence.signed_user_data_certificate,
        &signing_verifying_key,
    )
    .context("verifying signed user data certificate for Oak Containers")?;
    attestation_results.event_attestation_results.push(user_data_result);

    Ok(())
}

/// Extracts the validity period by intersecting the endorsement validity
/// windows returned across all event attestation results. `not_before` starts
/// at `current_time_sec - NOT_BEFORE_DELAY_SEC` (to mitigate clock drift) and
/// is clamped so it never precedes any endorsement's `not_before`. If no
/// endorsement validity windows are present, `not_after` falls back to
/// `not_before + fallback_duration`.
fn extract_validity_with_fallback(
    attestation_results: &AttestationResults,
    current_time_sec: i64,
    fallback_duration: Duration,
) -> anyhow::Result<(i64, i64)> {
    let mut not_before_sec = current_time_sec - NOT_BEFORE_DELAY_SEC;
    let mut not_after_sec = not_before_sec + (fallback_duration.as_secs() as i64);

    for event_attestation_result in &attestation_results.event_attestation_results {
        if let Some(validity) = get_validity(event_attestation_result) {
            if let Some(nb) = &validity.not_before {
                not_before_sec = std::cmp::max(not_before_sec, nb.seconds);
            }
            if let Some(na) = &validity.not_after {
                not_after_sec = std::cmp::min(not_after_sec, na.seconds);
            }
        }
    }

    anyhow::ensure!(
        not_after_sec > not_before_sec,
        "invalid validity window: not_after ({not_after_sec}) must be greater than not_before ({not_before_sec})"
    );
    anyhow::ensure!(
        not_after_sec > current_time_sec,
        "endorsement validity has expired: not_after ({not_after_sec}) is in the past (now is {current_time_sec})"
    );

    Ok((not_before_sec, not_after_sec))
}

fn collect_tlog_verification_results(
    attestation_results: AttestationResults,
) -> Vec<TLogVerificationResults> {
    attestation_results
        .event_attestation_results
        .into_iter()
        .flat_map(|event_result| event_result.tlog_verifications)
        .collect()
}

/// Validate CSR request using policy-based reference values and return the
/// provisioned identity.
///
/// Looks up the policy by `policy_name`, extracts the reference values from
/// the policy's `oak_reference_values` field, constructs a verifier, and
/// verifies the evidence against those reference values. The returned
/// `ProvisionedIdentity` is populated from the policy's identity fields.
///
/// Also returns the t-log verification results reported by Oak.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_csr_request(
    csr_der: &[u8],
    evidence: &Evidence,
    endorsements: &Endorsements,
    nonce: Option<&[u8]>,
    policy_name: &str,
    certificate_profile: CertificateProfile,
    operator_info: &OperatorInfo,
    policies_config: &policies::PoliciesConfig,
    layer2_shadow_context: &Layer2ShadowContext,
) -> anyhow::Result<(ProvisionedIdentity, Vec<TLogVerificationResults>)> {
    use anyhow::Context;

    let csr_public_key = verify_csr_and_get_public_key(csr_der)?;

    let policy = policies::get_policy_with_config(policy_name, policies_config)
        .context("looking up policy for the given policy_name")?;

    let operator_policy =
        policy.operator_policy.as_ref().context("retrieving operator_policy from policy")?;

    let is_operator_authorized = operator_policy
        .rules
        .iter()
        .any(|rule| rule.domain == operator_info.domain() && rule.role == operator_info.role());

    anyhow::ensure!(
        is_operator_authorized,
        "operator '{}/{}' is not authorized by operator_policy: {:?}",
        operator_info.domain(),
        operator_info.role(),
        operator_policy
    );

    let oak_ref_values =
        policy.oak_reference_values.as_ref().context("policy is missing oak_reference_values")?;
    let tee_platform = evidence.root_layer.as_ref().map(|r| r.platform());
    let shadow_candidate = policy.shadow.as_ref().and_then(|s| s.layer2.as_ref());
    let verifier = create_verifier(
        oak_ref_values,
        tee_platform,
        Layer2Options {
            shadow_layer2: shadow_candidate,
            enforce_strict_layer2: policy.enforce_strict_layer2,
            policy_name,
            operator_role: operator_info.role(),
            shadow_context: layer2_shadow_context.clone(),
        },
        policies_config.enable_cbt_intel_tdx,
    )?;
    let attestation_results = verifier.verify(evidence, endorsements)?;

    if attestation_results.status != i32::from(Status::Success) {
        anyhow::bail!(
            "attestation verification failed with status {:?}: {}",
            attestation_results.status,
            attestation_results.reason
        );
    }

    verify_data_binding(&attestation_results, &csr_public_key, nonce)?;

    let current_time_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("getting current system time")?
        .as_secs() as i64;
    let (not_before_sec, not_after_sec) =
        extract_validity_with_fallback(&attestation_results, current_time_sec, FALLBACK_VALIDITY)?;

    let tlog_verification_results = collect_tlog_verification_results(attestation_results);

    let identity = ProvisionedIdentity {
        public_key: csr_public_key,
        certificate_profile,
        operator_domain: operator_info.domain().to_string(),
        operator_role: operator_info.role().to_string(),
        publisher_domain: policy.publisher_domain,
        publisher_role: policy.publisher_role,
        workload_name: policy.workload_name,
        not_before_sec,
        not_after_sec,
    };
    Ok((identity, tlog_verification_results))
}

// Parses length-prefixed user data and returns
// a tuple of (nonce, public_key) as slices.
fn extract_payload<'a>(mut data: &'a [u8]) -> anyhow::Result<(&'a [u8], &'a [u8])> {
    // Helper to extract a single length-prefixed chunk
    let take_chunk = |slice: &mut &'a [u8]| -> anyhow::Result<&'a [u8]> {
        if slice.len() < 4 {
            anyhow::bail!("Buffer too short for length header");
        }

        // Split the first 4 bytes to get the length
        let (len_bytes, rest) = slice.split_at(4);
        let len = u32::from_be_bytes(
            len_bytes.try_into().map_err(|_| anyhow::anyhow!("Internal conversion error"))?,
        ) as usize;
        if rest.len() < len {
            anyhow::bail!("Buffer too short for payload body");
        }

        // Split the payload from the remaining data
        let (payload, remaining) = rest.split_at(len);
        *slice = remaining; // Advance the "cursor"

        Ok(payload)
    };

    let nonce = take_chunk(&mut data)?;
    let public_key = take_chunk(&mut data)?;

    if !data.is_empty() {
        anyhow::bail!("Trailing data detected in buffer");
    }

    Ok((nonce, public_key))
}

// Extracts the bound data from the attestation results and verifies that it
// matches the CSR public key and the optional nonce.
// The data format is: Length(Nonce) + Nonce + Length(Public_Key) + Public_Key.
fn verify_data_binding(
    attestation_results: &AttestationResults,
    csr_public_key: &KeyPair,
    nonce: Option<&[u8]>,
) -> anyhow::Result<()> {
    let mut payload = Vec::new();
    for event_attestation_result in &attestation_results.event_attestation_results {
        // TODO: b/484977728 - generalizing quote fetching for quotes that are
        // not in `Evidence` under the USER_DATA_PAYLOAD_ID tag.
        if let Some(user_data_payload) = get_user_data_payload(event_attestation_result) {
            payload = user_data_payload.clone();
            break;
        }
    }

    if payload.is_empty() {
        anyhow::bail!("no user data payload found in attestation results");
    }

    // No nonce is expected, check if the public key matches.
    let Some(expected_nonce) = nonce else {
        // Retrieve the quoted public key from the attestation results.
        // Here we assume that the public key in the attestation results is in
        // DER format.
        let quoted_public_key = KeyPair::from_bytes(&payload)
            .context("failed to parse public key from attestation results")?;

        if quoted_public_key != *csr_public_key {
            anyhow::bail!("quoted key does not match the key in the certificate signing request");
        }
        return Ok(());
    };

    let (actual_nonce, actual_csr_public_key) = extract_payload(&payload)?;
    if actual_nonce != expected_nonce {
        anyhow::bail!("nonce mismatch: expected {:?}, got {:?}", expected_nonce, actual_nonce);
    }

    let actual_public_key = KeyPair::from_bytes(actual_csr_public_key)
        .context("failed to parse public key from attestation results")?;
    if *csr_public_key != actual_public_key {
        anyhow::bail!("quoted key does not match the key in the certificate signing request");
    }

    Ok(())
}

fn verify_csr_and_get_public_key(csr_der: &[u8]) -> anyhow::Result<KeyPair> {
    unsafe {
        let mut p = csr_der.as_ptr();
        // This memory must be freed by calling X509_REQ_free().
        let csr = bssl_sys::d2i_X509_REQ(std::ptr::null_mut(), &mut p, csr_der.len() as i64);

        if csr.is_null() {
            let err = bssl_sys::ERR_get_error();
            if err != 0 {
                let err_str = bssl_sys::ERR_reason_error_string(err);
                if !err_str.is_null() {
                    anyhow::bail!(
                        "failed to parse CSR: {}",
                        std::ffi::CStr::from_ptr(err_str).to_string_lossy()
                    );
                }
            }
            anyhow::bail!("failed to parse CSR.");
        }
        // Verify CSR signature
        let pkey = bssl_sys::X509_REQ_get_pubkey(csr);
        if pkey.is_null() {
            bssl_sys::X509_REQ_free(csr);
            anyhow::bail!("failed to get public key form CSR.");
        }

        if bssl_sys::X509_REQ_verify(csr, pkey) != 1 {
            bssl_sys::EVP_PKEY_free(pkey);
            bssl_sys::X509_REQ_free(csr);
            anyhow::bail!("CSR signature is invalid.");
        }

        bssl_sys::X509_REQ_free(csr);

        Ok(KeyPair::new(pkey))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oak_proto_rust::oak::{
        attestation::v1::{
            binary_reference_value, kernel_binary_reference_value, text_reference_value,
            EventAttestationResults,
        },
        Validity,
    };
    use prost_types::Timestamp;

    fn make_timestamp(seconds: i64) -> Timestamp {
        Timestamp { seconds, nanos: 0 }
    }

    #[test]
    fn extract_validity_with_fallback_no_endorsements_uses_fallback() {
        let attestation_results = AttestationResults {
            event_attestation_results: vec![
                EventAttestationResults::default(),
                EventAttestationResults::default(),
            ],
            ..Default::default()
        };
        let now = 1_000_000;
        let fallback = Duration::from_secs(500_000);
        let (nb, na) = extract_validity_with_fallback(&attestation_results, now, fallback).unwrap();
        assert_eq!(nb, now - NOT_BEFORE_DELAY_SEC);
        assert_eq!(na, nb + 500_000);
    }

    #[test]
    fn extract_validity_with_fallback_single_endorsement() {
        let attestation_results = AttestationResults {
            event_attestation_results: vec![EventAttestationResults {
                valid: Some(Validity {
                    not_before: Some(make_timestamp(900_000)),
                    not_after: Some(make_timestamp(2_000_000)),
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let now = 1_000_000;
        let fallback = Duration::from_secs(5_000_000);
        let (nb, na) = extract_validity_with_fallback(&attestation_results, now, fallback).unwrap();
        assert_eq!(nb, now - NOT_BEFORE_DELAY_SEC);
        assert_eq!(na, 2_000_000);
    }

    #[test]
    fn extract_validity_with_fallback_clamps_not_before_to_endorsement_window() {
        let now = 1_000_000;
        let endorsement_not_before = now - 100;
        let attestation_results = AttestationResults {
            event_attestation_results: vec![EventAttestationResults {
                valid: Some(Validity {
                    not_before: Some(make_timestamp(endorsement_not_before)),
                    not_after: Some(make_timestamp(2_000_000)),
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let fallback = Duration::from_secs(5_000_000);
        let (nb, na) = extract_validity_with_fallback(&attestation_results, now, fallback).unwrap();
        assert_eq!(nb, endorsement_not_before);
        assert_eq!(na, 2_000_000);
    }

    #[test]
    fn extract_validity_with_fallback_intersects_multiple_windows() {
        let attestation_results = AttestationResults {
            event_attestation_results: vec![
                EventAttestationResults {
                    valid: Some(Validity {
                        not_before: Some(make_timestamp(1_050_000)),
                        not_after: Some(make_timestamp(3_000_000)),
                    }),
                    ..Default::default()
                },
                EventAttestationResults {
                    valid: Some(Validity {
                        not_before: Some(make_timestamp(950_000)),
                        not_after: Some(make_timestamp(2_000_000)),
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let now = 1_000_000;
        let fallback = Duration::from_secs(5_000_000);
        let (nb, na) = extract_validity_with_fallback(&attestation_results, now, fallback).unwrap();
        assert_eq!(nb, 1_050_000);
        assert_eq!(na, 2_000_000);
    }

    #[test]
    fn extract_validity_with_fallback_rejects_expired_window() {
        let attestation_results = AttestationResults {
            event_attestation_results: vec![EventAttestationResults {
                valid: Some(Validity {
                    not_before: Some(make_timestamp(500_000)),
                    not_after: Some(make_timestamp(900_000)),
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let now = 1_000_000;
        let fallback = Duration::from_secs(500_000);
        assert!(extract_validity_with_fallback(&attestation_results, now, fallback).is_err());
    }

    #[test]
    fn extract_validity_with_fallback_rejects_inverted_window() {
        let attestation_results = AttestationResults {
            event_attestation_results: vec![
                EventAttestationResults {
                    valid: Some(Validity {
                        not_before: Some(make_timestamp(2_000_000)),
                        not_after: Some(make_timestamp(3_000_000)),
                    }),
                    ..Default::default()
                },
                EventAttestationResults {
                    valid: Some(Validity {
                        not_before: Some(make_timestamp(1_000_000)),
                        not_after: Some(make_timestamp(1_500_000)),
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let now = 1_000_000;
        let fallback = Duration::from_secs(5_000_000);
        assert!(extract_validity_with_fallback(&attestation_results, now, fallback).is_err());
    }

    #[test]
    fn collect_tlog_verification_results_flattens_events() {
        let record = |subject: &str| TLogVerificationResults {
            subject: subject.to_string(),
            ..Default::default()
        };
        let attestation_results = AttestationResults {
            event_attestation_results: vec![
                EventAttestationResults {
                    tlog_verifications: vec![record("stage0"), record("kernel")],
                    ..Default::default()
                },
                EventAttestationResults::default(),
                EventAttestationResults {
                    tlog_verifications: vec![record("container")],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        assert_eq!(
            collect_tlog_verification_results(attestation_results),
            vec![record("stage0"), record("kernel"), record("container")]
        );
    }

    #[test]
    fn verify_oak_containers_user_data_succeeds_and_extracts_payload() {
        use coset::{iana, CborSerializable, CoseSign1Builder, HeaderBuilder};
        use oak_attestation_verification::results::set_signing_public_key;
        use p256::ecdsa::{signature::Signer, SigningKey};

        let signing_key = SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
        let verifying_key_sec1 = signing_key.verifying_key().to_sec1_bytes().to_vec();

        let payload = b"bound-nonce-and-public-key-payload";
        let protected = HeaderBuilder::new().algorithm(iana::Algorithm::ES256).build();
        let cose_sign1 = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload.to_vec())
            .create_signature(&[], |data| {
                let sig: p256::ecdsa::Signature = signing_key.sign(data);
                sig.to_bytes().to_vec()
            })
            .build();

        let evidence = Evidence {
            signed_user_data_certificate: cose_sign1.to_vec().unwrap(),
            ..Default::default()
        };

        let mut container_event_result = EventAttestationResults::default();
        set_signing_public_key(&mut container_event_result, &verifying_key_sec1);
        let mut attestation_results = AttestationResults {
            status: Status::Success.into(),
            event_attestation_results: vec![container_event_result],
            ..Default::default()
        };

        verify_oak_containers_user_data(&evidence, &mut attestation_results)
            .expect("user data verification should succeed");

        let extracted = attestation_results
            .event_attestation_results
            .iter()
            .find_map(get_user_data_payload)
            .expect("user data payload artifact should be present");
        assert_eq!(extracted.as_slice(), payload);
    }

    #[test]
    fn verify_oak_containers_user_data_rejects_missing_or_wrong_signature() {
        use coset::{iana, CborSerializable, CoseSign1Builder, HeaderBuilder};
        use oak_attestation_verification::results::set_signing_public_key;
        use p256::ecdsa::{signature::Signer, SigningKey};

        let signing_key = SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
        let wrong_key = SigningKey::from_bytes((&[0x99u8; 32]).into()).unwrap();
        let verifying_key_sec1 = signing_key.verifying_key().to_sec1_bytes().to_vec();

        let mut container_event_result = EventAttestationResults::default();
        set_signing_public_key(&mut container_event_result, &verifying_key_sec1);
        let mut attestation_results = AttestationResults {
            status: Status::Success.into(),
            event_attestation_results: vec![container_event_result],
            ..Default::default()
        };

        // 1. Missing signed_user_data_certificate
        let empty_evidence = Evidence::default();
        assert!(verify_oak_containers_user_data(&empty_evidence, &mut attestation_results).is_err());

        // 2. Signed with wrong key
        let protected = HeaderBuilder::new().algorithm(iana::Algorithm::ES256).build();
        let cose_sign1 = CoseSign1Builder::new()
            .protected(protected)
            .payload(b"payload".to_vec())
            .create_signature(&[], |data| {
                let sig: p256::ecdsa::Signature = wrong_key.sign(data);
                sig.to_bytes().to_vec()
            })
            .build();
        let bad_evidence = Evidence {
            signed_user_data_certificate: cose_sign1.to_vec().unwrap(),
            ..Default::default()
        };
        assert!(verify_oak_containers_user_data(&bad_evidence, &mut attestation_results).is_err());
    }

    struct StubAttestationVerifier {
        results: AttestationResults,
    }

    impl AttestationVerifier for StubAttestationVerifier {
        fn verify(&self, _: &Evidence, _: &Endorsements) -> anyhow::Result<AttestationResults> {
            Ok(self.results.clone())
        }
    }

    #[test]
    fn oak_containers_attestation_verifier_propagates_inner_failure() {
        let inner = StubAttestationVerifier {
            results: AttestationResults {
                status: Status::GenericFailure.into(),
                reason: "simulated stage0 mismatch".to_string(),
                ..Default::default()
            },
        };
        let verifier = OakContainersAttestationVerifier::new(Box::new(inner));
        let err = verifier
            .verify(&Evidence::default(), &Endorsements::default())
            .expect_err("should fail when inner verifier returns non-Success status");
        assert!(err.to_string().contains("simulated stage0 mismatch"));
    }

    #[test]
    fn create_verifier_oak_containers_checks_tee_platform() {
        use oak_proto_rust::oak::attestation::v1::{
            reference_values, AmdSevReferenceValues, BinaryReferenceValue,
            ContainerLayerReferenceValues, InsecureReferenceValues, IntelTdxReferenceValues,
            OakContainersReferenceValues, RootLayerReferenceValues, SystemLayerReferenceValues,
        };

        let oak_ref_values = ReferenceValues {
            r#type: Some(reference_values::Type::OakContainers(OakContainersReferenceValues {
                root_layer: Some(RootLayerReferenceValues {
                    amd_sev: Some(AmdSevReferenceValues {
                        stage0: Some(BinaryReferenceValue::default()),
                        ..Default::default()
                    }),
                    intel_tdx: Some(IntelTdxReferenceValues {
                        stage0: Some(BinaryReferenceValue::default()),
                        ..Default::default()
                    }),
                    insecure: Some(InsecureReferenceValues::default()),
                }),
                kernel_layer: Some(KernelLayerReferenceValues::default()),
                system_layer: Some(SystemLayerReferenceValues::default()),
                container_layer: Some(ContainerLayerReferenceValues::default()),
            })),
        };

        for enable_cbt_intel_tdx in [false, true] {
            let err = create_verifier(
                &oak_ref_values,
                None,
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .err()
            .expect("missing tee_platform");
            assert!(err.to_string().contains("missing TEE platform for Oak Containers"));
            assert!(create_verifier(
                &oak_ref_values,
                Some(TeePlatform::Unspecified),
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .is_err());
            assert!(create_verifier(
                &oak_ref_values,
                Some(TeePlatform::None),
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .is_ok());
            assert!(create_verifier(
                &oak_ref_values,
                Some(TeePlatform::AmdSevSnp),
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .is_ok());
            assert!(create_verifier(
                &oak_ref_values,
                Some(TeePlatform::IntelTdx),
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .is_ok());
        }
    }

    fn skip_binary_rv() -> oak_proto_rust::oak::attestation::v1::BinaryReferenceValue {
        use oak_proto_rust::oak::attestation::v1::{BinaryReferenceValue, SkipVerification};
        BinaryReferenceValue {
            r#type: Some(binary_reference_value::Type::Skip(SkipVerification::default())),
        }
    }

    fn skip_tdx_svn_rv() -> oak_proto_rust::oak::attestation::v1::TdxTcbSvnReferenceValue {
        use oak_proto_rust::oak::attestation::v1::{
            tdx_tcb_svn_reference_value, SkipVerification, TdxTcbSvnReferenceValue,
        };
        TdxTcbSvnReferenceValue {
            r#type: Some(tdx_tcb_svn_reference_value::Type::Skip(SkipVerification::default())),
        }
    }

    fn skip_kernel_layer() -> KernelLayerReferenceValues {
        use oak_proto_rust::oak::attestation::v1::{
            KernelBinaryReferenceValue, SkipVerification, TextReferenceValue,
        };
        KernelLayerReferenceValues {
            kernel: Some(KernelBinaryReferenceValue {
                r#type: Some(
                    kernel_binary_reference_value::Type::Skip(SkipVerification::default()),
                ),
            }),
            kernel_cmd_line_text: Some(TextReferenceValue {
                r#type: Some(text_reference_value::Type::Skip(SkipVerification::default())),
            }),
            init_ram_fs: Some(skip_binary_rv()),
            memory_map: Some(skip_binary_rv()),
            acpi: Some(skip_binary_rv()),
        }
    }

    fn valid_tdx_cbt() -> CbTransparentReferenceValues {
        use oak_proto_rust::oak::attestation::v1::{
            IntelTdxReferenceValues, RootLayerReferenceValues,
        };
        CbTransparentReferenceValues {
            root_layer: Some(RootLayerReferenceValues {
                intel_tdx: Some(IntelTdxReferenceValues {
                    stage0: Some(skip_binary_rv()),
                    tee_tcb_svn: Some(skip_tdx_svn_rv()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            kernel_layer: Some(skip_kernel_layer()),
            layer1: Some(CbLayer1TransparentReferenceValues::default()),
            layer2: Some(CbLayer2TransparentReferenceValues::default()),
        }
    }

    #[test]
    fn create_verifier_cbt_checks_tee_platform() {
        use oak_proto_rust::oak::attestation::v1::{
            reference_values, AmdSevReferenceValues, BinaryReferenceValue, InsecureReferenceValues,
            IntelTdxReferenceValues, RootLayerReferenceValues,
        };

        let cbt = CbTransparentReferenceValues {
            root_layer: Some(RootLayerReferenceValues {
                amd_sev: Some(AmdSevReferenceValues {
                    stage0: Some(BinaryReferenceValue::default()),
                    ..Default::default()
                }),
                intel_tdx: Some(IntelTdxReferenceValues {
                    stage0: Some(skip_binary_rv()),
                    tee_tcb_svn: Some(skip_tdx_svn_rv()),
                    ..Default::default()
                }),
                insecure: Some(InsecureReferenceValues::default()),
            }),
            kernel_layer: Some(skip_kernel_layer()),
            layer1: Some(CbLayer1TransparentReferenceValues::default()),
            layer2: Some(CbLayer2TransparentReferenceValues::default()),
        };
        let oak_ref_values = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt)) };

        for enable_cbt_intel_tdx in [false, true] {
            let err = create_verifier(
                &oak_ref_values,
                None,
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .err()
            .expect("missing tee_platform");
            assert!(err.to_string().contains("missing TEE platform for CBT"));

            for unsupported in [TeePlatform::Unspecified, TeePlatform::None] {
                let err = create_verifier(
                    &oak_ref_values,
                    Some(unsupported),
                    Layer2Options::test_default(),
                    enable_cbt_intel_tdx,
                )
                .err()
                .expect("unsupported tee_platform should fail");
                assert!(err.to_string().contains("unsupported TEE platform for CBT"));
            }
        }

        let shadow_candidate = CbLayer2TransparentReferenceValues::default();
        let strict_options = Layer2Options {
            shadow_layer2: Some(&shadow_candidate),
            enforce_strict_layer2: true,
            policy_name: "test_policy",
            operator_role: "test_role",
            shadow_context: Layer2ShadowContext::default(),
        };

        // AMD SEV-SNP succeeds in both modes when TDX is disabled; Intel TDX
        // fails closed even on empty CBT reference values.
        assert!(create_verifier(
            &oak_ref_values,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .is_ok());
        assert!(create_verifier(
            &oak_ref_values,
            Some(TeePlatform::AmdSevSnp),
            strict_options.clone(),
            false,
        )
        .is_ok());
        let empty_cbt_rv = ReferenceValues {
            r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues::default())),
        };
        for rv in [&oak_ref_values, &empty_cbt_rv] {
            let err = create_verifier(
                rv,
                Some(TeePlatform::IntelTdx),
                Layer2Options::test_default(),
                false,
            )
            .err()
            .expect("Intel TDX must fail when CBT Intel TDX is disabled");
            assert!(
                err.to_string().contains(CBT_INTEL_TDX_DISABLED_ERR),
                "unexpected error: {err}"
            );
        }

        // Permissive and strict modes succeed for both platforms when enabled.
        for platform in [TeePlatform::AmdSevSnp, TeePlatform::IntelTdx] {
            let verifier = create_verifier(
                &oak_ref_values,
                Some(platform),
                Layer2Options::test_default(),
                true,
            );
            assert!(verifier.is_ok(), "permissive verifier failed for {:?}", platform);

            let verifier_strict =
                create_verifier(&oak_ref_values, Some(platform), strict_options.clone(), true);
            assert!(verifier_strict.is_ok(), "strict verifier failed for {:?}", platform);
        }
    }

    #[test]
    fn create_verifier_cbt_intel_tdx_invokes_tdx_verifier() {
        use oak_proto_rust::oak::attestation::v1::{reference_values, RootLayerEvidence};

        let oak_ref_values =
            ReferenceValues { r#type: Some(reference_values::Type::Cbt(valid_tdx_cbt())) };

        let verifier = create_verifier(
            &oak_ref_values,
            Some(TeePlatform::IntelTdx),
            Layer2Options::test_default(),
            true,
        )
        .expect("TDX CBT verifier construction should succeed");

        let evidence = Evidence {
            root_layer: Some(RootLayerEvidence {
                platform: TeePlatform::IntelTdx.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = verifier.verify(&evidence, &Endorsements::default()).unwrap_err();
        assert!(
            err.to_string().contains("empty root ECA public key"),
            "unexpected TDX verification error: {err}"
        );
    }

    #[test]
    fn create_verifier_cbt_missing_fields_fail() {
        use oak_proto_rust::oak::attestation::v1::{
            reference_values, AmdSevReferenceValues, BinaryReferenceValue,
            CbLayer1TransparentReferenceValues, CbTransparentReferenceValues,
            KernelLayerReferenceValues, RootLayerReferenceValues,
        };

        // Missing root_layer
        let mut cbt = CbTransparentReferenceValues::default();
        let ref_vals = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt.clone())) };
        let err = create_verifier(
            &ref_vals,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .err()
        .expect("expected error");
        assert!(err.to_string().contains("cbt reference values missing root_layer"));

        // Missing amd_sev
        cbt.root_layer = Some(RootLayerReferenceValues::default());
        let ref_vals = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt.clone())) };
        let err = create_verifier(
            &ref_vals,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .err()
        .expect("expected error");
        assert!(err.to_string().contains("root_layer reference values missing amd_sev"));

        // Missing stage0
        cbt.root_layer = Some(RootLayerReferenceValues {
            amd_sev: Some(AmdSevReferenceValues::default()),
            ..Default::default()
        });
        let ref_vals = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt.clone())) };
        let err = create_verifier(
            &ref_vals,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .err()
        .expect("expected error");
        assert!(err.to_string().contains("amd_sev reference values missing stage0"));

        // Missing kernel_layer
        cbt.root_layer = Some(RootLayerReferenceValues {
            amd_sev: Some(AmdSevReferenceValues {
                stage0: Some(BinaryReferenceValue::default()),
                ..Default::default()
            }),
            ..Default::default()
        });
        let ref_vals = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt.clone())) };
        let err = create_verifier(
            &ref_vals,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .err()
        .expect("expected error");
        assert!(err.to_string().contains("cbt reference values missing kernel_layer"));

        // Missing layer1
        cbt.kernel_layer = Some(KernelLayerReferenceValues::default());
        let ref_vals = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt.clone())) };
        let err = create_verifier(
            &ref_vals,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .err()
        .expect("expected error");
        assert!(err.to_string().contains("cbt reference values missing layer1"));

        // Missing layer2
        cbt.layer1 = Some(CbLayer1TransparentReferenceValues::default());
        let ref_vals = ReferenceValues { r#type: Some(reference_values::Type::Cbt(cbt.clone())) };
        let err = create_verifier(
            &ref_vals,
            Some(TeePlatform::AmdSevSnp),
            Layer2Options::test_default(),
            false,
        )
        .err()
        .expect("expected error");
        assert!(err.to_string().contains("cbt reference values missing layer2"));
    }

    #[test]
    fn create_verifier_cbt_intel_tdx_missing_fields_fail() {
        use oak_proto_rust::oak::attestation::v1::{
            reference_values, BinaryReferenceValue, IntelTdxReferenceValues,
            RootLayerReferenceValues, TdxTcbSvnReferenceValue,
        };

        let make_rv = |v: &CbTransparentReferenceValues| ReferenceValues {
            r#type: Some(reference_values::Type::Cbt(v.clone())),
        };

        let cases = [
            (
                CbTransparentReferenceValues { root_layer: None, ..valid_tdx_cbt() },
                "cbt reference values missing root_layer",
            ),
            (
                CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues::default()),
                    ..valid_tdx_cbt()
                },
                "root_layer reference values missing intel_tdx",
            ),
            (
                CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        intel_tdx: Some(IntelTdxReferenceValues::default()),
                        ..Default::default()
                    }),
                    ..valid_tdx_cbt()
                },
                "intel_tdx reference values missing stage0",
            ),
            (
                CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        intel_tdx: Some(IntelTdxReferenceValues {
                            stage0: Some(BinaryReferenceValue::default()),
                            tee_tcb_svn: Some(skip_tdx_svn_rv()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..valid_tdx_cbt()
                },
                "intel_tdx reference values missing stage0",
            ),
            (
                CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        intel_tdx: Some(IntelTdxReferenceValues {
                            stage0: Some(skip_binary_rv()),
                            tee_tcb_svn: None,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..valid_tdx_cbt()
                },
                "intel_tdx reference values missing tee_tcb_svn",
            ),
            (
                CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        intel_tdx: Some(IntelTdxReferenceValues {
                            stage0: Some(skip_binary_rv()),
                            tee_tcb_svn: Some(TdxTcbSvnReferenceValue::default()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..valid_tdx_cbt()
                },
                "intel_tdx reference values missing tee_tcb_svn",
            ),
            (
                CbTransparentReferenceValues { kernel_layer: None, ..valid_tdx_cbt() },
                "cbt reference values missing kernel_layer",
            ),
            (
                CbTransparentReferenceValues { layer1: None, ..valid_tdx_cbt() },
                "cbt reference values missing layer1",
            ),
            (
                CbTransparentReferenceValues { layer2: None, ..valid_tdx_cbt() },
                "cbt reference values missing layer2",
            ),
        ];

        for (cbt, expected_substr) in cases {
            let err = create_verifier(
                &make_rv(&cbt),
                Some(TeePlatform::IntelTdx),
                Layer2Options::test_default(),
                true,
            )
            .err()
            .unwrap_or_else(|| panic!("expected error containing {expected_substr:?}"));
            assert!(
                err.to_string().contains(expected_substr),
                "expected {expected_substr:?} in {err}"
            );
        }
    }

    #[test]
    fn create_verifier_cbt_intel_tdx_defers_non_skip_kernel_check_to_oak() {
        use oak_attestation_verification::EventLogVerifier;
        use oak_proto_rust::oak::attestation::v1::{
            reference_values, BinaryReferenceValue, Event, EventLog, KernelBinaryReferenceValue,
            StringLiterals, TextReferenceValue,
        };
        use prost::Message;

        let base_cbt = valid_tdx_cbt();
        let non_skip_binary = || {
            Some(BinaryReferenceValue {
                r#type: Some(binary_reference_value::Type::Endorsement(Default::default())),
            })
        };
        let layer1_rvs = CbLayer1TransparentReferenceValues::default();
        let layer2_rvs = CbLayer2TransparentReferenceValues::default();
        let evidence = Evidence {
            event_log: Some(EventLog {
                encoded_events: vec![
                    Event {
                        tag: "tdxRootTransparent".to_string(),
                        event: Some(prost_types::Any {
                            type_url: "type.googleapis.com/google.protobuf.Empty".to_string(),
                            value: Vec::new(),
                        }),
                    }
                    .encode_to_vec(),
                    Event::default().encode_to_vec(),
                    Event::default().encode_to_vec(),
                ],
            }),
            ..Default::default()
        };

        let cases = [
            (KernelLayerReferenceValues::default(), "kernel"),
            (
                KernelLayerReferenceValues {
                    kernel: Some(KernelBinaryReferenceValue {
                        r#type: Some(kernel_binary_reference_value::Type::Endorsement(
                            Default::default(),
                        )),
                    }),
                    ..skip_kernel_layer()
                },
                "kernel",
            ),
            (
                KernelLayerReferenceValues { kernel_cmd_line_text: None, ..skip_kernel_layer() },
                "kernel_cmd_line_text",
            ),
            (
                KernelLayerReferenceValues {
                    kernel_cmd_line_text: Some(TextReferenceValue {
                        r#type: Some(text_reference_value::Type::StringLiterals(StringLiterals {
                            value: vec!["console=ttyS0".to_string()],
                        })),
                    }),
                    ..skip_kernel_layer()
                },
                "kernel_cmd_line_text",
            ),
            (
                KernelLayerReferenceValues { init_ram_fs: None, ..skip_kernel_layer() },
                "init_ram_fs",
            ),
            (
                KernelLayerReferenceValues {
                    init_ram_fs: non_skip_binary(),
                    ..skip_kernel_layer()
                },
                "init_ram_fs",
            ),
            (KernelLayerReferenceValues { memory_map: None, ..skip_kernel_layer() }, "memory_map"),
            (
                KernelLayerReferenceValues { memory_map: non_skip_binary(), ..skip_kernel_layer() },
                "memory_map",
            ),
            (KernelLayerReferenceValues { acpi: None, ..skip_kernel_layer() }, "acpi"),
            (KernelLayerReferenceValues { acpi: non_skip_binary(), ..skip_kernel_layer() }, "acpi"),
        ];

        for (bad_kernel_layer, expected_field) in cases {
            let rv = ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    kernel_layer: Some(bad_kernel_layer.clone()),
                    ..base_cbt.clone()
                })),
            };
            assert!(
                create_verifier(
                    &rv,
                    Some(TeePlatform::IntelTdx),
                    Layer2Options::test_default(),
                    true
                )
                .is_ok(),
                "verifier construction should succeed without blocking non-skip {expected_field}"
            );

            let policies = create_transparent_event_policies(
                Box::new(TdxRootTransparentPolicy::new(&bad_kernel_layer)),
                &layer1_rvs,
                &layer2_rvs,
                Layer2Options::test_default(),
            );
            let err = EventLogVerifier::new(policies, Arc::new(SystemTimeClock))
                .verify(&evidence, &Endorsements::default())
                .expect_err("Oak must still reject non-skip kernel_layer during verification");
            assert!(
                format!("{err:#}").contains(&format!(
                    "TDX root transparent policy requires SkipVerification for {expected_field}"
                )),
                "unexpected error for {expected_field}: {err:#}"
            );
        }
    }

    #[test]
    fn create_verifier_rejects_missing_reference_values_type() {
        for (platform, enable_cbt_intel_tdx) in
            [(TeePlatform::AmdSevSnp, false), (TeePlatform::IntelTdx, true)]
        {
            let err = create_verifier(
                &ReferenceValues::default(),
                Some(platform),
                Layer2Options::test_default(),
                enable_cbt_intel_tdx,
            )
            .err()
            .expect("expected missing reference values type error");
            assert!(
                err.to_string()
                    .contains("policy oak_reference_values must be either Cbt or OakContainers"),
                "unexpected error for ({platform:?}, {enable_cbt_intel_tdx}): {err}"
            );
        }
    }

    #[test]
    fn create_transparent_event_policies_tdx_modes_and_failures() {
        use crate::layer2_shadow::{ShadowMetrics, ShadowSettings};
        use oak_attestation_verification::EventLogVerifier;
        use oak_proto_rust::oak::{
            attestation::v1::{
                mpm_reference_value, BinaryReferenceValue, CbLayer1TransparentEvent,
                CbLayer2TransparentEvent, Digests, Event, EventLog, MpmPackage, MpmReferenceValue,
                MpmVersionIds,
            },
            RawDigest,
        };
        use prost::Message;

        let encode_event = |tag: &str, type_url: &str, value: Vec<u8>| -> Vec<u8> {
            Event {
                tag: tag.to_string(),
                event: Some(prost_types::Any { type_url: type_url.to_string(), value }),
            }
            .encode_to_vec()
        };

        let digest_rv = |digest: [u8; 32]| -> BinaryReferenceValue {
            BinaryReferenceValue {
                r#type: Some(binary_reference_value::Type::Digests(Digests {
                    digests: vec![RawDigest { sha2_256: digest.to_vec(), ..Default::default() }],
                })),
            }
        };

        let version_rv = |version: &str| -> MpmReferenceValue {
            MpmReferenceValue {
                r#type: Some(mpm_reference_value::Type::Versions(MpmVersionIds {
                    versions: vec![version.to_string()],
                })),
            }
        };

        let runtime_digest = [0x11u8; 32];
        let userspace_digest = [0x22u8; 32];
        let kernel_rvs = skip_kernel_layer();
        let layer1_rvs = CbLayer1TransparentReferenceValues {
            runtime_agent_binary: Some(digest_rv(runtime_digest)),
            userspace: Some(digest_rv(userspace_digest)),
            ..Default::default()
        };
        let layer2_rvs = CbLayer2TransparentReferenceValues {
            binary_mpms: vec![version_rv("pkg_a/1.0"), version_rv("pkg_b/2.0")],
            ..Default::default()
        };
        let shadow_candidate = CbLayer2TransparentReferenceValues {
            binary_mpms: vec![version_rv("pkg_strict_only/3.0")],
            ..Default::default()
        };

        let layer0_event = encode_event(
            "tdxRootTransparent",
            "type.googleapis.com/google.protobuf.Empty",
            Vec::new(),
        );
        let encode_layer1 = |rt: &[u8], us: &[u8]| {
            encode_event(
                "",
                "type.googleapis.com/oak.attestation.v1.CbLayer1TransparentEvent",
                CbLayer1TransparentEvent {
                    runtime_agent_binary_measurement: rt.to_vec(),
                    userspace_measurement: us.to_vec(),
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        };
        let encode_layer2 = |versions: &[&str]| {
            encode_event(
                "",
                "type.googleapis.com/oak.attestation.v1.CbLayer2TransparentEvent",
                CbLayer2TransparentEvent {
                    packages: versions
                        .iter()
                        .map(|v| MpmPackage {
                            mpm_version_id: (*v).to_string(),
                            ..Default::default()
                        })
                        .collect(),
                }
                .encode_to_vec(),
            )
        };

        let layer1_event = encode_layer1(&runtime_digest, &userspace_digest);
        let layer2_exact = encode_layer2(&["pkg_a/1.0", "pkg_b/2.0"]);
        let layer2_duplicate = encode_layer2(&["pkg_a/1.0", "pkg_a/1.0"]);
        let layer2_fewer = encode_layer2(&["pkg_a/1.0"]);
        let layer2_unknown = encode_layer2(&["pkg_unknown/9.9", "pkg_b/2.0"]);

        let verify_log = |events: Vec<Vec<u8>>, options: Layer2Options<'_>| {
            let policies = create_transparent_event_policies(
                Box::new(TdxRootTransparentPolicy::new(&kernel_rvs)),
                &layer1_rvs,
                &layer2_rvs,
                options,
            );
            let verifier = EventLogVerifier::new(policies, Arc::new(SystemTimeClock));
            let evidence = Evidence {
                event_log: Some(EventLog { encoded_events: events }),
                ..Default::default()
            };
            verifier.verify(&evidence, &Endorsements::default())
        };

        // Permissive mode accepts duplicate packages matching one slot.
        let permissive_res = verify_log(
            vec![layer0_event.clone(), layer1_event.clone(), layer2_duplicate.clone()],
            Layer2Options::test_default(),
        )
        .expect("permissive event log verification should succeed");
        assert_eq!(permissive_res.status, i32::from(Status::Success));
        assert_eq!(permissive_res.event_attestation_results.len(), 3);

        // Shadow mode with a failing strict candidate preserves the permissive
        // pass.
        let meter = opentelemetry::global::meter("test_csr_transparent_shadow");
        let shadow_options = Layer2Options {
            shadow_layer2: Some(&shadow_candidate),
            enforce_strict_layer2: false,
            policy_name: "test_policy",
            operator_role: "test_role",
            shadow_context: Layer2ShadowContext::new(
                ShadowSettings { enabled: true },
                Some(Arc::new(ShadowMetrics::new(&meter))),
            ),
        };
        let shadow_res = verify_log(
            vec![layer0_event.clone(), layer1_event.clone(), layer2_duplicate.clone()],
            shadow_options,
        )
        .expect("shadow mode must not alter permissive outcome");
        assert_eq!(shadow_res.status, i32::from(Status::Success));

        // Strict mode accepts exact one-to-one packages and rejects slot
        // sharing or omissions.
        let strict_options = Layer2Options {
            shadow_layer2: Some(&shadow_candidate),
            enforce_strict_layer2: true,
            policy_name: "test_policy",
            operator_role: "test_role",
            shadow_context: Layer2ShadowContext::default(),
        };
        let strict_ok = verify_log(
            vec![layer0_event.clone(), layer1_event.clone(), layer2_exact.clone()],
            strict_options.clone(),
        )
        .expect("strict mode should accept exact one-to-one packages");
        assert_eq!(strict_ok.status, i32::from(Status::Success));

        assert!(
            verify_log(
                vec![layer0_event.clone(), layer1_event.clone(), layer2_duplicate],
                strict_options.clone(),
            )
            .is_err(),
            "strict mode must reject duplicate packages sharing one slot"
        );
        assert!(
            verify_log(
                vec![layer0_event.clone(), layer1_event.clone(), layer2_fewer],
                strict_options.clone(),
            )
            .is_err(),
            "strict mode must reject fewer packages than slots"
        );

        // Order and length mismatches must fail positional event log
        // verification.
        assert!(
            verify_log(
                vec![layer1_event.clone(), layer0_event.clone(), layer2_exact.clone()],
                strict_options.clone(),
            )
            .is_err(),
            "swapped Layer 0 and Layer 1 events must fail"
        );
        assert!(
            verify_log(
                vec![layer0_event.clone(), layer2_exact.clone(), layer1_event.clone()],
                strict_options.clone(),
            )
            .is_err(),
            "swapped Layer 1 and Layer 2 events must fail"
        );
        assert!(
            verify_log(vec![layer0_event.clone(), layer1_event.clone()], strict_options.clone())
                .is_err(),
            "truncated event log must fail"
        );

        // Layer 1 and Layer 2 measurement mismatches must fail.
        let bad_runtime = encode_layer1(&[0x99u8; 32], &userspace_digest);
        assert!(
            verify_log(
                vec![layer0_event.clone(), bad_runtime, layer2_exact.clone()],
                strict_options.clone(),
            )
            .is_err(),
            "mismatched Layer 1 runtime digest must fail"
        );
        let bad_userspace = encode_layer1(&runtime_digest, &[0x88u8; 32]);
        assert!(
            verify_log(
                vec![layer0_event.clone(), bad_userspace, layer2_exact],
                strict_options.clone(),
            )
            .is_err(),
            "mismatched Layer 1 userspace digest must fail"
        );
        assert!(
            verify_log(vec![layer0_event, layer1_event, layer2_unknown], strict_options).is_err(),
            "unknown Layer 2 package must fail"
        );
    }
}
