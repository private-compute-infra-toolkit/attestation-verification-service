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

use avs_server_lib::{
    csr::{create_verifier, Layer2Options},
    layer2_shadow::{self, compute_candidate_id, Layer2ShadowContext},
    policies::{get_policy_with_config, list_policy_names, PoliciesConfig},
};
use oak_proto_rust::oak::attestation::v1::{
    binary_reference_value, kernel_binary_reference_value, mpm_reference_value, reference_values,
    tcb_version_reference_value, tdx_tcb_svn_reference_value, AmdSevReferenceValues, Claim,
    IntelTdxReferenceValues, MpmReferenceValue, RootLayerReferenceValues, TcbVersion, TdxTcbSvn,
    TeePlatform,
};

// Policies that still use permissive layer-2 matching while evaluating a strict
// candidate in shadow mode. Every other CBT policy must enforce strict
// one-to-one matching; never add entries here, only remove them on promotion.
const PERMISSIVE_LAYER2_POLICIES: &[&str] = &["pa-3b327f803b"];

const PES_PUBLISHER_CLAIM: &str = "https://github.com/private-compute-infra-toolkit/public-endorsement-service/blob/main/docs/claims/publisher.md";
const PES_WORKLOAD_CLAIM: &str = "https://github.com/private-compute-infra-toolkit/public-endorsement-service/blob/main/docs/claims/workload.md";
const PES_ARTIFACT_CLAIM: &str = "https://github.com/private-compute-infra-toolkit/public-endorsement-service/blob/main/docs/claims/artifact.md";
const PCIT_RELEASE_PUBLISHER: &str = "pcit-release-bot@google.com";

// Checks that every layer-2 slot in a strict policy pins a publisher and avoids
// wildcard workload or artifact claims, allowing at most one legacy PCIT slot
// without an artifact pin for the shared CTI-VM envelope.
fn validate_strict_layer2_claims(
    name: &str,
    binary_mpms: &[MpmReferenceValue],
) -> Result<(), String> {
    let mut unpinned_target_slots = 0usize;

    for (idx, mpm) in binary_mpms.iter().enumerate() {
        let (publisher_id, claims): (&str, &[Claim]) = match mpm.r#type.as_ref() {
            Some(mpm_reference_value::Type::Endorsement(endorsement)) => {
                let claims = endorsement
                    .required_claims
                    .as_ref()
                    .map(|rc| rc.claims.as_slice())
                    .unwrap_or(&[]);
                let publisher = claims
                    .iter()
                    .find(|c| c.r#type == PES_PUBLISHER_CLAIM)
                    .and_then(|c| c.annotations.get("publisher_id"))
                    .map(String::as_str)
                    .unwrap_or("");
                (publisher, claims)
            }
            Some(mpm_reference_value::Type::PesEndorsement(pes)) => {
                let claims = pes
                    .additional_required_claims
                    .as_ref()
                    .map(|rc| rc.claims.as_slice())
                    .unwrap_or(&[]);
                (pes.publisher_id.as_str(), claims)
            }
            other => {
                return Err(format!(
                    "strict policy '{}' layer2.binary_mpms[{}] must use endorsement verification, \
                     got {:?}",
                    name, idx, other
                ));
            }
        };

        if publisher_id.is_empty() {
            return Err(format!(
                "strict policy '{}' layer2.binary_mpms[{}] must pin a non-empty publisher_id",
                name, idx
            ));
        }

        let mut has_workload_pin = false;
        let mut has_artifact_pin = false;
        for claim in claims {
            if claim.r#type == PES_WORKLOAD_CLAIM {
                let workload_id =
                    claim.annotations.get("workload_id").map(String::as_str).unwrap_or("");
                if workload_id.is_empty() {
                    return Err(format!(
                        "strict policy '{}' layer2.binary_mpms[{}] has an empty workload_id claim",
                        name, idx
                    ));
                }
                has_workload_pin = true;
            } else if claim.r#type == PES_ARTIFACT_CLAIM {
                let artifact_id =
                    claim.annotations.get("artifact_id").map(String::as_str).unwrap_or("");
                if artifact_id.is_empty() {
                    return Err(format!(
                        "strict policy '{}' layer2.binary_mpms[{}] has an empty artifact_id claim",
                        name, idx
                    ));
                }
                has_artifact_pin = true;
            }
        }

        if !has_workload_pin && !has_artifact_pin {
            if publisher_id != PCIT_RELEASE_PUBLISHER {
                return Err(format!(
                    "strict policy '{}' layer2.binary_mpms[{}] omits workload_id and artifact_id \
                     with non-PCIT publisher '{}'",
                    name, idx, publisher_id
                ));
            }
            unpinned_target_slots += 1;
        }
    }

    if unpinned_target_slots > 1 {
        return Err(format!(
            "strict policy '{}' has {} layer-2 slots without workload_id or artifact_id (at most \
             1 legacy CTI-VM slot is allowed)",
            name, unpinned_target_slots
        ));
    }

    Ok(())
}

/// Policies that skip layer 2 on purpose with the singular `binary_mpm` skip,
/// which AVS expands to one entry per package, so that any workload passes.
const LAYER2_SKIP_POLICIES: &[&str] = &["platform_release_test"];

fn configured_root_platforms(
    name: &str,
    root: &RootLayerReferenceValues,
    allow_insecure: bool,
) -> Vec<TeePlatform> {
    let mut configured = Vec::new();
    let amd_configured = root
        .amd_sev
        .as_ref()
        .and_then(|p| p.stage0.as_ref())
        .and_then(|s| s.r#type.as_ref())
        .is_some();
    if amd_configured {
        configured.push(TeePlatform::AmdSevSnp);
    } else {
        assert!(
            root.amd_sev.as_ref().is_none_or(|a| *a == AmdSevReferenceValues::default()),
            "policy '{}' has partial unconfigured amd_sev block",
            name
        );
    }

    let tdx_configured = root
        .intel_tdx
        .as_ref()
        .and_then(|p| p.stage0.as_ref())
        .and_then(|s| s.r#type.as_ref())
        .is_some();
    if tdx_configured {
        configured.push(TeePlatform::IntelTdx);
    } else {
        assert!(
            root.intel_tdx.as_ref().is_none_or(|t| *t == IntelTdxReferenceValues::default()),
            "policy '{}' has partial unconfigured intel_tdx block",
            name
        );
    }

    if allow_insecure && root.insecure.is_some() {
        configured.push(TeePlatform::None);
    }
    configured
}

#[test]
#[allow(deprecated)]
fn test_all_embedded_policies_f5_requirements() {
    let policy_names = list_policy_names();
    assert!(!policy_names.is_empty(), "Embedded policy registry must not be empty");

    let config = PoliciesConfig { include_development_policy: true, ..Default::default() };

    for name in &policy_names {
        // 1. Every embedded policy loads (get_policy_with_config) and
        //    create_verifier succeeds
        let policy = get_policy_with_config(name, &config)
            .unwrap_or_else(|e| panic!("failed to load policy '{}': {:?}", name, e));

        let oak_rv = policy
            .oak_reference_values
            .as_ref()
            .unwrap_or_else(|| panic!("policy '{}' is missing oak_reference_values", name));

        let operator_role = policy
            .operator_policy
            .as_ref()
            .and_then(|op| op.rules.first())
            .map(|r| r.role.as_str())
            .unwrap_or("test_role");

        let shadow_candidate = policy.shadow.as_ref().and_then(|s| s.layer2.as_ref());
        let layer2_options = Layer2Options {
            shadow_layer2: shadow_candidate,
            enforce_strict_layer2: policy.enforce_strict_layer2,
            policy_name: name,
            operator_role,
            shadow_context: Layer2ShadowContext::default(),
        };
        let (is_cbt, platforms) = match &oak_rv.r#type {
            Some(reference_values::Type::Cbt(cbt)) => {
                let root = cbt
                    .root_layer
                    .as_ref()
                    .unwrap_or_else(|| panic!("CBT policy '{}' missing root_layer", name));
                (true, configured_root_platforms(name, root, false))
            }
            Some(reference_values::Type::OakContainers(oc)) => {
                let root = oc.root_layer.as_ref().unwrap_or_else(|| {
                    panic!("OakContainers policy '{}' missing root_layer", name)
                });
                (false, configured_root_platforms(name, root, true))
            }
            _ => panic!("policy '{}' has unexpected oak_reference_values type", name),
        };
        assert!(
            !platforms.is_empty(),
            "policy '{}' must configure at least one root platform",
            name
        );

        for enable_cbt_intel_tdx in [false, true] {
            assert!(
                create_verifier(oak_rv, None, layer2_options.clone(), enable_cbt_intel_tdx)
                    .is_err(),
                "create_verifier must fail when tee_platform is None for policy '{}' \
                 (enable_cbt_intel_tdx={})",
                name,
                enable_cbt_intel_tdx
            );
        }

        // With CBT Intel TDX disabled, CBT policies reject Intel TDX before
        // inspecting policy reference value fields.
        if is_cbt {
            let disabled_tdx_err =
                create_verifier(oak_rv, Some(TeePlatform::IntelTdx), layer2_options.clone(), false)
                    .err()
                    .unwrap_or_else(|| {
                        panic!(
                    "create_verifier must reject Intel TDX when disabled for CBT policy '{}'",
                    name
                )
                    });
            assert!(
                disabled_tdx_err
                    .to_string()
                    .contains("Intel TDX CBT attestation verification is disabled"),
                "unexpected disabled Intel TDX error for policy '{}': {:?}",
                name,
                disabled_tdx_err
            );
        }

        for enable_cbt_intel_tdx in [false, true] {
            if is_cbt {
                for unsupported in [TeePlatform::Unspecified, TeePlatform::None] {
                    assert!(
                        create_verifier(
                            oak_rv,
                            Some(unsupported),
                            layer2_options.clone(),
                            enable_cbt_intel_tdx,
                        )
                        .is_err(),
                        "CBT policy '{}' must reject unsupported platform {:?} \
                         (enable_cbt_intel_tdx={})",
                        name,
                        unsupported,
                        enable_cbt_intel_tdx
                    );
                }
                for candidate in [TeePlatform::AmdSevSnp, TeePlatform::IntelTdx] {
                    if !platforms.contains(&candidate) {
                        assert!(
                            create_verifier(
                                oak_rv,
                                Some(candidate),
                                layer2_options.clone(),
                                enable_cbt_intel_tdx,
                            )
                            .is_err(),
                            "policy '{}' must reject unconfigured platform {:?} \
                             (enable_cbt_intel_tdx={})",
                            name,
                            candidate,
                            enable_cbt_intel_tdx
                        );
                    }
                }
            } else {
                assert!(
                    create_verifier(
                        oak_rv,
                        Some(TeePlatform::Unspecified),
                        layer2_options.clone(),
                        enable_cbt_intel_tdx,
                    )
                    .is_err(),
                    "OakContainers policy '{}' must reject unsupported platform {:?} \
                     (enable_cbt_intel_tdx={})",
                    name,
                    TeePlatform::Unspecified,
                    enable_cbt_intel_tdx
                );
                for candidate in [TeePlatform::AmdSevSnp, TeePlatform::IntelTdx, TeePlatform::None]
                {
                    if !platforms.contains(&candidate) {
                        assert!(
                            create_verifier(
                                oak_rv,
                                Some(candidate),
                                layer2_options.clone(),
                                enable_cbt_intel_tdx,
                            )
                            .is_err(),
                            "policy '{}' must reject unconfigured platform {:?} \
                             (enable_cbt_intel_tdx={})",
                            name,
                            candidate,
                            enable_cbt_intel_tdx
                        );
                    }
                }
            }
        }

        for platform in &platforms {
            let verifier_enabled =
                create_verifier(oak_rv, Some(*platform), layer2_options.clone(), true);
            assert!(
                verifier_enabled.is_ok(),
                "create_verifier failed for policy '{}' on platform {:?} when enabled: {:?}",
                name,
                platform,
                verifier_enabled.err()
            );

            if !is_cbt || *platform != TeePlatform::IntelTdx {
                let verifier_disabled =
                    create_verifier(oak_rv, Some(*platform), layer2_options.clone(), false);
                assert!(
                    verifier_disabled.is_ok(),
                    "create_verifier failed for policy '{}' on platform {:?} \
                     when CBT Intel TDX disabled: {:?}",
                    name,
                    platform,
                    verifier_disabled.err()
                );
            }
        }

        // 2. For CBT policies, enforce_strict_layer2 is true for every policy
        //    except the legacy PERMISSIVE_LAYER2_POLICIES.
        if is_cbt {
            assert_eq!(
                policy.enforce_strict_layer2,
                !PERMISSIVE_LAYER2_POLICIES.contains(&name.as_str()),
                "policy '{}' has unexpected enforce_strict_layer2 = {}; new policies must \
                 enforce strict layer-2 matching, and policies moved to strict matching \
                 must be removed from PERMISSIVE_LAYER2_POLICIES",
                name,
                policy.enforce_strict_layer2
            );
            if policy.enforce_strict_layer2 {
                assert!(
                    policy.shadow.is_none(),
                    "strict policy '{}' must not retain shadow layer-2 config",
                    name
                );
            }
        }

        // 3. Every non-"development" CBT policy disallows debug mode and skip
        // verification on configured platforms. Unless it is in
        // LAYER2_SKIP_POLICIES, it also has non-empty layer2.binary_mpms and
        // avoids deprecated layer2.binary_mpm.
        if name != "development"
            && let Some(reference_values::Type::Cbt(cbt)) = &oak_rv.r#type
        {
            let root = cbt
                .root_layer
                .as_ref()
                .unwrap_or_else(|| panic!("CBT policy '{}' missing root_layer", name));
            if platforms.contains(&TeePlatform::AmdSevSnp) {
                let amd_sev = root
                    .amd_sev
                    .as_ref()
                    .unwrap_or_else(|| panic!("CBT policy '{}' missing amd_sev", name));
                assert!(
                    !amd_sev.allow_debug,
                    "policy '{}' must not enable amd_sev.allow_debug",
                    name
                );
                assert!(
                    !matches!(
                        amd_sev.stage0.as_ref().and_then(|s| s.r#type.as_ref()),
                        Some(binary_reference_value::Type::Skip(_))
                    ),
                    "policy '{}' amd_sev.stage0 must not use SkipVerification",
                    name
                );
                assert!(
                    amd_sev.min_tcb_version.is_none(),
                    "policy '{}' must not use deprecated amd_sev.min_tcb_version",
                    name
                );
                let tcb_versions = [
                    ("milan", &amd_sev.milan),
                    ("genoa", &amd_sev.genoa),
                    ("turin", &amd_sev.turin),
                ];
                for (model, tcb) in tcb_versions {
                    assert!(
                        !matches!(
                            tcb.as_ref().and_then(|v| v.r#type.as_ref()),
                            Some(tcb_version_reference_value::Type::Skip(_))
                        ),
                        "policy '{}' amd_sev.{} must not use SkipVerification",
                        name,
                        model
                    );
                    assert!(
                        !matches!(
                            tcb.as_ref().and_then(|v| v.r#type.as_ref()),
                            Some(tcb_version_reference_value::Type::Minimum(min))
                                if *min == TcbVersion::default()
                        ),
                        "policy '{}' amd_sev.{} must set a non-zero minimum TCB version",
                        name,
                        model
                    );
                }
                assert!(
                    tcb_versions
                        .iter()
                        .any(|(_, tcb)| tcb.as_ref().and_then(|v| v.r#type.as_ref()).is_some()),
                    "policy '{}' must configure at least one AMD SEV-SNP TCB version",
                    name
                );

                let kernel_layer = cbt
                    .kernel_layer
                    .as_ref()
                    .unwrap_or_else(|| panic!("CBT policy '{}' missing kernel_layer", name));
                assert!(
                    !matches!(
                        kernel_layer.kernel.as_ref().and_then(|k| k.r#type.as_ref()),
                        Some(kernel_binary_reference_value::Type::Skip(_))
                    ),
                    "policy '{}' kernel_layer.kernel must not use SkipVerification",
                    name
                );
                assert!(
                    !matches!(
                        kernel_layer.init_ram_fs.as_ref().and_then(|i| i.r#type.as_ref()),
                        Some(binary_reference_value::Type::Skip(_))
                    ),
                    "policy '{}' kernel_layer.init_ram_fs must not use SkipVerification",
                    name
                );
            }
            if platforms.contains(&TeePlatform::IntelTdx) {
                let intel_tdx = root
                    .intel_tdx
                    .as_ref()
                    .unwrap_or_else(|| panic!("CBT policy '{}' missing intel_tdx", name));
                assert!(
                    !intel_tdx.allow_debug,
                    "policy '{}' must not enable intel_tdx.allow_debug",
                    name
                );
                assert!(
                    !matches!(
                        intel_tdx.stage0.as_ref().and_then(|s| s.r#type.as_ref()),
                        Some(binary_reference_value::Type::Skip(_))
                    ),
                    "policy '{}' intel_tdx.stage0 must not use SkipVerification",
                    name
                );
                assert!(
                    matches!(
                        intel_tdx.tee_tcb_svn.as_ref().and_then(|s| s.r#type.as_ref()),
                        Some(tdx_tcb_svn_reference_value::Type::Minimum(min))
                            if *min != TdxTcbSvn::default()
                    ),
                    "policy '{}' intel_tdx.tee_tcb_svn must set a non-zero minimum TCB SVN",
                    name
                );
            }

            let layer1 = cbt
                .layer1
                .as_ref()
                .unwrap_or_else(|| panic!("CBT policy '{}' missing layer1", name));
            assert!(
                !matches!(
                    layer1.runtime_agent_binary.as_ref().and_then(|b| b.r#type.as_ref()),
                    Some(binary_reference_value::Type::Skip(_))
                ),
                "policy '{}' layer1.runtime_agent_binary must not use SkipVerification",
                name
            );

            if !LAYER2_SKIP_POLICIES.contains(&name.as_str()) {
                let layer2 = cbt
                    .layer2
                    .as_ref()
                    .unwrap_or_else(|| panic!("CBT policy '{}' missing layer2", name));

                assert!(
                    !layer2.binary_mpms.is_empty(),
                    "policy '{}' layer2.binary_mpms must be non-empty",
                    name
                );

                assert!(
                    layer2.binary_mpm.is_none(),
                    "policy '{}' must not use deprecated binary_mpm",
                    name
                );

                for (idx, mpm) in layer2.binary_mpms.iter().enumerate() {
                    assert!(
                        !matches!(mpm.r#type.as_ref(), Some(mpm_reference_value::Type::Skip(_))),
                        "policy '{}' layer2.binary_mpms[{}] must not use SkipVerification",
                        name,
                        idx
                    );
                }

                if policy.enforce_strict_layer2 {
                    validate_strict_layer2_claims(name, &layer2.binary_mpms)
                        .unwrap_or_else(|e| panic!("{e}"));
                }
            }
        }

        // 4. If shadow.layer2 is set it has >=1 slot and candidate_id is stable
        if let Some(shadow_l2) = policy.shadow.as_ref().and_then(|s| s.layer2.as_ref()) {
            let slots = layer2_shadow::get_slots(shadow_l2);
            assert!(
                !slots.is_empty(),
                "policy '{}' shadow.layer2 is present but has 0 slots",
                name
            );

            let id1 = compute_candidate_id(shadow_l2);
            let id2 = compute_candidate_id(shadow_l2);
            assert_eq!(id1, id2, "candidate_id must be stable for policy '{}'", name);
            assert_eq!(id1.len(), 8, "candidate_id must be 8 hex characters");
            assert!(id1.chars().all(|c| c.is_ascii_hexdigit()), "candidate_id must be hexadecimal");
        }
    }
}

#[test]
fn test_validate_strict_layer2_claims_rejects_unpinned_regressions() {
    use oak_proto_rust::oak::attestation::v1::{ClaimReferenceValue, EndorsementReferenceValue};
    use std::collections::BTreeMap;

    let make_slot = |claims: Vec<(&str, Vec<(&str, &str)>)>| MpmReferenceValue {
        r#type: Some(mpm_reference_value::Type::Endorsement(EndorsementReferenceValue {
            required_claims: Some(ClaimReferenceValue {
                claims: claims
                    .into_iter()
                    .map(|(claim_type, anns)| Claim {
                        r#type: claim_type.to_string(),
                        annotations: anns
                            .into_iter()
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                            .collect::<BTreeMap<_, _>>(),
                    })
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };

    // Valid pinned slot plus one legacy PCIT CTI-VM slot.
    let valid = vec![
        make_slot(vec![
            (PES_PUBLISHER_CLAIM, vec![("publisher_id", PCIT_RELEASE_PUBLISHER)]),
            (PES_WORKLOAD_CLAIM, vec![("workload_id", "my-workload")]),
        ]),
        make_slot(vec![(PES_PUBLISHER_CLAIM, vec![("publisher_id", PCIT_RELEASE_PUBLISHER)])]),
    ];
    assert!(validate_strict_layer2_claims("ok", &valid).is_ok());

    // Rejects omitted publisher identity.
    let empty_publisher = vec![make_slot(vec![
        (PES_PUBLISHER_CLAIM, vec![]),
        (PES_WORKLOAD_CLAIM, vec![("workload_id", "my-workload")]),
    ])];
    assert!(validate_strict_layer2_claims("no_pub", &empty_publisher).is_err());

    // Rejects wildcard workload claim without an identifier.
    let empty_workload = vec![make_slot(vec![
        (PES_PUBLISHER_CLAIM, vec![("publisher_id", PCIT_RELEASE_PUBLISHER)]),
        (PES_WORKLOAD_CLAIM, vec![]),
    ])];
    assert!(validate_strict_layer2_claims("empty_wl", &empty_workload).is_err());

    // Rejects more than one slot without a workload or artifact pin.
    let two_unpinned = vec![
        make_slot(vec![(PES_PUBLISHER_CLAIM, vec![("publisher_id", PCIT_RELEASE_PUBLISHER)])]),
        make_slot(vec![(PES_PUBLISHER_CLAIM, vec![("publisher_id", PCIT_RELEASE_PUBLISHER)])]),
    ];
    assert!(validate_strict_layer2_claims("two_unpinned", &two_unpinned).is_err());
}
