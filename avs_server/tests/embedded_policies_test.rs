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
    tcb_version_reference_value, tdx_tcb_svn_reference_value, AmdSevReferenceValues,
    IntelTdxReferenceValues, RootLayerReferenceValues, TcbVersion, TdxTcbSvn, TeePlatform,
};

/// Policies that still use permissive layer-2 matching (and may evaluate a
/// strict candidate in shadow mode). Every other policy must enforce strict
/// one-to-one layer-2 matching. New policies must start with strict matching:
/// do not add entries to this list, only remove them as policies move to
/// strict matching (b/548441898).
const PERMISSIVE_LAYER2_POLICIES: &[&str] = &[
    "encrypted_zone",
    "pa-3b327f803b",
    "pa-bfee2c4a65",
    "pa-bfee2c4a65-nonprod",
    "pa-frontend-nonprod",
    "prober_ez",
];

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

        // 2. enforce_strict_layer2 is true for every policy except the legacy
        //    PERMISSIVE_LAYER2_POLICIES.
        assert_eq!(
            policy.enforce_strict_layer2,
            !PERMISSIVE_LAYER2_POLICIES.contains(&name.as_str()),
            "policy '{}' has unexpected enforce_strict_layer2 = {}; new policies must \
             enforce strict layer-2 matching, and policies moved to strict matching \
             must be removed from PERMISSIVE_LAYER2_POLICIES",
            name,
            policy.enforce_strict_layer2
        );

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
