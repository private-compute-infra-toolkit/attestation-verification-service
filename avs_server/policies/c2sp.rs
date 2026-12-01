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

use avs_proto_rust::avs::Policy;

use oak_proto_rust::oak::attestation::v1::{
    binary_reference_value, kernel_binary_reference_value, mpm_reference_value, reference_values,
    BinaryReferenceValue, C2sptLogProofReferenceValue, CbTransparentReferenceValues,
    KernelBinaryReferenceValue, MpmReferenceValue, OakContainersReferenceValues,
    RootLayerReferenceValues,
};

/// The embedded C2SP tlog-policy file.
pub(crate) const PROD_VERIFIER_POLICY: &str = include_str!("prod-verifier.policy");

/// Helper to extract a mutable reference to the `c2sp` field from an optional
/// `BinaryReferenceValue`.
fn get_c2sp_from_binary_reference_value(
    binary: &mut Option<BinaryReferenceValue>,
) -> Option<&mut C2sptLogProofReferenceValue> {
    let binary = binary.as_mut()?;
    let binary_reference_value::Type::Endorsement(endorsement) = binary.r#type.as_mut()? else {
        return None;
    };
    endorsement.tlog.as_mut()?.c2sp.as_mut()
}

/// Helper to extract a mutable reference to the `c2sp` field from an optional
/// `KernelBinaryReferenceValue`.
fn get_c2sp_from_kernel_binary_reference_value(
    kernel: &mut Option<KernelBinaryReferenceValue>,
) -> Option<&mut C2sptLogProofReferenceValue> {
    let kernel = kernel.as_mut()?;
    let kernel_binary_reference_value::Type::Endorsement(endorsement) = kernel.r#type.as_mut()?
    else {
        return None;
    };
    endorsement.tlog.as_mut()?.c2sp.as_mut()
}

/// Helper to extract a mutable reference to the `c2sp` field from a
/// `MpmReferenceValue`.
fn get_c2sp_from_single_mpm_reference_value(
    mpm: &mut MpmReferenceValue,
) -> Option<&mut C2sptLogProofReferenceValue> {
    let mpm_reference_value::Type::Endorsement(endorsement) = mpm.r#type.as_mut()? else {
        return None;
    };
    endorsement.tlog.as_mut()?.c2sp.as_mut()
}

/// Helper to extract a mutable reference to the `c2sp` field from an optional
/// `MpmReferenceValue`.
fn get_c2sp_from_mpm_reference_value(
    mpm: &mut Option<MpmReferenceValue>,
) -> Option<&mut C2sptLogProofReferenceValue> {
    get_c2sp_from_single_mpm_reference_value(mpm.as_mut()?)
}

/// Collects mutable references to firmware C2SP policy fields from an optional
/// root layer.
fn get_c2sp_fields_from_root_layer(
    root_layer: &mut Option<RootLayerReferenceValues>,
) -> Vec<&mut C2sptLogProofReferenceValue> {
    let mut c2sp_fields = Vec::new();
    if let Some(r) = root_layer {
        if let Some(ref mut a) = r.amd_sev {
            c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut a.stage0));
        }
        if let Some(ref mut t) = r.intel_tdx {
            c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut t.stage0));
        }
    }
    c2sp_fields
}

/// Returns a list of mutable references to all present `c2sp` fields in the
/// given `CbTransparentReferenceValues`.
#[allow(deprecated)]
fn get_c2sp_fields_from_cbt(
    cbt_reference_values: &mut CbTransparentReferenceValues,
) -> Vec<&mut C2sptLogProofReferenceValue> {
    let mut c2sp_fields = get_c2sp_fields_from_root_layer(&mut cbt_reference_values.root_layer);

    // kernel_layer -> kernel & init_ram_fs
    if let Some(ref mut k) = cbt_reference_values.kernel_layer {
        c2sp_fields.extend(get_c2sp_from_kernel_binary_reference_value(&mut k.kernel));
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut k.init_ram_fs));
    }

    // layer1 -> runtime_agent_binary & userspace
    if let Some(ref mut l1) = cbt_reference_values.layer1 {
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut l1.runtime_agent_binary));
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut l1.userspace));
    }

    // layer2 -> binary_mpm & binary_mpms
    if let Some(ref mut l2) = cbt_reference_values.layer2 {
        c2sp_fields.extend(get_c2sp_from_mpm_reference_value(&mut l2.binary_mpm));
        for mpm in &mut l2.binary_mpms {
            c2sp_fields.extend(get_c2sp_from_single_mpm_reference_value(mpm));
        }
    }

    c2sp_fields
}

/// Returns a list of mutable references to all present `c2sp` fields in the
/// given `OakContainersReferenceValues`.
fn get_c2sp_fields_from_oak_containers(
    oc_reference_values: &mut OakContainersReferenceValues,
) -> Vec<&mut C2sptLogProofReferenceValue> {
    let mut c2sp_fields = get_c2sp_fields_from_root_layer(&mut oc_reference_values.root_layer);

    // kernel_layer -> kernel & init_ram_fs
    if let Some(ref mut k) = oc_reference_values.kernel_layer {
        c2sp_fields.extend(get_c2sp_from_kernel_binary_reference_value(&mut k.kernel));
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut k.init_ram_fs));
    }

    // system_layer -> system_image
    if let Some(ref mut s) = oc_reference_values.system_layer {
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut s.system_image));
    }

    // container_layer -> binary & configuration
    if let Some(ref mut c) = oc_reference_values.container_layer {
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut c.binary));
        c2sp_fields.extend(get_c2sp_from_binary_reference_value(&mut c.configuration));
    }

    c2sp_fields
}

/// Returns a list of mutable references to all present `c2sp` fields in the
/// given `Policy`.
fn get_c2sp_fields(policy: &mut Policy) -> Vec<&mut C2sptLogProofReferenceValue> {
    let oak_reference_values = &mut policy.oak_reference_values;
    let shadow = &mut policy.shadow;

    let mut fields = match oak_reference_values.as_mut().and_then(|rv| rv.r#type.as_mut()) {
        Some(reference_values::Type::Cbt(cbt_reference_values)) => {
            get_c2sp_fields_from_cbt(cbt_reference_values)
        }
        Some(reference_values::Type::OakContainers(oc_reference_values)) => {
            get_c2sp_fields_from_oak_containers(oc_reference_values)
        }
        _ => Vec::new(),
    };

    // The shadow layer-2 candidate is verified with the same t-log checks as
    // the main reference values, so it needs the same injected values.
    if let Some(layer2) = shadow.as_mut().and_then(|s| s.layer2.as_mut()) {
        for mpm in &mut layer2.binary_mpms {
            fields.extend(get_c2sp_from_single_mpm_reference_value(mpm));
        }
    }

    fields
}

/// Injects `c2sp_policy` into all `c2sp` fields in the policy.
pub fn inject_c2sp_policy(policy: &mut Policy, c2sp_policy: &str) -> anyhow::Result<()> {
    for c2sp_field in get_c2sp_fields(policy) {
        c2sp_field.policy = c2sp_policy.to_string();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stand-in policy text. `inject_c2sp_policy` stores the string verbatim,
    /// so its content is irrelevant to these tests.
    const TEST_C2SP_POLICY: &str = "test c2sp policy";

    // --- Mock Helpers for get_c2sp_fields Tests ---

    fn mock_binary_ref_value() -> BinaryReferenceValue {
        use oak_proto_rust::oak::attestation::v1::{
            EndorsementReferenceValue, TLogReferenceValues,
        };
        BinaryReferenceValue {
            r#type: Some(binary_reference_value::Type::Endorsement(EndorsementReferenceValue {
                tlog: Some(TLogReferenceValues {
                    c2sp: Some(C2sptLogProofReferenceValue::default()),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }
    }

    fn mock_kernel_binary_ref_value() -> KernelBinaryReferenceValue {
        use oak_proto_rust::oak::attestation::v1::{
            EndorsementReferenceValue, TLogReferenceValues,
        };
        KernelBinaryReferenceValue {
            r#type: Some(kernel_binary_reference_value::Type::Endorsement(
                EndorsementReferenceValue {
                    tlog: Some(TLogReferenceValues {
                        c2sp: Some(C2sptLogProofReferenceValue::default()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )),
        }
    }

    fn mock_mpm_ref_value() -> MpmReferenceValue {
        use oak_proto_rust::oak::attestation::v1::{
            EndorsementReferenceValue, TLogReferenceValues,
        };
        MpmReferenceValue {
            r#type: Some(mpm_reference_value::Type::Endorsement(EndorsementReferenceValue {
                tlog: Some(TLogReferenceValues {
                    c2sp: Some(C2sptLogProofReferenceValue::default()),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }
    }

    #[test]
    fn test_get_c2sp_fields_empty() {
        let mut policy = Policy::default();
        let fields = get_c2sp_fields(&mut policy);
        assert!(fields.is_empty());
    }

    #[test]
    #[allow(deprecated)]
    fn test_get_c2sp_fields_extracts_all_layers() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, CbLayer1TransparentReferenceValues,
            CbLayer2TransparentReferenceValues, CbTransparentReferenceValues,
            IntelTdxReferenceValues, KernelLayerReferenceValues, ReferenceValues,
            RootLayerReferenceValues,
        };

        // Populate all 8 CBT C2SP locations across the 4 layers, including two
        // repeated layer-2 MPM entries, for 9 fields total.
        let mut policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    // Root Layer
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev: Some(AmdSevReferenceValues {
                            stage0: Some(mock_binary_ref_value()),
                            ..Default::default()
                        }),
                        intel_tdx: Some(IntelTdxReferenceValues {
                            stage0: Some(mock_binary_ref_value()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    // Kernel Layer
                    kernel_layer: Some(KernelLayerReferenceValues {
                        kernel: Some(mock_kernel_binary_ref_value()),
                        init_ram_fs: Some(mock_binary_ref_value()),
                        ..Default::default()
                    }),
                    // Layer 1
                    layer1: Some(CbLayer1TransparentReferenceValues {
                        runtime_agent_binary: Some(mock_binary_ref_value()),
                        userspace: Some(mock_binary_ref_value()),
                        ..Default::default()
                    }),
                    // Layer 2
                    layer2: Some(CbLayer2TransparentReferenceValues {
                        #[allow(deprecated)]
                        binary_mpm: Some(mock_mpm_ref_value()),
                        binary_mpms: vec![mock_mpm_ref_value(), mock_mpm_ref_value()],
                    }),
                })),
            }),
            ..Default::default()
        };

        // 2. Invoke get_c2sp_fields
        let fields = get_c2sp_fields(&mut policy);

        // Assert all 9 fields across the 4 layers were extracted: 2 in root
        // layer (AMD SEV-SNP and Intel TDX stage zero), 2 in kernel layer, 2
        // in layer 1, and 3 in layer 2 (deprecated single MPM plus 2 repeated
        // MPM entries).
        assert_eq!(fields.len(), 9);
    }

    #[test]
    fn test_get_c2sp_fields_oak_containers_extracts_all_layers() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, ContainerLayerReferenceValues, IntelTdxReferenceValues,
            KernelLayerReferenceValues, OakContainersReferenceValues, ReferenceValues,
            RootLayerReferenceValues, SystemLayerReferenceValues,
        };

        let mut policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::OakContainers(OakContainersReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev: Some(AmdSevReferenceValues {
                            stage0: Some(mock_binary_ref_value()),
                            ..Default::default()
                        }),
                        intel_tdx: Some(IntelTdxReferenceValues {
                            stage0: Some(mock_binary_ref_value()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    kernel_layer: Some(KernelLayerReferenceValues {
                        kernel: Some(mock_kernel_binary_ref_value()),
                        init_ram_fs: Some(mock_binary_ref_value()),
                        ..Default::default()
                    }),
                    system_layer: Some(SystemLayerReferenceValues {
                        system_image: Some(mock_binary_ref_value()),
                    }),
                    container_layer: Some(ContainerLayerReferenceValues {
                        binary: Some(mock_binary_ref_value()),
                        configuration: Some(mock_binary_ref_value()),
                    }),
                })),
            }),
            ..Default::default()
        };

        let fields = get_c2sp_fields(&mut policy);
        assert_eq!(fields.len(), 7);
    }

    #[test]
    #[allow(deprecated)]
    fn test_get_c2sp_fields_partially_populated() {
        use oak_proto_rust::oak::attestation::v1::{
            CbLayer2TransparentReferenceValues, CbTransparentReferenceValues,
            KernelLayerReferenceValues, ReferenceValues,
        };

        // 1. Construct a Policy where only some layers and fields are
        //    populated:
        //    - root_layer is None
        //    - kernel_layer: kernel is Some, init_ram_fs is None
        //    - layer1 is None
        //    - layer2 is Some
        let mut policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    root_layer: None,
                    kernel_layer: Some(KernelLayerReferenceValues {
                        kernel: Some(mock_kernel_binary_ref_value()),
                        init_ram_fs: None,
                        ..Default::default()
                    }),
                    layer1: None,
                    layer2: Some(CbLayer2TransparentReferenceValues {
                        #[allow(deprecated)]
                        binary_mpm: Some(mock_mpm_ref_value()),
                        binary_mpms: vec![mock_mpm_ref_value()],
                    }),
                })),
            }),
            ..Default::default()
        };

        // 2. Invoke get_c2sp_fields
        let fields = get_c2sp_fields(&mut policy);

        // 3. Assert exactly 3 fields extracted: 1 (kernel) + 1 (binary_mpm) + 1
        //    (binary_mpms)
        assert_eq!(fields.len(), 3);
    }

    #[test]
    fn test_inject_c2sp_policy_success() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, BinaryReferenceValue, CbTransparentReferenceValues,
            EndorsementReferenceValue, ReferenceValues, RootLayerReferenceValues,
            TLogReferenceValues,
        };

        // 1. Construct the initial Policy with one of the layers populated
        let mut policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev: Some(AmdSevReferenceValues {
                            stage0: Some(mock_binary_ref_value()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };

        // 2. Invoke the public API
        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        // 3. Construct the expected Policy object (with the c2sp policy
        //    injected)
        let expected_policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev: Some(AmdSevReferenceValues {
                            stage0: Some(BinaryReferenceValue {
                                r#type: Some(binary_reference_value::Type::Endorsement(
                                    EndorsementReferenceValue {
                                        tlog: Some(TLogReferenceValues {
                                            c2sp: Some(C2sptLogProofReferenceValue {
                                                policy: TEST_C2SP_POLICY.to_string(),
                                            }),
                                            ..Default::default()
                                        }),
                                        ..Default::default()
                                    },
                                )),
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };

        // 4. Assert that the mutated policy matches the expected policy exactly
        assert_eq!(policy, expected_policy);
    }

    #[test]
    fn test_inject_c2sp_policy_no_c2sp_fields() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, CbTransparentReferenceValues, ReferenceValues,
            RootLayerReferenceValues,
        };

        // Construct a policy with skip {} (no tlog, hence no c2sp)
        let mut policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev: Some(AmdSevReferenceValues { ..Default::default() }),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };

        let initial_policy = policy.clone();

        // Invoke the public API
        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        // Assert that the policy was not modified at all
        assert_eq!(policy, initial_policy);
    }

    #[test]
    fn test_inject_c2sp_policy_includes_shadow_layer2() {
        use avs_proto_rust::avs::ShadowPolicy;
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, CbLayer2TransparentReferenceValues,
            CbTransparentReferenceValues, ReferenceValues, RootLayerReferenceValues,
        };

        // A policy with C2SP fields in both the main reference values and the
        // shadow layer-2 candidate.
        let mut policy = Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev: Some(AmdSevReferenceValues {
                            stage0: Some(mock_binary_ref_value()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            shadow: Some(ShadowPolicy {
                layer2: Some(CbLayer2TransparentReferenceValues {
                    binary_mpms: vec![mock_mpm_ref_value(), mock_mpm_ref_value()],
                    ..Default::default()
                }),
            }),
            ..Default::default()
        };

        assert_eq!(get_c2sp_fields(&mut policy).len(), 3);

        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        let fields = get_c2sp_fields(&mut policy);
        assert_eq!(fields.len(), 3);
        for field in fields {
            assert_eq!(field.policy, TEST_C2SP_POLICY);
        }
    }

    fn skipped_binary_ref_value() -> BinaryReferenceValue {
        use oak_proto_rust::oak::attestation::v1::SkipVerification;
        BinaryReferenceValue {
            r#type: Some(binary_reference_value::Type::Skip(SkipVerification {})),
        }
    }

    fn expected_c2sp_binary_ref_value(policy: &str) -> BinaryReferenceValue {
        use oak_proto_rust::oak::attestation::v1::{
            EndorsementReferenceValue, TLogReferenceValues,
        };
        BinaryReferenceValue {
            r#type: Some(binary_reference_value::Type::Endorsement(EndorsementReferenceValue {
                tlog: Some(TLogReferenceValues {
                    c2sp: Some(C2sptLogProofReferenceValue { policy: policy.to_string() }),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }
    }

    fn cbt_root_layer_policy(
        amd_sev: Option<oak_proto_rust::oak::attestation::v1::AmdSevReferenceValues>,
        intel_tdx: Option<oak_proto_rust::oak::attestation::v1::IntelTdxReferenceValues>,
    ) -> Policy {
        use oak_proto_rust::oak::attestation::v1::{
            CbTransparentReferenceValues, ReferenceValues, RootLayerReferenceValues,
        };
        Policy {
            oak_reference_values: Some(ReferenceValues {
                r#type: Some(reference_values::Type::Cbt(CbTransparentReferenceValues {
                    root_layer: Some(RootLayerReferenceValues {
                        amd_sev,
                        intel_tdx,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_inject_c2sp_policy_cbt_amd_and_tdx_stage0() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, IntelTdxReferenceValues,
        };

        let mut policy = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(mock_binary_ref_value()),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues {
                stage0: Some(mock_binary_ref_value()),
                ..Default::default()
            }),
        );

        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        let expected = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(expected_c2sp_binary_ref_value(TEST_C2SP_POLICY)),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues {
                stage0: Some(expected_c2sp_binary_ref_value(TEST_C2SP_POLICY)),
                ..Default::default()
            }),
        );
        assert_eq!(policy, expected);
    }

    #[test]
    fn test_inject_c2sp_policy_cbt_tdx_stage0_amd_omitted() {
        use oak_proto_rust::oak::attestation::v1::IntelTdxReferenceValues;

        let mut policy = cbt_root_layer_policy(
            None,
            Some(IntelTdxReferenceValues {
                stage0: Some(mock_binary_ref_value()),
                ..Default::default()
            }),
        );

        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        let expected = cbt_root_layer_policy(
            None,
            Some(IntelTdxReferenceValues {
                stage0: Some(expected_c2sp_binary_ref_value(TEST_C2SP_POLICY)),
                ..Default::default()
            }),
        );
        assert_eq!(policy, expected);
    }

    #[test]
    fn test_inject_c2sp_policy_cbt_tdx_stage0_amd_skipped() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, IntelTdxReferenceValues,
        };

        let mut policy = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(skipped_binary_ref_value()),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues {
                stage0: Some(mock_binary_ref_value()),
                ..Default::default()
            }),
        );

        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        let expected = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(skipped_binary_ref_value()),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues {
                stage0: Some(expected_c2sp_binary_ref_value(TEST_C2SP_POLICY)),
                ..Default::default()
            }),
        );
        assert_eq!(policy, expected);
    }

    #[test]
    fn test_inject_c2sp_policy_cbt_amd_stage0_tdx_default() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, IntelTdxReferenceValues,
        };

        let mut policy = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(mock_binary_ref_value()),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues::default()),
        );

        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        let expected = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(expected_c2sp_binary_ref_value(TEST_C2SP_POLICY)),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues::default()),
        );
        assert_eq!(policy, expected);
    }

    #[test]
    fn test_inject_c2sp_policy_cbt_amd_stage0_tdx_skipped() {
        use oak_proto_rust::oak::attestation::v1::{
            AmdSevReferenceValues, IntelTdxReferenceValues,
        };

        let mut policy = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(mock_binary_ref_value()),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues {
                stage0: Some(skipped_binary_ref_value()),
                ..Default::default()
            }),
        );

        inject_c2sp_policy(&mut policy, TEST_C2SP_POLICY).expect("failed to inject c2sp policy");

        let expected = cbt_root_layer_policy(
            Some(AmdSevReferenceValues {
                stage0: Some(expected_c2sp_binary_ref_value(TEST_C2SP_POLICY)),
                ..Default::default()
            }),
            Some(IntelTdxReferenceValues {
                stage0: Some(skipped_binary_ref_value()),
                ..Default::default()
            }),
        );
        assert_eq!(policy, expected);
    }
}
