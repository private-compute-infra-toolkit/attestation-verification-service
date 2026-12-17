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

use std::collections::HashMap;
use std::sync::OnceLock;

use avs_proto_rust::avs::{Policy, PolicyBundle};
use prost::Message;

pub mod c2sp;
mod certs;
pub mod pes;

// Embedded policy bundle generated at build time.
const POLICY_BUNDLE: &[u8] = include_bytes!("policy_bundle.binarypb");

/// Decodes a `PolicyBundle` binarypb and builds a map of policy name to Policy.
///
/// Used by both prod and google_internal policy modules to avoid code
/// duplication.
pub fn build_policy_registry(bundle_bytes: &[u8]) -> HashMap<String, Policy> {
    let bundle = PolicyBundle::decode(bundle_bytes).expect("failed to decode policy bundle");
    bundle
        .policies
        .into_iter()
        .filter(|p| !p.name.is_empty())
        .map(|p| (p.name.clone(), p))
        .collect()
}

/// Returns the lazily-initialized policy registry.
fn policy_registry() -> &'static HashMap<String, Policy> {
    static REGISTRY: OnceLock<HashMap<String, Policy>> = OnceLock::new();
    REGISTRY.get_or_init(|| build_policy_registry(POLICY_BUNDLE))
}

/// Returns the list of all registered embedded policy names in sorted order.
pub fn list_policy_names() -> Vec<String> {
    let mut names: Vec<String> = policy_registry().keys().cloned().collect();
    names.sort();
    names
}

/// Configuration options for looking up and validating policies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoliciesConfig {
    pub include_development_policy: bool,
    /// Enables verification of C2SP transparency log inclusion proofs.
    pub enable_c2sp_tlog: bool,
    /// Enables Intel TDX attestation verification for CBT policies.
    pub enable_cbt_intel_tdx: bool,
}

/// Returns the `Policy` associated with the given policy name.
pub fn get_policy(name: &str) -> anyhow::Result<Policy> {
    get_policy_with_config(name, &PoliciesConfig::default())
}

/// Returns the `Policy` associated with the given policy name and
/// configuration options.
pub fn get_policy_with_config(name: &str, config: &PoliciesConfig) -> anyhow::Result<Policy> {
    get_policy_with_config_and_c2sp_policy(name, config, c2sp::PROD_VERIFIER_POLICY)
}

/// Development policies gated by `PoliciesConfig::include_development_policy`.
const DEVELOPMENT_POLICIES: &[&str] = &["development", "development_oak_containers"];

/// Returns the `Policy` associated with the given policy name and
/// configuration options, injecting `c2sp_policy` into every C2SP tlog
/// reference value it contains.
pub fn get_policy_with_config_and_c2sp_policy(
    name: &str,
    config: &PoliciesConfig,
    c2sp_policy: &str,
) -> anyhow::Result<Policy> {
    if DEVELOPMENT_POLICIES.contains(&name) && !config.include_development_policy {
        anyhow::bail!("policy not supported: {}", name);
    }

    let mut policy = policy_registry()
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("unrecognized policy name: {}", name))?;

    pes::inject_pes_keys(&mut policy, std::time::SystemTime::now())?;
    if config.enable_c2sp_tlog {
        c2sp::inject_c2sp_policy(&mut policy, c2sp_policy)?;
    }

    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_policy_encrypted_zone_returns_valid_policy() {
        let policy = get_policy("encrypted_zone").expect("failed to get policy");
        assert_eq!(policy.name, "encrypted_zone");
        assert_eq!(policy.workload_name, "encrypted-zone");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-frontend");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_frontend_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-frontend-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-frontend-nonprod");
        assert_eq!(policy.workload_name, "pa-frontend-nonprod");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-frontend-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_prober_returns_valid_policy() {
        let policy = get_policy("prober").expect("failed to get policy");
        assert_eq!(policy.name, "prober");
        assert_eq!(policy.workload_name, "attestation-verification-service-prober");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "prober");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_prober_ez_returns_valid_policy() {
        let policy = get_policy("prober_ez").expect("failed to get policy");
        assert_eq!(policy.name, "prober_ez");
        assert_eq!(policy.workload_name, "attestation-verification-service-prober-ez");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "prober");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_014c68966d_returns_valid_policy() {
        let policy = get_policy("pa-014c68966d").expect("failed to get policy");
        assert_eq!(policy.name, "pa-014c68966d");
        assert_eq!(policy.workload_name, "pa-014c68966d");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-014c68966d");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_014c68966d_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-014c68966d-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-014c68966d-nonprod");
        assert_eq!(policy.workload_name, "pa-014c68966d-nonprod");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-014c68966d-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_2481dfc23b_returns_valid_policy() {
        let policy = get_policy("pa-2481dfc23b").expect("failed to get policy");
        assert_eq!(policy.name, "pa-2481dfc23b");
        assert_eq!(policy.workload_name, "pa-2481dfc23b");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-2481dfc23b");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_2481dfc23b_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-2481dfc23b-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-2481dfc23b-nonprod");
        assert_eq!(policy.workload_name, "pa-2481dfc23b-nonprod");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-2481dfc23b-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_3b327f803b_returns_valid_policy() {
        let policy = get_policy("pa-3b327f803b").expect("failed to get policy");
        assert_eq!(policy.name, "pa-3b327f803b");
        assert_eq!(policy.workload_name, "pa-3b327f803b");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-3b327f803b");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_0c3cd2fbe3_returns_valid_policy() {
        let policy = get_policy("pa-0c3cd2fbe3").expect("failed to get policy");
        assert_eq!(policy.name, "pa-0c3cd2fbe3");
        assert_eq!(policy.workload_name, "pa-3b327f803b");
        assert!(policy.enforce_strict_layer2);
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-3b327f803b");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_45468cbcc9_returns_valid_policy() {
        let policy = get_policy("pa-45468cbcc9").expect("failed to get policy");
        assert_eq!(policy.name, "pa-45468cbcc9");
        assert_eq!(policy.workload_name, "pa-45468cbcc9");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-45468cbcc9");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_45468cbcc9_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-45468cbcc9-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-45468cbcc9-nonprod");
        assert_eq!(policy.workload_name, "pa-45468cbcc9-nonprod");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-45468cbcc9-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_bfee2c4a65_returns_valid_policy() {
        let policy = get_policy("pa-bfee2c4a65").expect("failed to get policy");
        assert_eq!(policy.name, "pa-bfee2c4a65");
        assert_eq!(policy.workload_name, "pa-bfee2c4a65");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-bfee2c4a65");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_bfee2c4a65_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-bfee2c4a65-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-bfee2c4a65-nonprod");
        assert_eq!(policy.workload_name, "pa-bfee2c4a65-nonprod");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-bfee2c4a65-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_c7c1fb936d_returns_valid_policy() {
        let policy = get_policy("pa-c7c1fb936d").expect("failed to get policy");
        assert_eq!(policy.name, "pa-c7c1fb936d");
        assert_eq!(policy.workload_name, "pa-c7c1fb936d");
        assert!(policy.enforce_strict_layer2);
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-frontend");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_c7c1fb936d_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-c7c1fb936d-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-c7c1fb936d-nonprod");
        assert_eq!(policy.workload_name, "pa-c7c1fb936d-nonprod");
        assert!(policy.enforce_strict_layer2);
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-frontend-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_eba5b05bf8_returns_valid_policy() {
        let policy = get_policy("pa-eba5b05bf8").expect("failed to get policy");
        assert_eq!(policy.name, "pa-eba5b05bf8");
        assert_eq!(policy.workload_name, "pa-eba5b05bf8");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-eba5b05bf8");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_pa_eba5b05bf8_nonprod_returns_valid_policy() {
        let policy = get_policy("pa-eba5b05bf8-nonprod").expect("failed to get policy");
        assert_eq!(policy.name, "pa-eba5b05bf8-nonprod");
        assert_eq!(policy.workload_name, "pa-eba5b05bf8-nonprod");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "pa-eba5b05bf8-nonprod");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_development_returns_error() {
        let result = get_policy_with_config(
            "development",
            &PoliciesConfig { include_development_policy: false, ..Default::default() },
        );
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().to_string(), "policy not supported: development");
    }

    #[test]
    fn get_policy_development_enabled_returns_valid_policy() {
        let policy = get_policy_with_config(
            "development",
            &PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .expect("failed to get policy");
        assert_eq!(policy.name, "development");
        assert_eq!(policy.workload_name, "unendorsed-development");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "dev");
        assert!(policy.oak_reference_values.is_some());
    }

    #[test]
    fn get_policy_development_oak_containers_returns_error() {
        let result = get_policy_with_config(
            "development_oak_containers",
            &PoliciesConfig { include_development_policy: false, ..Default::default() },
        );
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "policy not supported: development_oak_containers"
        );
    }

    #[test]
    fn get_policy_development_oak_containers_enabled() {
        use oak_proto_rust::oak::attestation::v1::reference_values;

        let policy = get_policy_with_config(
            "development_oak_containers",
            &PoliciesConfig { include_development_policy: true, ..Default::default() },
        )
        .expect("failed to get policy");
        assert_eq!(policy.name, "development_oak_containers");
        assert_eq!(policy.workload_name, "unendorsed-development");
        let op = policy.operator_policy.expect("missing operator_policy");
        assert_eq!(op.rules.len(), 1);
        assert_eq!(op.rules[0].domain, "prod.google.com");
        assert_eq!(op.rules[0].role, "dev");
        assert!(matches!(
            policy.oak_reference_values.and_then(|rv| rv.r#type),
            Some(reference_values::Type::OakContainers(_))
        ));
    }

    #[test]
    fn get_policy_unrecognized_returns_error() {
        let result = get_policy("nonexistent_policy");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().to_string(), "unrecognized policy name: nonexistent_policy");
    }

    #[test]
    fn policies_config_defaults_disable_cbt_intel_tdx() {
        assert!(!PoliciesConfig::default().enable_cbt_intel_tdx);
    }
}
