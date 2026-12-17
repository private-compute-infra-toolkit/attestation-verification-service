# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@rules_rust//rust:defs.bzl", "rust_binary", "rust_library", "rust_test")
load("//avs_server/policies:policy_bundle.bzl", "policy_bundle")

package(
    default_visibility = ["//visibility:public"],
)

rust_binary(
    name = "bundle_policies",
    srcs = ["bundle_policies.rs"],
    deps = [
        "//avs_server/proto_rust:avs_proto_rust",
        "@oak_crates_index//:prost",
    ],
)

policy_bundle(
    name = "policy_bundle",
    policies = [
        "//avs_server/policies/encrypted_zone:policy_binarypb",
        "//avs_server/policies/encrypted_zone:policy_nonprod_binarypb",
        "//avs_server/policies/prober:policy_binarypb",
        "//avs_server/policies/prober_ez:policy_binarypb",
        "//avs_server/policies/development:policy_binarypb",
        "//avs_server/policies/development_oak_containers:policy_binarypb",
        "//avs_server/policies/platform_release_test:policy_binarypb",
        "//avs_server/policies/pa-014c68966d:policy_binarypb",
        "//avs_server/policies/pa-014c68966d:policy_nonprod_binarypb",
        "//avs_server/policies/pa-2481dfc23b:policy_binarypb",
        "//avs_server/policies/pa-2481dfc23b:policy_nonprod_binarypb",
        "//avs_server/policies/pa-3b327f803b:policy_binarypb",
        "//avs_server/policies/pa-3b327f803b:policy_labs_binarypb",
        "//avs_server/policies/pa-45468cbcc9:policy_binarypb",
        "//avs_server/policies/pa-45468cbcc9:policy_nonprod_binarypb",
        "//avs_server/policies/pa-bfee2c4a65:policy_binarypb",
        "//avs_server/policies/pa-bfee2c4a65:policy_nonprod_binarypb",
        "//avs_server/policies/pa-c7c1fb936d:policy_binarypb",
        "//avs_server/policies/pa-c7c1fb936d:policy_nonprod_binarypb",
        "//avs_server/policies/pa-eba5b05bf8:policy_binarypb",
        "//avs_server/policies/pa-eba5b05bf8:policy_nonprod_binarypb",
    ],
)

rust_library(
    name = "policies",
    srcs = [
        "c2sp.rs",
        "certs.rs",
        "pes.rs",
        "policy.rs",
    ],
    compile_data = [
        "prod-verifier.policy",
        ":policy_bundle",
    ],
    crate_root = "policy.rs",
    deps = [
        "//avs_server/proto_rust:avs_proto_rust",
        "@crates//:glob",
        "@crates//:x509-cert",
        "@oak//oak_proto_rust",
        "@oak_crates_index//:anyhow",
        "@oak_crates_index//:prost",
        "@oak_crates_index//:prost-types",
    ],
)

rust_test(
    name = "policies_test",
    size = "small",
    crate = ":policies",
    deps = [
        "@oak//oak_attestation_verification",
        "@oak//oak_attestation_verification:test_util",
        "@oak_crates_index//:tempfile",
    ],
)
