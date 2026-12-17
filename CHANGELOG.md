# Changelog

All notable changes to this project will be documented in this file. See [commit-and-tag-version](https://github.com/absolute-version/commit-and-tag-version) for commit guidelines.

## 1.13.0 (2026-12-17)


### Features

* Add dev-pa-a98f59d036 to dev policy
* **policies:** add Oak Containers dev policy
* **policies:** add pa-0c3cd2fbe3 policy
* **policies:** add pa-c7c1fb936d policies
* **policies:** enforce strict layer 2 on clean policies
* **policies:** enforce strict layer 2 on encrypted_zone


### Dependencies

* **deps:** Update policies (diff hash: 03c923d2)
* **deps:** Update policies (diff hash: 4b7ad926)
* **deps:** Update policies (diff hash: 77bd4d33)
* **deps:** Update policies (diff hash: 993263fe)
* **deps:** Update policies (diff hash: a6a58f1f)
* **deps:** Update policies (diff hash: ba4b44ee)
* **deps:** Update policies (diff hash: bdfb00ca)

## 1.12.0 (2026-12-10)


### Dependencies

* **deps:** Update policies (diff hash: 502ad66d)
* **deps:** Update policies (diff hash: c64cba41)
* **deps:** Update policies (diff hash: e0ba99f9)


### Features

* **policies:** enforce strict layer 2 for development
* **policies:** enforce strict layer 2 for platform_release_test
* **policies:** require strict layer 2 for new policies

## 1.11.0 (2026-12-03)


### Dependencies

* **deps:** Update policies (diff hash: d6947fd5)

## 1.10.0 (2026-12-01)


### Dependencies

* **deps:** update Oak pin to f07cdb503
* **deps:** Update policies (diff hash: abc47fd2)
* **deps:** Update policies (diff hash: c164f4e7)
* **deps:** Update policies (diff hash: dca0956e)
* **deps:** Update tlog policies (diff hash: f4c87fa6)


### Features

* **csr:** gate CBT Intel TDX behind enable_cbt_intel_tdx config
* **csr:** support Intel TDX in CbTransparentReferenceValues
* **policies:** add platform_release_test policy
* **policies:** enforce strict layer 2 for Private Agency prod
* **policies:** inject C2SP and PES config into CBT Intel TDX stage 0

## 1.9.0 (2026-11-23)


### Dependencies

* **deps:** Update PES root certificates (diff hash: 326d7074)
* **deps:** Update policies (diff hash: ac02b356)


### Features

* **policies:** enforce strict layer 2 for Private Agency nonprod
* **policies:** Ignore out-of-validity PES certs


### Bug Fixes

* **policies:** inject t-log keys into shadow layer-2 candidates

## 1.8.0 (2026-11-19)


### Dependencies

* **deps:** Update PES root certificates (diff hash: de02dbca)
* **deps:** Update policies (diff hash: 30f702b4)
* **deps:** Update policies (diff hash: 664b530e)
* **deps:** Update policies (diff hash: 743dd3e7)
* **deps:** Update tlog policies (diff hash: 962675f8)


### Features

* add 5-minute notBefore delay for AVS certificates
* **policies:** add prod encrypted_zone layer-2 shadow candidate
* **policies:** add prod pa-3b327f803b layer-2 shadow candidate
* **policies:** add staging prober_ez layer-2 shadow candidate
* **policies:** enforce strict layer 2 for prober

## 1.7.0 (2026-11-12)


### Features

* **policies:** use paic-release-bot publisher

## 1.6.0 (2026-11-10)


### Dependencies

* **deps:** update Oak pin to 175e9d08
* **deps:** Update policies (diff hash: 2e20c078)
* **deps:** Update policies (diff hash: 4e24f634)


### Features

* Add avs_client Oak workload library
* add dev-pa-45468cbcc9 to dev policy
* add pa-3b327f803b production attestation policy
* **layer2:** add AvsLayer2Policy enforcement wrapper
* **layer2:** add package/slot inventory to shadow evaluation
* **layer2:** add shadow evaluation core
* **layer2:** add shadow metrics
* **metrics:** enable OTLP metrics infrastructure via OakObserver
* **pes:** Support loading multiple certs from root_certificates.pem
* **policy:** add shadow and enforcement policy schema and config
* **server:** wire Layer-2 shadow and enforcement into CSR pipeline

## 1.5.0 (2026-11-05)


### Dependencies

* **deps:** Update policies (diff hash: c9953dac)
* **deps:** Update policies (diff hash: d78d9be8)

## 1.4.0 (2026-10-29)


### Dependencies

* **deps:** Update policies (diff hash: 9b414aff)


### Features

* add dev-pa-3b327f803b role to development policy
* Add Oak Containers CSR verification
* add pa-014c68966d production/nonprod attestation policy
* add pa-2481dfc23b production/nonprod attestation policy
* add pa-45468cbcc9 nonprod attestation policy
* add pa-bfee2c4a65 production/nonprod attestation policy
* add pa-eba5b05bf8 production/nonprod attestation policy
* add pa-frontend-nonprod attestation policy

## 1.3.0 (2026-10-21)


### Features

* enable dev policy by default

## 1.2.0 (2026-10-16)


### Dependencies

* **deps:** Update policies (diff hash: c2eceb9e)
* **deps:** Update tlog policies (diff hash: 439703ee)
* **deps:** Update tlog policies (diff hash: 5ee9f0dc)
* **deps:** Update tlog policies (diff hash: bbad259a)


### Features

* add dev-pa-014c68966d to dev policy
* add dev-pa-2481dfc23b to dev policy
* add dev-pa-eba5b05bf8 to dev policy
* add pa-45468cbcc9 production attestation policy
* add pa-45468cbcc9 staging attestation policy
* add prober_ez policy for EZified AVS prober

## 1.1.0 (2026-10-01)


### Features

* return t-log verification results in CertifyAttestationResponse

## 1.0.0 (2026-09-24)


### ⚠ BREAKING CHANGES

* Remove Private Aratea policy

### Features

* Remove Private Aratea policy

## 0.16.0 (2026-09-15)


### Dependencies

* **deps:** Update policies (diff hash: 5fc3e54d)
* **deps:** update the EZ policy from head

## 0.15.0 (2026-09-08)


### Dependencies

* **deps:** update binary checksums and policies
* **deps:** Update Oak dependency
* **deps:** update Oak pin to 973bf96c
* **deps:** Update policies (diff hash: 6d564ea1)
* **deps:** Update policies (diff hash: f9243808)


### Features

* compile C2SP tlog verification into the staging enclave
* replace toolchains_llvm with toolchains_llvm_bootstrapped

## 0.14.0 (2026-08-27)


### Dependencies

* **deps:** Update policies (diff hash: 310ae365)


### Bug Fixes

* mark SAN extension as critical in generated certificates

## 0.13.0 (2026-08-24)


### Dependencies

* **deps:** Update Oak dependency
* **deps:** Update tlog policies (diff hash: c074fde8)


### Features

* accept C2SP proofs in the tlog policies
* set certificate validity based on endorsments validity


### Bug Fixes

* keep refreshed tlog policies non-executable

## 0.12.0 (2026-08-18)


### Features

* add a feature flag for tlog verification
* Add Encrypted Zone staging policy
* auto-register policies by name from build rules
* embed a per-environment tlog policy
* introduce policy name field in Policy proto and textprotos
* support certification parameters in requests

## 0.11.0 (2026-08-07)


### Dependencies

* **deps:** Update DevKit to release-3.11.0
* **deps:** Update policies (diff hash: 5c224d3b)


### Features

* add c2sp policy behind flag
* validate operator domain and role against policy rules


### Bug Fixes

* Fix heap memory leaking to self-signed cert
* Validate operator_info. Build SAN extension safely

## 0.10.0 (2026-07-27)


### Dependencies

* **deps:** Update PES root certificates (diff hash: 66bc794d)

## 0.9.0 (2026-07-22)


### Features

* AVS sets the Authority Key Identifier extension in issued certs

## 0.8.0 (2026-07-21)


### Dependencies

* **deps:** Update PES root certificates (diff hash: 81d420b5)
* **deps:** Update PES root certificates (diff hash: 97bb3431)


### Features

* bump up oak dependency version
* enable policy enforcement
* migrate policies to binary_mpms ref values
* populate PES keys in runtime_agent
* skip binary_mpms for dev policy
* update AVS prober policy
* update Oak dpendency
* update Oak for updated package verification

## 0.7.0 (2026-07-13)


### Features

* add `all` tlog policy for each policy
* correct Issuer DN in certificates

## 0.6.0 (2026-07-07)


### Features

* add DEVELOPMENT_CB_CERTIFICATE support
* add mTLS and TLS development policy hints
* integrate devkit/check_checksums --update

## 0.5.0 (2026-07-02)


### Dependencies

* **deps:** Update DevKit to release-3.10.0


### Features

* Pass public keys from PES certs to policies
* update issuer name in leaf cert
* update prober workload names in attestation policy

## 0.4.0 (2026-06-29)


### Features

* Define correct default values for application config
* update comments and tests for policies

## 0.3.0 (2026-06-25)


### Features

* Add a function which loads certificates from glob
* add constraints on provisioned cert
* add policy fetcher based on policy hint
* add policy proto and mapping to AVS repo
* Bundle PES cert into OCI image
* introduce EZ and Private Aratea policies
* introduce prober policy
* load reference values to certify workloads
* update reference values for all policies


### Bug Fixes

* Store PES prod certs under prod/ directory in tar

## 0.2.0 (2026-06-18)


### Dependencies

* **deps:** Update DevKit to release-3.9.0


### Features

* add AVS support for issuing DNS role names
* add different key extended use cases
* add operator role in provisioned role


### Bug Fixes

* Preserve specific TCA error codes in AVS server


### Documentation

* Longer description for the purpose of AVS

## 0.1.0 (2026-06-12)


### Features

* Initial release
