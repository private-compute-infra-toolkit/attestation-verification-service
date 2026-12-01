//
// Copyright 2025 Google LLC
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

use anyhow::Context;
use avs_proto_rust::avs::attestation_verification_server::AttestationVerificationServer;
use avs_server_lib::config::AppConfig;
use avs_server_lib::server::AttestationVerificationService;
use log::{info, warn};
use oak_sdk_containers::{default_orchestrator_channel, OakObserver, OrchestratorClient};
use std::sync::Arc;
use tca_common::TcaClient;
use tca_oak::OakTcaClient;
use tonic::transport::Server;
use tonic::Status;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp(None)
        .write_style(env_logger::WriteStyle::Never)
        .init();
    info!("AVS: Starting main...");
    info!("AVS: Building orchestrator channel");
    let orchestrator_channel =
        default_orchestrator_channel().await.context("failed to create orchestrator channel")?;

    info!("AVS: Building orchestrator client");
    let mut orchestrator_client = OrchestratorClient::create(&orchestrator_channel);

    let config_string = String::from_utf8(orchestrator_client.get_application_config().await?)?;
    info!("AVS: Application config string: {}", config_string);
    let config: AppConfig = if config_string.is_empty() {
        AppConfig::default()
    } else {
        serde_json::from_str(&config_string).context("failed to parse application config")?
    };

    info!("AVS: use_self_signed_cert: {}", config.use_self_signed_cert);
    info!("AVS: enable_cbt_intel_tdx: {}", config.enable_cbt_intel_tdx);

    info!("AVS: Initializing OakObserver at {}", config.otlp_endpoint);
    let _observer =
        match OakObserver::create(config.otlp_endpoint.clone(), "avs_server", Vec::new()) {
            Ok(observer) => {
                info!("AVS: OakObserver initialized successfully");
                Some(observer)
            }
            Err(e) => {
                warn!("AVS: Failed to initialize OakObserver, metrics disabled: {:?}", e);
                None
            }
        };

    let layer2_shadow_context = if config.layer2_shadow_enabled {
        info!("AVS: Layer-2 shadow evaluation enabled");
        let metrics = if let Some(ref observer) = _observer {
            info!("AVS: Layer-2 shadow metrics initialized with OakObserver meter");
            Some(Arc::new(avs_server_lib::layer2_shadow::ShadowMetrics::new(&observer.meter)))
        } else {
            None
        };
        avs_server_lib::layer2_shadow::Layer2ShadowContext::new(
            avs_server_lib::layer2_shadow::ShadowSettings { enabled: true },
            metrics,
        )
    } else {
        info!("AVS: Layer-2 shadow evaluation disabled");
        avs_server_lib::layer2_shadow::Layer2ShadowContext::default()
    };

    info!("AVS: Creating AttestationVerificationService");
    let tca_client: Option<Arc<dyn TcaClient>> = if !config.use_self_signed_cert {
        let tca_endpoint = config.tca_endpoint;
        info!("AVS: TCA endpoint: \"{}\"", tca_endpoint);
        info!("AVS: Initializing OakTcaClient...");
        let tca_client = Arc::new(
            OakTcaClient::create(&tca_endpoint)
                .await
                .map_err(|e| Status::internal(format!("Failed to create tca_client: {}", e)))?,
        );
        info!("AVS: OakTcaClient initialized.");
        Some(tca_client)
    } else {
        None
    };

    let policies_config = avs_server_lib::policies::PoliciesConfig {
        include_development_policy: config.include_development_policy,
        enable_c2sp_tlog: config.enable_c2sp_tlog,
        enable_cbt_intel_tdx: config.enable_cbt_intel_tdx,
    };
    let attestation_verification_service = AttestationVerificationService::new_with_options(
        tca_client,
        policies_config,
        layer2_shadow_context,
    );
    info!("AVS: AttestationVerificationService created.");

    info!("AVS: Building gRPC server...");
    let addr = "[::]:8080".parse()?;
    let server = Server::builder()
        .add_service(AttestationVerificationServer::new(attestation_verification_service))
        .serve(addr);

    info!("AVS: Notifying orchestrator client");
    orchestrator_client.notify_app_ready().await.context("failed to notify that app is ready")?;

    info!("AVS: AVS enclave is listening on {}", addr);

    info!("AVS: Starting server future...");
    server.await?;

    info!("AVS: Server execution finished.");
    Ok(())
}
