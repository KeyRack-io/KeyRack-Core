// Copyright 2026 KeyRack Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An unreachable PDP refuses the operation; it never falls back to allow.

use super::*;
use keyrack_service::pdp_grpc::GrpcPdpClient;
use keyrack_service::pdp_http::HttpPdpClient;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(2);

/// A loopback address with nothing listening on it.
fn closed_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("local addr")
}

async fn assert_refused(pdp: Arc<dyn PolicyDecisionPoint>) {
    let state = build_test_state_with(pdp, Arc::new(CapturingSink::new()));
    let svc = keyrack_service::grpc::KeyServiceImpl::new(state);

    let create = svc
        .create_key(Request::new(proto::CreateKeyRequest {
            key_spec: proto::KeySpec::Aes256.into(),
            description: "pdp unreachable".into(),
            ..Default::default()
        }))
        .await
        .expect_err("CreateKey must be refused while the PDP is unreachable");
    assert_eq!(create.code(), tonic::Code::Internal);
    assert_eq!(create.message(), "authorization service unavailable");

    let encrypt = svc
        .encrypt(Request::new(proto::EncryptRequest {
            key_id: "lid_".to_owned() + &"ab".repeat(32),
            plaintext: b"hello".to_vec(),
            ..Default::default()
        }))
        .await
        .expect_err("Encrypt must be refused while the PDP is unreachable");
    assert_eq!(encrypt.code(), tonic::Code::Internal);
}

#[tokio::test]
async fn unreachable_http_pdp_refuses_operations() {
    let client = HttpPdpClient::new(
        format!("http://{}/authorize", closed_addr()),
        TIMEOUT,
        None,
        None,
        None,
    )
    .expect("client");
    assert_refused(Arc::new(client)).await;
}

#[tokio::test]
async fn unreachable_grpc_pdp_refuses_operations() {
    let client = GrpcPdpClient::new(
        format!("http://{}", closed_addr()),
        TIMEOUT,
        None,
        None,
        None,
    )
    .expect("client");
    assert_refused(Arc::new(client)).await;
}
