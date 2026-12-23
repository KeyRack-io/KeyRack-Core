// Copyright 2026 KeyRack Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An unreachable PDP refuses the operation on both surfaces (gRPC INTERNAL,
//! REST 500 `PdpUnavailable`); it never falls back to allow.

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
    let svc = keyrack_service::grpc::KeyServiceImpl::new(state.clone());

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

    assert_rest_refused(state).await;
}

/// The REST surface refuses the same operations with HTTP 500 and the
/// `PdpUnavailable` error, never a success or a 403.
async fn assert_rest_refused(state: Arc<ServiceState>) {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    let requests = [
        (
            "/v1/keys".to_owned(),
            serde_json::json!({ "key_spec": "AES_256", "description": "pdp unreachable" }),
        ),
        (
            format!("/v1/keys/lid_{}/actions-encrypt", "ab".repeat(32)),
            serde_json::json!({ "plaintext": "aGVsbG8=" }),
        ),
    ];
    for (uri, body) in requests {
        let response = keyrack_service::rest::router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(
            status,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "POST {uri} must be refused while the PDP is unreachable; body: {json}"
        );
        assert_eq!(json["error"], "PdpUnavailable", "POST {uri}; body: {json}");
        assert_eq!(
            json["message"], "authorization service unavailable",
            "POST {uri}; body: {json}"
        );
    }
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
