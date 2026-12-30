use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use flagme_api::AppState;
use flagme_api::audit::Wake;
use flagme_api::rate_limit::Limits;
use http_body_util::BodyExt as _;
use service_core::client::{Channel, channel};
use service_core::contracts::health::{DB, OVERALL};
use service_core::health::{Serving, health_reporter};
use tokio::net::UnixListener;
use tokio::runtime::Runtime;
use tokio_stream::wrappers::UnixListenerStream;
use tower::ServiceExt as _;

const CSRF: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CLIENT_ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

/// iam-Ersatz in eigener Laufzeit: Beim Beenden fallen wie bei einem echten
/// Prozess auch die offenen Verbindungen weg, nicht nur der Listener.
struct Iam(Option<Runtime>);

impl Drop for Iam {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// webauthn-Ersatz ist derselbe Server: Er meldet nur seinen Gesamtzustand.
async fn start_iam(path: &Path, overall: Serving, db: Serving) -> Iam {
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (reporter, health) = health_reporter();
    reporter.set_service_status(OVERALL, overall).await;
    reporter.set_service_status(DB, db).await;
    let runtime = Runtime::new().unwrap();
    runtime.spawn(async move {
        let listener = UnixListener::from_std(listener).unwrap();
        tonic::transport::Server::builder()
            .add_service(health)
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await
            .unwrap();
    });
    Iam(Some(runtime))
}

struct Reply {
    status: StatusCode,
    header_id: String,
    body: serde_json::Value,
}

async fn send(iam: &Channel, method: &str, uri: &str, ids: &[&str]) -> Reply {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("Cookie", format!("__Host-flagme_csrf={CSRF}"))
        .header("X-CSRF-Token", CSRF);
    for id in ids {
        request = request.header("X-Request-ID", *id);
    }
    let state = AppState {
        iam: iam.clone(),
        webauthn: iam.clone(),
        audit: Wake::default(),
        limits: Limits::default(),
    };
    let response = flagme_api::router(state)
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let header_id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["id"], header_id.as_str());
    assert_eq!(body["status"], status.as_u16());
    let keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 7, "{keys:?}");
    assert!(
        body["meta"]["timestamp"].as_str().unwrap().ends_with('Z'),
        "UTC"
    );
    Reply {
        status,
        header_id,
        body,
    }
}

type Seen = (StatusCode, String, serde_json::Value);

/// Fragt wie die Statusseite wiederholt ab, höchstens zwei Sekunden lang.
async fn eventually(iam: &Channel, expected: &Seen) -> Seen {
    let mut last = health(iam).await;
    for _ in 0..20 {
        if last == *expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        last = health(iam).await;
    }
    last
}

async fn health(iam: &Channel) -> Seen {
    let reply = send(iam, "GET", "/health", &[]).await;
    let code = reply.body["code"].as_str().unwrap().to_owned();
    (reply.status, code, reply.body["data"].clone())
}

#[tokio::test]
async fn iam_stops_and_returns_without_api_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("iam.sock");
    let iam = channel(path.clone(), "api");
    let healthy = (
        StatusCode::OK,
        "OK".to_owned(),
        serde_json::json!({"api": "healthy", "iam": "healthy", "db": "healthy", "webauthn": "healthy"}),
    );

    let task = start_iam(&path, Serving::Serving, Serving::Serving).await;
    assert_eq!(health(&iam).await, healthy);

    // Wie nach einem Absturz: Der Prozess ist weg, die Socketdatei bleibt liegen.
    drop(task);
    let down = (
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_DEGRADED".to_owned(),
        serde_json::json!({"api": "healthy", "iam": "unhealthy", "db": "unknown", "webauthn": "unhealthy"}),
    );
    assert_eq!(eventually(&iam, &down).await, down);

    let _task = start_iam(&path, Serving::Serving, Serving::Serving).await;
    assert_eq!(eventually(&iam, &healthy).await, healthy);
}

#[tokio::test]
async fn database_down() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("iam.sock");
    let _task = start_iam(&path, Serving::NotServing, Serving::NotServing).await;
    assert_eq!(
        health(&channel(path, "api")).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_DEGRADED".to_owned(),
            serde_json::json!({"api": "healthy", "iam": "unhealthy", "db": "unhealthy", "webauthn": "unhealthy"}),
        )
    );
}

#[tokio::test]
async fn unknown_path_and_method_use_the_envelope() {
    let iam = channel("/nonexistent.sock".into(), "api");
    let reply = send(&iam, "GET", "/x", &[]).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.body["code"], "NOT_FOUND");
    assert!(reply.body["data"].is_null());
    let reply = send(&iam, "POST", "/health", &[]).await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(reply.body["code"], "METHOD_NOT_ALLOWED");
}

#[tokio::test]
async fn request_id_is_taken_over_only_when_valid() {
    let iam = channel("/nonexistent.sock".into(), "api");
    assert_eq!(
        send(&iam, "GET", "/x", &[CLIENT_ID]).await.header_id,
        CLIENT_ID
    );
    let simple = CLIENT_ID.replace('-', "");
    for ids in [
        &["abc"][..],
        &[""],
        &[simple.as_str()],
        &[CLIENT_ID, CLIENT_ID],
    ] {
        let id = send(&iam, "GET", "/x", ids).await.header_id;
        assert_ne!(id, CLIENT_ID);
        assert_eq!(id.len(), 36);
    }
}
