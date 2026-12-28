//! Öffentliche HTTP-Schnittstelle (BFF). Bisher nur `/health` (Story 1).

pub mod envelope;
pub mod health;
pub mod request_id;

use axum::routing::get;
use axum::{Extension, Router, http::StatusCode, middleware};
use service_core::contracts::ApiCode;
use tonic::transport::Channel;

use envelope::Envelope;
use request_id::RequestId;

pub fn router(iam: Channel) -> Router {
    Router::new()
        .route("/health", get(health::get_health))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn(request_id::assign))
        .with_state(iam)
}

async fn not_found(Extension(id): Extension<RequestId>) -> Envelope<()> {
    Envelope::new(
        id,
        StatusCode::NOT_FOUND,
        ApiCode::NotFound,
        "Nicht gefunden",
        "Diese Adresse gibt es nicht.",
        None,
    )
}

async fn method_not_allowed(Extension(id): Extension<RequestId>) -> Envelope<()> {
    Envelope::new(
        id,
        StatusCode::METHOD_NOT_ALLOWED,
        ApiCode::MethodNotAllowed,
        "Methode nicht erlaubt",
        "Diese Adresse unterstützt die Methode nicht.",
        None,
    )
}
