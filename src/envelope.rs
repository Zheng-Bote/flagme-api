//! Einheitliche Antwort nach `contracts/openapi/api.yaml` (AD-29).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use service_core::contracts::ApiCode;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::request_id::RequestId;

#[derive(Debug, Serialize)]
pub struct Meta {
    #[serde(with = "time::serde::rfc3339")]
    timestamp: OffsetDateTime,
    version: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Envelope<T> {
    id: Uuid,
    status: u16,
    code: &'static str,
    title: &'static str,
    detail: &'static str,
    meta: Meta,
    data: Option<T>,
}

impl<T> Envelope<T> {
    #[must_use]
    pub fn new(
        id: RequestId,
        status: StatusCode,
        code: ApiCode,
        title: &'static str,
        detail: &'static str,
        data: Option<T>,
    ) -> Self {
        Self {
            id: id.0,
            status: status.as_u16(),
            code: code.as_str(),
            title,
            detail,
            meta: Meta {
                timestamp: OffsetDateTime::now_utc(),
                version: env!("CARGO_PKG_VERSION"),
            },
            data,
        }
    }
}

impl<T: Serialize> IntoResponse for Envelope<T> {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self)).into_response()
    }
}
