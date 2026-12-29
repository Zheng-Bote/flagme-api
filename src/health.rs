//! `GET /health`: Zustand von api, iam mit Datenbank und webauthn.

use std::time::Duration;

use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use service_core::context;
use service_core::contracts::{ApiCode, health as names};
use service_core::health::{Status, check};

use crate::AppState;
use crate::envelope::Envelope;
use crate::request_id::RequestId;

/// Kürzer als das Budget anderer Anfragen, damit die externe Probe schnell Antwort hat.
const BUDGET: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ComponentHealth {
    Healthy,
    Unhealthy,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct Health {
    api: ComponentHealth,
    iam: ComponentHealth,
    db: ComponentHealth,
    webauthn: ComponentHealth,
}

fn service(status: Status) -> ComponentHealth {
    match status {
        Status::Healthy => ComponentHealth::Healthy,
        Status::Unhealthy | Status::Unreachable => ComponentHealth::Unhealthy,
    }
}

impl Health {
    fn new(iam: Status, db: Status, webauthn: Status) -> Self {
        Self {
            api: ComponentHealth::Healthy,
            iam: service(iam),
            // Ohne iam weiß die api nichts über die Datenbank.
            db: match db {
                Status::Healthy => ComponentHealth::Healthy,
                Status::Unhealthy => ComponentHealth::Unhealthy,
                Status::Unreachable => ComponentHealth::Unknown,
            },
            webauthn: service(webauthn),
        }
    }

    fn all_healthy(&self) -> bool {
        [self.api, self.iam, self.db, self.webauthn]
            .iter()
            .all(|c| *c == ComponentHealth::Healthy)
    }
}

pub async fn get_health(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
) -> Envelope<Health> {
    let checks = async {
        tokio::join!(
            check(state.iam.clone(), names::OVERALL),
            check(state.iam, names::DB),
            check(state.webauthn, names::OVERALL),
        )
    };
    let (iam, db, webauthn) = context::limit(BUDGET, checks).await;
    let health = Health::new(iam, db, webauthn);
    if health.all_healthy() {
        Envelope::new(
            id,
            StatusCode::OK,
            ApiCode::Ok,
            "Gesund",
            "Alle Teile arbeiten.",
            Some(health),
        )
    } else {
        Envelope::new(
            id,
            StatusCode::SERVICE_UNAVAILABLE,
            ApiCode::ServiceDegraded,
            "Eingeschränkt",
            "Mindestens ein Teil ist nicht gesund.",
            Some(health),
        )
    }
}
