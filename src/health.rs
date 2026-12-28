//! `GET /health`: Zustand von api, iam und dessen Datenbank.

use axum::Extension;
use axum::extract::State;
use axum::http::{HeaderName, StatusCode, header};
use serde::Serialize;
use service_core::contracts::{ApiCode, health as names};
use service_core::health::{Status, check};
use tonic::transport::Channel;

use crate::envelope::Envelope;
use crate::request_id::RequestId;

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
}

impl Health {
    fn new(iam: Status, db: Status) -> Self {
        Self {
            api: ComponentHealth::Healthy,
            iam: match iam {
                Status::Healthy => ComponentHealth::Healthy,
                Status::Unhealthy | Status::Unreachable => ComponentHealth::Unhealthy,
            },
            // Ohne iam weiß die api nichts über die Datenbank.
            db: match db {
                Status::Healthy => ComponentHealth::Healthy,
                Status::Unhealthy => ComponentHealth::Unhealthy,
                Status::Unreachable => ComponentHealth::Unknown,
            },
        }
    }

    fn all_healthy(&self) -> bool {
        [self.api, self.iam, self.db]
            .iter()
            .all(|c| *c == ComponentHealth::Healthy)
    }
}

pub async fn get_health(
    State(iam): State<Channel>,
    Extension(id): Extension<RequestId>,
) -> ([(HeaderName, &'static str); 1], Envelope<Health>) {
    let (overall, db) = tokio::join!(check(iam.clone(), names::OVERALL), check(iam, names::DB));
    let health = Health::new(overall, db);
    let envelope = if health.all_healthy() {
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
    };
    ([(header::CACHE_CONTROL, "no-store")], envelope)
}
