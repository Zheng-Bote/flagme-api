//! Beginn jeder Anfrage: Request-ID, Zeitbudget und Logeintrag.
//!
//! `X-Request-ID`: gültige UUID übernehmen, sonst neu vergeben (AD-29). Beides gilt über
//! `service_core::context` auch für alle Aufrufe an andere Services (AD-11).

use std::time::Duration;

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::Response;
use service_core::context;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::{auth, no_store};

const HEADER: HeaderName = HeaderName::from_static("x-request-id");
/// Zeitbudget einer Anfrage; `/health` verkürzt es für sich.
const BUDGET: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId(pub Uuid);

fn from_client(headers: &HeaderMap) -> Option<Uuid> {
    let mut values = headers.get_all(HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    context::parse_request_id(value.as_bytes())
}

fn known(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PATCH => "PATCH",
        _ => "andere",
    }
}

/// Schreibt den Logeintrag beim Verwerfen, also auch, wenn der Client vorher aufgibt;
/// dann fehlt `status`.
struct RequestLog {
    method: &'static str,
    route: MatchedPath,
    started: Instant,
    status: Option<u16>,
}

impl Drop for RequestLog {
    fn drop(&mut self) {
        let (method, route, status) = (self.method, self.route.as_str(), self.status);
        let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if route == "/health" {
            tracing::debug!(method, route, status, ms, "Anfrage");
        } else {
            tracing::info!(method, route, status, ms, "Anfrage");
        }
    }
}

pub async fn assign(mut request: Request, next: Next) -> Response {
    let id = from_client(request.headers()).unwrap_or_else(Uuid::now_v7);
    request.extensions_mut().insert(RequestId(id));
    let started = Instant::now();
    let deadline = started + BUDGET;
    // Nur bekannte Routen und Methoden: Fremder Text gehört nicht ins Log (AD-44).
    let mut log = request
        .extensions()
        .get::<MatchedPath>()
        .map(|route| RequestLog {
            method: known(request.method()),
            route: route.clone(),
            started,
            status: None,
        });
    let mut response = context::scope(id, deadline, async move {
        // Begrenzt auch das Lesen der Anfrage, nicht nur die Aufrufe an Services.
        let response = match timeout_at(deadline, next.run(request)).await {
            Ok(response) => response,
            Err(_) => no_store(auth::unavailable(RequestId(id))).await,
        };
        if let Some(log) = &mut log {
            log.status = Some(response.status().as_u16());
        }
        response
    })
    .await;
    if let Ok(value) = HeaderValue::from_str(&id.to_string()) {
        response.headers_mut().insert(HEADER, value);
    }
    response
}
