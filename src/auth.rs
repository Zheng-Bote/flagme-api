//! Einrichten, Anmelden, Abmelden und das angemeldete Konto.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use service_core::contracts::ApiCode;
use service_core::contracts::common::v1::principal::Kind;
use service_core::contracts::iam::v1::auth_service_client::AuthServiceClient;
use service_core::contracts::iam::v1::{
    FinishLoginRequest, FinishSetupRequest, LogoutRequest, ResolveSessionRequest,
    StartLoginRequest, StartSetupRequest,
};
use tonic::Code;
use tonic::transport::Channel;
use uuid::Uuid;

use crate::envelope::Envelope;
use crate::request_id::RequestId;
use crate::{AppState, cookie};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupStart {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CeremonyFinish {
    ceremony_id: Uuid,
    credential: Map<String, Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Ceremony {
    ceremony_id: String,
    options: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Me {
    user_id: String,
}

/// Fehler nach außen. Jede Variante hat genau eine Antwort, damit nichts über
/// Konten oder Links durchsickert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    InvalidRequest,
    LinkInvalid,
    SetupFailed,
    LoginFailed,
    Unauthenticated,
    Unavailable,
    Internal,
}

impl Failure {
    fn respond(self, id: RequestId) -> Response {
        let (status, code, title, detail) = match self {
            Self::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                ApiCode::InvalidRequest,
                "Anfrage ungültig",
                "Die Anfrage ist nicht lesbar.",
            ),
            Self::LinkInvalid => (
                StatusCode::GONE,
                ApiCode::SetupLinkInvalid,
                "Link ungültig",
                "Dieser Einrichtungslink gilt nicht oder nicht mehr.",
            ),
            Self::SetupFailed => (
                StatusCode::BAD_REQUEST,
                ApiCode::SetupFailed,
                "Einrichtung fehlgeschlagen",
                "Der Passkey wurde nicht gespeichert. Bitte neu beginnen.",
            ),
            Self::LoginFailed => (
                StatusCode::UNAUTHORIZED,
                ApiCode::LoginFailed,
                "Anmeldung fehlgeschlagen",
                "Die Anmeldung wurde abgewiesen. Bitte neu beginnen.",
            ),
            Self::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                ApiCode::Unauthenticated,
                "Nicht angemeldet",
                "Dafür ist eine Anmeldung nötig.",
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                ApiCode::ServiceUnavailable,
                "Nicht verfügbar",
                "Der Dienst ist gerade nicht erreichbar.",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiCode::InternalError,
                "Interner Fehler",
                "Die Anfrage konnte nicht verarbeitet werden.",
            ),
        };
        Envelope::<()>::new(id, status, code, title, detail, None).into_response()
    }
}

/// `rejected` gilt für den Code, mit dem iam diesen Schritt fachlich ablehnt.
fn failure(status: &tonic::Status, rejected: (Code, Failure)) -> Failure {
    let code = status.code();
    if code == rejected.0 {
        return rejected.1;
    }
    tracing::error!(?code, "iam-Aufruf fehlgeschlagen");
    if code == Code::Internal {
        Failure::Internal
    } else {
        Failure::Unavailable
    }
}

fn client(iam: Channel) -> AuthServiceClient<Channel> {
    AuthServiceClient::new(iam)
}

fn respond<T: Serialize>(
    id: RequestId,
    title: &'static str,
    detail: &'static str,
    result: Result<T, Failure>,
) -> Response {
    match result {
        Ok(data) => Envelope::new(id, StatusCode::OK, ApiCode::Ok, title, detail, Some(data))
            .into_response(),
        Err(failure) => failure.respond(id),
    }
}

fn with_cookie(mut response: Response, value: HeaderValue) -> Response {
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}

fn ceremony(ceremony_id: String, options_json: &str) -> Result<Ceremony, Failure> {
    let options = serde_json::from_str(options_json).map_err(|_| Failure::Internal)?;
    Ok(Ceremony {
        ceremony_id,
        options,
    })
}

/// Löst die Session bei jedem Request neu über iam auf (AD-8).
async fn resolve(iam: Channel, session_token: &str) -> Result<Me, Failure> {
    let resolved = client(iam)
        .resolve_session(ResolveSessionRequest {
            session_token: session_token.to_owned(),
        })
        .await
        .map_err(|s| failure(&s, (Code::Unauthenticated, Failure::Unauthenticated)))?
        .into_inner();
    match resolved.principal.and_then(|p| p.kind) {
        Some(Kind::User(user)) => Ok(Me {
            user_id: user.user_id,
        }),
        _ => Err(Failure::Unauthenticated),
    }
}

/// Antwort nach Einrichtung oder Anmeldung, bei Erfolg mit Cookie.
async fn signed_in(
    iam: Channel,
    id: RequestId,
    title: &'static str,
    session: Result<String, Failure>,
) -> Response {
    let token = match session {
        Ok(token) => token,
        Err(failure) => return failure.respond(id),
    };
    let me = match resolve(iam, &token).await {
        Ok(me) => me,
        // Eben ausgestellt: Eine Ablehnung ist hier kein Fehler der Person.
        Err(Failure::Unauthenticated) => return Failure::Unavailable.respond(id),
        Err(failure) => return failure.respond(id),
    };
    let Some(value) = cookie::set(&token) else {
        return Failure::Internal.respond(id);
    };
    with_cookie(respond(id, title, "Du bist angemeldet.", Ok(me)), value)
}

pub async fn start_setup(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    body: Result<Json<SetupStart>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Failure::InvalidRequest.respond(id);
    };
    let started = client(state.iam)
        .start_setup(StartSetupRequest {
            link_token: body.token,
        })
        .await
        .map_err(|s| failure(&s, (Code::NotFound, Failure::LinkInvalid)))
        .map(tonic::Response::into_inner)
        .and_then(|s| ceremony(s.ceremony_id, &s.options_json));
    respond(
        id,
        "Einrichtung begonnen",
        "Bitte den Passkey bestätigen.",
        started,
    )
}

pub async fn finish_setup(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    body: Result<Json<CeremonyFinish>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Failure::InvalidRequest.respond(id);
    };
    let session = client(state.iam.clone())
        .finish_setup(FinishSetupRequest {
            ceremony_id: body.ceremony_id.to_string(),
            response_json: Value::Object(body.credential).to_string(),
        })
        .await
        .map(|r| r.into_inner().session_token)
        .map_err(|s| failure(&s, (Code::InvalidArgument, Failure::SetupFailed)));
    signed_in(state.iam, id, "Passkey eingerichtet", session).await
}

pub async fn start_login(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
) -> Response {
    let started = client(state.iam)
        .start_login(StartLoginRequest {})
        .await
        .map_err(|s| failure(&s, (Code::InvalidArgument, Failure::Unavailable)))
        .map(tonic::Response::into_inner)
        .and_then(|s| ceremony(s.ceremony_id, &s.options_json));
    respond(
        id,
        "Anmeldung begonnen",
        "Bitte den Passkey bestätigen.",
        started,
    )
}

pub async fn finish_login(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    body: Result<Json<CeremonyFinish>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Failure::InvalidRequest.respond(id);
    };
    let session = client(state.iam.clone())
        .finish_login(FinishLoginRequest {
            ceremony_id: body.ceremony_id.to_string(),
            response_json: Value::Object(body.credential).to_string(),
        })
        .await
        .map(|r| r.into_inner().session_token)
        .map_err(|s| failure(&s, (Code::InvalidArgument, Failure::LoginFailed)));
    signed_in(state.iam, id, "Angemeldet", session).await
}

pub async fn logout(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = cookie::session_token(&headers) {
        let result = client(state.iam)
            .logout(LogoutRequest {
                session_token: token.to_owned(),
            })
            .await;
        // Das Cookie bleibt dann stehen, sonst liefe die Session unbemerkt weiter.
        if let Err(status) = result {
            return failure(&status, (Code::Unauthenticated, Failure::Unavailable)).respond(id);
        }
    }
    let Some(value) = cookie::clear() else {
        return Failure::Internal.respond(id);
    };
    let response = Envelope::<()>::new(
        id,
        StatusCode::OK,
        ApiCode::Ok,
        "Abgemeldet",
        "Du bist abgemeldet.",
        None,
    );
    with_cookie(response.into_response(), value)
}

pub async fn get_me(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let me = match cookie::session_token(&headers) {
        Some(token) => resolve(state.iam, token).await,
        None => Err(Failure::Unauthenticated),
    };
    respond(id, "Angemeldet", "Du bist angemeldet.", me)
}
