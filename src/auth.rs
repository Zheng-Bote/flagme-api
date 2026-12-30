//! Einrichten, Anmelden, Abmelden und das angemeldete Konto.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use service_core::client::Channel;
use service_core::contracts::ApiCode;
use service_core::contracts::common::v1::{Principal, principal::Kind};
use service_core::contracts::iam::v1::auth_service_client::AuthServiceClient;
use service_core::contracts::iam::v1::{
    FinishLoginRequest, FinishSetupRequest, LogoutRequest, ResolveSessionRequest,
    StartLoginRequest, StartSetupRequest,
};
use service_core::rejection;
use tonic::Code;
use uuid::Uuid;

use crate::audit::Wake;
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
    /// Nur zum Ausblenden in der Oberfläche; geprüft wird beim Datenbesitzer (AD-10).
    permissions: Vec<String>,
    has_totp: bool,
}

/// Eine neue Session, wie iam sie nach Einrichtung oder Anmeldung nennt.
pub(crate) struct Session {
    pub(crate) token: String,
    pub(crate) principal: Option<Principal>,
    pub(crate) has_totp: bool,
}

/// Fehler nach außen. Jede Variante hat genau eine Antwort, damit nichts über
/// Konten oder Links durchsickert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    InvalidRequest,
    LinkInvalid,
    SetupFailed,
    LoginFailed,
    Unauthenticated,
    Forbidden,
    NotFound,
    UserNameTaken,
    GroupNameTaken,
    ChangeNotAllowed,
    TotpCodeInvalid,
    LoginTooOld,
    CsrfTokenInvalid,
    RateLimited,
    Unavailable,
    Internal,
}

/// Kennzeichen an jeder Antwort `FORBIDDEN`, für das Rate Limit.
#[derive(Clone, Copy)]
pub(crate) struct Denied;

impl Failure {
    pub(crate) fn respond(self, id: RequestId) -> Response {
        let (status, code, title, detail) = match self {
            Self::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                ApiCode::InvalidRequest,
                "Anfrage ungültig",
                "Die Anfrage ist nicht lesbar oder enthält ungültige Werte.",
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
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                ApiCode::Forbidden,
                "Nicht erlaubt",
                "Dafür fehlt die Berechtigung.",
            ),
            // Auch für eine unlesbare ID: Mehr als „gibt es nicht“ erfährt niemand (AD-29).
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                ApiCode::NotFound,
                "Nicht gefunden",
                "Dieses Konto gibt es nicht.",
            ),
            Self::UserNameTaken => (
                StatusCode::CONFLICT,
                ApiCode::UserNameTaken,
                "Benutzername vergeben",
                "Ein Konto mit diesem Benutzernamen gibt es schon.",
            ),
            Self::GroupNameTaken => (
                StatusCode::CONFLICT,
                ApiCode::GroupNameTaken,
                "Gruppenname vergeben",
                "Eine Gruppe mit diesem Namen gibt es schon.",
            ),
            Self::ChangeNotAllowed => (
                StatusCode::CONFLICT,
                ApiCode::ChangeNotAllowed,
                "Änderung nicht erlaubt",
                "Diese Änderung ist für dieses Konto nicht erlaubt.",
            ),
            Self::TotpCodeInvalid => (
                StatusCode::BAD_REQUEST,
                ApiCode::TotpCodeInvalid,
                "Code falsch",
                "Der Code stimmt nicht. TOTP ist noch nicht eingerichtet.",
            ),
            Self::LoginTooOld => (
                StatusCode::FORBIDDEN,
                ApiCode::LoginTooOld,
                "Anmeldung zu alt",
                "Dafür ist eine neue Anmeldung nötig.",
            ),
            Self::CsrfTokenInvalid => (
                StatusCode::FORBIDDEN,
                ApiCode::CsrfTokenInvalid,
                "Token ungültig",
                "Das Token gegen fremde Seiten fehlt oder gilt nicht mehr.",
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                ApiCode::RateLimited,
                "Zu viele Anfragen",
                "Bitte warte kurz und versuche es dann erneut.",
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
        let mut response =
            Envelope::<()>::new(id, status, code, title, detail, None).into_response();
        if self == Self::Forbidden {
            response.extensions_mut().insert(Denied);
        }
        response
    }
}

/// Antwort, wenn die Zeit der Anfrage abgelaufen ist.
pub(crate) fn unavailable(id: RequestId) -> Response {
    Failure::Unavailable.respond(id)
}

/// Eine fachliche Ablehnung nennt ihren Grund, die Verträge bestimmen den Code dazu.
/// Ohne Grund ist es ein Ausfall oder Defekt.
pub(crate) fn failure(status: &tonic::Status) -> Failure {
    let code = status.code();
    let Some(reason) = rejection::reason(status) else {
        tracing::error!(?code, "iam-Aufruf fehlgeschlagen");
        return if code == Code::Internal {
            Failure::Internal
        } else {
            Failure::Unavailable
        };
    };
    match reason.api_code() {
        Some(ApiCode::SetupLinkInvalid) => Failure::LinkInvalid,
        Some(ApiCode::SetupFailed) => Failure::SetupFailed,
        Some(ApiCode::LoginFailed) => Failure::LoginFailed,
        Some(ApiCode::Unauthenticated) => Failure::Unauthenticated,
        Some(ApiCode::Forbidden) => Failure::Forbidden,
        Some(ApiCode::InvalidRequest) => Failure::InvalidRequest,
        Some(ApiCode::NotFound) => Failure::NotFound,
        Some(ApiCode::UserNameTaken) => Failure::UserNameTaken,
        Some(ApiCode::GroupNameTaken) => Failure::GroupNameTaken,
        Some(ApiCode::ChangeNotAllowed) => Failure::ChangeNotAllowed,
        Some(ApiCode::TotpCodeInvalid) => Failure::TotpCodeInvalid,
        Some(ApiCode::LoginTooOld) => Failure::LoginTooOld,
        _ => {
            tracing::error!(?code, "iam nennt einen unbekannten Grund");
            Failure::Internal
        }
    }
}

pub(crate) fn client(iam: Channel) -> AuthServiceClient<Channel> {
    AuthServiceClient::new(iam)
}

pub(crate) fn respond<T: Serialize>(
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

/// Erfolg ohne Daten.
pub(crate) fn respond_empty(id: RequestId, title: &'static str, detail: &'static str) -> Response {
    Envelope::<()>::new(id, StatusCode::OK, ApiCode::Ok, title, detail, None).into_response()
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

fn me(principal: Option<Principal>, has_totp: bool) -> Option<Me> {
    match principal?.kind? {
        Kind::User(user) => Some(Me {
            user_id: user.user_id,
            permissions: user.permissions,
            has_totp,
        }),
        Kind::Anonymous(_) => None,
    }
}

/// Der Principal der Session, siehe [`resolve_session`].
pub(crate) async fn resolve(iam: Channel, headers: &HeaderMap) -> Result<Principal, Failure> {
    let (principal, _) = resolve_session(iam, headers).await?;
    Ok(principal)
}

/// Löst die Session bei jedem Request neu über iam auf (AD-8). Der Principal gehört immer
/// zu einem Konto; ohne gültige Session gibt es keinen. Daneben: Hat das Konto TOTP?
async fn resolve_session(iam: Channel, headers: &HeaderMap) -> Result<(Principal, bool), Failure> {
    let token = cookie::session_token(headers).ok_or(Failure::Unauthenticated)?;
    let resolved = client(iam)
        .resolve_session(ResolveSessionRequest {
            session_token: token.to_owned(),
        })
        .await
        .map_err(|s| failure(&s))?
        .into_inner();
    let principal = resolved
        .principal
        .filter(|p| matches!(p.kind, Some(Kind::User(_))))
        .ok_or(Failure::Unauthenticated)?;
    Ok((principal, resolved.has_totp))
}

/// Antwort nach Einrichtung oder Anmeldung, bei Erfolg mit Cookie.
pub(crate) fn signed_in(
    id: RequestId,
    title: &'static str,
    session: Result<Session, Failure>,
    audit: &Wake,
) -> Response {
    let session = match session {
        Ok(session) => session,
        Err(failure) => return failure.respond(id),
    };
    audit.now();
    let (Some(me), Some(value)) = (
        me(session.principal, session.has_totp),
        cookie::set(&session.token),
    ) else {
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
        .map_err(|s| failure(&s))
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
    let session = client(state.iam)
        .finish_setup(FinishSetupRequest {
            ceremony_id: body.ceremony_id.to_string(),
            response_json: Value::Object(body.credential).to_string(),
        })
        .await
        .map(tonic::Response::into_inner)
        .map(|r| Session {
            token: r.session_token,
            principal: r.principal,
            has_totp: r.has_totp,
        })
        .map_err(|s| failure(&s));
    signed_in(id, "Passkey eingerichtet", session, &state.audit)
}

pub async fn start_login(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
) -> Response {
    let started = client(state.iam)
        .start_login(StartLoginRequest {})
        .await
        .map_err(|s| failure(&s))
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
    let session = client(state.iam)
        .finish_login(FinishLoginRequest {
            ceremony_id: body.ceremony_id.to_string(),
            response_json: Value::Object(body.credential).to_string(),
        })
        .await
        .map(tonic::Response::into_inner)
        .map(|r| Session {
            token: r.session_token,
            principal: r.principal,
            has_totp: r.has_totp,
        })
        .map_err(|s| failure(&s));
    signed_in(id, "Angemeldet", session, &state.audit)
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
            return failure(&status).respond(id);
        }
        state.audit.now();
    }
    let Some(value) = cookie::clear() else {
        return Failure::Internal.respond(id);
    };
    with_cookie(
        respond_empty(id, "Abgemeldet", "Du bist abgemeldet."),
        value,
    )
}

pub async fn get_me(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let me = resolve_session(state.iam, &headers)
        .await
        .and_then(|(principal, has_totp)| {
            me(Some(principal), has_totp).ok_or(Failure::Unauthenticated)
        });
    respond(id, "Angemeldet", "Du bist angemeldet.", me)
}
