//! TOTP einrichten und damit anmelden. Geprüft wird alles in iam (AD-47).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use service_core::contracts::iam::v1::{
    FinishTotpSetupRequest, LoginWithTotpRequest, StartTotpSetupRequest,
};

use crate::accounts::Nothing;
use crate::auth::{Failure, Session, client, failure, respond, respond_empty, signed_in};
use crate::request_id::RequestId;
use crate::{AppState, cookie};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpFinish {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TotpLogin {
    user_name: String,
    code: String,
}

/// Geheim; geht nur an den Browser und in kein Log.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpSetup {
    secret: String,
    qr_rows: Vec<String>,
}

/// iam bekommt das Session-Token selbst, weil es das Alter der Anmeldung prüft.
fn session_token(headers: &HeaderMap) -> Result<String, Failure> {
    cookie::session_token(headers)
        .map(str::to_owned)
        .ok_or(Failure::Unauthenticated)
}

pub async fn start(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    body: Result<Json<Nothing>, JsonRejection>,
) -> Response {
    if body.is_err() {
        return Failure::InvalidRequest.respond(id);
    }
    let started = async {
        let session_token = session_token(&headers)?;
        let setup = client(state.iam)
            .start_totp_setup(StartTotpSetupRequest { session_token })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        Ok(TotpSetup {
            secret: setup.secret,
            qr_rows: setup.qr_rows,
        })
    };
    respond(
        id,
        "Einrichtung begonnen",
        "Bitte den QR-Code scannen und einen Code eingeben.",
        started.await,
    )
}

pub async fn finish(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    body: Result<Json<TotpFinish>, JsonRejection>,
) -> Response {
    let Ok(Json(TotpFinish { code })) = body else {
        return Failure::InvalidRequest.respond(id);
    };
    let session_token = match session_token(&headers) {
        Ok(token) => token,
        Err(failure) => return failure.respond(id),
    };
    let finished = client(state.iam)
        .finish_totp_setup(FinishTotpSetupRequest {
            session_token,
            code,
        })
        .await;
    if let Err(status) = finished {
        return failure(&status).respond(id);
    }
    state.audit.now();
    respond_empty(
        id,
        "TOTP eingerichtet",
        "Du kannst dich ab jetzt auch mit Benutzername und Code anmelden.",
    )
}

pub async fn login(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    body: Result<Json<TotpLogin>, JsonRejection>,
) -> Response {
    let Ok(Json(TotpLogin { user_name, code })) = body else {
        return Failure::InvalidRequest.respond(id);
    };
    let session = client(state.iam)
        .login_with_totp(LoginWithTotpRequest { user_name, code })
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
