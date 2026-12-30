//! Öffentliche HTTP-Schnittstelle (BFF).

pub mod accounts;
pub mod audit;
pub mod auth;
mod cookie;
pub mod csrf;
pub mod envelope;
pub mod health;
pub mod rate_limit;
pub mod request_id;
pub mod totp;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::{Extension, Router, middleware};
use service_core::client::Channel;
use service_core::contracts::ApiCode;
use service_core::db::migrations_in;
use sqlx::migrate::Migrator;

use audit::Wake;
use envelope::Envelope;
use rate_limit::Limits;
use request_id::RequestId;

/// Name in Geheimnisdateien und Logs (AD-26).
pub const SERVICE: &str = "api";
/// Einziges Schema der api (AD-35); Fachdaten besitzt sie nicht.
pub const SCHEMA: &str = "audit";

/// Eingebettete Migrationen; ausgeführt nur von `flagme-api-migrate`.
#[must_use]
pub fn migrator() -> Migrator {
    migrations_in(SCHEMA, sqlx::migrate!("./migrations"))
}

/// Schemaversion, die dieser Stand des Service mindestens braucht.
pub const MIN_SCHEMA_VERSION: i64 = 5;

/// Größte Anfrage; Antworten von Passkeys bleiben weit darunter.
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub iam: Channel,
    /// Nur für `/health`; Passkeys prüft webauthn allein im Auftrag von iam.
    pub webauthn: Channel,
    /// Nach jeder Änderung in iam, die ein Audit-Ereignis hinterlässt.
    pub audit: Wake,
    /// Gilt für alle Router mit einer Kopie dieses Zustands zusammen.
    pub limits: Limits,
}

/// Schichten von außen nach innen: Request-ID, `no-store`, Rate Limit, CSRF. Erst danach
/// läuft ein Handler, und nur Handler rufen iam auf.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::get_health))
        .route("/api/v1/csrf", get(csrf::get_token))
        .route("/api/v1/setup/start", post(auth::start_setup))
        .route("/api/v1/setup/finish", post(auth::finish_setup))
        .route("/api/v1/login/start", post(auth::start_login))
        .route("/api/v1/login/finish", post(auth::finish_login))
        .route("/api/v1/login/totp", post(totp::login))
        .route("/api/v1/logout", post(auth::logout))
        .route("/api/v1/me", get(auth::get_me))
        .route("/api/v1/totp/start", post(totp::start))
        .route("/api/v1/totp/finish", post(totp::finish))
        .route(
            "/api/v1/accounts",
            get(accounts::list_accounts).post(accounts::create_account),
        )
        .route(
            "/api/v1/accounts/{account_id}",
            patch(accounts::update_account),
        )
        .route(
            "/api/v1/accounts/{account_id}/setup-link",
            post(accounts::create_setup_link),
        )
        .route(
            "/api/v1/accounts/{account_id}/reset-factors",
            post(accounts::reset_factors),
        )
        .route(
            "/api/v1/groups",
            get(accounts::list_groups).post(accounts::create_group),
        )
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(csrf::check))
        .layer(middleware::from_fn_with_state(
            state.limits.clone(),
            rate_limit::check,
        ))
        .layer(middleware::map_response(no_store))
        .layer(middleware::from_fn(request_id::assign))
        .with_state(state)
}

/// Keine Antwort der api gehört in einen Cache.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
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

#[cfg(test)]
mod tests {
    use super::{MIN_SCHEMA_VERSION, migrator};

    #[test]
    fn minimum_version_is_shipped() {
        assert!(migrator().version_exists(MIN_SCHEMA_VERSION));
        assert_eq!(migrator().table_name, "audit._sqlx_migrations");
    }
}
