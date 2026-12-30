//! Konten und Gruppen. Ob das Konto sie sehen oder ändern darf, entscheidet iam (AD-10).

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Deserializer, Serialize};
use service_core::client::Channel;
use service_core::contracts::ApiCode;
use service_core::contracts::common::v1::Principal;
use service_core::contracts::iam::v1::account_service_client::AccountServiceClient;
use service_core::contracts::iam::v1::{
    self as iam, CreateAccountRequest, CreateGroupRequest, CreateSetupLinkRequest, GroupSelection,
    ListAccountsRequest, ListGroupsRequest, ResetFactorsRequest, UpdateAccountRequest,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppState;
use crate::auth::{Failure, failure, resolve};
use crate::envelope::Envelope;
use crate::request_id::RequestId;

/// Höchstwert für `limit`, Teil des Vertrags.
const MAX_LIMIT: u32 = 100;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Page {
    limit: u32,
    offset: u32,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            limit: 50,
            offset: 0,
        }
    }
}

type PageQuery = Result<Query<Page>, QueryRejection>;
type AccountPath = Result<Path<Uuid>, PathRejection>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NewAccount {
    user_name: String,
    display_name: String,
    role: String,
    group_ids: Vec<Uuid>,
}

/// Was fehlt, bleibt wie es ist. `null` ist keine Angabe und wird abgewiesen.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountChange {
    #[serde(default, deserialize_with = "given")]
    role: Option<String>,
    #[serde(default, deserialize_with = "given")]
    status: Option<String>,
    #[serde(default, deserialize_with = "given")]
    group_ids: Option<Vec<Uuid>>,
}

fn given<'de, D: Deserializer<'de>, T: Deserialize<'de>>(value: D) -> Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

/// `{}`: Der Inhaltstyp JSON hält fremde Formulare ab, solange es kein CSRF-Token gibt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewGroup {
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountView {
    id: String,
    user_name: String,
    display_name: String,
    status: String,
    role: String,
    group_ids: Vec<String>,
    has_passkey: bool,
}

impl From<iam::Account> for AccountView {
    fn from(account: iam::Account) -> Self {
        Self {
            id: account.id,
            user_name: account.user_name,
            display_name: account.display_name,
            status: account.status,
            role: account.role,
            group_ids: account.group_ids,
            has_passkey: account.has_passkey,
        }
    }
}

#[derive(Serialize)]
struct GroupView {
    id: String,
    name: String,
}

impl From<iam::Group> for GroupView {
    fn from(group: iam::Group) -> Self {
        Self {
            id: group.id,
            name: group.name,
        }
    }
}

/// Geheim, deshalb ohne `Debug`: Die Adresse steht nur in dieser einen Antwort.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetupLinkView {
    url: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

impl SetupLinkView {
    fn new(link: iam::SetupLink) -> Result<Self, Failure> {
        let nanos = i128::from(link.expires_at_micros) * 1000;
        Ok(Self {
            url: link.url,
            expires_at: OffsetDateTime::from_unix_timestamp_nanos(nanos)
                .map_err(|_| Failure::Internal)?,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedView {
    account: AccountView,
    setup_link: SetupLinkView,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResetView {
    account: AccountView,
    /// Fehlt bei einem Konto, das nicht aktiv ist.
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_link: Option<SetupLinkView>,
}

fn client(iam: Channel) -> AccountServiceClient<Channel> {
    AccountServiceClient::new(iam)
}

fn page(page: PageQuery) -> Result<Page, Failure> {
    page.ok()
        .map(|Query(page)| page)
        .filter(|p| (1..=MAX_LIMIT).contains(&p.limit))
        .ok_or(Failure::InvalidRequest)
}

fn json<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, Failure> {
    body.map(|Json(body)| body)
        .map_err(|_| Failure::InvalidRequest)
}

fn account_id(path: AccountPath) -> Result<String, Failure> {
    path.map(|Path(id)| id.to_string())
        .map_err(|_| Failure::NotFound)
}

fn ids(ids: &[Uuid]) -> Vec<String> {
    ids.iter().map(Uuid::to_string).collect()
}

/// Titel und Text einer gelungenen Antwort.
type Done = (StatusCode, &'static str, &'static str);

/// Weckt den Abholer des Audit-Logs, wenn iam etwas vorgemerkt hat: nach einer Änderung
/// und nach einer Ablehnung.
fn changed<T: Serialize>(
    state: &AppState,
    id: RequestId,
    (status, title, detail): Done,
    result: Result<T, Failure>,
) -> Response {
    match result {
        Ok(data) => {
            state.audit.now();
            Envelope::new(id, status, ApiCode::Ok, title, detail, Some(data)).into_response()
        }
        Err(failure) => refused(state, id, failure),
    }
}

fn refused(state: &AppState, id: RequestId, failure: Failure) -> Response {
    if failure == Failure::Forbidden {
        state.audit.now();
    }
    failure.respond(id)
}

fn listed<T: Serialize>(
    state: &AppState,
    id: RequestId,
    (title, detail): (&'static str, &'static str),
    result: Result<(Vec<T>, u64, Page), Failure>,
) -> Response {
    match result {
        Ok((items, total, page)) => {
            Envelope::new(id, StatusCode::OK, ApiCode::Ok, title, detail, Some(items))
                .page(total, page.limit, page.offset)
                .into_response()
        }
        Err(failure) => refused(state, id, failure),
    }
}

/// Zuerst die Session: Ohne sie erfährt niemand, ob seine Anfrage lesbar war.
async fn signed_in(state: &AppState, headers: &HeaderMap) -> Result<Option<Principal>, Failure> {
    resolve(state.iam.clone(), headers).await.map(Some)
}

pub async fn list_accounts(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    query: PageQuery,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let page = page(query)?;
        let found = client(state.iam.clone())
            .list_accounts(ListAccountsRequest {
                principal,
                limit: page.limit,
                offset: page.offset,
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        let accounts: Vec<AccountView> = found.accounts.into_iter().map(Into::into).collect();
        Ok((accounts, found.total, page))
    };
    let text = ("Konten", "Alle Konten, sortiert nach Benutzername.");
    listed(&state, id, text, result.await)
}

pub async fn create_account(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    body: Result<Json<NewAccount>, JsonRejection>,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let body = json(body)?;
        let created = client(state.iam.clone())
            .create_account(CreateAccountRequest {
                principal,
                user_name: body.user_name,
                display_name: body.display_name,
                role: body.role,
                group_ids: ids(&body.group_ids),
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        Ok(CreatedView {
            account: created.account.ok_or(Failure::Internal)?.into(),
            setup_link: SetupLinkView::new(created.setup_link.ok_or(Failure::Internal)?)?,
        })
    };
    let done = (
        StatusCode::CREATED,
        "Konto angelegt",
        "Der Einrichtungslink erscheint nur in dieser Antwort.",
    );
    changed(&state, id, done, result.await)
}

pub async fn update_account(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    path: AccountPath,
    body: Result<Json<AccountChange>, JsonRejection>,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let account_id = account_id(path)?;
        let body = json(body)?;
        let updated = client(state.iam.clone())
            .update_account(UpdateAccountRequest {
                principal,
                account_id,
                role: body.role,
                status: body.status,
                groups: body.group_ids.map(|groups| GroupSelection {
                    group_ids: ids(&groups),
                }),
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        let account: AccountView = updated.account.ok_or(Failure::Internal)?.into();
        Ok(account)
    };
    let done = (
        StatusCode::OK,
        "Konto geändert",
        "Das Konto nach der Änderung.",
    );
    changed(&state, id, done, result.await)
}

pub async fn create_setup_link(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    path: AccountPath,
    body: Result<Json<Nothing>, JsonRejection>,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let account_id = account_id(path)?;
        json(body)?;
        let created = client(state.iam.clone())
            .create_setup_link(CreateSetupLinkRequest {
                principal,
                account_id,
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        SetupLinkView::new(created.setup_link.ok_or(Failure::Internal)?)
    };
    let done = (
        StatusCode::CREATED,
        "Einrichtungslink erstellt",
        "Er erscheint nur in dieser Antwort; frühere Links gelten nicht mehr.",
    );
    changed(&state, id, done, result.await)
}

pub async fn reset_factors(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    path: AccountPath,
    body: Result<Json<Nothing>, JsonRejection>,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let account_id = account_id(path)?;
        json(body)?;
        let reset = client(state.iam.clone())
            .reset_factors(ResetFactorsRequest {
                principal,
                account_id,
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        Ok(ResetView {
            account: reset.account.ok_or(Failure::Internal)?.into(),
            setup_link: reset.setup_link.map(SetupLinkView::new).transpose()?,
        })
    };
    let done = (
        StatusCode::OK,
        "Faktoren zurückgesetzt",
        "Passkeys, TOTP und Sessions gelten nicht mehr. Ein neuer Link erscheint nur in dieser Antwort.",
    );
    changed(&state, id, done, result.await)
}

pub async fn list_groups(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    query: PageQuery,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let page = page(query)?;
        let found = client(state.iam.clone())
            .list_groups(ListGroupsRequest {
                principal,
                limit: page.limit,
                offset: page.offset,
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        let groups: Vec<GroupView> = found.groups.into_iter().map(Into::into).collect();
        Ok((groups, found.total, page))
    };
    let text = ("Gruppen", "Alle Gruppen, sortiert nach Name.");
    listed(&state, id, text, result.await)
}

pub async fn create_group(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    body: Result<Json<NewGroup>, JsonRejection>,
) -> Response {
    let result = async {
        let principal = signed_in(&state, &headers).await?;
        let body = json(body)?;
        let created = client(state.iam.clone())
            .create_group(CreateGroupRequest {
                principal,
                name: body.name,
            })
            .await
            .map_err(|s| failure(&s))?
            .into_inner();
        let group: GroupView = created.group.ok_or(Failure::Internal)?.into();
        Ok(group)
    };
    let done = (
        StatusCode::CREATED,
        "Gruppe angelegt",
        "Ihr können jetzt Konten angehören.",
    );
    changed(&state, id, done, result.await)
}
