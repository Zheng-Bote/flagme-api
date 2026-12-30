//! Kontenliste. Ob das Konto sie sehen darf, entscheidet iam (AD-10).

use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use service_core::client::Channel;
use service_core::contracts::ApiCode;
use service_core::contracts::iam::v1::account_service_client::AccountServiceClient;
use service_core::contracts::iam::v1::{Account, ListAccountsRequest, ListAccountsResponse};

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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountView {
    id: String,
    user_name: String,
    display_name: String,
    status: String,
    role: String,
}

impl From<Account> for AccountView {
    fn from(account: Account) -> Self {
        Self {
            id: account.id,
            user_name: account.user_name,
            display_name: account.display_name,
            status: account.status,
            role: account.role,
        }
    }
}

async fn list(
    iam: Channel,
    headers: &HeaderMap,
    page: Result<Query<Page>, QueryRejection>,
) -> Result<(ListAccountsResponse, Page), Failure> {
    let principal = resolve(iam.clone(), headers).await?;
    let page = page
        .ok()
        .map(|Query(page)| page)
        .filter(|p| (1..=MAX_LIMIT).contains(&p.limit))
        .ok_or(Failure::InvalidRequest)?;
    let listed = AccountServiceClient::new(iam)
        .list_accounts(ListAccountsRequest {
            principal: Some(principal),
            limit: page.limit,
            offset: page.offset,
        })
        .await
        .map_err(|s| failure(&s))?
        .into_inner();
    Ok((listed, page))
}

pub async fn list_accounts(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    page: Result<Query<Page>, QueryRejection>,
) -> Response {
    match list(state.iam, &headers, page).await {
        Ok((listed, page)) => {
            let accounts: Vec<AccountView> = listed.accounts.into_iter().map(Into::into).collect();
            Envelope::new(
                id,
                StatusCode::OK,
                ApiCode::Ok,
                "Konten",
                "Alle Konten, sortiert nach Benutzername.",
                Some(accounts),
            )
            .page(listed.total, page.limit, page.offset)
            .into_response()
        }
        Err(failure) => {
            if failure == Failure::Forbidden {
                // iam hat die Ablehnung vorgemerkt.
                state.audit.now();
            }
            failure.respond(id)
        }
    }
}
