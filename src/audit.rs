//! Audit-Log (AD-35): holt Ereignisse aus der Outbox von iam und hält sie in `audit` fest.
//!
//! Erst schreiben und festschreiben, dann quittieren. Geht die Quittung verloren, kommt
//! ein Ereignis erneut und fällt an seiner ID auf (AD-15).

use std::sync::Arc;
use std::time::Duration;

use service_core::client::Channel;
use service_core::context;
use service_core::contracts::Permission;
use service_core::contracts::iam::v1::audit_service_client::AuditServiceClient;
use service_core::contracts::iam::v1::{
    AckEventsRequest, AuditEvent, AuditEventKind, ListEventsRequest,
};
use service_core::db::{self, BeginError, DbError};
use sqlx::PgPool;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

use crate::{MIN_SCHEMA_VERSION, SCHEMA};

/// Fängt auf, was kein Wecken meldet: Bootstrap, Rückstand, Neustart. Häufiger hielte
/// es iam ständig wach und füllte dessen Log.
const INTERVAL: Duration = Duration::from_secs(60);
/// Zeit für einen Durchgang mit höchstens einer Antwort von iam.
const BUDGET: Duration = Duration::from_secs(5);

/// Weckt den Abholer nach einer Änderung in iam; wartet nie.
#[derive(Clone, Default)]
pub struct Wake(Arc<Notify>);

impl Wake {
    /// Mehrere Aufrufe vor dem nächsten Durchgang zählen als einer.
    pub fn now(&self) {
        self.0.notify_one();
    }

    pub async fn called(&self) {
        self.0.notified().await;
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("Datenbank: {0}")]
    Database(DbError),
    #[error("iam antwortet nicht: {0:?}")]
    Iam(tonic::Code),
    #[error("Zeit abgelaufen")]
    Deadline,
}

impl From<sqlx::Error> for AuditError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error.into())
    }
}

impl From<BeginError> for AuditError {
    fn from(error: BeginError) -> Self {
        Self::Database(error.into())
    }
}

impl From<tonic::Status> for AuditError {
    fn from(status: tonic::Status) -> Self {
        Self::Iam(status.code())
    }
}

/// Schreibweise in der Datenbank; `None` für eine Art, die dieser Stand nicht kennt.
const fn stored(kind: AuditEventKind) -> Option<&'static str> {
    match kind {
        AuditEventKind::Unspecified => None,
        AuditEventKind::Bootstrap => Some("bootstrap"),
        AuditEventKind::PasskeyRegistered => Some("passkey_registered"),
        AuditEventKind::SignedIn => Some("signed_in"),
        AuditEventKind::SignedOut => Some("signed_out"),
        AuditEventKind::ActionDenied => Some("action_denied"),
    }
}

/// Spalten für `unnest`, damit eine Anweisung alle Einträge schreibt.
#[derive(Default)]
struct Rows {
    ids: Vec<Uuid>,
    kinds: Vec<&'static str>,
    accounts: Vec<Uuid>,
    requests: Vec<Option<Uuid>>,
    micros: Vec<i64>,
    permissions: Vec<Option<&'static str>>,
}

impl Rows {
    /// `None`, wenn das Ereignis nicht vollständig verständlich ist.
    fn push(&mut self, event: &AuditEvent) -> Option<()> {
        // Eine fremde Zahl liest `kind()` als `Unspecified`.
        let kind = stored(event.kind())?;
        let id = Uuid::parse_str(&event.id).ok()?;
        let account = Uuid::parse_str(&event.account_id).ok()?;
        let request = match &event.request_id {
            Some(id) => Some(Uuid::parse_str(id).ok()?),
            None => None,
        };
        // Genau eine Ablehnung nennt eine Berechtigung. Passt das nicht oder ist sie
        // unbekannt, wiese die Datenbank sonst alle Einträge der Antwort ab.
        let permission = match (event.kind(), &event.permission) {
            (AuditEventKind::ActionDenied, Some(name)) => {
                Some(Permission::from_name(name)?.as_str())
            }
            (AuditEventKind::ActionDenied, None) | (_, Some(_)) => return None,
            (_, None) => None,
        };
        self.ids.push(id);
        self.kinds.push(kind);
        self.accounts.push(account);
        self.requests.push(request);
        self.micros.push(event.occurred_at_micros);
        self.permissions.push(permission);
        Some(())
    }
}

pub struct Collector {
    pool: PgPool,
    iam: AuditServiceClient<Channel>,
    wake: Wake,
}

impl Collector {
    #[must_use]
    pub fn new(pool: PgPool, iam: Channel, wake: Wake) -> Self {
        Self {
            pool,
            iam: AuditServiceClient::new(iam),
            wake,
        }
    }

    async fn store(&self, rows: &Rows) -> Result<(), AuditError> {
        let mut tx = db::begin(&self.pool).await?;
        // Ohne Angabe der Spalte: Die verlangte ein Leserecht, das die Rolle nicht hat.
        sqlx::query(
            "INSERT INTO audit.events (id, kind, account_id, request_id, occurred_at, permission)
             SELECT id, kind, account_id, request_id,
                    timestamptz 'epoch' + micros * interval '1 microsecond', permission
             FROM unnest($1::uuid[], $2::text[], $3::uuid[], $4::uuid[], $5::bigint[],
                         $6::text[])
                  AS e (id, kind, account_id, request_id, micros, permission)
             ON CONFLICT DO NOTHING",
        )
        .bind(&rows.ids)
        .bind(&rows.kinds)
        .bind(&rows.accounts)
        .bind(&rows.requests)
        .bind(&rows.micros)
        .bind(&rows.permissions)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Holt, schreibt und quittiert eine Antwort von iam. `true`, wenn weitere warten.
    pub async fn collect(&self) -> Result<bool, AuditError> {
        // Zuerst, damit ein unbrauchbares Schema iam nicht unnötig weckt.
        db::check_schema(&self.pool, SCHEMA, MIN_SCHEMA_VERSION)
            .await
            .map_err(AuditError::Database)?;
        let mut iam = self.iam.clone();
        let listed = iam.list_events(ListEventsRequest {}).await?.into_inner();
        let mut rows = Rows::default();
        let mut skipped = 0_usize;
        for event in &listed.events {
            if rows.push(event).is_none() {
                skipped += 1;
            }
        }
        if skipped > 0 {
            // Sie bleiben in iam, bis ein neuerer Stand der api sie versteht.
            tracing::warn!(skipped, "unbekannte Audit-Ereignisse");
        }
        if rows.ids.is_empty() {
            return Ok(false);
        }
        self.store(&rows).await?;
        let ids = rows.ids.iter().map(Uuid::to_string).collect();
        iam.ack_events(AckEventsRequest { ids }).await?;
        Ok(listed.has_more)
    }

    /// Ein Durchgang mit eigener Request-ID, damit er in den Logs beider Services
    /// zusammengehört.
    async fn round(&self) -> bool {
        let deadline = Instant::now() + BUDGET;
        context::scope(Uuid::now_v7(), deadline, async {
            let collected = timeout_at(deadline, self.collect()).await;
            collected
                .unwrap_or(Err(AuditError::Deadline))
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "Audit-Ereignisse nicht übernommen, sie bleiben in iam");
                    false
                })
        })
        .await
    }

    /// Läuft, bis der Service endet, und beginnt sofort: Auf einen Start können schon
    /// Ereignisse warten.
    pub async fn run(self) {
        loop {
            while self.round().await {}
            let _ = timeout(INTERVAL, self.wake.called()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> AuditEvent {
        AuditEvent {
            id: Uuid::from_u128(1).to_string(),
            kind: AuditEventKind::SignedIn.into(),
            account_id: Uuid::from_u128(2).to_string(),
            request_id: Some(Uuid::from_u128(3).to_string()),
            occurred_at_micros: 4,
            permission: None,
        }
    }

    #[test]
    fn only_complete_events_are_taken() {
        let mut rows = Rows::default();
        assert!(rows.push(&event()).is_some());
        let without_request = AuditEvent {
            request_id: None,
            ..event()
        };
        assert!(rows.push(&without_request).is_some());
        let denied = AuditEvent {
            kind: AuditEventKind::ActionDenied.into(),
            permission: Some("user.read".into()),
            ..event()
        };
        assert!(rows.push(&denied).is_some());
        for broken in [
            AuditEvent { kind: 0, ..event() },
            AuditEvent {
                kind: 99,
                ..event()
            },
            AuditEvent {
                id: "x".into(),
                ..event()
            },
            AuditEvent {
                account_id: String::new(),
                ..event()
            },
            AuditEvent {
                request_id: Some(String::new()),
                ..event()
            },
            // Berechtigung fehlt, ist unbekannt oder gehört nicht dazu.
            AuditEvent {
                kind: AuditEventKind::ActionDenied.into(),
                ..event()
            },
            AuditEvent {
                kind: AuditEventKind::ActionDenied.into(),
                permission: Some("aus.der.zukunft".into()),
                ..event()
            },
            AuditEvent {
                permission: Some("user.read".into()),
                ..event()
            },
        ] {
            assert!(rows.push(&broken).is_none(), "{broken:?}");
        }
        let request = Some(Uuid::from_u128(3));
        assert_eq!(rows.requests, [request, None, request]);
        assert_eq!(rows.permissions, [None, None, Some("user.read")]);
        let lengths = [rows.ids.len(), rows.kinds.len(), rows.accounts.len()];
        assert_eq!((lengths, rows.micros.len()), ([3; 3], 3));
    }

    #[tokio::test]
    async fn waking_is_remembered_and_never_waits() {
        let wake = Wake::default();
        wake.now();
        wake.now();
        let called = || timeout(Duration::from_millis(50), wake.called());
        assert!(called().await.is_ok());
        assert!(called().await.is_err(), "zweimal wecken zählt einmal");
    }
}
