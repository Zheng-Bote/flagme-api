//! Audit-Log (AD-35): holt Ereignisse aus der Outbox von iam und hält sie in `audit` fest.
//!
//! Erst schreiben und festschreiben, dann quittieren. Geht die Quittung verloren, kommt
//! ein Ereignis erneut und fällt an seiner ID auf (AD-15).

use std::sync::Arc;
use std::time::Duration;

use service_core::client::Channel;
use service_core::context;
use service_core::contracts::iam::v1::audit_service_client::AuditServiceClient;
use service_core::contracts::iam::v1::{
    AckEventsRequest, AuditEvent, AuditEventKind, ListEventsRequest,
};
use service_core::contracts::{AccountStatus, Permission, Role};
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
        AuditEventKind::AccountCreated => Some("account_created"),
        AuditEventKind::SetupLinkIssued => Some("setup_link_issued"),
        AuditEventKind::RoleChanged => Some("role_changed"),
        AuditEventKind::StatusChanged => Some("status_changed"),
        AuditEventKind::GroupCreated => Some("group_created"),
        AuditEventKind::GroupMemberAdded => Some("group_member_added"),
        AuditEventKind::GroupMemberRemoved => Some("group_member_removed"),
        AuditEventKind::TotpRegistered => Some("totp_registered"),
        AuditEventKind::FactorsReset => Some("factors_reset"),
    }
}

/// Was ein Ereignis über Art, Konto, Anfrage und Zeit hinaus nennt.
#[derive(Debug, Default, PartialEq)]
struct Details {
    permission: Option<&'static str>,
    target: Option<Uuid>,
    group: Option<Uuid>,
    new_value: Option<&'static str>,
}

impl Details {
    /// `None`, wenn für die Art etwas fehlt, unbekannt ist oder nicht dazugehört: Sonst
    /// wiese die Datenbank alle Einträge der Antwort ab.
    fn of(event: &AuditEvent) -> Option<Self> {
        let id = |id: &Option<String>| Uuid::parse_str(id.as_deref()?).ok();
        let role = || Some(Role::from_name(event.new_value.as_deref()?)?.as_str());
        let (target, group) = (&event.target_account_id, &event.group_id);
        let details = match event.kind() {
            AuditEventKind::ActionDenied => Self {
                permission: Some(Permission::from_name(event.permission.as_deref()?)?.as_str()),
                ..Self::default()
            },
            AuditEventKind::AccountCreated | AuditEventKind::RoleChanged => Self {
                target: Some(id(target)?),
                new_value: Some(role()?),
                ..Self::default()
            },
            AuditEventKind::StatusChanged => Self {
                target: Some(id(target)?),
                new_value: Some(AccountStatus::from_name(event.new_value.as_deref()?)?.as_str()),
                ..Self::default()
            },
            AuditEventKind::SetupLinkIssued | AuditEventKind::FactorsReset => Self {
                target: Some(id(target)?),
                ..Self::default()
            },
            AuditEventKind::GroupCreated => Self {
                group: Some(id(group)?),
                ..Self::default()
            },
            AuditEventKind::GroupMemberAdded | AuditEventKind::GroupMemberRemoved => Self {
                target: Some(id(target)?),
                group: Some(id(group)?),
                ..Self::default()
            },
            AuditEventKind::Unspecified
            | AuditEventKind::Bootstrap
            | AuditEventKind::PasskeyRegistered
            | AuditEventKind::SignedIn
            | AuditEventKind::SignedOut
            | AuditEventKind::TotpRegistered => Self::default(),
        };
        let complete = details.permission.is_some() == event.permission.is_some()
            && details.target.is_some() == target.is_some()
            && details.group.is_some() == group.is_some()
            && details.new_value.is_some() == event.new_value.is_some();
        complete.then_some(details)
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
    targets: Vec<Option<Uuid>>,
    groups: Vec<Option<Uuid>>,
    new_values: Vec<Option<&'static str>>,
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
        let details = Details::of(event)?;
        self.ids.push(id);
        self.kinds.push(kind);
        self.accounts.push(account);
        self.requests.push(request);
        self.micros.push(event.occurred_at_micros);
        self.permissions.push(details.permission);
        self.targets.push(details.target);
        self.groups.push(details.group);
        self.new_values.push(details.new_value);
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
            "INSERT INTO audit.events (id, kind, account_id, request_id, occurred_at, permission,
                                       target_account_id, group_id, new_value)
             SELECT id, kind, account_id, request_id,
                    timestamptz 'epoch' + micros * interval '1 microsecond', permission,
                    target_account_id, group_id, new_value
             FROM unnest($1::uuid[], $2::text[], $3::uuid[], $4::uuid[], $5::bigint[],
                         $6::text[], $7::uuid[], $8::uuid[], $9::text[])
                  AS e (id, kind, account_id, request_id, micros, permission,
                        target_account_id, group_id, new_value)
             ON CONFLICT DO NOTHING",
        )
        .bind(&rows.ids)
        .bind(&rows.kinds)
        .bind(&rows.accounts)
        .bind(&rows.requests)
        .bind(&rows.micros)
        .bind(&rows.permissions)
        .bind(&rows.targets)
        .bind(&rows.groups)
        .bind(&rows.new_values)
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
            ..AuditEvent::default()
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

    /// Je Art genau die Angaben, die der Vertrag nennt.
    #[test]
    fn account_events_name_exactly_what_belongs_to_them() {
        use AuditEventKind::{
            AccountCreated, FactorsReset, GroupCreated, GroupMemberAdded, GroupMemberRemoved,
            RoleChanged, SetupLinkIssued, StatusChanged,
        };
        let (target, group) = (Uuid::from_u128(5), Uuid::from_u128(6));
        for (kind, with_target, with_group, value) in [
            (AccountCreated, true, false, Some("editor")),
            (SetupLinkIssued, true, false, None),
            (RoleChanged, true, false, Some("viewer")),
            (StatusChanged, true, false, Some("locked")),
            (GroupCreated, false, true, None),
            (GroupMemberAdded, true, true, None),
            (GroupMemberRemoved, true, true, None),
            (FactorsReset, true, false, None),
        ] {
            let valid = AuditEvent {
                kind: kind.into(),
                target_account_id: with_target.then(|| target.to_string()),
                group_id: with_group.then(|| group.to_string()),
                new_value: value.map(Into::into),
                ..event()
            };
            let expected = Details {
                permission: None,
                target: with_target.then_some(target),
                group: with_group.then_some(group),
                new_value: value,
            };
            assert_eq!(Details::of(&valid), Some(expected), "{kind:?}");

            // Jede Angabe einmal weggelassen oder zu viel, dann unlesbar.
            let flip = |field: &Option<String>, other: &str| match field {
                Some(_) => None,
                None => Some(other.to_owned()),
            };
            for broken in [
                AuditEvent {
                    target_account_id: flip(&valid.target_account_id, &target.to_string()),
                    ..valid.clone()
                },
                AuditEvent {
                    group_id: flip(&valid.group_id, &group.to_string()),
                    ..valid.clone()
                },
                AuditEvent {
                    new_value: flip(&valid.new_value, "viewer"),
                    ..valid.clone()
                },
                AuditEvent {
                    permission: Some("user.manage".into()),
                    ..valid.clone()
                },
                AuditEvent {
                    target_account_id: Some("x".into()),
                    ..valid.clone()
                },
                AuditEvent {
                    group_id: Some("x".into()),
                    ..valid.clone()
                },
                AuditEvent {
                    new_value: Some("Eva".into()),
                    ..valid.clone()
                },
            ] {
                assert_eq!(Details::of(&broken), None, "{broken:?}");
            }
        }
        // Rolle und Status sind nicht austauschbar.
        for (kind, value) in [(RoleChanged, "locked"), (StatusChanged, "viewer")] {
            let mixed = AuditEvent {
                kind: kind.into(),
                target_account_id: Some(target.to_string()),
                new_value: Some(value.into()),
                ..event()
            };
            assert_eq!(Details::of(&mixed), None);
        }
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
