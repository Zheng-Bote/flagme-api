//! Audit-Log gegen echtes PostgreSQL, nur in der Datenbank `flagme_test`.
//!
//! Aufruf: `deploy/dev/flagme test-db` im Haupt-Repo. Alle Tabellen in `audit` werden
//! dabei gelöscht und neu angelegt.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flagme_api::audit::{AuditError, Collector, Wake};
use flagme_api::{MIN_SCHEMA_VERSION, SCHEMA, SERVICE, migrator};
use service_core::client::channel;
use service_core::contracts::iam::v1::audit_service_server::{AuditService, AuditServiceServer};
use service_core::contracts::iam::v1::{
    AckEventsRequest, AckEventsResponse, AuditEvent, AuditEventKind, ListEventsRequest,
    ListEventsResponse,
};
use service_core::db::{self, DbError};
use sqlx::{Executor as _, PgConnection, PgPool, Row as _};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// Outbox von iam im Speicher, mit derselben Höchstzahl je Abruf.
#[derive(Clone, Default)]
struct FakeIam(Arc<Mutex<Outbox>>);

#[derive(Default)]
struct Outbox {
    events: Vec<AuditEvent>,
    lists: usize,
    /// Quittungen kommen nicht an.
    lose_acks: bool,
}

#[tonic::async_trait]
impl AuditService for FakeIam {
    async fn list_events(
        &self,
        _: Request<ListEventsRequest>,
    ) -> Result<Response<ListEventsResponse>, Status> {
        let mut outbox = self.0.lock().unwrap();
        outbox.lists += 1;
        Ok(Response::new(ListEventsResponse {
            events: outbox.events.iter().take(100).cloned().collect(),
            has_more: outbox.events.len() > 100,
        }))
    }
    async fn ack_events(
        &self,
        r: Request<AckEventsRequest>,
    ) -> Result<Response<AckEventsResponse>, Status> {
        let ids = r.into_inner().ids;
        let mut outbox = self.0.lock().unwrap();
        if outbox.lose_acks {
            return Err(Status::unavailable("weg"));
        }
        outbox.events.retain(|e| !ids.contains(&e.id));
        Ok(Response::new(AckEventsResponse {}))
    }
}

struct World {
    owner: PgConnection,
    app: PgPool,
    iam: FakeIam,
    wake: Wake,
    /// `None`, sobald er im Hintergrund läuft.
    collector: Option<Collector>,
    _dir: tempfile::TempDir,
}

async fn world() -> World {
    let settings = common::settings();
    let mut owner = common::owner(&settings).await;
    owner
        .execute("DROP TABLE IF EXISTS audit.events, audit._sqlx_migrations")
        .await
        .unwrap();
    migrator().run(&mut owner).await.unwrap();

    let app = db::pool(settings.app.connect_options(SERVICE, "api-test").unwrap());
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("iam.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let iam = FakeIam::default();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(AuditServiceServer::new(iam.clone()))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    let wake = Wake::default();
    World {
        owner,
        collector: Some(Collector::new(
            app.clone(),
            channel(socket, SERVICE),
            wake.clone(),
        )),
        app,
        iam,
        wake,
        _dir: dir,
    }
}

fn event(kind: AuditEventKind, request: Option<Uuid>) -> AuditEvent {
    use AuditEventKind::{
        AccountCreated, FactorsReset, GroupCreated, GroupMemberAdded, GroupMemberRemoved,
        RoleChanged, SetupLinkIssued, StatusChanged,
    };
    let id = || Some(Uuid::now_v7().to_string());
    AuditEvent {
        id: Uuid::now_v7().to_string(),
        kind: kind.into(),
        account_id: Uuid::now_v7().to_string(),
        request_id: request.map(|id| id.to_string()),
        occurred_at_micros: 1_798_549_200_123_456,
        permission: (kind == AuditEventKind::ActionDenied).then(|| "user.read".into()),
        target_account_id: match kind {
            AccountCreated | SetupLinkIssued | RoleChanged | StatusChanged | GroupMemberAdded
            | GroupMemberRemoved | FactorsReset => id(),
            _ => None,
        },
        group_id: match kind {
            GroupCreated | GroupMemberAdded | GroupMemberRemoved => id(),
            _ => None,
        },
        new_value: match kind {
            AccountCreated | RoleChanged => Some("editor".into()),
            StatusChanged => Some("locked".into()),
            _ => None,
        },
    }
}

impl World {
    fn happened(&self, event: AuditEvent) {
        self.iam.0.lock().unwrap().events.push(event);
    }

    async fn collect(&self) -> Result<bool, AuditError> {
        self.collector.as_ref().unwrap().collect().await
    }

    fn waiting(&self) -> usize {
        self.iam.0.lock().unwrap().events.len()
    }

    async fn sql(&mut self, sql: &'static str) {
        self.owner.execute(sql).await.unwrap();
    }

    async fn stored(&mut self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit.events")
            .fetch_one(&mut self.owner)
            .await
            .unwrap()
    }

    async fn stores(&mut self, count: i64, within: Duration) {
        let started = Instant::now();
        while self.stored().await != count {
            assert!(started.elapsed() < within, "{}", self.stored().await);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Hinterlässt ein leeres Audit-Log; der Chrome-Durchlauf beginnt damit.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_fresh_schema_is_empty() {
    let mut w = world().await;
    let checked = db::check_schema(&w.app, SCHEMA, MIN_SCHEMA_VERSION).await;
    assert_eq!(checked, Ok(()));
    assert_eq!(w.stored().await, 0);
    // Nur IDs, Art, Zeit und Codes, keine Namen (AD-44).
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns
         WHERE table_schema = 'audit' AND table_name = 'events' ORDER BY ordinal_position",
    )
    .fetch_all(&mut w.owner)
    .await
    .unwrap();
    assert_eq!(
        columns,
        [
            "id",
            "kind",
            "account_id",
            "request_id",
            "occurred_at",
            "permission",
            "target_account_id",
            "group_id",
            "new_value"
        ]
    );
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn events_are_stored_unchanged_and_acknowledged() {
    type Row = (
        (String, String, String, Option<String>, i64),
        [Option<String>; 4],
    );
    let mut w = world().await;
    let request = Uuid::now_v7();
    let sent = [
        (AuditEventKind::Bootstrap, "bootstrap", None),
        (
            AuditEventKind::PasskeyRegistered,
            "passkey_registered",
            Some(request),
        ),
        (AuditEventKind::SignedIn, "signed_in", Some(request)),
        (AuditEventKind::SignedOut, "signed_out", Some(request)),
        (AuditEventKind::ActionDenied, "action_denied", Some(request)),
        (
            AuditEventKind::AccountCreated,
            "account_created",
            Some(request),
        ),
        (
            AuditEventKind::SetupLinkIssued,
            "setup_link_issued",
            Some(request),
        ),
        (AuditEventKind::RoleChanged, "role_changed", Some(request)),
        (
            AuditEventKind::StatusChanged,
            "status_changed",
            Some(request),
        ),
        (AuditEventKind::GroupCreated, "group_created", Some(request)),
        (
            AuditEventKind::GroupMemberAdded,
            "group_member_added",
            Some(request),
        ),
        (
            AuditEventKind::GroupMemberRemoved,
            "group_member_removed",
            Some(request),
        ),
        (
            AuditEventKind::TotpRegistered,
            "totp_registered",
            Some(request),
        ),
        (AuditEventKind::FactorsReset, "factors_reset", Some(request)),
    ];
    let mut expected: Vec<Row> = Vec::new();
    for (kind, stored, request) in sent {
        let event = event(kind, request);
        expected.push((
            (
                event.id.clone(),
                stored.into(),
                event.account_id.clone(),
                event.request_id.clone(),
                event.occurred_at_micros,
            ),
            [
                event.permission.clone(),
                event.target_account_id.clone(),
                event.group_id.clone(),
                event.new_value.clone(),
            ],
        ));
        w.happened(event);
    }
    assert!(!w.collect().await.unwrap());
    let rows = sqlx::query(
        "SELECT id::text, kind, account_id::text, request_id::text,
                (extract(epoch FROM occurred_at) * 1000000)::bigint,
                ARRAY[permission, target_account_id::text, group_id::text, new_value]
         FROM audit.events ORDER BY id",
    )
    .fetch_all(&mut w.owner)
    .await
    .unwrap();
    let rows: Vec<Row> = rows
        .iter()
        .map(|row| {
            let details: Vec<Option<String>> = row.get(5);
            (
                (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)),
                details.try_into().unwrap(),
            )
        })
        .collect();
    assert_eq!(rows, expected);
    assert_eq!(w.waiting(), 0);
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn a_lost_acknowledgement_leaves_one_entry() {
    let mut w = world().await;
    w.happened(event(AuditEventKind::SignedIn, None));
    w.iam.0.lock().unwrap().lose_acks = true;
    for _ in 0..2 {
        let lost = w.collect().await;
        assert!(matches!(lost, Err(AuditError::Iam(_))), "{lost:?}");
        assert_eq!((w.stored().await, w.waiting()), (1, 1));
    }
    // Zusammen mit einem neuen: Nur das bekannte wird übergangen.
    w.happened(event(AuditEventKind::SignedOut, None));
    w.iam.0.lock().unwrap().lose_acks = false;
    w.collect().await.unwrap();
    assert_eq!((w.stored().await, w.waiting()), (2, 0));
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn events_stay_in_iam_until_audit_is_writable() {
    let mut w = world().await;
    w.happened(event(AuditEventKind::SignedIn, None));
    w.sql("REVOKE INSERT ON audit.events FROM api_app").await;
    let refused = w.collect().await;
    assert!(
        matches!(&refused, Err(AuditError::Database(DbError::Database(code))) if code == "42501"),
        "{refused:?}"
    );
    assert_eq!(w.waiting(), 1);
    assert_eq!(w.iam.0.lock().unwrap().lists, 1);

    w.sql("DROP TABLE audit.events, audit._sqlx_migrations")
        .await;
    let missing = w.collect().await;
    assert!(
        matches!(
            missing,
            Err(AuditError::Database(DbError::SchemaTooOld {
                found: 0,
                needed: MIN_SCHEMA_VERSION
            }))
        ),
        "{missing:?}"
    );
    assert_eq!(w.waiting(), 1);
    // Ohne Schema wird iam gar nicht erst gefragt.
    assert_eq!(w.iam.0.lock().unwrap().lists, 1);

    migrator().run(&mut w.owner).await.unwrap();
    w.collect().await.unwrap();
    assert_eq!((w.stored().await, w.waiting()), (1, 0));
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn unknown_kinds_stay_in_iam_and_block_nothing() {
    let mut w = world().await;
    w.happened(AuditEvent {
        kind: 99,
        ..event(AuditEventKind::SignedIn, None)
    });
    w.happened(event(AuditEventKind::SignedIn, None));
    w.collect().await.unwrap();
    assert_eq!((w.stored().await, w.waiting()), (1, 1));
    w.collect().await.unwrap();
    assert_eq!((w.stored().await, w.waiting()), (1, 1));
}

/// Beginnt mit dem Rückstand und reagiert danach auf das Wecken, nicht erst nach einer Minute.
#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn the_collector_catches_up_and_wakes() {
    let mut w = world().await;
    for _ in 0..250 {
        w.happened(event(AuditEventKind::SignedIn, None));
    }
    let running = tokio::spawn(w.collector.take().unwrap().run());
    w.stores(250, Duration::from_secs(10)).await;

    w.happened(event(AuditEventKind::SignedOut, None));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(w.stored().await, 250, "ohne Wecken erst nach einer Minute");
    w.wake.now();
    w.stores(251, Duration::from_secs(5)).await;
    running.abort();
}

#[tokio::test]
#[ignore = "braucht flagme_test"]
async fn the_service_role_can_only_append() {
    let w = world().await;
    w.happened(event(AuditEventKind::SignedIn, None));
    w.collect().await.unwrap();
    for sql in [
        "UPDATE audit.events SET kind = 'signed_out'",
        "DELETE FROM audit.events",
        "TRUNCATE audit.events",
        "SELECT count(*) FROM audit.events",
        "DROP TABLE audit.events",
        "CREATE TABLE audit.probe ()",
        "SELECT count(*) FROM iam.accounts",
    ] {
        let error = w.app.execute(sql).await.unwrap_err();
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("42501"), "{sql}");
    }
}
