//! Vergleicht das Audit-Log mit dem, was der Durchlauf im Browser getan hat.
//!
//! Aufruf nur durch `deploy/dev/flagme e2e` im Haupt-Repo, solange die Services laufen.

mod common;

use std::time::{Duration, Instant};

use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, sqlx::FromRow)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    kind: String,
    account_id: String,
    request_id: Option<String>,
    target_account_id: Option<String>,
    group_id: Option<String>,
    new_value: Option<String>,
}

#[tokio::test]
#[ignore = "braucht deploy/dev/flagme e2e"]
async fn the_browser_run_is_recorded() {
    // Vor `settings`, denn das wechselt den Ordner.
    let file = std::env::var("FLAGME_E2E_EVENTS").expect("Aufruf über deploy/dev/flagme e2e");
    let expected: Vec<Entry> =
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    assert!(!expected.is_empty());
    let mut owner = common::owner(&common::settings()).await;

    // Die Antworten im Browser warten nicht auf den Abholer.
    let end = Instant::now() + Duration::from_secs(10);
    let recorded = loop {
        let recorded: Vec<Entry> = sqlx::query_as(
            "SELECT kind, account_id::text, request_id::text, target_account_id::text,
                    group_id::text, new_value
             FROM audit.events ORDER BY id",
        )
        .fetch_all(&mut owner)
        .await
        .unwrap();
        if recorded == expected || Instant::now() > end {
            break recorded;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(recorded, expected);

    let recent: bool = sqlx::query_scalar(
        "SELECT bool_and(occurred_at BETWEEN now() - interval '10 minutes' AND now())
         FROM audit.events",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(recent);
}
