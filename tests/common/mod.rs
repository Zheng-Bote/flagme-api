//! Zugang zur Datenbank `flagme_test`, nie zu einer anderen.

use std::path::Path;

use flagme_api::SERVICE;
use service_core::db::{Access, TestSettings};
use service_core::settings;
use sqlx::{Connection as _, PgConnection};

const DATABASE: &str = "flagme_test";
/// Hält parallele Testläufe auseinander, auch von mehreren Rechnern. Eine andere Zahl
/// als bei iam: Beide räumen nur ihr eigenes Schema.
const TEST_LOCK: i64 = 0x666c_6167_6d65_7e58;

/// Bricht ab, bevor eine andere Datenbank als `flagme_test` auch nur berührt wird.
fn guard(access: &Access) {
    assert_eq!(access.db.database, DATABASE, "nur gegen {DATABASE}");
}

pub fn settings() -> TestSettings {
    let root = std::env::var("FLAGME_DEV_DIR").expect("Aufruf über deploy/dev/flagme");
    std::env::set_current_dir(&root).unwrap();
    let settings: TestSettings = settings::read(Path::new("config/api-test.json")).unwrap();
    guard(&settings.app);
    guard(&settings.owner);
    settings
}

/// Verbindung der Eigentümerrolle. Bis zu ihrem Ende laufen andere Tests nicht.
pub async fn owner(settings: &TestSettings) -> PgConnection {
    let options = settings.owner.connect_options(SERVICE, "api-test").unwrap();
    let mut owner = PgConnection::connect_with(&options).await.unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert_eq!(database, DATABASE);
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(TEST_LOCK)
        .execute(&mut owner)
        .await
        .unwrap();
    owner
}
