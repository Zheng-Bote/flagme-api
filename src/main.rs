use std::path::PathBuf;

use anyhow::Context as _;
use flagme_api::AppState;
use serde::Deserialize;
use service_core::health::uds_channel;
use service_core::{listen, settings, shutdown};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    socket: PathBuf,
    iam_socket: PathBuf,
    webauthn_socket: PathBuf,
    /// Nur für den Angular-Dev-Server; in Linux-Builds unbekannt und damit ein Fehler.
    #[cfg(target_os = "macos")]
    dev_http_port: u16,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let settings: Settings = settings::read(&settings::path_from_args()?)?;
    let router = flagme_api::router(AppState {
        iam: uds_channel(settings.iam_socket),
        webauthn: uds_channel(settings.webauthn_socket),
    });

    let stop = shutdown::signal_received()?;
    let listener = listen::service_listener(&settings.socket).await?;
    #[cfg(target_os = "macos")]
    let dev_http = {
        let listener = listen::dev_http_listener(settings.dev_http_port)
            .await
            .context("HTTP-Port für den Dev-Server")?;
        axum::serve(listener, router.clone()).into_future()
    };
    #[cfg(not(target_os = "macos"))]
    let dev_http = std::future::pending::<std::io::Result<()>>();

    tracing::info!("api bereit");
    tokio::select! {
        result = axum::serve(listener, router) => result.context("HTTP-Server")?,
        result = dev_http => result.context("HTTP-Server für den Dev-Server")?,
        () = stop => tracing::info!("api beendet"),
    }
    Ok(())
}
