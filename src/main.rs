//! Binary entry point: loads configuration, connects to PostgreSQL,
//! runs migrations, and starts the HTTP server.

use std::net::SocketAddr;

use anyhow::Context;
use tokio::{net::TcpListener, signal};
use tracing_subscriber::EnvFilter;

use task_management_api::{auth::JwtService, config::Config, db, routes, state::AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    load_dotenv()?;
    init_tracing()?;

    let config = Config::from_env().context("failed to load configuration")?;
    let jwt =
        JwtService::from_config(&config.jwt).context("failed to initialize JWT authentication")?;

    let pool = db::create_pool(&config.database_url)
        .await
        .context("failed to create database pool")?;
    db::run_migrations(&pool)
        .await
        .context("failed to run database migrations")?;
    tracing::info!("database connected and migrations applied");

    let app = routes::create_router(AppState::with_config(
        pool,
        jwt,
        config.auth_rate_limit,
        config.argon2_max_concurrency,
    ));

    let bind_address = config.bind_address();
    let listener = TcpListener::bind(&bind_address)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_address}"))?;

    tracing::info!(
        application = %config.app_name,
        address = %bind_address,
        "server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("HTTP server exited with an error")?;

    tracing::info!("server stopped gracefully");
    Ok(())
}

/// Load variables from `.env` when the file exists.
///
/// A missing `.env` is fine (defaults and real environment variables are
/// still used), but a malformed file is reported as an error.
fn load_dotenv() -> anyhow::Result<()> {
    match dotenvy::dotenv() {
        Ok(_) => Ok(()),
        Err(err) if err.not_found() => Ok(()),
        Err(err) => Err(err).context("failed to load .env file"),
    }
}

/// Initialize tracing with `RUST_LOG` (defaults to `info`).
fn init_tracing() -> anyhow::Result<()> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init()
        .map_err(|err| anyhow::anyhow!("failed to initialize tracing subscriber: {err}"))
}

/// Resolve when the process receives Ctrl+C or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = signal::ctrl_c().await {
            tracing::error!(%err, "failed to listen for Ctrl+C signal");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::error!(%err, "failed to listen for SIGTERM signal");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
