//! PostgreSQL connection pool creation and database migrations.

use std::{str::FromStr, time::Duration};

use sqlx::{
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPool, PgPoolOptions},
};
use thiserror::Error;

/// Migrations embedded into the binary from the `migrations/` directory.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

const MAX_CONNECTIONS: u32 = 10;
const MIN_CONNECTIONS: u32 = 1;
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);

/// Errors that can happen while setting up or migrating the database.
///
/// Error messages are intentionally generic so connection strings and
/// credentials never end up in logs.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("DATABASE_URL is not a valid PostgreSQL connection string")]
    InvalidConfig,

    #[error("failed to connect to PostgreSQL")]
    Connect(#[source] sqlx::Error),

    #[error("failed to run database migrations")]
    Migrate(#[source] sqlx::migrate::MigrateError),
}

/// Create a PostgreSQL connection pool.
///
/// The pool opens at least one connection immediately, so an unreachable
/// database or wrong credentials fail fast during startup.
pub async fn create_pool(database_url: &str) -> Result<PgPool, DbError> {
    let connect_options =
        PgConnectOptions::from_str(database_url).map_err(|_| DbError::InvalidConfig)?;

    PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .min_connections(MIN_CONNECTIONS)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(Some(IDLE_TIMEOUT))
        .max_lifetime(Some(MAX_LIFETIME))
        .connect_with(connect_options)
        .await
        .map_err(DbError::Connect)
}

/// Run all pending migrations against the pool.
///
/// SQLx tracks applied migrations in the `_sqlx_migrations` table and
/// takes a lock, so concurrent application instances are safe.
pub async fn run_migrations(pool: &PgPool) -> Result<(), DbError> {
    MIGRATOR.run(pool).await.map_err(DbError::Migrate)
}
