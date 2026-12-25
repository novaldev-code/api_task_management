//! SQLx queries for the `users` table.

use sqlx::PgPool;
use thiserror::Error;

use crate::models::{Role, User};

/// Errors produced by the user repository.
#[derive(Debug, Error)]
pub enum UserRepositoryError {
    /// The database rejected the write because `users.email` is unique.
    #[error("email already exists")]
    DuplicateEmail,

    /// Any other database failure. Details are kept for server logs.
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for UserRepositoryError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// Translate a write error, mapping PostgreSQL's unique violation
/// (SQLSTATE 23505) to a domain-specific `DuplicateEmail` error.
fn map_write_error(err: sqlx::Error) -> UserRepositoryError {
    let is_unique_violation = err
        .as_database_error()
        .is_some_and(|db_err| db_err.is_unique_violation());

    if is_unique_violation {
        UserRepositoryError::DuplicateEmail
    } else {
        UserRepositoryError::Database(err)
    }
}

/// Data access for users. Cloning is cheap because `PgPool` is an `Arc`
/// handle around the shared connection pool.
#[derive(Debug, Clone)]
pub struct UserRepository {
    pool: PgPool,
}

impl UserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert a user and return the complete row created by PostgreSQL.
    ///
    /// All values are bound as parameters (`$1`, `$2`, `$3`, `$4`), never
    /// interpolated into the SQL string. `role` is supplied by trusted
    /// server code, never directly from an untrusted request field.
    pub async fn create_user(
        &self,
        name: &str,
        email: &str,
        password_hash: &str,
        role: Role,
    ) -> Result<User, UserRepositoryError> {
        sqlx::query_as::<_, User>(
            "INSERT INTO users (name, email, password_hash, role)
             VALUES ($1, $2, $3, $4)
             RETURNING id, name, email, role, password_hash, created_at, updated_at",
        )
        .bind(name)
        .bind(email)
        .bind(password_hash)
        .bind(role.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(map_write_error)
    }

    /// Return all users ordered by ID for deterministic responses.
    pub async fn find_all_users(&self) -> Result<Vec<User>, UserRepositoryError> {
        sqlx::query_as::<_, User>(
            "SELECT id, name, email, role, password_hash, created_at, updated_at
             FROM users
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(UserRepositoryError::from)
    }

    /// Return a single user, or `None` when the ID does not exist.
    pub async fn find_user_by_id(&self, id: i64) -> Result<Option<User>, UserRepositoryError> {
        sqlx::query_as::<_, User>(
            "SELECT id, name, email, role, password_hash, created_at, updated_at
             FROM users
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(UserRepositoryError::from)
    }

    /// Return a single user by normalized email, or `None` when absent.
    pub async fn find_user_by_email(
        &self,
        email: &str,
    ) -> Result<Option<User>, UserRepositoryError> {
        sqlx::query_as::<_, User>(
            "SELECT id, name, email, role, password_hash, created_at, updated_at
             FROM users
             WHERE email = $1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(UserRepositoryError::from)
    }

    /// Update a user and return the updated row, or `None` when the ID
    /// does not exist. `password_hash`, `role`, and `created_at` are
    /// intentionally not touched here.
    pub async fn update_user(
        &self,
        id: i64,
        name: &str,
        email: &str,
    ) -> Result<Option<User>, UserRepositoryError> {
        sqlx::query_as::<_, User>(
            "UPDATE users
             SET name = $1, email = $2, updated_at = NOW()
             WHERE id = $3
             RETURNING id, name, email, role, password_hash, created_at, updated_at",
        )
        .bind(name)
        .bind(email)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_write_error)
    }

    /// Delete a user. Returns `true` when a row was removed.
    ///
    /// Related rows in `tasks` are removed by the existing
    /// `ON DELETE CASCADE` foreign key.
    pub async fn delete_user(&self, id: i64) -> Result<bool, UserRepositoryError> {
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(UserRepositoryError::from)?;

        Ok(result.rows_affected() > 0)
    }
}
