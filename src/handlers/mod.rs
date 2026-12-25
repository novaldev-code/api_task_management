//! HTTP request handlers.

pub mod auth;
pub mod tasks;
pub mod users;

use axum::{Json, extract::State};
use serde::Serialize;

use crate::{errors::AppError, state::AppState, utils::ApiResponse};

/// Payload returned by `GET /`.
#[derive(Debug, Serialize)]
pub struct RootData {
    pub application: String,
    pub version: String,
}

/// `GET /` — confirms that the API is running.
pub async fn root() -> Json<ApiResponse<RootData>> {
    let data = RootData {
        application: env!("CARGO_PKG_NAME").to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };

    Json(ApiResponse::success("Task Management API is running", data))
}

/// `GET /health` — verifies that the API can reach PostgreSQL.
///
/// Returns `503 Service Unavailable` with a generic message when the
/// database is unreachable; internal error details are only logged.
pub async fn health(State(state): State<AppState>) -> Result<Json<ApiResponse<()>>, AppError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "database health check failed");
            AppError::ServiceUnavailable("Service is unhealthy".to_string())
        })?;

    Ok(Json(ApiResponse::ok("Service is healthy")))
}

/// Fallback handler for unknown routes.
pub async fn not_found() -> AppError {
    AppError::NotFound("Route not found".to_string())
}
