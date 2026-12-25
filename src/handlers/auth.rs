//! HTTP handlers for authentication endpoints.
//!
//! Handlers only parse HTTP input, call [`AuthService`], and choose the
//! response status/envelope. Password hashing, token logic, and database
//! work stay in the service/auth layers.
//!
//! [`AuthService`]: crate::services::AuthService

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::StatusCode,
};

use crate::{
    auth::AuthenticatedUser,
    dto::{AuthUserResponse, LoginRequest, LoginResponse, RegisterRequest},
    errors::AppError,
    state::AppState,
    utils::ApiResponse,
};

/// `POST /api/v1/auth/register` — create a public account with role `user`.
pub async fn register(
    State(state): State<AppState>,
    payload: Result<Json<RegisterRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ApiResponse<AuthUserResponse>>), AppError> {
    let Json(payload) = payload.map_err(|_| {
        // Do not log the rejected body: it can contain a password.
        tracing::debug!("rejected register request body");
        AppError::BadRequest("Invalid request body".to_string())
    })?;

    let user = state.auth.register(payload).await?;

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success("User registered successfully", user)),
    ))
}

/// `POST /api/v1/auth/login` — exchange credentials for a Bearer JWT.
pub async fn login(
    State(state): State<AppState>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<LoginResponse>>, AppError> {
    let Json(payload) = payload.map_err(|_| {
        tracing::debug!("rejected login request body");
        AppError::BadRequest("Invalid request body".to_string())
    })?;

    let response = state.auth.login(payload).await?;

    Ok(Json(ApiResponse::success("Login successful", response)))
}

/// `GET /api/v1/auth/me` — return the authenticated account.
///
/// The [`AuthenticatedUser`] extractor already verified the JWT and
/// loaded the active account row, so a deleted account is rejected with
/// 401 before this handler runs.
pub async fn me(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Json<ApiResponse<AuthUserResponse>> {
    Json(ApiResponse::success(
        "Authenticated user",
        state.auth.current_user(&user),
    ))
}
