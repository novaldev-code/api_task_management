//! HTTP handlers for user endpoints.
//!
//! Handlers only deal with HTTP concerns: extracting input, calling the
//! service layer, and choosing a status code. Authentication is enforced
//! by the [`AuthenticatedUser`] extractor; authorization and database
//! work live below this layer.

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::StatusCode,
};

use crate::{
    auth::AuthenticatedUser,
    dto::{CreateUserRequest, UpdateUserRequest, UserResponse},
    errors::AppError,
    state::AppState,
    utils::ApiResponse,
};

/// `POST /api/v1/users` — admin-only creation of a placeholder account.
pub async fn create_user(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    payload: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ApiResponse<UserResponse>>), AppError> {
    let Json(payload) = payload.map_err(|rejection| {
        tracing::debug!(%rejection, "rejected create user request body");
        AppError::BadRequest("Invalid request body".to_string())
    })?;

    let user = state.users.create_user(&actor, payload).await?;

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success("User created successfully", user)),
    ))
}

/// `GET /api/v1/users` — admin-only list of all users.
pub async fn list_users(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
) -> Result<Json<ApiResponse<Vec<UserResponse>>>, AppError> {
    let users = state.users.list_users(&actor).await?;

    Ok(Json(ApiResponse::success(
        "Users retrieved successfully",
        users,
    )))
}

/// `GET /api/v1/users/{id}` — own account or admin.
pub async fn get_user(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<ApiResponse<UserResponse>>, AppError> {
    let id = parse_user_id(id)?;
    let user = state.users.get_user(&actor, id).await?;

    Ok(Json(ApiResponse::success(
        "User retrieved successfully",
        user,
    )))
}

/// `PUT /api/v1/users/{id}` — update name/email of own account or admin target.
pub async fn update_user(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<UpdateUserRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<UserResponse>>, AppError> {
    let id = parse_user_id(id)?;
    let Json(payload) = payload.map_err(|rejection| {
        tracing::debug!(%rejection, "rejected update user request body");
        AppError::BadRequest("Invalid request body".to_string())
    })?;

    let user = state.users.update_user(&actor, id, payload).await?;

    Ok(Json(ApiResponse::success(
        "User updated successfully",
        user,
    )))
}

/// `DELETE /api/v1/users/{id}` — delete own account or any account as admin.
///
/// Returns `204 No Content` with an empty body. Related tasks are
/// removed by the database's `ON DELETE CASCADE` constraint.
pub async fn delete_user(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    id: Result<Path<i64>, PathRejection>,
) -> Result<StatusCode, AppError> {
    let id = parse_user_id(id)?;
    state.users.delete_user(&actor, id).await?;

    Ok(StatusCode::NO_CONTENT)
}

fn parse_user_id(id: Result<Path<i64>, PathRejection>) -> Result<i64, AppError> {
    match id {
        Ok(Path(id)) => Ok(id),
        Err(rejection) => {
            tracing::debug!(%rejection, "rejected user id path parameter");
            Err(AppError::BadRequest("Invalid user id".to_string()))
        }
    }
}
