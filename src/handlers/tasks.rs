//! HTTP handlers for task endpoints.
//!
//! All handlers require the [`AuthenticatedUser`] extractor. Ownership is
//! enforced in the service/repository layers using the authenticated user's
//! ID; handlers only deal with HTTP parsing and response shapes.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::StatusCode,
};

use crate::{
    auth::AuthenticatedUser,
    dto::{
        CreateTaskRequest, ListTasksQuery, PaginatedTasksResponse, TaskResponse, UpdateTaskRequest,
    },
    errors::AppError,
    state::AppState,
    utils::ApiResponse,
};

/// `POST /api/v1/tasks` — create a task owned by the current user.
pub async fn create_task(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    payload: Result<Json<CreateTaskRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ApiResponse<TaskResponse>>), AppError> {
    let Json(payload) = payload.map_err(|rejection| {
        tracing::debug!(%rejection, "rejected create task request body");
        AppError::BadRequest("Invalid request body".to_string())
    })?;

    let task = state.tasks.create_task(&actor, payload).await?;

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success("Task created successfully", task)),
    ))
}

/// `GET /api/v1/tasks` — list the current user's tasks with optional
/// pagination, filtering, search, and sorting query parameters.
pub async fn list_tasks(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    query: Result<Query<ListTasksQuery>, QueryRejection>,
) -> Result<Json<ApiResponse<PaginatedTasksResponse>>, AppError> {
    let Query(query) = query.map_err(|rejection| {
        tracing::debug!(%rejection, "rejected task list query parameters");
        AppError::BadRequest("Invalid query parameters".to_string())
    })?;

    let tasks = state.tasks.list_tasks(&actor, &query).await?;

    Ok(Json(ApiResponse::success(
        "Tasks retrieved successfully",
        tasks,
    )))
}

/// `GET /api/v1/tasks/{id}` — get one task owned by the current user.
pub async fn get_task(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<ApiResponse<TaskResponse>>, AppError> {
    let id = parse_task_id(id)?;
    let task = state.tasks.get_task(&actor, id).await?;

    Ok(Json(ApiResponse::success(
        "Task retrieved successfully",
        task,
    )))
}

/// `PUT /api/v1/tasks/{id}` — update a task owned by the current user.
pub async fn update_task(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<UpdateTaskRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<TaskResponse>>, AppError> {
    let id = parse_task_id(id)?;
    let Json(payload) = payload.map_err(|rejection| {
        tracing::debug!(%rejection, "rejected update task request body");
        AppError::BadRequest("Invalid request body".to_string())
    })?;

    let task = state.tasks.update_task(&actor, id, payload).await?;

    Ok(Json(ApiResponse::success(
        "Task updated successfully",
        task,
    )))
}

/// `DELETE /api/v1/tasks/{id}` — delete a task owned by the current user.
///
/// Returns `204 No Content` with an empty body.
pub async fn delete_task(
    State(state): State<AppState>,
    actor: AuthenticatedUser,
    id: Result<Path<i64>, PathRejection>,
) -> Result<StatusCode, AppError> {
    let id = parse_task_id(id)?;
    state.tasks.delete_task(&actor, id).await?;

    Ok(StatusCode::NO_CONTENT)
}

fn parse_task_id(id: Result<Path<i64>, PathRejection>) -> Result<i64, AppError> {
    match id {
        Ok(Path(id)) => Ok(id),
        Err(rejection) => {
            tracing::debug!(%rejection, "rejected task id path parameter");
            Err(AppError::BadRequest("Invalid task id".to_string()))
        }
    }
}
