//! Task business logic.
//!
//! Task operations are owner-only for every account, including admins.
//! The owner ID always comes from the authenticated JWT identity, never
//! from the request body.

use crate::{
    auth::AuthenticatedUser,
    dto::{
        CreateTaskRequest, ListTasksQuery, PaginatedTasksResponse, PaginationResponse,
        TaskResponse, UpdateTaskRequest,
    },
    errors::AppError,
    models::TaskStatus,
    repositories::{TaskRepository, TaskRepositoryError},
    validation::{
        ValidationError, validate_task_description, validate_task_list_query, validate_task_title,
    },
};

/// Business rules for tasks: validation, defaulting, ownership-scoped
/// repository calls, and error translation.
#[derive(Debug, Clone)]
pub struct TaskService {
    repository: TaskRepository,
}

impl TaskService {
    pub fn new(repository: TaskRepository) -> Self {
        Self { repository }
    }

    /// Create a task owned by the authenticated user.
    pub async fn create_task(
        &self,
        actor: &AuthenticatedUser,
        input: CreateTaskRequest,
    ) -> Result<TaskResponse, AppError> {
        let title = validate_task_title(&input.title).map_err(validation_error)?;
        let description = validate_task_description(input.description).map_err(validation_error)?;
        let status = input.status.unwrap_or(TaskStatus::Pending);

        let task = self
            .repository
            .create_task(
                actor.id,
                &title,
                description.as_deref(),
                status,
                input.due_date,
            )
            .await
            .map_err(repository_error)?;

        Ok(TaskResponse::from(task))
    }

    /// List only the authenticated user's tasks with filtering, search,
    /// sorting, and pagination.
    pub async fn list_tasks(
        &self,
        actor: &AuthenticatedUser,
        input: &ListTasksQuery,
    ) -> Result<PaginatedTasksResponse, AppError> {
        let query = validate_task_list_query(input).map_err(validation_error)?;

        let (tasks, total_items) = self
            .repository
            .find_tasks_paginated(actor.id, &query)
            .await
            .map_err(repository_error)?;

        let total_items_u64 = u64::try_from(total_items)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("task count must not be negative")))?;
        let total_pages = total_items_u64.div_ceil(query.per_page);

        Ok(PaginatedTasksResponse {
            items: tasks.into_iter().map(TaskResponse::from).collect(),
            pagination: PaginationResponse {
                current_page: query.page,
                per_page: query.per_page,
                total_items,
                total_pages,
            },
        })
    }

    /// Fetch a task only when it belongs to the authenticated user.
    pub async fn get_task(
        &self,
        actor: &AuthenticatedUser,
        id: i64,
    ) -> Result<TaskResponse, AppError> {
        let task = self
            .repository
            .find_task_for_user(id, actor.id)
            .await
            .map_err(repository_error)?
            .ok_or_else(task_not_found)?;

        Ok(TaskResponse::from(task))
    }

    /// Update a task only when it belongs to the authenticated user.
    ///
    /// The existing row is loaded first to merge omitted fields, then the
    /// write repeats the ownership filter in SQL.
    pub async fn update_task(
        &self,
        actor: &AuthenticatedUser,
        id: i64,
        input: UpdateTaskRequest,
    ) -> Result<TaskResponse, AppError> {
        let existing = self
            .repository
            .find_task_for_user(id, actor.id)
            .await
            .map_err(repository_error)?
            .ok_or_else(task_not_found)?;

        let title = match input.title {
            Some(title) => validate_task_title(&title).map_err(validation_error)?,
            None => existing.title,
        };

        let description = match input.description {
            Some(description) => {
                validate_task_description(description).map_err(validation_error)?
            }
            None => existing.description,
        };

        let status = input.status.unwrap_or(existing.status);
        let due_date = match input.due_date {
            Some(due_date) => due_date,
            None => existing.due_date,
        };

        let task = self
            .repository
            .update_task_for_user(
                id,
                actor.id,
                &title,
                description.as_deref(),
                status,
                due_date,
            )
            .await
            .map_err(repository_error)?
            .ok_or_else(task_not_found)?;

        Ok(TaskResponse::from(task))
    }

    /// Delete a task only when it belongs to the authenticated user.
    pub async fn delete_task(&self, actor: &AuthenticatedUser, id: i64) -> Result<(), AppError> {
        let deleted = self
            .repository
            .delete_task_for_user(id, actor.id)
            .await
            .map_err(repository_error)?;

        if deleted {
            Ok(())
        } else {
            Err(task_not_found())
        }
    }
}

fn validation_error(err: ValidationError) -> AppError {
    AppError::BadRequest(err.to_string())
}

fn task_not_found() -> AppError {
    AppError::NotFound("Task not found".to_string())
}

fn repository_error(err: TaskRepositoryError) -> AppError {
    match err {
        TaskRepositoryError::Database(source) => AppError::Internal(anyhow::Error::new(source)),
    }
}
