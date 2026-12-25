//! SQLx queries for the `tasks` table.
//!
//! Every read, update, and delete query filters by both task ID and
//! `user_id`. Ownership is therefore enforced in SQL, not only in Rust
//! checks, so another user's task can never be returned or modified.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, QueryBuilder};
use thiserror::Error;

use crate::{
    models::{Task, TaskStatus},
    validation::{TaskSortField, ValidatedTaskListQuery},
};

/// Errors produced by the task repository.
#[derive(Debug, Error)]
pub enum TaskRepositoryError {
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for TaskRepositoryError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// Data access for tasks. Cloning is cheap because `PgPool` is an `Arc`
/// handle around the shared connection pool.
#[derive(Debug, Clone)]
pub struct TaskRepository {
    pool: PgPool,
}

impl TaskRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert a task owned by `user_id` and return the created row.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_task(
        &self,
        user_id: i64,
        title: &str,
        description: Option<&str>,
        status: TaskStatus,
        due_date: Option<DateTime<Utc>>,
    ) -> Result<Task, TaskRepositoryError> {
        sqlx::query_as::<_, Task>(
            "INSERT INTO tasks (user_id, title, description, status, due_date)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, user_id, title, description, status, due_date, created_at, updated_at",
        )
        .bind(user_id)
        .bind(title)
        .bind(description)
        .bind(status.as_str())
        .bind(due_date)
        .fetch_one(&self.pool)
        .await
        .map_err(TaskRepositoryError::from)
    }

    /// Return one page of tasks owned by `user_id` matching `query`, plus
    /// the total number of matching rows before pagination.
    ///
    /// Both the count query and item query are built by the same filter
    /// helper so their conditions can never drift apart. Sorting fragments
    /// come from allowlisted enums, never from raw client input.
    pub async fn find_tasks_paginated(
        &self,
        user_id: i64,
        query: &ValidatedTaskListQuery,
    ) -> Result<(Vec<Task>, i64), TaskRepositoryError> {
        let mut count_query = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM tasks");
        push_task_filters(&mut count_query, user_id, query);
        let total_items: i64 = count_query
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await
            .map_err(TaskRepositoryError::from)?;

        let mut items_query = QueryBuilder::<Postgres>::new(
            "SELECT id, user_id, title, description, status, due_date, created_at, updated_at
             FROM tasks",
        );
        push_task_filters(&mut items_query, user_id, query);
        items_query.push(" ORDER BY ");
        items_query.push(query.sort_by.as_sql());
        items_query.push(" ");
        items_query.push(query.sort_order.as_sql());
        if query.sort_by == TaskSortField::DueDate {
            // Keep tasks without a due date at the end in both directions.
            items_query.push(" NULLS LAST");
        }
        // Deterministic secondary ordering so pagination is stable when
        // multiple rows share the same primary sort value.
        items_query.push(", id ");
        items_query.push(query.sort_order.as_sql());
        items_query.push(" LIMIT ");
        items_query.push_bind(i64::try_from(query.per_page).expect("per_page is at most 100"));
        items_query.push(" OFFSET ");
        items_query.push_bind(query.offset);

        let tasks = items_query
            .build_query_as::<Task>()
            .fetch_all(&self.pool)
            .await
            .map_err(TaskRepositoryError::from)?;

        Ok((tasks, total_items))
    }

    /// Return one task only when it belongs to `user_id`.
    pub async fn find_task_for_user(
        &self,
        id: i64,
        user_id: i64,
    ) -> Result<Option<Task>, TaskRepositoryError> {
        sqlx::query_as::<_, Task>(
            "SELECT id, user_id, title, description, status, due_date, created_at, updated_at
             FROM tasks
             WHERE id = $1 AND user_id = $2",
        )
        .bind(id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(TaskRepositoryError::from)
    }

    /// Update a task only when it belongs to `user_id`.
    ///
    /// `id`, `user_id`, and `created_at` are intentionally not in the
    /// `SET` clause. `updated_at` is refreshed by the database.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_task_for_user(
        &self,
        id: i64,
        user_id: i64,
        title: &str,
        description: Option<&str>,
        status: TaskStatus,
        due_date: Option<DateTime<Utc>>,
    ) -> Result<Option<Task>, TaskRepositoryError> {
        sqlx::query_as::<_, Task>(
            "UPDATE tasks
             SET title = $1,
                 description = $2,
                 status = $3,
                 due_date = $4,
                 updated_at = NOW()
             WHERE id = $5 AND user_id = $6
             RETURNING id, user_id, title, description, status, due_date, created_at, updated_at",
        )
        .bind(title)
        .bind(description)
        .bind(status.as_str())
        .bind(due_date)
        .bind(id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(TaskRepositoryError::from)
    }

    /// Delete a task only when it belongs to `user_id`.
    pub async fn delete_task_for_user(
        &self,
        id: i64,
        user_id: i64,
    ) -> Result<bool, TaskRepositoryError> {
        let result = sqlx::query("DELETE FROM tasks WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(TaskRepositoryError::from)?;

        Ok(result.rows_affected() > 0)
    }
}

/// Append the shared `WHERE` clause used by both the count query and the
/// paginated item query. Every client-provided value is bound, never
/// interpolated.
fn push_task_filters(
    builder: &mut QueryBuilder<Postgres>,
    user_id: i64,
    query: &ValidatedTaskListQuery,
) {
    builder.push(" WHERE user_id = ");
    builder.push_bind(user_id);

    if let Some(status) = query.status {
        builder.push(" AND status = ");
        builder.push_bind(status.as_str());
    }

    if let Some(search) = &query.search {
        let pattern = format!("%{}%", escape_like_pattern(search));
        builder.push(" AND title ILIKE ");
        builder.push_bind(pattern);
        builder.push(" ESCAPE '\\'");
    }

    if let Some(from) = query.due_date_from {
        builder.push(" AND due_date >= ");
        builder.push_bind(from);
    }

    if let Some(to_exclusive) = query.due_date_to_exclusive {
        builder.push(" AND due_date < ");
        builder.push_bind(to_exclusive);
    }
}

/// Escape `LIKE`/`ILIKE` metacharacters so search terms are matched
/// literally as a substring instead of acting as wildcard patterns.
fn escape_like_pattern(search: &str) -> String {
    let mut escaped = String::with_capacity(search.len());
    for character in search.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}
