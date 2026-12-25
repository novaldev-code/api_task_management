//! Request and response DTOs for task endpoints.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};

use crate::models::{Task, TaskStatus};

/// Body for `POST /api/v1/tasks`.
///
/// `user_id` and other protected columns are not part of this DTO;
/// `deny_unknown_fields` rejects any attempt to submit them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTaskRequest {
    pub title: String,
    pub description: Option<String>,
    pub status: Option<TaskStatus>,
    pub due_date: Option<DateTime<Utc>>,
}

/// Body for `PUT /api/v1/tasks/{id}`.
///
/// Every field is optional so callers can update only what they need.
/// For `description` and `due_date`, omitting the field keeps the current
/// value while sending `null` explicitly clears it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTaskRequest {
    pub title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub description: Option<Option<String>>,
    pub status: Option<TaskStatus>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub due_date: Option<Option<DateTime<Utc>>>,
}

/// Distinguish an omitted field (`None`) from an explicit JSON `null`
/// (`Some(None)`) inside `#[serde(default, deserialize_with = ...)]`.
fn deserialize_double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Raw query parameters for `GET /api/v1/tasks`.
///
/// Values are kept as strings so the validation layer can produce consistent
/// `400` errors for malformed numbers, dates, statuses, and sort options.
/// Absent parameters use their documented defaults.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTasksQuery {
    pub page: Option<String>,
    pub per_page: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
    pub sort_by: Option<String>,
    pub sort_order: Option<String>,
    pub due_date_from: Option<String>,
    pub due_date_to: Option<String>,
}

/// Pagination metadata returned by `GET /api/v1/tasks`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PaginationResponse {
    pub current_page: u64,
    pub per_page: u64,
    pub total_items: i64,
    pub total_pages: u64,
}

/// Paginated task list payload returned inside `ApiResponse::data`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PaginatedTasksResponse {
    pub items: Vec<TaskResponse>,
    pub pagination: PaginationResponse,
}

/// Public representation of a task.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TaskResponse {
    pub id: i64,
    pub user_id: i64,
    pub title: String,
    pub description: Option<String>,
    pub status: TaskStatus,
    pub due_date: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Task> for TaskResponse {
    fn from(task: Task) -> Self {
        Self {
            id: task.id,
            user_id: task.user_id,
            title: task.title,
            description: task.description,
            status: task.status,
            due_date: task.due_date,
            created_at: task.created_at,
            updated_at: task.updated_at,
        }
    }
}
