//! Data Transfer Objects (DTOs) for HTTP requests and responses.

pub mod auth;
pub mod task;
pub mod user;

pub use auth::{AuthUserResponse, LoginRequest, LoginResponse, RegisterRequest};
pub use task::{
    CreateTaskRequest, ListTasksQuery, PaginatedTasksResponse, PaginationResponse, TaskResponse,
    UpdateTaskRequest,
};
pub use user::{CreateUserRequest, UpdateUserRequest, UserResponse};
