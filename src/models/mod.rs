//! Database models.
//!
//! A model is a direct representation of a database row. It is not the
//! same thing as an API request or response payload; see [`crate::dto`].

pub mod task;
pub mod user;

pub use task::{InvalidTaskStatus, Task, TaskStatus};
pub use user::{InvalidRole, Role, User};
