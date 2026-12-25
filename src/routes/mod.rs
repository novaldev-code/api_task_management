//! Route definitions.
//!
//! Routers only decide which handler handles which path; the handler
//! logic itself lives in [`crate::handlers`]. Protected handlers declare
//! the `AuthenticatedUser` extractor, which enforces authentication before
//! the handler runs.

use axum::{
    Router, middleware,
    routing::{get, post},
};

use crate::{
    handlers::{self, auth, tasks, users},
    middleware::rate_limit,
    state::AppState,
};

/// Build the application router with shared state attached.
///
/// Rate limiting middleware is attached only to the public login and
/// registration routes, so other endpoints are unaffected.
pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(handlers::root))
        .route("/health", get(handlers::health))
        .route(
            "/api/v1/auth/register",
            post(auth::register).route_layer(middleware::from_fn_with_state(
                state.clone(),
                rate_limit::register_rate_limit,
            )),
        )
        .route(
            "/api/v1/auth/login",
            post(auth::login).route_layer(middleware::from_fn_with_state(
                state.clone(),
                rate_limit::login_rate_limit,
            )),
        )
        .route("/api/v1/auth/me", get(auth::me))
        .route(
            "/api/v1/users",
            get(users::list_users).post(users::create_user),
        )
        .route(
            "/api/v1/users/{id}",
            get(users::get_user)
                .put(users::update_user)
                .delete(users::delete_user),
        )
        .route(
            "/api/v1/tasks",
            get(tasks::list_tasks).post(tasks::create_task),
        )
        .route(
            "/api/v1/tasks/{id}",
            get(tasks::get_task)
                .put(tasks::update_task)
                .delete(tasks::delete_task),
        )
        .fallback(handlers::not_found)
        .with_state(state)
}
