//! Shared application state passed to Axum handlers.

use sqlx::PgPool;

use crate::{
    auth::JwtService,
    config::{AuthRateLimitConfig, DEFAULT_ARGON2_MAX_CONCURRENCY, JwtConfig},
    middleware::rate_limit::AuthRateLimiters,
    repositories::{TaskRepository, UserRepository},
    services::{AuthService, TaskService, UserService},
};

/// State shared by all handlers.
///
/// `PgPool` is a handle to a reference-counted pool; cloning it is cheap
/// and all clones point to the same underlying connections. Services are
/// also cheap to clone because they only wrap a clone of that pool and,
/// for auth, a cloneable JWT service and shared Argon2 concurrency limiter.
/// Rate limiters are shared through `Arc` inside [`AuthRateLimiters`].
#[derive(Debug, Clone)]
pub struct AppState {
    pub db: PgPool,
    pub users: UserService,
    pub auth: AuthService,
    pub tasks: TaskService,
    pub auth_rate_limits: AuthRateLimiters,
}

impl AppState {
    /// Build state with an explicit JWT service and default Phase 8.2
    /// rate limit and Argon2 concurrency settings.
    pub fn with_jwt(db: PgPool, jwt: JwtService) -> Self {
        Self::with_config(
            db,
            jwt,
            AuthRateLimitConfig::default(),
            DEFAULT_ARGON2_MAX_CONCURRENCY,
        )
    }

    /// Build state with explicit auth protection settings. The binary uses
    /// this with configuration loaded at startup so invalid settings fail
    /// before the server binds.
    pub fn with_config(
        db: PgPool,
        jwt: JwtService,
        auth_rate_limit: AuthRateLimitConfig,
        argon2_max_concurrency: usize,
    ) -> Self {
        let user_repository = UserRepository::new(db.clone());
        let task_repository = TaskRepository::new(db.clone());
        let users = UserService::new(user_repository.clone());
        let auth = AuthService::with_argon2_limit(user_repository, jwt, argon2_max_concurrency);
        let tasks = TaskService::new(task_repository);
        let auth_rate_limits = AuthRateLimiters::new(auth_rate_limit);

        Self {
            db,
            users,
            auth,
            tasks,
            auth_rate_limits,
        }
    }

    /// Convenience constructor that reads JWT settings from the process
    /// environment. Panics if `JWT_SECRET`/`JWT_EXPIRATION` are missing or
    /// invalid; `main` uses [`Self::with_jwt`] to report those errors cleanly.
    pub fn new(db: PgPool) -> Self {
        let jwt_config = JwtConfig::from_env()
            .expect("JWT_SECRET and JWT_EXPIRATION must be configured and valid");
        let jwt = JwtService::from_config(&jwt_config)
            .expect("JWT configuration must produce a valid signing service");

        Self::with_jwt(db, jwt)
    }
}
